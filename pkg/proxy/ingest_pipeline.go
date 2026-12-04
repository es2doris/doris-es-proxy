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
	// #nosec G501 -- Elasticsearch ingest fingerprint processor supports MD5
	"crypto/md5"
	// #nosec G505 -- Community ID v1 network flow hashing and ingest fingerprint processor support SHA-1
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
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
		s.pipelines[id] = body
		evictFIFOEntriesLockedR67(s.pipelines, maxAdminStoreEntriesR67)
		s.mu.Unlock()
		s.resetIngestPipelineStatsRound61(id, body)
		s.persistIngestPipeline(r.Context(), id, body)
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

func isIngestIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '@' || c == '-'
}

func isRegexStartContext(s string, slashIdx int) bool {
	j := slashIdx - 1
	for j >= 0 && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
		j--
	}
	if j < 0 {
		return true
	}
	switch s[j] {
	case '~', '=', '(', ',', '!', '&', '|', '?', ':', '[', '{', ';':
		return true
	}
	return false
}

func scanRegexLiteralEnd(s string, slashIdx int) int {
	inClass := false
	for i := slashIdx + 1; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if c == '\n' || c == '\r' {
			return -1
		}
		if c == '[' {
			inClass = true
		} else if c == ']' {
			inClass = false
		} else if c == '/' && !inClass {
			return i
		}
	}
	return -1
}

func rewriteIngestCtxReferences(s string) string {
	return rewriteIngestCtxReferencesWithOp(s, true)
}

func rewriteIngestCtxReferencesWithOp(s string, preserveOp bool) string {
	var out strings.Builder
	out.Grow(len(s) + 16)
	inQuotes := byte(0)
	directKws := []string{"_source", "_now", "_index", "_id", "_routing", "_version"}
	if preserveOp {
		directKws = append(directKws, "op")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuotes != 0 {
			out.WriteByte(c)
			if c == '\\' && i+1 < len(s) {
				i++
				out.WriteByte(s[i])
				continue
			}
			if c == inQuotes {
				inQuotes = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inQuotes = c
			out.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(s) {
			if s[i+1] == '/' {
				nl := strings.IndexByte(s[i+2:], '\n')
				if nl < 0 {
					out.WriteString(s[i:])
					break
				}
				out.WriteString(s[i : i+2+nl+1])
				i += 2 + nl
				continue
			}
			if s[i+1] == '*' {
				end := strings.Index(s[i+2:], "*/")
				if end < 0 {
					out.WriteString(s[i:])
					break
				}
				out.WriteString(s[i : i+2+end+2])
				i += 2 + end + 1
				continue
			}
			if isRegexStartContext(s, i) {
				if endSlash := scanRegexLiteralEnd(s, i); endSlash > i {
					out.WriteString(s[i : endSlash+1])
					i = endSlash
					continue
				}
			}
		}
		if (i == 0 || (!isIngestIdentByte(s[i-1]) && s[i-1] != '.')) && strings.HasPrefix(s[i:], "ctx") {
			rest := s[i+3:]
			isDirectDot := func(after string) bool {
				for _, kw := range directKws {
					if strings.HasPrefix(after, kw) && (len(after) == len(kw) || !isIngestIdentByte(after[len(kw)])) {
						return true
					}
				}
				mapMethods := []string{
					"putIfAbsent", "putAll", "put", "remove",
					"getOrDefault", "get", "containsKey", "containsValue",
					"clear", "replaceAll", "replace", "isEmpty", "size",
					"keySet", "values", "entrySet", "forEach",
					"computeIfAbsent", "computeIfPresent", "compute", "merge",
				}
				for _, mm := range mapMethods {
					if strings.HasPrefix(after, mm) {
						rem := strings.TrimSpace(after[len(mm):])
						if strings.HasPrefix(rem, "(") {
							return true
						}
					}
				}
				return false
			}
			isDirectBracket := func(after string) bool {
				for _, kw := range directKws {
					if strings.HasPrefix(after, "'"+kw+"'") || strings.HasPrefix(after, `"`+kw+`"`) {
						return true
					}
				}
				return false
			}
			tryChainedGet := func(after string) (string, int, bool) {
				if !strings.HasPrefix(after, "get") || (len(after) > 3 && isIngestIdentByte(after[3])) {
					return "", 0, false
				}
				idx := 3
				for idx < len(after) && (after[idx] == ' ' || after[idx] == '\t') {
					idx++
				}
				if idx >= len(after) || after[idx] != '(' {
					return "", 0, false
				}
				idx++
				for idx < len(after) && (after[idx] == ' ' || after[idx] == '\t') {
					idx++
				}
				if idx >= len(after) || (after[idx] != '\'' && after[idx] != '"') {
					return "", 0, false
				}
				qChar := after[idx]
				litStart := idx
				idx++
				var keyBuf strings.Builder
				for idx < len(after) {
					if after[idx] == '\\' && idx+1 < len(after) {
						keyBuf.WriteByte(after[idx+1])
						idx += 2
						continue
					}
					if after[idx] == qChar {
						break
					}
					keyBuf.WriteByte(after[idx])
					idx++
				}
				if idx >= len(after) || after[idx] != qChar {
					return "", 0, false
				}
				rawQuoted := after[litStart : idx+1]
				idx++
				for idx < len(after) && (after[idx] == ' ' || after[idx] == '\t') {
					idx++
				}
				if idx >= len(after) || after[idx] != ')' {
					return "", 0, false
				}
				closeParenEnd := idx + 1
				litKey := keyBuf.String()
				for _, kw := range directKws {
					if litKey == kw {
						return "", 0, false
					}
				}
				remAfterParen := strings.TrimLeft(after[closeParenEnd:], " \t")
				if strings.HasPrefix(remAfterParen, ".") || strings.HasPrefix(remAfterParen, "?.") || strings.HasPrefix(remAfterParen, "[") || strings.HasPrefix(remAfterParen, "?[") {
					return rawQuoted, closeParenEnd, true
				}
				return "", 0, false
			}
			if strings.HasPrefix(rest, "?.") {
				after := rest[2:]
				if rawLit, endOff, okG := tryChainedGet(after); okG {
					out.WriteString("ctx?._source[" + rawLit + "]")
					i += 4 + endOff
					continue
				}
				if !isDirectDot(after) {
					out.WriteString("ctx?._source.")
					i += 4
					continue
				}
			} else if strings.HasPrefix(rest, ".") {
				after := rest[1:]
				if rawLit, endOff, okG := tryChainedGet(after); okG {
					out.WriteString("ctx._source[" + rawLit + "]")
					i += 3 + endOff
					continue
				}
				if !isDirectDot(after) {
					out.WriteString("ctx._source.")
					i += 3
					continue
				}
			} else if strings.HasPrefix(rest, "?[") {
				after := strings.TrimSpace(rest[2:])
				if !isDirectBracket(after) {
					out.WriteString("ctx?._source[")
					i += 4
					continue
				}
			} else if strings.HasPrefix(rest, "[") {
				after := strings.TrimSpace(rest[1:])
				if !isDirectBracket(after) {
					out.WriteString("ctx._source[")
					i += 3
					continue
				}
			}
		}
		out.WriteByte(c)
	}
	return out.String()
}

func hasTopLevelSemicolonOrReturn(s string) bool {
	trimmed := strings.TrimSpace(s)
	for _, kw := range []string{"return", "if", "for", "while", "switch", "try", "do", "def", "int", "long", "double", "float", "boolean", "String", "List", "Map", "Set", "Object"} {
		if strings.HasPrefix(trimmed, kw) && (len(trimmed) == len(kw) || trimmed[len(kw)] == ' ' || trimmed[len(kw)] == '\t' || trimmed[len(kw)] == '\n' || trimmed[len(kw)] == '(' || trimmed[len(kw)] == '{' || trimmed[len(kw)] == ';') {
			return true
		}
	}
	inQuotes := byte(0)
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuotes != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == inQuotes {
				inQuotes = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inQuotes = c
			continue
		}
		if c == '/' && i+1 < len(s) {
			if s[i+1] == '/' {
				nl := strings.IndexByte(s[i+2:], '\n')
				if nl < 0 {
					break
				}
				i += 2 + nl
				continue
			}
			if s[i+1] == '*' {
				end := strings.Index(s[i+2:], "*/")
				if end < 0 {
					break
				}
				i += 2 + end + 1
				continue
			}
			if isRegexStartContext(s, i) {
				if endSlash := scanRegexLiteralEnd(s, i); endSlash > i {
					i = endSlash
					continue
				}
			}
		}
		if (i == 0 || (!isIngestIdentByte(s[i-1]) && s[i-1] != '.')) && strings.HasPrefix(s[i:], "return") && (i+6 == len(s) || !isIngestIdentByte(s[i+6])) {
			return true
		}
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ';', '\n':
			if depth == 0 && strings.TrimSpace(s[i+1:]) != "" {
				return true
			}
		}
	}
	return false
}

func ingestMetaParamsFromDoc(doc map[string]any) map[string]any {
	if doc == nil {
		return nil
	}
	params := make(map[string]any, 4)
	if v, ok := doc["_index"]; ok && v != nil {
		params["_ctx_index"] = v
	}
	if v, ok := doc["_id"]; ok && v != nil {
		params["_ctx_id"] = v
	}
	if v, ok := doc["_routing"]; ok && v != nil {
		params["_ctx_routing"] = v
	}
	if v, ok := doc["_version"]; ok && v != nil {
		params["_ctx_version"] = v
	}
	return params
}

var reIngestCtxRegexExpr = regexp.MustCompile(`(ctx(?:\?)?\._source\.[A-Za-z0-9_]+)\s*(==~|=~)\s*(/(?:\\.|[^/\\])*/[a-zA-Z]*|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")`)

func evalIngestIfCondition(cond string, doc map[string]any) bool {
	cond = strings.TrimSpace(cond)
	if cond == "" {
		return true
	}
	normCond := strings.TrimSpace(rewriteIngestCtxReferences(cond))
	metaParams := ingestMetaParamsFromDoc(doc)
	origMetaMap, _ := doc["__internal_ingest_orig"].(map[string]any)
	hadUserIndex, _ := origMetaMap["_had_orig_index"].(bool)
	hadUserID, _ := origMetaMap["_had_orig_id"].(bool)
	hadUserRouting, _ := origMetaMap["_had_orig_routing"].(bool)
	cleanDoc := make(map[string]any, len(doc))
	for k, v := range doc {
		switch k {
		case "__internal_ingest_orig", "__internal_ingest_terminated", "__internal_ingest_rerouted", "_version":
			continue
		case "_ingest":
			cleanDoc["_ingest"] = deepCloneIngestValue(v)
			continue
		case "_index":
			if !hadUserIndex {
				continue
			}
		case "_id":
			if !hadUserID {
				continue
			}
		case "_routing":
			if !hadUserRouting {
				continue
			}
		}
		cleanDoc[k] = v
	}
	if hasTopLevelSemicolonOrReturn(normCond) {
		ok, err := painless.EvalFilter(cleanDoc, normCond, metaParams)
		return err == nil && ok
	}
	normCond = strings.TrimSuffix(normCond, ";")
	script := "if (" + normCond + "\n) { ctx.op = 'index' } else { ctx.op = 'noop' }"
	opRes, err := painless.EvalPainlessWithOp(cleanDoc, script, metaParams)
	if err != nil {
		if strings.Contains(normCond, "=~") && strings.Contains(strings.ToLower(err.Error()), "null") {
			guarded := reIngestCtxRegexExpr.ReplaceAllString(normCond, "($1 != null && $1 $2 $3)")
			if guarded != normCond {
				gScript := "if (" + guarded + "\n) { ctx.op = 'index' } else { ctx.op = 'noop' }"
				if gOpRes, gErr := painless.EvalPainlessWithOp(cleanDoc, gScript, metaParams); gErr == nil {
					return gOpRes == "index"
				}
			}
		}
		ok, fErr := painless.EvalFilter(cleanDoc, normCond, metaParams)
		return fErr == nil && ok
	}
	return opRes == "index"
}

func validateIngestMustacheTemplateR65(tpl string) error {
	if !strings.Contains(tpl, "{{") {
		return nil
	}
	if err := validateMustacheTemplateSyntax(tpl); err != nil {
		return err
	}
	// Validate Elasticsearch Mustache function blocks (e.g. `{{#join}}ident{{/join}}`).
	i := 0
	for i < len(tpl) {
		openIdx := strings.Index(tpl[i:], "{{")
		if openIdx < 0 {
			break
		}
		tagStart := i + openIdx
		if strings.HasPrefix(tpl[tagStart:], "{{{") {
			closeEnd := strings.Index(tpl[tagStart+3:], "}}}")
			if closeEnd < 0 {
				break
			}
			i = tagStart + 3 + closeEnd + 3
			continue
		}
		closeIdx := strings.Index(tpl[tagStart+2:], "}}")
		if closeIdx < 0 {
			break
		}
		rawTag := strings.TrimSpace(tpl[tagStart+2 : tagStart+2+closeIdx])
		afterOpen := tagStart + 2 + closeIdx + 2
		if strings.HasPrefix(rawTag, "#join") && (len(rawTag) == 5 || rawTag[5] == ' ' || rawTag[5] == '\t') {
			endIdx := strings.Index(tpl[afterOpen:], "{{")
			// Find matching {{/join}}
			closeRel := -1
			scan := afterOpen
			for scan < len(tpl) {
				nextOpen := strings.Index(tpl[scan:], "{{")
				if nextOpen < 0 {
					break
				}
				ns := scan + nextOpen
				nc := strings.Index(tpl[ns+2:], "}}")
				if nc < 0 {
					break
				}
				innerTag := strings.TrimSpace(tpl[ns+2 : ns+2+nc])
				if innerTag == "/join" {
					closeRel = ns - afterOpen
					break
				}
				scan = ns + 2 + nc + 2
			}
			_ = endIdx
			if closeRel < 0 {
				return fmt.Errorf("Mustache function [join] must be closed") //nolint:staticcheck // Exact Elasticsearch error message
			}
			body := strings.TrimSpace(tpl[afterOpen : afterOpen+closeRel])
			fields := strings.Fields(body)
			if body == "" || len(fields) != 1 || strings.ContainsAny(body, " \t\r\n,;{}()\"'") || strings.Contains(body, "{{") {
				return fmt.Errorf("Mustache function [join] must contain one and only one identifier") //nolint:staticcheck // Exact Elasticsearch error message
			}
		}
		i = afterOpen
	}
	return nil
}

func validateIngestMustacheValueR65(val any) error {
	switch tv := val.(type) {
	case string:
		return validateIngestMustacheTemplateR65(tv)
	case []any:
		for _, el := range tv {
			if err := validateIngestMustacheValueR65(el); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, el := range tv {
			if err := validateIngestMustacheValueR65(el); err != nil {
				return err
			}
		}
	}
	return nil
}

const (
	maxIngestTemplateDepthR66       = 32
	maxIngestTemplateOutputBytesR66 = 4 << 20
)

func consumeIngestTemplateBudgetR66(remaining *int, n int) error {
	if remaining == nil {
		return nil
	}
	if n < 0 || n > *remaining {
		return fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
	}
	*remaining -= n
	return nil
}

func estimateJSONMarshalBytesBoundedR66(v any, depth, limit int) (int, error) {
	if depth > maxIngestTemplateDepthR66 {
		return 0, fmt.Errorf("ingest template JSON depth limit (%d) exceeded", maxIngestTemplateDepthR66)
	}
	switch tv := v.(type) {
	case nil:
		return 4, nil
	case bool:
		return 5, nil
	case string:
		n := len(tv) + 2
		if n > limit {
			return 0, fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
		}
		return n, nil
	case []any:
		total := 2
		for i, el := range tv {
			if i > 0 {
				total++
			}
			sub, err := estimateJSONMarshalBytesBoundedR66(el, depth+1, limit-total)
			if err != nil {
				return 0, err
			}
			total += sub
			if total > limit {
				return 0, fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
			}
		}
		return total, nil
	case map[string]any:
		total := 2
		first := true
		for k, el := range tv {
			if !first {
				total++
			}
			first = false
			total += len(k) + 3
			if total > limit {
				return 0, fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
			}
			sub, err := estimateJSONMarshalBytesBoundedR66(el, depth+1, limit-total)
			if err != nil {
				return 0, err
			}
			total += sub
			if total > limit {
				return 0, fmt.Errorf("ingest template expanded output exceeds maximum size (%d bytes)", maxIngestTemplateOutputBytesR66)
			}
		}
		return total, nil
	default:
		return 32, nil
	}
}

func writeBoundedIngestTemplateValueR66(out *strings.Builder, v any, depth int, remaining *int) error {
	if depth > maxIngestTemplateDepthR66 {
		return fmt.Errorf("ingest template recursion depth limit (%d) exceeded", maxIngestTemplateDepthR66)
	}
	writeStr := func(s string) error {
		if err := consumeIngestTemplateBudgetR66(remaining, len(s)); err != nil {
			return err
		}
		out.WriteString(s)
		return nil
	}
	switch tv := v.(type) {
	case string:
		return writeStr(tv)
	case []any:
		if err := writeStr("["); err != nil {
			return err
		}
		for i, el := range tv {
			if i > 0 {
				if err := writeStr(" "); err != nil {
					return err
				}
			}
			if err := writeBoundedIngestTemplateValueR66(out, el, depth+1, remaining); err != nil {
				return err
			}
		}
		return writeStr("]")
	case []string:
		if err := writeStr("["); err != nil {
			return err
		}
		for i, el := range tv {
			if i > 0 {
				if err := writeStr(" "); err != nil {
					return err
				}
			}
			if err := writeStr(el); err != nil {
				return err
			}
		}
		return writeStr("]")
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if err := writeStr("map["); err != nil {
			return err
		}
		for i, k := range keys {
			if i > 0 {
				if err := writeStr(" "); err != nil {
					return err
				}
			}
			if err := writeStr(k); err != nil {
				return err
			}
			if err := writeStr(":"); err != nil {
				return err
			}
			if err := writeBoundedIngestTemplateValueR66(out, tv[k], depth+1, remaining); err != nil {
				return err
			}
		}
		return writeStr("]")
	default:
		return writeStr(fmt.Sprintf("%v", v))
	}
}

func isURLQueryUnescapedByteR66(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '-', '_', '.', '~', ' ':
		return true
	}
	return false
}

func urlQueryEscapedExtraBytesR66(s string) int {
	extra := 0
	for i := 0; i < len(s); i++ {
		if !isURLQueryUnescapedByteR66(s[i]) {
			extra += 2
		}
	}
	return extra
}

func findBalancedIngestSectionCloseR66(s string, from int, fnName string) int {
	nested := 1
	closeTag := "{{/" + fnName + "}}"
	pos := from
	for pos < len(s) {
		nextOpen := strings.Index(s[pos:], "{{")
		if nextOpen < 0 {
			return -1
		}
		tagPos := pos + nextOpen
		if strings.HasPrefix(s[tagPos:], closeTag) {
			nested--
			if nested == 0 {
				return tagPos - from
			}
			pos = tagPos + len(closeTag)
			continue
		}
		tagEnd := strings.Index(s[tagPos+2:], "}}")
		if tagEnd < 0 {
			return -1
		}
		rawTag := strings.TrimSpace(s[tagPos+2 : tagPos+2+tagEnd])
		if rawTag == "#"+fnName || strings.HasPrefix(rawTag, "#"+fnName+" ") {
			nested++
		}
		pos = tagPos + 2 + tagEnd + 2
	}
	return -1
}

func expandIngestTemplate(val any, doc map[string]any) (any, error) {
	remaining := maxIngestTemplateOutputBytesR66
	return expandIngestTemplateBoundedR66(val, doc, 0, &remaining)
}

func expandIngestTemplateStringR66(val any, doc map[string]any) (string, error) {
	exp, err := expandIngestTemplate(val, doc)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%v", exp), nil
}

func expandIngestTemplateBoundedR66(val any, doc map[string]any, depth int, remaining *int) (any, error) {
	if depth > maxIngestTemplateDepthR66 {
		return nil, fmt.Errorf("ingest template recursion depth limit (%d) exceeded", maxIngestTemplateDepthR66)
	}
	switch v := val.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, elem := range v {
			expElem, err := expandIngestTemplateBoundedR66(elem, doc, depth+1, remaining)
			if err != nil {
				return nil, err
			}
			out[k] = expElem
		}
		return out, nil
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			expElem, err := expandIngestTemplateBoundedR66(elem, doc, depth+1, remaining)
			if err != nil {
				return nil, err
			}
			out[i] = expElem
		}
		return out, nil
	}
	s, ok := val.(string)
	if !ok || !strings.Contains(s, "{{") {
		if ok {
			if err := consumeIngestTemplateBudgetR66(remaining, len(s)); err != nil {
				return nil, err
			}
		}
		return val, nil
	}
	lookupTemplatePath := func(rawKey string) (any, bool) {
		key := strings.TrimSpace(rawKey)
		if key == "." {
			return doc, true
		}
		key = strings.TrimPrefix(key, "_source.")
		return getIngestPath(doc, key)
	}
	var out strings.Builder
	writeChunk := func(chunk string) error {
		if err := consumeIngestTemplateBudgetR66(remaining, len(chunk)); err != nil {
			return err
		}
		out.WriteString(chunk)
		return nil
	}
	i := 0
	for i < len(s) {
		start := strings.Index(s[i:], "{{")
		if start < 0 {
			if err := writeChunk(s[i:]); err != nil {
				return nil, err
			}
			break
		}
		if err := writeChunk(s[i : i+start]); err != nil {
			return nil, err
		}
		i += start
		triple := strings.HasPrefix(s[i:], "{{{")
		openLen := 2
		closeSeq := "}}"
		if triple {
			openLen = 3
			closeSeq = "}}}"
		}
		end := strings.Index(s[i+openLen:], closeSeq)
		if end < 0 {
			if err := writeChunk(s[i:]); err != nil {
				return nil, err
			}
			break
		}
		rawTag := strings.TrimSpace(s[i+openLen : i+openLen+end])
		afterOpen := i + openLen + end + len(closeSeq)
		if !triple && (rawTag == "#join" || strings.HasPrefix(rawTag, "#join ") ||
			rawTag == "#toJson" || strings.HasPrefix(rawTag, "#toJson ") ||
			rawTag == "#url" || strings.HasPrefix(rawTag, "#url ")) {
			fnName := strings.TrimPrefix(strings.Fields(rawTag)[0], "#")
			closeTag := "{{/" + fnName + "}}"
			closePos := findBalancedIngestSectionCloseR66(s, afterOpen, fnName)
			if closePos >= 0 {
				innerBody := s[afterOpen : afterOpen+closePos]
				switch fnName {
				case "join":
					delim := ","
					if rest := strings.TrimSpace(strings.TrimPrefix(rawTag, "#join")); rest != "" {
						if eqIdx := strings.IndexByte(rest, '='); eqIdx >= 0 && strings.EqualFold(strings.TrimSpace(rest[:eqIdx]), "delimiter") {
							d := strings.TrimSpace(rest[eqIdx+1:])
							d = strings.Trim(d, `"'`)
							delim = d
						}
					}
					if fv, exists := lookupTemplatePath(innerBody); exists && fv != nil {
						switch sl := fv.(type) {
						case []any:
							for idx, el := range sl {
								if idx > 0 {
									if err := writeChunk(delim); err != nil {
										return nil, err
									}
								}
								if err := writeBoundedIngestTemplateValueR66(&out, el, depth, remaining); err != nil {
									return nil, err
								}
							}
						case []string:
							for idx, el := range sl {
								if idx > 0 {
									if err := writeChunk(delim); err != nil {
										return nil, err
									}
								}
								if err := writeChunk(el); err != nil {
									return nil, err
								}
							}
						default:
							if err := writeBoundedIngestTemplateValueR66(&out, fv, depth, remaining); err != nil {
								return nil, err
							}
						}
					}
				case "toJson":
					if fv, exists := lookupTemplatePath(innerBody); exists {
						if _, err := estimateJSONMarshalBytesBoundedR66(fv, depth, *remaining); err != nil {
							return nil, err
						}
						if b, err := json.Marshal(fv); err == nil {
							if err := consumeIngestTemplateBudgetR66(remaining, len(b)); err != nil {
								return nil, err
							}
							out.Write(b)
						}
					}
				case "url":
					expandedAny, err := expandIngestTemplateBoundedR66(innerBody, doc, depth+1, remaining)
					if err != nil {
						return nil, err
					}
					expandedInner := fmt.Sprintf("%v", expandedAny)
					extra := urlQueryEscapedExtraBytesR66(expandedInner)
					if err := consumeIngestTemplateBudgetR66(remaining, extra); err != nil {
						return nil, err
					}
					out.WriteString(url.QueryEscape(expandedInner))
				}
				i = afterOpen + closePos + len(closeTag)
				continue
			}
		}
		if v, exists := lookupTemplatePath(rawTag); exists && v != nil {
			if err := writeBoundedIngestTemplateValueR66(&out, v, depth, remaining); err != nil {
				return nil, err
			}
		}
		i = afterOpen
	}
	return out.String(), nil
}

var defaultGrokPatterns = map[string]string{
	"USERNAME":          `[a-zA-Z0-9._-]+`,
	"USER":              `[a-zA-Z0-9._-]+`,
	"INT":               `(?:[+-]?(?:[0-9]+))`,
	"BASE10NUM":         `(?:[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+))`,
	"NUMBER":            `(?:[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+))`,
	"WORD":              `\b\w+\b`,
	"NOTSPACE":          `\S+`,
	"SPACE":             `\s*`,
	"DATA":              `.*?`,
	"GREEDYDATA":        `.*`,
	"QUOTEDSTRING":      `"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`,
	"QS":                `"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`,
	"UUID":              `[A-Fa-f0-9]{8}-(?:[A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}`,
	"MAC":               `(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}`,
	"IPV4":              `(?:[0-9]{1,3}\.){3}[0-9]{1,3}`,
	"IPV6":              `(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}`,
	"IP":                `(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})`,
	"HOSTNAME":          `\b(?:[0-9A-Za-z][0-9A-Za-z-]{0,62})(?:\.(?:[0-9A-Za-z][0-9A-Za-z-]{0,62}))*(?:\.?|\b)`,
	"IPORHOST":          `(?:%{IP}|%{HOSTNAME})`,
	"POSINT":            `\b(?:[1-9][0-9]*)\b`,
	"NONNEGINT":         `\b(?:[0-9]+)\b`,
	"LOGLEVEL":          `(?:[Aa]lert|ALERT|[Tt]race|TRACE|[Dd]ebug|DEBUG|[Nn]otice|NOTICE|[Ii]nfo|INFO|[Ww]arn?(?:ing)?|WARN?(?:ING)?|[Ee]rr?(?:or)?|ERR?(?:OR)?|[Cc]rit?(?:ical)?|CRIT?(?:ICAL)?|[Ff]atal|FATAL|[Ss]evere|SEVERE|EMERG(?:ENCY)?|[Ee]merg(?:ency)?)`,
	"TIMESTAMP_ISO8601": `[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?`,
	"MONTH":             `\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b`,
	"MONTHNUM":          `(?:0?[1-9]|1[0-2])`,
	"MONTHDAY":          `(?:(?:0[1-9])|(?:[12][0-9])|(?:3[01])|[1-9])`,
	"DAY":               `(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?)`,
	"YEAR":              `(?:\d\d){1,2}`,
	"HOUR":              `(?:2[0123]|[01]?[0-9])`,
	"MINUTE":            `(?:[0-5][0-9])`,
	"SECOND":            `(?:(?:[0-5]?[0-9]|60)(?:[:.,][0-9]+)?)`,
	"TIME":              `(?:[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?)`,
	"SYSLOGTIMESTAMP":   `%{MONTH} +%{MONTHDAY} %{TIME}`,
	"HTTPDATE":          `%{MONTHDAY}/%{MONTH}/%{YEAR}:%{TIME} %{INT}`,
	"URIPROTO":          `[A-Za-z]+(?:\+[A-Za-z+]+)?`,
	"URIHOST":           `[0-9A-Za-z._-]+(?::[0-9]+)?`,
	"URIPATH":           `(?:/[A-Za-z0-9$.+!*'(){},~:;=@#%&_\-]*)+`,
	"UNIXPATH":          `(?:/[\w_%!$@:.,+~-]+|\\.)+`,
	"WINPATH":           `(?:[A-Za-z]+:|\\)(?:\\[^\\?*]*)+`,
	"PATH":              `(?:%{UNIXPATH}|%{WINPATH})`,
	"HOSTPORT":          `%{IPORHOST}:%{POSINT}`,
	"TTY":               `(?:/dev/(?:pts|tty(?:[pq])?)(?:\w+)?/?(?:[0-9]+))`,
	"BASE16NUM":         `\b0[xX][0-9a-fA-F]+\b`,
	"BASE16FLOAT":       `\b(?:[+-]?(?:0[xX])?(?:(?:[0-9A-Fa-f]+(?:\.[0-9A-Fa-f]*)?)|(?:\.[0-9A-Fa-f]+)))\b`,
	"URIPARAM":          `\?[A-Za-z0-9$.+!*'|(){},~@#%&/=:;_?\-\[\]<>]*`,
	"URIPATHPARAM":      `%{URIPATH}(?:%{URIPARAM})?`,
	"URI":               `%{URIPROTO}://(?:%{USER}(?::[^@]*)?@)?(?:%{URIHOST})?(?:%{URIPATHPARAM})?`,
	"COMMONAPACHELOG":   `%{IPORHOST:clientip} %{USER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:verb} %{NOTSPACE:request}(?: HTTP/%{NUMBER:httpversion})?|%{DATA:rawrequest})" %{NUMBER:response} (?:%{NUMBER:bytes}|-)`,
	"COMBINEDAPACHELOG": `%{COMMONAPACHELOG} %{QS:referrer} %{QS:agent}`,
	"HTTPDUSER":         `%{EMAILADDRESS}|%{USER}`,
	"HTTPDERROR_DATE":   `%{DAY} %{MONTH} %{MONTHDAY} %{TIME} %{YEAR}`,
	"HTTPD_COMMONLOG":   `%{IPORHOST:clientip} %{HTTPDUSER:ident} %{HTTPDUSER:auth} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:verb} %{NOTSPACE:request}(?: HTTP/%{NUMBER:httpversion})?|%{DATA:rawrequest})" (?:%{NUMBER:response}|-) (?:%{NUMBER:bytes}|-)`,
	"HTTPD_COMBINEDLOG": `%{HTTPD_COMMONLOG} %{QS:referrer} %{QS:agent}`,
	"HTTPD20_ERRORLOG":  `\[%{HTTPDERROR_DATE:timestamp}\] \[%{LOGLEVEL:loglevel}\] (?:\[client %{IPORHOST:clientip}\] )?%{GREEDYDATA:errormsg}`,
	"HTTPD24_ERRORLOG":  `\[%{HTTPDERROR_DATE:timestamp}\] \[%{WORD:module}:%{LOGLEVEL:loglevel}\] \[pid %{POSINT:pid}(?::tid %{NUMBER:tid})?\](?: \(%{POSINT:proxy_errorcode}\)%{DATA:proxy_errormessage}:)?(?: \[client %{IPORHOST:client}:%{POSINT:clientport}\])?(?: %{DATA:errorcode}:)? %{GREEDYDATA:message}`,
	"HTTPD_ERRORLOG":    `(?:%{HTTPD20_ERRORLOG}|%{HTTPD24_ERRORLOG})`,
	"PROG":              `[\x21-\x5a\x5c\x5e-\x7e]+`,
	"SYSLOGPROG":        `%{PROG:program}(?:\[%{POSINT:pid}\])?`,
	"SYSLOGHOST":        `%{IPORHOST}`,
	"SYSLOGFACILITY":    `<%{NONNEGINT:facility}\.%{NONNEGINT:priority}>`,
	"SYSLOGBASE":        `%{SYSLOGTIMESTAMP:timestamp} (?:%{SYSLOGFACILITY} )?%{SYSLOGHOST:logsource} %{SYSLOGPROG}:`,
	"EMAILADDRESS":      `[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+`,
}

var ecsGrokPatterns = map[string]string{
	"COMMONAPACHELOG":   `%{IPORHOST:[client][address]} %{USER:[user][id]} %{USER:[user][name]} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:[http][request][method]} %{NOTSPACE:[url][original]}(?: HTTP/%{NUMBER:[http][version]})?|%{DATA})" %{NUMBER:[http][response][status_code]:int} (?:%{NUMBER:[http][response][body][bytes]:long}|-)`,
	"COMBINEDAPACHELOG": `%{IPORHOST:[source][address]} (?:-|%{USER:[user][id]}) (?:-|%{USER:[user][name]}) \[%{HTTPDATE:timestamp}\] "(?:%{WORD:[http][request][method]} %{NOTSPACE:[url][original]}(?: HTTP/%{NUMBER:[http][version]})?|%{DATA})" %{NUMBER:[http][response][status_code]:int} (?:%{NUMBER:[http][response][body][bytes]:long}|-) %{QS:[http][request][referrer]} %{QS:[user_agent][original]}`,
	"HTTPD_COMMONLOG":   `%{IPORHOST:[client][address]} (?:-|%{HTTPDUSER:[user][id]}) (?:-|%{HTTPDUSER:[user][name]}) \[%{HTTPDATE:timestamp}\] "(?:%{WORD:[http][request][method]} %{NOTSPACE:[url][original]}(?: HTTP/%{NUMBER:[http][version]})?|%{DATA})" (?:-|%{INT:[http][response][status_code]:int}) (?:-|%{INT:[http][response][body][bytes]:long})`,
	"HTTPD_COMBINEDLOG": `%{HTTPD_COMMONLOG} %{QS:[http][request][referrer]} %{QS:[user_agent][original]}`,
	"HTTPD20_ERRORLOG":  `\[%{HTTPDERROR_DATE:timestamp}\] \[%{LOGLEVEL:[log][level]}\] (?:\[client %{IPORHOST:[client][address]}\] )?%{GREEDYDATA:message}`,
	"HTTPD24_ERRORLOG":  `\[%{HTTPDERROR_DATE:timestamp}\] \[%{WORD:[apache][error][module]}:%{LOGLEVEL:[log][level]}\] \[pid %{POSINT:[process][pid]:long}(?::tid %{NUMBER:[process][thread][id]:long})?\](?: \(%{POSINT:[apache][error][proxy][code]:long}\)%{DATA:[apache][error][proxy][message]}:)?(?: \[client %{IPORHOST:[client][address]}:%{POSINT:[client][port]:long}\])?(?: %{DATA:[error][code]}:)? %{GREEDYDATA:message}`,
	"HTTPD_ERRORLOG":    `(?:%{HTTPD20_ERRORLOG}|%{HTTPD24_ERRORLOG})`,
	"SYSLOGPROG":        `%{PROG:[process][name]}(?:\[%{POSINT:[process][pid]:long}\])?`,
	"SYSLOGFACILITY":    `<%{NONNEGINT:[log][syslog][facility][code]:long}\.%{NONNEGINT:[log][syslog][priority]:long}>`,
	"SYSLOGBASE":        `%{SYSLOGTIMESTAMP:timestamp} (?:%{SYSLOGFACILITY} )?%{SYSLOGHOST:[host][hostname]} %{SYSLOGPROG}:`,
}

var (
	reGrokToken        = regexp.MustCompile(`%\{([A-Za-z0-9_]+)(?::([A-Za-z0-9_.\-\[\]@]+))?(?::(int|integer|long|float|double|boolean|bool|string))?\}`)
	reGrokNamedCapture = regexp.MustCompile(`\(\?P?<([A-Za-z0-9_.\-\[\]@]+)(?::(int|integer|long|float|double|boolean|bool|string))?>`)
)

const maxExpandedGrokRegexLen = 65536

func compileIngestJavaRegex(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > maxExpandedGrokRegexLen {
		return nil, fmt.Errorf("illegal_argument_exception: regex pattern length [%d] exceeds maximum [%d]", len(pattern), maxExpandedGrokRegexLen)
	}
	return getOrCompileCachedIngestRegexRound61(pattern, compileIngestJavaRegexUncachedRound61)
}

func compileIngestJavaRegexUncachedRound61(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.Grow(len(pattern) + 8)
	inClass := false
	classStart := 0
	for i := 0; i < len(pattern); {
		ch := pattern[i]
		if ch == '\\' {
			if i+1 < len(pattern) {
				b.WriteByte('\\')
				b.WriteByte(pattern[i+1])
				i += 2
				continue
			}
			b.WriteByte('\\')
			i++
			continue
		}
		if inClass {
			if ch == ']' && (i > classStart+1 || (i == classStart+1 && pattern[classStart] != '^')) {
				// Note: '[]' or '[^]' at the start of a character class keeps ']' literal.
				if i != classStart+1 && (i != classStart+2 || pattern[classStart+1] != '^') {
					inClass = false
				}
			}
			b.WriteByte(ch)
			i++
			continue
		}
		if ch == '[' {
			inClass = true
			classStart = i
			b.WriteByte('[')
			i++
			continue
		}
		if ch == '(' && i+3 < len(pattern) && pattern[i+1] == '?' && pattern[i+2] == '<' && pattern[i+3] != '=' && pattern[i+3] != '!' {
			b.WriteString("(?P<")
			i += 3
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return painless.CompileBoundedRawRegex(b.String())
}

func applyIngestGsubReplacement(re *regexp.Regexp, src, repl string) (string, error) {
	type replToken struct {
		lit      string
		groupIdx int // -1 for literal
	}
	numGroups := re.NumSubexp()
	nameToIdx := make(map[string]int)
	for idx, name := range re.SubexpNames() {
		if idx > 0 && name != "" {
			nameToIdx[name] = idx
		}
	}
	var tokens []replToken
	var litBuf strings.Builder
	flushLit := func() {
		if litBuf.Len() > 0 {
			tokens = append(tokens, replToken{lit: litBuf.String(), groupIdx: -1})
			litBuf.Reset()
		}
	}
	for cursor := 0; cursor < len(repl); {
		ch := repl[cursor]
		if ch == '\\' {
			cursor++
			if cursor >= len(repl) {
				return "", fmt.Errorf("illegal_argument_exception: character to be escaped is missing")
			}
			litBuf.WriteByte(repl[cursor])
			cursor++
			continue
		}
		if ch == '$' {
			flushLit()
			cursor++
			if cursor >= len(repl) {
				return "", fmt.Errorf("illegal_argument_exception: illegal group reference: group index is missing")
			}
			if repl[cursor] == '{' {
				cursor++
				gs := cursor
				for cursor < len(repl) && repl[cursor] != '}' {
					cursor++
				}
				if cursor >= len(repl) {
					return "", fmt.Errorf("illegal_argument_exception: named capturing group is missing trailing '}'")
				}
				gname := repl[gs:cursor]
				cursor++
				if gname == "" {
					return "", fmt.Errorf("illegal_argument_exception: named capturing group has 0 length name")
				}
				gIdx, ok := nameToIdx[gname]
				if !ok {
					return "", fmt.Errorf("illegal_argument_exception: No group with name {%s}", gname)
				}
				tokens = append(tokens, replToken{groupIdx: gIdx})
				continue
			}
			if repl[cursor] >= '0' && repl[cursor] <= '9' {
				refNum := int(repl[cursor] - '0')
				cursor++
				if refNum > numGroups {
					return "", fmt.Errorf("index_out_of_bounds_exception: No group %d", refNum)
				}
				for cursor < len(repl) && repl[cursor] >= '0' && repl[cursor] <= '9' {
					nextRefNum := refNum*10 + int(repl[cursor]-'0')
					if nextRefNum > numGroups {
						break
					}
					refNum = nextRefNum
					cursor++
				}
				tokens = append(tokens, replToken{groupIdx: refNum})
				continue
			}
			// Preserve literal uppercase currency tokens like "$USD" (Round 38 backward compatibility)
			// while rejecting bare '$', '$foo', '$$', '$-', etc. per Java Matcher.replaceAll.
			if repl[cursor] >= 'A' && repl[cursor] <= 'Z' {
				endUpper := cursor
				for endUpper < len(repl) && repl[endUpper] >= 'A' && repl[endUpper] <= 'Z' {
					endUpper++
				}
				if endUpper-cursor >= 2 && (endUpper == len(repl) || !isIngestIdentByte(repl[endUpper])) {
					litBuf.WriteByte('$')
					continue
				}
			}
			return "", fmt.Errorf("illegal_argument_exception: illegal group reference")
		}
		litBuf.WriteByte(ch)
		cursor++
	}
	flushLit()

	matches := re.FindAllStringSubmatchIndex(src, -1)
	if len(matches) == 0 {
		return src, nil
	}
	var out strings.Builder
	out.Grow(len(src) + 16)
	lastEnd := 0
	for _, loc := range matches {
		out.WriteString(src[lastEnd:loc[0]])
		for _, tok := range tokens {
			if tok.groupIdx < 0 {
				out.WriteString(tok.lit)
				continue
			}
			sIdx := loc[2*tok.groupIdx]
			eIdx := loc[2*tok.groupIdx+1]
			if sIdx >= 0 && eIdx >= sIdx {
				out.WriteString(src[sIdx:eIdx])
			}
		}
		lastEnd = loc[1]
	}
	out.WriteString(src[lastEnd:])
	return out.String(), nil
}

func deepCloneIngestValue(val any) any {
	if cloned, err := painless.CloneValueCycleSafe(val); err == nil {
		return cloned
	}
	return nil
}

func normalizeGrokFieldName(fieldName string) string {
	if !strings.Contains(fieldName, "[") {
		return fieldName
	}
	s := strings.TrimSpace(fieldName)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	s = strings.ReplaceAll(s, "][", ".")
	s = strings.ReplaceAll(s, "[", ".")
	s = strings.ReplaceAll(s, "]", "")
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", ".")
	}
	return strings.Trim(s, ".")
}

func compileGrokRegex(pat string, customDefs map[string]any) (*regexp.Regexp, map[string]string, map[string]string, error) {
	re, groupKeyMap, groupTypes, _, err := compileGrokRegexWithMetaR65(pat, customDefs)
	return re, groupKeyMap, groupTypes, err
}

func compileGrokRegexWithMetaR65(pat string, customDefs map[string]any) (*regexp.Regexp, map[string]string, map[string]string, map[string]string, error) {
	if len(pat) > maxRegexPatternLen {
		return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: grok pattern length [%d] exceeds maximum [%d]", len(pat), maxRegexPatternLen)
	}
	groupKeyMap := make(map[string]string)
	groupTypes := make(map[string]string)
	groupPatNames := make(map[string]string)
	groupSeq := 0
	expanded := pat
	for pass := 0; pass < 16; pass++ {
		if len(expanded) > maxExpandedGrokRegexLen {
			return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: expanded grok pattern length [%d] exceeds maximum [%d]", len(expanded), maxExpandedGrokRegexLen)
		}
		if !strings.Contains(expanded, "%{") {
			break
		}
		var resolveErr error
		cumLen := len(expanded)
		expanded = reGrokToken.ReplaceAllStringFunc(expanded, func(m string) string {
			if resolveErr != nil {
				return m
			}
			sub := reGrokToken.FindStringSubmatch(m)
			if len(sub) < 2 {
				return m
			}
			patName := sub[1]
			fieldName := normalizeGrokFieldName(sub[2])
			fieldType := sub[3]
			var rawRegex string
			if customDefs != nil {
				if cv, ok := customDefs[patName].(string); ok && cv != "" {
					rawRegex = cv
				}
			}
			if rawRegex == "" {
				rawRegex = defaultGrokPatterns[patName]
			}
			if rawRegex == "" {
				resolveErr = fmt.Errorf("grok pattern [%s] is not defined", patName)
				return m
			}
			var repl string
			if fieldName != "" {
				groupSeq++
				grpID := fmt.Sprintf("g%d", groupSeq)
				groupKeyMap[grpID] = fieldName
				groupPatNames[grpID] = patName
				if fieldType != "" {
					groupTypes[grpID] = fieldType
				}
				repl = fmt.Sprintf("(?P<%s>%s)", grpID, rawRegex)
			} else {
				repl = "(?:" + rawRegex + ")"
			}
			cumLen += len(repl) - len(m)
			if cumLen > maxExpandedGrokRegexLen {
				resolveErr = fmt.Errorf("illegal_argument_exception: expanded grok pattern exceeds maximum length [%d]", maxExpandedGrokRegexLen)
				return m
			}
			return repl
		})
		if resolveErr != nil {
			return nil, nil, nil, nil, resolveErr
		}
		if len(expanded) > maxExpandedGrokRegexLen {
			return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: expanded grok pattern length [%d] exceeds maximum [%d]", len(expanded), maxExpandedGrokRegexLen)
		}
	}
	if reGrokToken.MatchString(expanded) {
		return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: cyclic or unresolved grok pattern in [%s]", pat)
	}
	expanded = reGrokNamedCapture.ReplaceAllStringFunc(expanded, func(m string) string {
		sub := reGrokNamedCapture.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		if _, exists := groupKeyMap[sub[1]]; exists && sub[2] == "" && strings.HasPrefix(m, "(?P<") {
			return m
		}
		groupSeq++
		grpID := fmt.Sprintf("g%d", groupSeq)
		groupKeyMap[grpID] = normalizeGrokFieldName(sub[1])
		if len(sub) >= 3 && sub[2] != "" {
			groupTypes[grpID] = sub[2]
		}
		return fmt.Sprintf("(?P<%s>", grpID)
	})
	if len(expanded) > maxExpandedGrokRegexLen {
		return nil, nil, nil, nil, fmt.Errorf("illegal_argument_exception: expanded grok pattern length [%d] exceeds maximum [%d]", len(expanded), maxExpandedGrokRegexLen)
	}
	var (
		re  *regexp.Regexp
		err error
	)
	if len(expanded) > maxRegexPatternLen {
		re, err = compileIngestJavaRegexUncachedRound61(expanded)
	} else {
		re, err = compileIngestJavaRegex(expanded)
	}
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return re, groupKeyMap, groupTypes, groupPatNames, nil
}

func convertESDateFormatToGoLayouts(esFmt string) []string {
	switch esFmt {
	case "ISO8601", "strict_date_optional_time", "date_optional_time", "strict_date_optional_time_nanos":
		return []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.999999999Z0700",
			"2006-01-02T15:04:05Z0700",
			"2006-01-02T15:04:05.000Z0700",
			"2006-01-02T15:04:05.000Z07:00",
			"2006-01-02T15:04:05,000Z0700",
			"2006-01-02T15:04:05,000Z07:00",
			"2006-01-02T15:04:05,999999999Z07:00",
			"2006-01-02T15:04:05,999999999Z0700",
			"2006-01-02T15:04:05.000",
			"2006-01-02T15:04:05,000",
			"2006-01-02T15:04:05",
			"2006-01-02 15:04:05",
			"2006-01-02",
		}
	case "UNIX", "epoch_second":
		return []string{"UNIX"}
	case "UNIX_MS", "epoch_millis":
		return []string{"UNIX_MS"}
	case "TAI64N", "tai64n":
		return []string{"TAI64N"}
	case "ordinal_date", "strict_ordinal_date":
		return []string{
			"2006-002T15:04:05.999999999Z07:00",
			"2006-002T15:04:05.999999999Z0700",
			"2006-002T15:04:05Z07:00",
			"2006-002T15:04:05Z0700",
			"2006-002T15:04:05",
			"2006-002Z07:00",
			"2006-002Z0700",
			"2006-002",
		}
	case "ordinal_date_no_millis", "strict_ordinal_date_no_millis":
		return []string{
			"2006-002T15:04:05Z07:00",
			"2006-002T15:04:05Z0700",
			"2006-002T15:04:05",
			"2006-002Z07:00",
			"2006-002Z0700",
			"2006-002",
		}
	case "ordinal_date_time", "strict_ordinal_date_time":
		return []string{
			"2006-002T15:04:05.999999999Z07:00",
			"2006-002T15:04:05.999999999Z0700",
			"2006-002T15:04:05.000Z07:00",
			"2006-002T15:04:05.000Z0700",
		}
	case "ordinal_date_time_no_millis", "strict_ordinal_date_time_no_millis":
		return []string{
			"2006-002T15:04:05Z07:00",
			"2006-002T15:04:05Z0700",
			"2006-002T15:04:05",
		}
	case "basic_ordinal_date", "strict_basic_ordinal_date":
		return []string{"2006002Z0700", "2006002Z07:00", "2006002"}
	case "basic_ordinal_date_time", "strict_basic_ordinal_date_time":
		return []string{
			"2006002T150405.999999999Z0700",
			"2006002T150405.999999999Z07:00",
			"2006002T150405.000Z0700",
			"2006002T150405.000Z07:00",
		}
	case "basic_ordinal_date_time_no_millis", "strict_basic_ordinal_date_time_no_millis":
		return []string{"2006002T150405Z0700", "2006002T150405Z07:00", "2006002T150405"}
	case "basic_date", "strict_basic_date":
		return []string{"20060102"}
	case "basic_date_time", "strict_basic_date_time":
		return []string{
			"20060102T150405.000Z0700",
			"20060102T150405.000Z07:00",
			"20060102T150405.999999999Z0700",
			"20060102T150405.999999999Z07:00",
		}
	case "basic_date_time_no_millis", "strict_basic_date_time_no_millis":
		return []string{
			"20060102T150405Z0700",
			"20060102T150405Z07:00",
		}
	case "date", "strict_date", "year_month_day", "strict_year_month_day":
		return []string{"2006-01-02"}
	case "date_time", "strict_date_time":
		return []string{
			time.RFC3339Nano,
			"2006-01-02T15:04:05.000Z07:00",
			"2006-01-02T15:04:05.000Z0700",
			"2006-01-02T15:04:05.999999999Z0700",
		}
	case "date_time_no_millis", "strict_date_time_no_millis":
		return []string{
			time.RFC3339,
			"2006-01-02T15:04:05Z07:00",
			"2006-01-02T15:04:05Z0700",
			"2006-01-02T15:04:05",
		}
	case "date_hour_minute_second", "strict_date_hour_minute_second":
		return []string{"2006-01-02T15:04:05"}
	case "date_hour_minute_second_millis", "strict_date_hour_minute_second_millis", "date_hour_minute_second_fraction", "strict_date_hour_minute_second_fraction":
		return []string{"2006-01-02T15:04:05.000", "2006-01-02T15:04:05.999999999"}
	case "rfc_1123_date_time":
		return []string{
			time.RFC1123,
			time.RFC1123Z,
			"Mon, 2 Jan 2006 15:04:05 MST",
			"Mon, 2 Jan 2006 15:04:05 -0700",
		}
	}
	r := strings.NewReplacer(
		"uuuu", "2006",
		"uuu", "2006",
		"uu", "06",
		"u", "2006",
		"yyyy", "2006",
		"yyy", "2006",
		"yy", "06",
		"y", "2006",
		"YYYY", "2006",
		"YYY", "2006",
		"YY", "06",
		"Y", "2006",
		"MMMM", "January",
		"MMM", "Jan",
		"MM", "01",
		"M", "1",
		"EEEE", "Monday",
		"EEE", "Mon",
		"DDD", "002",
		"dd", "02",
		"d", "2",
		"HH", "15",
		"H", "15",
		"hh", "03",
		"h", "3",
		"mm", "04",
		"m", "4",
		"ss", "05",
		"s", "5",
		"SSSSSSSSS", "000000000",
		"SSSSSS", "000000",
		"SSS", "000",
		"SS", "00",
		"S", "0",
		"a", "PM",
		"xxxx", "Z0700",
		"xxx", "Z07:00",
		"xx", "Z0700",
		"x", "Z07",
		"XXX", "Z07:00",
		"XX", "Z0700",
		"X", "Z07",
		"ZZZ", "Z07:00",
		"ZZ", "Z07:00",
		"Z", "Z0700",
		"zzz", "MST",
		"z", "MST",
	)
	var b strings.Builder
	inQuote := false
	segStart := 0
	hasUnquotedZ := false
	for i := 0; i < len(esFmt); i++ {
		if esFmt[i] == '\'' {
			if !inQuote {
				unquoted := esFmt[segStart:i]
				if strings.ContainsAny(unquoted, "ZxX") {
					hasUnquotedZ = true
				}
				b.WriteString(r.Replace(unquoted))
				if i+1 < len(esFmt) && esFmt[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					segStart = i + 1
					continue
				}
				inQuote = true
				segStart = i + 1
			} else {
				if i+1 < len(esFmt) && esFmt[i+1] == '\'' {
					b.WriteString(esFmt[segStart : i+1])
					i++
					segStart = i + 1
					continue
				}
				b.WriteString(esFmt[segStart:i])
				inQuote = false
				segStart = i + 1
			}
		}
	}
	if segStart < len(esFmt) {
		rem := esFmt[segStart:]
		if inQuote {
			b.WriteString(rem)
		} else {
			if strings.ContainsAny(rem, "ZxX") {
				hasUnquotedZ = true
			}
			b.WriteString(r.Replace(rem))
		}
	}
	layout := b.String()
	layouts := []string{layout}
	flexFrac := strings.NewReplacer(
		".000000000", ".999999999",
		".000000", ".999999",
		".000", ".999",
		",000000000", ",999999999",
		",000000", ",999999",
		",000", ",999",
	).Replace(layout)
	if flexFrac != layout {
		layouts = append(layouts, flexFrac)
	}
	if hasUnquotedZ {
		layouts = append(layouts, strings.ReplaceAll(layout, "Z0700", "Z07:00"), strings.ReplaceAll(layout, "Z07:00", "Z0700"))
		if flexFrac != layout {
			layouts = append(layouts, strings.ReplaceAll(flexFrac, "Z0700", "Z07:00"), strings.ReplaceAll(flexFrac, "Z07:00", "Z0700"))
		}
	}
	return layouts
}

func formatIngestDateInput(val any) string {
	switch tv := val.(type) {
	case json.Number:
		return tv.String()
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return strconv.FormatFloat(tv, 'f', -1, 64)
		}
		if math.Trunc(tv) == tv && tv >= -9e18 && tv <= 9e18 {
			return strconv.FormatInt(int64(tv), 10)
		}
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(tv, 10)
	case int:
		return strconv.Itoa(tv)
	default:
		return fmt.Sprintf("%v", val)
	}
}

func isNumericIngestDateValue(val any) bool {
	switch val.(type) {
	case json.Number, float64, float32, int, int64, int32, uint, uint64, uint32:
		return true
	default:
		return false
	}
}

func parseIngestTimezone(tzName string) (*time.Location, error) {
	tzName = strings.TrimSpace(tzName)
	if tzName == "" || strings.EqualFold(tzName, "UTC") || strings.EqualFold(tzName, "Z") || strings.EqualFold(tzName, "GMT") {
		return time.UTC, nil
	}
	if l, err := time.LoadLocation(tzName); err == nil {
		return l, nil
	}
	if len(tzName) == 6 && (tzName[0] == '+' || tzName[0] == '-') && tzName[3] == ':' {
		h, err1 := strconv.Atoi(tzName[1:3])
		m, err2 := strconv.Atoi(tzName[4:6])
		if err1 == nil && err2 == nil && h >= 0 && h <= 18 && m >= 0 && m <= 59 {
			offset := h*3600 + m*60
			if tzName[0] == '-' {
				offset = -offset
			}
			return time.FixedZone(tzName, offset), nil
		}
	}
	if len(tzName) == 5 && (tzName[0] == '+' || tzName[0] == '-') {
		h, err1 := strconv.Atoi(tzName[1:3])
		m, err2 := strconv.Atoi(tzName[3:5])
		if err1 == nil && err2 == nil && h >= 0 && h <= 18 && m >= 0 && m <= 59 {
			offset := h*3600 + m*60
			if tzName[0] == '-' {
				offset = -offset
			}
			return time.FixedZone(tzName, offset), nil
		}
	}
	if len(tzName) == 3 && (tzName[0] == '+' || tzName[0] == '-') {
		h, err1 := strconv.Atoi(tzName[1:3])
		if err1 == nil && h >= 0 && h <= 18 {
			offset := h * 3600
			if tzName[0] == '-' {
				offset = -offset
			}
			return time.FixedZone(tzName, offset), nil
		}
	}
	return nil, fmt.Errorf("illegal_argument_exception: timezone [%s] is not supported", tzName)
}

var reWeekYearInputRound60 = regexp.MustCompile(`^(\d{4})[-/ ]?(?:W)?(\d{1,2})(?:[-/ ]?([1-7]))?(?:[T ](\d{1,2}):(\d{2})(?::(\d{2}))?(Z|[+-]\d{2}:?\d{2})?)?$`)
var reSingleDigitHourRound60 = regexp.MustCompile(`([: T])(\d):`)

func hasUnquotedTokenCharRound60(esFmt string, target byte) bool {
	inQuote := false
	for i := 0; i < len(esFmt); i++ {
		if esFmt[i] == '\'' {
			if i+1 < len(esFmt) && esFmt[i+1] == '\'' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if !inQuote && esFmt[i] == target {
			return true
		}
	}
	return false
}

func hasSingleUnquotedHRound60(esFmt string) bool {
	inQuote := false
	for i := 0; i < len(esFmt); i++ {
		if esFmt[i] == '\'' {
			if i+1 < len(esFmt) && esFmt[i+1] == '\'' {
				i++
				continue
			}
			inQuote = !inQuote
			continue
		}
		if !inQuote && esFmt[i] == 'H' {
			if i+1 < len(esFmt) && esFmt[i+1] == 'H' {
				i++
				continue
			}
			return true
		}
	}
	return false
}

func isUSWeekLocaleRound60(rawLocale string) bool {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(rawLocale), "_", "-"))
	for _, part := range strings.Split(norm, "-") {
		if part == "US" {
			return true
		}
	}
	return false
}

func parseWeekYearDateRound60(raw, fStr string, loc *time.Location, rawLocale string) (time.Time, bool) {
	if fStr != "week_date" && fStr != "strict_week_date" && fStr != "week_date_time" && fStr != "strict_week_date_time" &&
		fStr != "week_date_time_no_millis" && fStr != "strict_week_date_time_no_millis" &&
		fStr != "weekyear_week" && fStr != "strict_weekyear_week" &&
		fStr != "weekyear_week_day" && fStr != "strict_weekyear_week_day" && !hasUnquotedTokenCharRound60(fStr, 'w') {
		return time.Time{}, false
	}
	m := reWeekYearInputRound60.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return time.Time{}, false
	}
	wy, err1 := strconv.Atoi(m[1])
	wk, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil || wk < 1 || wk > 53 {
		return time.Time{}, false
	}
	dayIdx := 1
	if m[3] != "" {
		if d, err := strconv.Atoi(m[3]); err == nil && d >= 1 && d <= 7 {
			dayIdx = d
		}
	}
	effLoc := loc
	hr, minV, secV := 0, 0, 0
	if len(m) > 4 && m[4] != "" {
		hr, _ = strconv.Atoi(m[4])
		minV, _ = strconv.Atoi(m[5])
		if m[6] != "" {
			secV, _ = strconv.Atoi(m[6])
		}
		if m[7] != "" {
			if m[7] == "Z" {
				effLoc = time.UTC
			} else if tzLoc, tzErr := parseIngestTimezone(m[7]); tzErr == nil && tzLoc != nil {
				effLoc = tzLoc
			}
		}
	}
	if isUSWeekLocaleRound60(rawLocale) {
		jan1 := time.Date(wy, time.January, 1, hr, minV, secV, 0, effLoc)
		sunOffset := int(jan1.Weekday()) // Sunday = 0
		week1Start := jan1.AddDate(0, 0, -sunOffset)
		return week1Start.AddDate(0, 0, (wk-1)*7+(dayIdx-1)), true
	}
	jan4 := time.Date(wy, time.January, 4, hr, minV, secV, 0, effLoc)
	isoDay := int(jan4.Weekday())
	if isoDay == 0 {
		isoDay = 7
	}
	week1Mon := jan4.AddDate(0, 0, -(isoDay - 1))
	return week1Mon.AddDate(0, 0, (wk-1)*7+(dayIdx-1)), true
}

func parseIngestDateValue(raw string, formats []any, tzName string) (time.Time, error) {
	return parseIngestDateValueWithRawLocaleRound60(raw, formats, tzName, "")
}

func parseIngestDateValueWithRawLocaleRound60(raw string, formats []any, tzName, rawLocale string) (time.Time, error) {
	loc, err := parseIngestTimezone(tzName)
	if err != nil {
		return time.Time{}, err
	}
	if len(formats) == 0 {
		formats = []any{"ISO8601"}
	}
	trimmedRaw := strings.TrimSpace(raw)
	for _, fAny := range formats {
		fStr, ok := fAny.(string)
		if !ok || fStr == "" {
			continue
		}
		if wt, okW := parseWeekYearDateRound60(trimmedRaw, fStr, loc, rawLocale); okW {
			return wt.In(loc), nil
		}
		singleH := hasSingleUnquotedHRound60(fStr)
		for _, layout := range convertESDateFormatToGoLayouts(fStr) {
			switch layout {
			case "TAI64N":
				s := strings.TrimPrefix(trimmedRaw, "@")
				if len(s) == 24 {
					hi, err1 := strconv.ParseUint(s[:16], 16, 64)
					lo, err2 := strconv.ParseUint(s[16:24], 16, 32)
					if err1 == nil && err2 == nil && lo < 1_000_000_000 {
						const taiEpoch uint64 = 0x400000000000000a
						if hi >= taiEpoch {
							diff := hi - taiEpoch
							if diff <= math.MaxInt64 {
								return time.Unix(int64(diff), int64(lo)).In(loc), nil
							}
						} else {
							diff := taiEpoch - hi
							if diff <= uint64(math.MaxInt64) {
								return time.Unix(-int64(diff), int64(lo)).In(loc), nil
							}
						}
					}
				}
			case "UNIX":
				if fv, err := strconv.ParseFloat(trimmedRaw, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= -1e14 && fv <= 1e14 {
					sec := int64(fv)
					nsec := int64(math.Round((fv - float64(sec)) * 1e9))
					return time.Unix(sec, nsec).In(loc), nil
				}
			case "UNIX_MS":
				if iv, err := strconv.ParseInt(trimmedRaw, 10, 64); err == nil {
					return time.UnixMilli(iv).In(loc), nil
				}
				if fv, err := strconv.ParseFloat(trimmedRaw, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= -9e18 && fv <= 9e18 {
					return time.UnixMilli(int64(fv)).In(loc), nil
				}
			default:
				if t, err := time.ParseInLocation(layout, trimmedRaw, loc); err == nil {
					return t.In(loc), nil
				}
				if singleH {
					padded := reSingleDigitHourRound60.ReplaceAllString(trimmedRaw, "${1}0${2}:")
					if padded != trimmedRaw {
						if t, err := time.ParseInLocation(layout, padded, loc); err == nil {
							return t.In(loc), nil
						}
					} else if len(trimmedRaw) >= 2 && trimmedRaw[0] >= '0' && trimmedRaw[0] <= '9' && trimmedRaw[1] == ':' {
						if t, err := time.ParseInLocation(layout, "0"+trimmedRaw, loc); err == nil {
							return t.In(loc), nil
						}
					}
				}
			}
		}
	}
	return time.Time{}, fmt.Errorf("unable to parse date [%s]", raw)
}

func normalizeFingerprintMethod(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	if atIdx := strings.IndexByte(m, '@'); atIdx >= 0 {
		m = strings.TrimSpace(m[:atIdx])
	}
	switch m {
	case "SHA1":
		return "SHA-1"
	case "", "SHA256":
		return "SHA-256"
	case "SHA384":
		return "SHA-384"
	case "SHA512":
		return "SHA-512"
	}
	return m
}

func murmur3Sum128(data []byte) [16]byte {
	const (
		c1 uint64 = 0x87c37b91114253d5
		c2 uint64 = 0x4cf5ad432745937f
	)
	rotl64 := func(x uint64, r uint) uint64 {
		return (x << r) | (x >> (64 - r))
	}
	fmix64 := func(k uint64) uint64 {
		k ^= k >> 33
		k *= 0xff51afd7ed558ccd
		k ^= k >> 33
		k *= 0xc4ceb9fe1a85ec53
		k ^= k >> 33
		return k
	}
	var h1, h2 uint64
	nblocks := len(data) / 16
	for i := 0; i < nblocks; i++ {
		off := i * 16
		k1 := uint64(data[off]) | uint64(data[off+1])<<8 | uint64(data[off+2])<<16 | uint64(data[off+3])<<24 |
			uint64(data[off+4])<<32 | uint64(data[off+5])<<40 | uint64(data[off+6])<<48 | uint64(data[off+7])<<56
		k2 := uint64(data[off+8]) | uint64(data[off+9])<<8 | uint64(data[off+10])<<16 | uint64(data[off+11])<<24 |
			uint64(data[off+12])<<32 | uint64(data[off+13])<<40 | uint64(data[off+14])<<48 | uint64(data[off+15])<<56
		k1 *= c1
		k1 = rotl64(k1, 31)
		k1 *= c2
		h1 ^= k1
		h1 = rotl64(h1, 27)
		h1 += h2
		h1 = h1*5 + 0x52dce729

		k2 *= c2
		k2 = rotl64(k2, 33)
		k2 *= c1
		h2 ^= k2
		h2 = rotl64(h2, 31)
		h2 += h1
		h2 = h2*5 + 0x38495ab5
	}
	tail := data[nblocks*16:]
	var k1, k2 uint64
	switch len(tail) {
	case 15:
		k2 ^= uint64(tail[14]) << 48
		fallthrough
	case 14:
		k2 ^= uint64(tail[13]) << 40
		fallthrough
	case 13:
		k2 ^= uint64(tail[12]) << 32
		fallthrough
	case 12:
		k2 ^= uint64(tail[11]) << 24
		fallthrough
	case 11:
		k2 ^= uint64(tail[10]) << 16
		fallthrough
	case 10:
		k2 ^= uint64(tail[9]) << 8
		fallthrough
	case 9:
		k2 ^= uint64(tail[8])
		k2 *= c2
		k2 = rotl64(k2, 33)
		k2 *= c1
		h2 ^= k2
		fallthrough
	case 8:
		k1 ^= uint64(tail[7]) << 56
		fallthrough
	case 7:
		k1 ^= uint64(tail[6]) << 48
		fallthrough
	case 6:
		k1 ^= uint64(tail[5]) << 40
		fallthrough
	case 5:
		k1 ^= uint64(tail[4]) << 32
		fallthrough
	case 4:
		k1 ^= uint64(tail[3]) << 24
		fallthrough
	case 3:
		k1 ^= uint64(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint64(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint64(tail[0])
		k1 *= c1
		k1 = rotl64(k1, 31)
		k1 *= c2
		h1 ^= k1
	}
	dataLen := uint64(len(data)) // #nosec G115 -- slice length is non-negative
	h1 ^= dataLen
	h2 ^= dataLen
	h1 += h2
	h2 += h1
	h1 = fmix64(h1)
	h2 = fmix64(h2)
	h1 += h2
	h2 += h1
	var out [16]byte
	for i := uint(0); i < 8; i++ {
		out[i] = byte((h1 >> (i * 8)) & 0xFF)   // #nosec G115 -- masked to 8 bits
		out[8+i] = byte((h2 >> (i * 8)) & 0xFF) // #nosec G115 -- masked to 8 bits
	}
	return out
}

func unescapeKVQuotedString(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '"' || next == '\'' || next == '\\' {
				b.WriteByte(next)
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var reHTMLTags = regexp.MustCompile(`<[^>]*>`)

func isHTMLBlockTagRound60(tagLower string) bool {
	switch tagLower {
	case "p", "div", "br", "h1", "h2", "h3", "h4", "h5", "h6",
		"li", "tr", "blockquote", "title", "ul", "ol", "table",
		"thead", "tbody", "tfoot", "hr", "pre", "section", "article",
		"header", "footer":
		return true
	}
	return false
}

func stripIngestHTMLRound60(s string, escapedTags map[string]bool) string {
	stripped := reHTMLTags.ReplaceAllStringFunc(s, func(tag string) string {
		inner := strings.TrimSpace(tag)
		inner = strings.TrimPrefix(inner, "<")
		inner = strings.TrimSuffix(inner, ">")
		inner = strings.TrimSpace(inner)
		if strings.HasPrefix(inner, "!") || strings.HasPrefix(inner, "?") {
			return ""
		}
		inner = strings.TrimPrefix(inner, "/")
		inner = strings.TrimSuffix(inner, "/")
		inner = strings.TrimSpace(inner)
		if spIdx := strings.IndexAny(inner, " \t\r\n"); spIdx >= 0 {
			inner = inner[:spIdx]
		}
		tLower := strings.ToLower(inner)
		if len(escapedTags) > 0 && escapedTags[tLower] {
			return tag
		}
		if isHTMLBlockTagRound60(tLower) {
			return "\n"
		}
		return ""
	})
	return html.UnescapeString(stripped)
}

func parseIngestByteSize(s string) (int64, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	type unitSpec struct {
		suffix string
		mult   float64
	}
	units := []unitSpec{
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
	mult := float64(1)
	numPart := s
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			numPart = strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			mult = u.mult
			break
		}
	}
	fv, err := strconv.ParseFloat(numPart, 64)
	if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) || fv < 0 {
		return 0, fmt.Errorf("illegal_argument_exception: unable to convert [%s] to bytes", s)
	}
	if mult == 1 && math.Trunc(fv) != fv {
		return 0, fmt.Errorf("illegal_argument_exception: fractional bytes cannot be represented: [%s]", s)
	}
	scaled := fv * mult
	if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled < 0 || (fv > 0 && scaled < 1) || scaled >= math.Ldexp(1, 63) {
		return 0, fmt.Errorf("illegal_argument_exception: unable to convert [%s] to bytes", s)
	}
	return int64(scaled), nil
}

func splitIngestKVPairs(s, fieldSplit string) ([]string, error) {
	var re *regexp.Regexp
	if fieldSplit != "|" && fieldSplit != "." && fieldSplit != " " && fieldSplit != "," && fieldSplit != ";" && fieldSplit != "&" {
		var err error
		re, err = compileIngestJavaRegex(fieldSplit)
		if err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: invalid field_split [%s]: %v", fieldSplit, err)
		}
	}
	if !strings.ContainsAny(s, `"'`) {
		if re != nil {
			return re.Split(s, -1), nil
		}
		return strings.Split(s, fieldSplit), nil
	}
	var pairs []string
	var cur strings.Builder
	quoteChar := byte(0)
	for i := 0; i < len(s); {
		ch := s[i]
		if quoteChar != 0 {
			cur.WriteByte(ch)
			if ch == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			} else if ch == quoteChar {
				quoteChar = 0
			}
			i++
			continue
		}
		if ch == '"' || ch == '\'' {
			quoteChar = ch
			cur.WriteByte(ch)
			i++
			continue
		}
		if re != nil {
			if loc := re.FindStringIndex(s[i:]); loc != nil && loc[0] == 0 && loc[1] > 0 {
				pairs = append(pairs, cur.String())
				cur.Reset()
				i += loc[1]
				continue
			}
		} else if fieldSplit != "" && strings.HasPrefix(s[i:], fieldSplit) {
			pairs = append(pairs, cur.String())
			cur.Reset()
			i += len(fieldSplit)
			continue
		}
		cur.WriteByte(ch)
		i++
	}
	pairs = append(pairs, cur.String())
	return pairs, nil
}

func evalDissectPattern(pattern, input, appendSep string) (map[string]any, error) {
	type dissectToken struct {
		rawKey      string
		nextLit     string
		padRight    bool
		skip        bool
		append      bool
		appendOrder int
		indirect    bool
	}
	var prefixLit string
	var tokens []dissectToken

	rem := pattern
	firstIdx := strings.Index(rem, "%{")
	if firstIdx < 0 {
		if input != pattern {
			return nil, fmt.Errorf("Unable to find match for dissect pattern: %s against source: %s", pattern, input) //nolint:staticcheck // ES exact dissect error string //nolint:staticcheck // ES exact dissect error string
		}
		return map[string]any{}, nil
	}
	prefixLit = rem[:firstIdx]
	rem = rem[firstIdx:]

	for strings.HasPrefix(rem, "%{") {
		endBrace := strings.IndexByte(rem, '}')
		if endBrace < 0 {
			return nil, fmt.Errorf("parse_exception: Unable to parse pattern [%s]", pattern)
		}
		inner := rem[2:endBrace]
		rem = rem[endBrace+1:]

		var nextLit string
		if nextStart := strings.Index(rem, "%{"); nextStart >= 0 {
			nextLit = rem[:nextStart]
			rem = rem[nextStart:]
		} else {
			nextLit = rem
			rem = ""
		}

		tok := dissectToken{nextLit: nextLit}
		if strings.HasSuffix(inner, "->") {
			tok.padRight = true
			inner = strings.TrimSuffix(inner, "->")
			inner = strings.TrimRight(inner, "-")
		}
		inner = strings.TrimSpace(inner)
		switch {
		case inner == "" || strings.HasPrefix(inner, "?"):
			tok.skip = true
			tok.rawKey = strings.TrimSpace(strings.TrimPrefix(inner, "?"))
		case strings.HasPrefix(inner, "*"):
			tok.skip = true
			tok.rawKey = strings.TrimSpace(strings.TrimPrefix(inner, "*"))
		case strings.HasPrefix(inner, "+") || strings.HasPrefix(inner, "&"):
			for strings.HasPrefix(inner, "+") || strings.HasPrefix(inner, "&") {
				if strings.HasPrefix(inner, "+") {
					tok.append = true
					inner = strings.TrimPrefix(inner, "+")
				}
				if strings.HasPrefix(inner, "&") {
					tok.indirect = true
					inner = strings.TrimPrefix(inner, "&")
				}
			}
			if slashIdx := strings.IndexByte(inner, '/'); slashIdx > 0 {
				if ord, err := strconv.Atoi(inner[slashIdx+1:]); err == nil && ord > 0 {
					tok.appendOrder = ord
				}
				inner = inner[:slashIdx]
			}
			tok.rawKey = strings.TrimSpace(inner)
		default:
			tok.rawKey = strings.TrimSpace(inner)
		}
		tokens = append(tokens, tok)
	}

	if !strings.HasPrefix(input, prefixLit) {
		return nil, fmt.Errorf("Unable to find match for dissect pattern: %s against source: %s", pattern, input) //nolint:staticcheck // ES exact dissect error string
	}
	cur := input[len(prefixLit):]
	out := make(map[string]any)
	refValues := make(map[string]string)
	captured := make([]string, len(tokens))

	for i, tok := range tokens {
		var val string
		isLast := i == len(tokens)-1
		if isLast && tok.nextLit == "" {
			val = cur
			cur = ""
		} else if tok.nextLit == "" {
			if tok.padRight {
				wsIdx := strings.IndexAny(cur, " \t")
				if wsIdx >= 0 {
					val = cur[:wsIdx]
					cur = strings.TrimLeft(cur[wsIdx:], " \t")
				} else {
					val = cur
					cur = ""
				}
			} else {
				val = ""
			}
		} else if isLast {
			if !strings.HasSuffix(cur, tok.nextLit) {
				return nil, fmt.Errorf("Unable to find match for dissect pattern: %s against source: %s", pattern, input) //nolint:staticcheck // ES exact dissect error string
			}
			val = cur[:len(cur)-len(tok.nextLit)]
			if tok.padRight && tok.nextLit != "" {
				val = stripDissectRightPadding(val, tok.nextLit, false)
			}
			cur = ""
		} else {
			idx := strings.Index(cur, tok.nextLit)
			if idx < 0 {
				return nil, fmt.Errorf("Unable to find match for dissect pattern: %s against source: %s", pattern, input) //nolint:staticcheck // ES exact dissect error string
			}
			val = cur[:idx]
			cur = cur[idx+len(tok.nextLit):]
			if tok.padRight && tok.nextLit != "" {
				cur = stripDissectRightPadding(cur, tok.nextLit, true)
			}
		}
		captured[i] = val
		if !tok.indirect && !tok.append && tok.rawKey != "" {
			refValues[tok.rawKey] = val
		}
	}

	type appendPiece struct {
		order int
		seq   int
		val   string
	}
	appendsByKey := make(map[string][]appendPiece)
	hasAppendKey := make(map[string]bool)
	for _, tok := range tokens {
		if tok.skip || tok.rawKey == "" || !tok.append {
			continue
		}
		targetKey := tok.rawKey
		if tok.indirect {
			targetKey = refValues[tok.rawKey]
		}
		if targetKey != "" {
			hasAppendKey[targetKey] = true
		}
	}

	for i, tok := range tokens {
		if tok.skip || tok.rawKey == "" {
			continue
		}
		targetKey := tok.rawKey
		if tok.indirect {
			targetKey = refValues[tok.rawKey]
			if targetKey == "" {
				continue
			}
		}
		val := captured[i]
		if tok.append || hasAppendKey[targetKey] {
			appendsByKey[targetKey] = append(appendsByKey[targetKey], appendPiece{
				order: tok.appendOrder,
				seq:   i,
				val:   val,
			})
		} else {
			out[targetKey] = val
		}
	}
	for targetKey, pieces := range appendsByKey {
		sort.SliceStable(pieces, func(a, b int) bool {
			if pieces[a].order != pieces[b].order {
				if pieces[a].order == 0 {
					return false
				}
				if pieces[b].order == 0 {
					return true
				}
				return pieces[a].order < pieces[b].order
			}
			return pieces[a].seq < pieces[b].seq
		})
		vals := make([]string, len(pieces))
		for idx, p := range pieces {
			vals[idx] = p.val
		}
		out[targetKey] = strings.Join(vals, appendSep)
	}
	return out, nil
}

func isExplicitIgnoreMissingFalse(specMap map[string]any) bool {
	if im, hasIM := specMap["ignore_missing"].(bool); hasIM && !im {
		return true
	}
	return false
}

func hasIngestScalarAncestor(doc map[string]any, path string) (string, bool) {
	segs := strings.Split(path, ".")
	for i := 1; i < len(segs); i++ {
		prefix := strings.Join(segs[:i], ".")
		if ancVal, ok := getIngestPath(doc, prefix); ok && ancVal != nil {
			if _, isMap := ancVal.(map[string]any); isMap {
				continue
			}
			if _, isSlice := ancVal.([]any); isSlice {
				if _, err := strconv.Atoi(segs[i]); err == nil {
					continue
				}
			}
			return prefix, true
		}
	}
	return "", false
}

func ingestNumericFloat64(v any) (float64, bool) {
	switch tv := v.(type) {
	case int:
		return float64(tv), true
	case int32:
		return float64(tv), true
	case int64:
		return float64(tv), true
	case uint:
		return float64(tv), true
	case uint64:
		return float64(tv), true
	case float32:
		return float64(tv), true
	case float64:
		return tv, true
	case json.Number:
		fv, err := tv.Float64()
		return fv, err == nil
	default:
		return 0, false
	}
}

func ingestValuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if fa, okA := ingestNumericFloat64(a); okA {
		if fb, okB := ingestNumericFloat64(b); okB {
			return fa == fb
		}
		return false
	}
	if _, okB := ingestNumericFloat64(b); okB {
		return false
	}
	return reflect.DeepEqual(a, b)
}

func expandIngestFieldName(raw string, doc map[string]any) string {
	if strings.Contains(raw, "{{") {
		s, err := expandIngestTemplateStringR66(raw, doc)
		if err != nil {
			return ""
		}
		return s
	}
	return raw
}

func (s *Server) ingestErrorTypeForReqRound60(r *http.Request, err error) string {
	if err != nil && strings.Contains(err.Error(), "Cycle detected for pipeline:") {
		if s != nil && s.isES8Mode(r) {
			return "graph_structure_exception"
		}
		return "illegal_state_exception"
	}
	return ingestErrorType(err)
}

func missingIngestPathErrorRound60(doc map[string]any, fullPath string) error {
	parts := strings.Split(fullPath, ".")
	cur := doc
	for _, seg := range parts {
		if cur == nil {
			return fmt.Errorf("field [%s] not present as part of path [%s]", seg, fullPath)
		}
		v, exists := cur[seg]
		if !exists {
			return fmt.Errorf("field [%s] not present as part of path [%s]", seg, fullPath)
		}
		if nm, ok := v.(map[string]any); ok {
			cur = nm
		} else {
			cur = nil
		}
	}
	return fmt.Errorf("field [%s] not present as part of path [%s]", fullPath, fullPath)
}

func checkIngestFieldMissingOrNullRound60(doc map[string]any, field string, val any, exists bool, specMap map[string]any) (bool, error) {
	ignoreMissing, _ := specMap["ignore_missing"].(bool)
	if !exists {
		if ignoreMissing {
			return true, nil
		}
		return true, missingIngestPathErrorRound60(doc, field)
	}
	if val == nil {
		if ignoreMissing {
			return true, nil
		}
		return true, fmt.Errorf("field [%s] is null, cannot operate on null value", field)
	}
	return false, nil
}

func extractIngestProcessorSpecRound60(pMap map[string]any) (procType, procTag, procDesc, ifCond string, hasIf bool, specMap map[string]any) {
	for k, v := range pMap {
		switch k {
		case "if", "ignore_failure", "on_failure", "tag", "description":
			continue
		default:
			if sm, ok := v.(map[string]any); ok {
				procType = k
				specMap = sm
			}
		}
	}
	if procType == "" || specMap == nil {
		return "", "", "", "", false, nil
	}
	procTag, _ = specMap["tag"].(string)
	if procTag == "" {
		procTag, _ = pMap["tag"].(string)
	}
	procDesc, _ = specMap["description"].(string)
	if procDesc == "" {
		procDesc, _ = pMap["description"].(string)
	}
	if sIf, ok := specMap["if"].(string); ok {
		ifCond = sIf
		hasIf = true
	} else if tIf, ok := pMap["if"].(string); ok {
		ifCond = tIf
		hasIf = true
	}
	return procType, procTag, procDesc, ifCond, hasIf, specMap
}

func collectStaticSubPipelineRefsRound60(procs []any) []string {
	var refs []string
	for _, p := range procs {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		for k, v := range pm {
			switch k {
			case "on_failure":
				if sub, ok := v.([]any); ok {
					refs = append(refs, collectStaticSubPipelineRefsRound60(sub)...)
				}
			case "if", "ignore_failure", "tag", "description":
				continue
			case "pipeline":
				if sm, ok := v.(map[string]any); ok {
					if nm, _ := sm["name"].(string); strings.TrimSpace(nm) != "" && !strings.Contains(nm, "{{") {
						refs = append(refs, strings.TrimSpace(nm))
					}
					if sub, ok := sm["on_failure"].([]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60(sub)...)
					}
				}
			case "foreach":
				if sm, ok := v.(map[string]any); ok {
					if sp, ok := sm["processor"].(map[string]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60([]any{sp})...)
					}
					if sps, ok := sm["processors"].([]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60(sps)...)
					}
					if sub, ok := sm["on_failure"].([]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60(sub)...)
					}
				}
			default:
				if sm, ok := v.(map[string]any); ok {
					if sub, ok := sm["on_failure"].([]any); ok {
						refs = append(refs, collectStaticSubPipelineRefsRound60(sub)...)
					}
				}
			}
		}
	}
	return refs
}

func lookupRuntimeIngestPipelineRound60(s *Server, name string, substPipes map[string]map[string]any) map[string]any {
	if name == "" {
		return nil
	}
	if substPipes != nil {
		if sp, ok := substPipes[name]; ok && sp != nil {
			return sp
		}
	}
	if s != nil {
		s.mu.RLock()
		subPipe := s.pipelines[name]
		s.mu.RUnlock()
		if subPipe == nil {
			_ = s.syncCatalogFromBackend(context.Background())
			s.mu.RLock()
			subPipe = s.pipelines[name]
			s.mu.RUnlock()
		}
		if subPipe == nil {
			if bp, okBP := builtinAPMIngestPipelineR69(name); okBP {
				return bp
			}
		}
		return subPipe
	}
	return nil
}

func detectRuntimePipelineCycleRound60(s *Server, subName string, subPipe map[string]any, stack []string, substPipes map[string]map[string]any) string {
	for _, st := range stack {
		if st == subName {
			return subName
		}
	}
	path := append(append([]string(nil), stack...), subName)
	visited := make(map[string]bool)
	var dfs func(curName string, curPipe map[string]any, curPath []string) string
	dfs = func(curName string, curPipe map[string]any, curPath []string) string {
		if curPipe == nil {
			return ""
		}
		var allProcs []any
		if ps, ok := curPipe["processors"].([]any); ok {
			allProcs = append(allProcs, ps...)
		}
		if of, ok := curPipe["on_failure"].([]any); ok {
			allProcs = append(allProcs, of...)
		}
		for _, ref := range collectStaticSubPipelineRefsRound60(allProcs) {
			for _, anc := range curPath {
				if anc == ref {
					return ref
				}
			}
			if visited[ref] {
				continue
			}
			nextPipe := lookupRuntimeIngestPipelineRound60(s, ref, substPipes)
			if nextPipe == nil {
				continue
			}
			if cyc := dfs(ref, nextPipe, append(curPath, ref)); cyc != "" {
				return cyc
			}
			visited[ref] = true
		}
		return ""
	}
	return dfs(subName, subPipe, path)
}

func buildVerboseTraceEntryDocRound60(doc map[string]any) map[string]any {
	stepIdx := "_index"
	if v, ok := doc["_index"].(string); ok && v != "" {
		stepIdx = v
	}
	stepID := "0"
	if v, ok := doc["_id"]; ok && v != nil {
		if sv := fmt.Sprintf("%v", v); sv != "" {
			stepID = sv
		}
	}
	stepTS := ""
	if ingMap, ok := doc["_ingest"].(map[string]any); ok {
		if ts, ok := ingMap["timestamp"].(string); ok {
			stepTS = ts
		} else if tsAny, ok := ingMap["timestamp"]; ok && tsAny != nil {
			stepTS = fmt.Sprintf("%v", tsAny)
		}
	}
	entryDoc := map[string]any{
		"_index":   stepIdx,
		"_version": "-3",
		"_id":      stepID,
		"_source":  snapshotIngestDoc(doc),
	}
	if ingMap, ok := doc["_ingest"].(map[string]any); ok && len(ingMap) > 0 {
		stepIngest := make(map[string]any, len(ingMap))
		for k, v := range ingMap {
			if strings.HasPrefix(k, "__") {
				continue
			}
			stepIngest[k] = v
		}
		if stepTS != "" {
			stepIngest["timestamp"] = stepTS
		}
		if _, hasPipe := stepIngest["pipeline"]; !hasPipe {
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				if ap, _ := om["_active_pipeline"].(string); ap != "" {
					stepIngest["pipeline"] = ap
				}
			}
		}
		entryDoc["_ingest"] = stepIngest
	} else if stepTS != "" {
		stepIngest := map[string]any{"timestamp": stepTS}
		if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
			if ap, _ := om["_active_pipeline"].(string); ap != "" {
				stepIngest["pipeline"] = ap
			}
		}
		entryDoc["_ingest"] = stepIngest
	}
	return entryDoc
}

func executeSingleIngestProcessor(s *Server, doc map[string]any, pMap map[string]any, depth int, trace *[]map[string]any) (mutated bool, dropped bool, procType string, procTag string, specMap map[string]any, procErr error) {
	procType, procTag, procDesc, ifCond, hasIf, specMap := extractIngestProcessorSpecRound60(pMap)
	if procType == "" || specMap == nil {
		return false, false, "", "", nil, nil
	}
	if hasIf && trace == nil && !evalIngestIfCondition(ifCond, doc) {
		return false, false, "", procTag, specMap, nil
	}

	switch procType {
	case "drop":
		return false, true, procType, procTag, specMap, nil
	case "fail":
		msg, _ := specMap["message"].(string)
		expanded, err := expandIngestTemplateStringR66(msg, doc)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if expanded == "" {
			expanded = "fail processor triggered"
		}
		return false, false, procType, procTag, specMap, fmt.Errorf("%s", expanded)
	case "pipeline":
		if depth > 16 {
			return false, false, procType, procTag, specMap, fmt.Errorf("ingest pipeline max depth (16) exceeded")
		}
		subName, _ := specMap["name"].(string)
		expandedSubName, err := expandIngestTemplateStringR66(subName, doc)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		subName = strings.TrimSpace(expandedSubName)
		origMeta, _ := doc["__internal_ingest_orig"].(map[string]any)
		var substPipes map[string]map[string]any
		var stack []string
		if origMeta != nil {
			substPipes, _ = origMeta["_subst_pipes"].(map[string]map[string]any)
			stack, _ = origMeta["_pipeline_stack"].([]string)
		}
		subPipe := lookupRuntimeIngestPipelineRound60(s, subName, substPipes)
		if subPipe == nil {
			missingReason := fmt.Sprintf("Pipeline processor configured for non-existent pipeline [%s]", subName)
			if ignoreMissing, _ := specMap["ignore_missing_pipeline"].(bool); ignoreMissing {
				if trace != nil {
					igEntry := map[string]any{
						"processor_type": "pipeline",
						"status":         "error_ignored",
						"doc":            buildVerboseTraceEntryDocRound60(doc),
						"ignored_error": map[string]any{
							"error": map[string]any{
								"root_cause": []map[string]any{
									{"type": "illegal_argument_exception", "reason": missingReason},
								},
								"type":   "illegal_argument_exception",
								"reason": missingReason,
							},
						},
					}
					if procTag != "" {
						igEntry["tag"] = procTag
					}
					if procDesc != "" {
						igEntry["description"] = procDesc
					}
					if hasIf {
						igEntry["if"] = map[string]any{"condition": ifCond, "result": true}
					}
					*trace = append(*trace, igEntry)
				}
				return false, false, procType, procTag, specMap, nil
			}
			return false, false, procType, procTag, specMap, errors.New(missingReason)
		}
		if cycPipe := detectRuntimePipelineCycleRound60(s, subName, subPipe, stack, substPipes); cycPipe != "" {
			return false, false, procType, procTag, specMap, fmt.Errorf("Cycle detected for pipeline: %s", cycPipe) //nolint:staticcheck // ES exact error message
		}
		if trace != nil {
			pipeEntry := map[string]any{
				"processor_type": "pipeline",
				"status":         "success",
				"doc":            nil,
			}
			if procTag != "" {
				pipeEntry["tag"] = procTag
			}
			if procDesc != "" {
				pipeEntry["description"] = procDesc
			}
			if hasIf {
				pipeEntry["if"] = map[string]any{"condition": ifCond, "result": true}
			}
			*trace = append(*trace, pipeEntry)
		}
		var prevMsg, prevType, prevTag, prevPipe, prevIngestPipe any
		var hadPrevMsg, hadPrevType, hadPrevTag, hadPrevPipe, hadPrevIngestPipe bool
		if preIngest, ok := doc["_ingest"].(map[string]any); ok && preIngest != nil {
			prevMsg, hadPrevMsg = preIngest["on_failure_message"]
			prevType, hadPrevType = preIngest["on_failure_processor_type"]
			prevTag, hadPrevTag = preIngest["on_failure_processor_tag"]
			prevPipe, hadPrevPipe = preIngest["on_failure_pipeline"]
			prevIngestPipe, hadPrevIngestPipe = preIngest["pipeline"]
			preIngest["pipeline"] = subName
		} else {
			doc["_ingest"] = map[string]any{"pipeline": subName}
		}
		var savedActivePipe any
		var hadSavedActivePipe bool
		savedStack := append([]string(nil), stack...)
		if origMeta != nil {
			savedActivePipe, hadSavedActivePipe = origMeta["_active_pipeline"]
			origMeta["_active_pipeline"] = subName
			origMeta["_pipeline_stack"] = append(append([]string(nil), stack...), subName)
			execList, _ := origMeta["_executed_pipelines"].([]string)
			origMeta["_executed_pipelines"] = append(execList, subName)
		} else {
			origMeta = map[string]any{
				"_active_pipeline":    subName,
				"_pipeline_stack":     []string{subName},
				"_executed_pipelines": []string{subName},
			}
			doc["__internal_ingest_orig"] = origMeta
		}
		restoreActivePipe := func() {
			if om, ok := doc["__internal_ingest_orig"].(map[string]any); ok && om != nil {
				if hadSavedActivePipe {
					om["_active_pipeline"] = savedActivePipe
				} else {
					delete(om, "_active_pipeline")
				}
				om["_pipeline_stack"] = savedStack
			}
			if curIngest, ok := doc["_ingest"].(map[string]any); ok && curIngest != nil {
				if hadPrevIngestPipe {
					curIngest["pipeline"] = prevIngestPipe
				} else {
					delete(curIngest, "pipeline")
				}
			}
		}
		subProcs, _ := subPipe["processors"].([]any)
		subMut, subDropped, subErr := runIngestProcessorList(s, doc, subProcs, depth+1, trace)
		if subErr != nil {
			if pipeOnFail, ok := subPipe["on_failure"].([]any); ok && len(pipeOnFail) > 0 {
				ingestMeta, _ := doc["_ingest"].(map[string]any)
				if ingestMeta == nil {
					ingestMeta = make(map[string]any)
				}
				ingestMeta["on_failure_message"] = subErr.Error()
				if _, hasFP := ingestMeta["on_failure_pipeline"]; !hasFP && subName != "" {
					ingestMeta["on_failure_pipeline"] = subName
				}
				doc["_ingest"] = ingestMeta
				subMut = true
				fMut, fDrop, fErr := runIngestProcessorList(s, doc, pipeOnFail, depth+1, trace)
				if fMut {
					subMut = true
				}
				if fDrop {
					restoreActivePipe()
					return subMut, true, procType, procTag, specMap, nil
				}
				if fErr == nil {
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
				}
				subErr = fErr
			}
		}
		restoreActivePipe()
		return subMut, subDropped, procType, procTag, specMap, subErr
	case "dissect":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		pattern, _ := specMap["pattern"].(string)
		appendSep, _ := specMap["append_separator"].(string)
		if field != "" && pattern != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			var extracted map[string]any
			switch v := val.(type) {
			case string:
				if len(v) > maxIngestGrokDissectBytesRound63 {
					if _, err := ExtractDissectCheckedRound63(pattern, v); err != nil {
						return false, false, procType, procTag, specMap, err
					}
				}
				res, err := evalDissectPattern(pattern, v, appendSep)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				extracted = make(map[string]any, len(res))
				for k, sv := range res {
					extracted[k] = sv
				}
			case []any:
				extracted = make(map[string]any)
				for _, elem := range v {
					strElem, isStr := elem.(string)
					if !isStr {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
					}
					if len(strElem) > maxIngestGrokDissectBytesRound63 {
						if _, err := ExtractDissectCheckedRound63(pattern, strElem); err != nil {
							return false, false, procType, procTag, specMap, err
						}
					}
					res, err := evalDissectPattern(pattern, strElem, appendSep)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					for k, sv := range res {
						arr, _ := extracted[k].([]any)
						extracted[k] = append(arr, sv)
					}
				}
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			targetField, _ := specMap["target_field"].(string)
			targetField = expandIngestFieldName(targetField, doc)
			if targetField != "" {
				if existing, ok := getIngestPath(doc, targetField); !ok || existing == nil {
					setIngestPath(doc, targetField, map[string]any{})
				} else if _, isMap := existing.(map[string]any); !isMap {
					setIngestPath(doc, targetField, map[string]any{})
				}
				for k, v := range extracted {
					setIngestPath(doc, targetField+"."+k, v)
				}
			} else {
				for k, v := range extracted {
					setIngestPath(doc, k, v)
				}
			}
			mutated = true
		}
	case "set":
		if field, _ := specMap["field"].(string); field != "" {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			ignoreEmpty, _ := specMap["ignore_empty_value"].(bool)
			if copyFrom, _ := specMap["copy_from"].(string); copyFrom != "" {
				copyFrom, err = expandIngestTemplateStringR66(copyFrom, doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				val, exists := getIngestPath(doc, copyFrom)
				if !exists {
					if isExplicitIgnoreMissingFalse(specMap) {
						return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, copyFrom)
					}
					return false, false, procType, procTag, specMap, nil
				}
				if ignoreEmpty && isEmptyIngestSetValue(val) {
					return false, false, procType, procTag, specMap, nil
				}
				if override, hasOverride := specMap["override"].(bool); hasOverride && !override {
					if existing, exOk := getIngestPath(doc, field); exOk && existing != nil {
						return false, false, procType, procTag, specMap, nil
					}
				}
				setIngestPath(doc, field, deepCloneIngestValue(val))
				mutated = true
			} else if val, hasVal := specMap["value"]; hasVal {
				if override, hasOverride := specMap["override"].(bool); hasOverride && !override {
					if existing, exists := getIngestPath(doc, field); exists && existing != nil {
						return false, false, procType, procTag, specMap, nil
					}
				}
				expandedVal, err := expandIngestTemplate(val, doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				if mt, ok := specMap["media_type"].(string); ok && strings.TrimSpace(mt) != "" {
					decodedVal, err := decodeIngestSetMediaTypeValueRound59(expandedVal, mt)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					expandedVal = decodedVal
				}
				if ignoreEmpty && isEmptyIngestSetValue(expandedVal) {
					return false, false, procType, procTag, specMap, nil
				}
				setIngestPath(doc, field, deepCloneIngestValue(expandedVal))
				mutated = true
			}
		}
	case "default":
		if field, _ := specMap["field"].(string); field != "" {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if existing, exists := getIngestPath(doc, field); !exists || existing == nil {
				expVal, err := expandIngestTemplate(specMap["value"], doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, field, deepCloneIngestValue(expVal))
				mutated = true
			}
		}
	case "rename":
		srcField, _ := specMap["field"].(string)
		dstField, _ := specMap["target_field"].(string)
		if srcField != "" && dstField != "" {
			var err error
			srcField, err = expandIngestTemplateStringR66(srcField, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			dstField, err = expandIngestTemplateStringR66(dstField, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if srcField == dstField {
				return false, false, procType, procTag, specMap, fmt.Errorf("source and target_field are the same: [%s]", srcField)
			}
			val, exists := getIngestPath(doc, srcField)
			if !exists {
				ignoreMissing, _ := specMap["ignore_missing"].(bool)
				if !ignoreMissing {
					return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] doesn't exist", srcField)
				}
				return false, false, procType, procTag, specMap, nil
			}
			override, _ := specMap["override"].(bool)
			if !override {
				if existing, exOk := getIngestPath(doc, dstField); exOk && existing != nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: target_field [%s] already exists", dstField)
				}
			}
			if anc, hasScalarAnc := hasIngestScalarAncestor(doc, dstField); hasScalarAnc && srcField != anc && !strings.HasPrefix(srcField, anc+".") && !strings.HasPrefix(dstField, srcField+".") {
				return false, false, procType, procTag, specMap, fmt.Errorf("target_field [%s] cannot be set because [%s] is not an object", dstField, anc)
			}
			cloned := deepCloneIngestValue(val)
			deleteIngestPath(doc, srcField)
			setIngestPath(doc, dstField, cloned)
			mutated = true
		}
	case "copy":
		srcField, _ := specMap["field"].(string)
		dstField, _ := specMap["target_field"].(string)
		if srcField != "" && dstField != "" {
			var err error
			srcField, err = expandIngestTemplateStringR66(srcField, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			dstField, err = expandIngestTemplateStringR66(dstField, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if srcField == dstField {
				return false, false, procType, procTag, specMap, fmt.Errorf("source and target_field are the same: [%s]", srcField)
			}
			val, exists := getIngestPath(doc, srcField)
			if !exists {
				if isExplicitIgnoreMissingFalse(specMap) {
					return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, srcField)
				}
				return false, false, procType, procTag, specMap, nil
			}
			if override, hasOverride := specMap["override"].(bool); hasOverride && !override {
				if existing, exOk := getIngestPath(doc, dstField); exOk && existing != nil {
					return false, false, procType, procTag, specMap, nil
				}
				if _, hasScalarAnc := hasIngestScalarAncestor(doc, dstField); hasScalarAnc {
					return false, false, procType, procTag, specMap, nil
				}
			}
			if anc, hasScalarAnc := hasIngestScalarAncestor(doc, dstField); hasScalarAnc {
				return false, false, procType, procTag, specMap, fmt.Errorf("target_field [%s] cannot be set because [%s] is not an object", dstField, anc)
			}
			setIngestPath(doc, dstField, deepCloneIngestValue(val))
			mutated = true
		}
	case "remove":
		extractRemoveStrings := func(raw any) ([]string, error) {
			var res []string
			switch tv := raw.(type) {
			case string:
				expS, err := expandIngestTemplateStringR66(tv, doc)
				if err != nil {
					return nil, err
				}
				s := strings.TrimSpace(expS)
				if s != "" {
					res = append(res, s)
				}
			case []any:
				for _, item := range tv {
					if ks, ok := item.(string); ok {
						expS, err := expandIngestTemplateStringR66(ks, doc)
						if err != nil {
							return nil, err
						}
						s := strings.TrimSpace(expS)
						if s != "" {
							res = append(res, s)
						}
					}
				}
			}
			return res, nil
		}
		fieldsToRemove, err := extractRemoveStrings(specMap["field"])
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		fieldsToKeep, err := extractRemoveStrings(specMap["keep"])
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if len(fieldsToRemove) == 0 && len(fieldsToKeep) == 0 {
			return false, false, procType, procTag, specMap, fmt.Errorf("either [field] or [keep] must be specified")
		}
		if len(fieldsToRemove) > 0 && len(fieldsToKeep) > 0 {
			keepSet := make(map[string]bool, len(fieldsToKeep))
			for _, kp := range fieldsToKeep {
				keepSet[kp] = true
			}
			for _, rm := range fieldsToRemove {
				if keepSet[rm] {
					return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] cannot be present in both [field] and [keep]", rm)
				}
			}
		}
		ignoreMissing, _ := specMap["ignore_missing"].(bool)
		for _, f := range fieldsToRemove {
			if _, exists := getIngestPath(doc, f); !exists {
				if !ignoreMissing {
					return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, f)
				}
			} else {
				deleteIngestPath(doc, f)
				mutated = true
			}
		}
		if len(fieldsToKeep) > 0 {
			isInternalIngestKey := func(k string) bool {
				switch k {
				case "_ingest", "_index", "_id", "_version", "_routing", "__internal_ingest_orig":
					return true
				}
				return false
			}
			kept := make(map[string]any)
			for _, metaKey := range []string{"_ingest", "_index", "_id", "_version", "_routing", "__internal_ingest_orig"} {
				if mv, ok := doc[metaKey]; ok {
					kept[metaKey] = mv
				}
			}
			for _, kp := range fieldsToKeep {
				if !isInternalIngestKey(kp) {
					if val, exists := getIngestPath(doc, kp); exists {
						setIngestPath(kept, kp, deepCloneIngestValue(val))
					}
				}
				prefix := kp + "."
				for k, v := range doc {
					if isInternalIngestKey(k) {
						continue
					}
					if strings.HasPrefix(k, prefix) || (strings.Contains(kp, "*") && matchWildcardPattern(kp, k)) {
						setIngestPath(kept, k, deepCloneIngestValue(v))
					}
				}
				if strings.Contains(kp, "*") {
					_ = keepMatchingIngestPaths(doc, kept, strings.Split(kp, "."), isInternalIngestKey)
				}
			}
			for k := range doc {
				delete(doc, k)
			}
			for k, v := range kept {
				doc[k] = v
			}
			mutated = true
		}
	case "lowercase":
		if field, _ := specMap["field"].(string); field != "" {
			field = expandIngestFieldName(field, doc)
			target := field
			if tf, _ := specMap["target_field"].(string); tf != "" {
				target = expandIngestFieldName(tf, doc)
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, strings.ToLower(v))
				mutated = true
			case []any:
				out := make([]any, len(v))
				for i, el := range v {
					if s, ok := el.(string); ok {
						out[i] = strings.ToLower(s)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, out)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "uppercase":
		if field, _ := specMap["field"].(string); field != "" {
			field = expandIngestFieldName(field, doc)
			target := field
			if tf, _ := specMap["target_field"].(string); tf != "" {
				target = expandIngestFieldName(tf, doc)
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, strings.ToUpper(v))
				mutated = true
			case []any:
				out := make([]any, len(v))
				for i, el := range v {
					if s, ok := el.(string); ok {
						out[i] = strings.ToUpper(s)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, out)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: field [%s] is not a string", field)
			}
		}
	case "trim":
		if field, _ := specMap["field"].(string); field != "" {
			field = expandIngestFieldName(field, doc)
			target := field
			if tf, _ := specMap["target_field"].(string); tf != "" {
				target = expandIngestFieldName(tf, doc)
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, strings.TrimSpace(v))
				mutated = true
			case []any:
				out := make([]any, len(v))
				for i, el := range v {
					if s, ok := el.(string); ok {
						out[i] = strings.TrimSpace(s)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, out)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "split":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		sep, _ := specMap["separator"].(string)
		if strings.Contains(sep, "{{") {
			var err error
			sep, err = expandIngestTemplateStringR66(sep, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		preserveTrailing, _ := specMap["preserve_trailing"].(bool)
		if field != "" && sep != "" {
			var splitRe *regexp.Regexp
			if sep != "|" && sep != "." {
				var err error
				splitRe, err = compileIngestJavaRegex(sep)
				if err != nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: invalid separator [%s]: %v", sep, err)
				}
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			splitOne := func(strVal string) []any {
				var parts []string
				if splitRe != nil {
					parts = splitRe.Split(strVal, -1)
				} else {
					parts = strings.Split(strVal, sep)
				}
				if !preserveTrailing && strVal != "" {
					for len(parts) > 0 && parts[len(parts)-1] == "" {
						parts = parts[:len(parts)-1]
					}
				}
				out := make([]any, len(parts))
				for i, pt := range parts {
					out[i] = pt
				}
				return out
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, splitOne(v))
				mutated = true
			case []any:
				var out []any
				for _, elem := range v {
					strElem, isStr := elem.(string)
					if !isStr {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
					}
					out = append(out, splitOne(strElem)...)
				}
				if out == nil {
					out = []any{}
				}
				setIngestPath(doc, target, out)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "join":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		sep, _ := specMap["separator"].(string)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			if arr, ok := val.([]any); ok {
				strs := make([]string, len(arr))
				for i, el := range arr {
					strs[i] = fmt.Sprintf("%v", el)
				}
				setIngestPath(doc, target, strings.Join(strs, sep))
				mutated = true
			} else {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not an array, cannot join", field)
			}
		}
	case "append":
		if field, _ := specMap["field"].(string); field != "" {
			field = expandIngestFieldName(field, doc)
			allowDups := true
			if ad, hasAD := specMap["allow_duplicates"].(bool); hasAD {
				allowDups = ad
			}
			var curSlice []any
			if existing, exists := getIngestPath(doc, field); exists && existing != nil {
				if arr, ok := existing.([]any); ok {
					curSlice = append(curSlice, arr...)
				} else {
					curSlice = append(curSlice, existing)
				}
			}
			var toAdd []any
			if arr, ok := specMap["value"].([]any); ok {
				toAdd = arr
			} else if v, hasV := specMap["value"]; hasV {
				toAdd = []any{v}
			}
			appendSingleItem := func(val any) {
				if !allowDups {
					for _, ex := range curSlice {
						if ingestValuesEqual(ex, val) {
							return
						}
					}
				}
				curSlice = append(curSlice, val)
			}
			for _, item := range toAdd {
				if s, ok := item.(string); ok {
					trimmedT := strings.TrimSpace(s)
					var tplKey string
					if strings.HasPrefix(trimmedT, "{{{") && strings.HasSuffix(trimmedT, "}}}") && !strings.Contains(trimmedT[3:len(trimmedT)-3], "{{") {
						tplKey = strings.TrimPrefix(strings.TrimSpace(trimmedT[3:len(trimmedT)-3]), "_source.")
					} else if strings.HasPrefix(trimmedT, "{{") && strings.HasSuffix(trimmedT, "}}") && !strings.Contains(trimmedT[2:len(trimmedT)-2], "{{") {
						tplKey = strings.TrimPrefix(strings.TrimSpace(trimmedT[2:len(trimmedT)-2]), "_source.")
					}
					if tplKey != "" {
						if rawV, exists := getIngestPath(doc, tplKey); exists {
							if expSlice, okSlice := rawV.([]any); okSlice {
								for _, el := range expSlice {
									appendSingleItem(deepCloneIngestValue(el))
								}
								continue
							}
						}
					}
				}
				expItem, err := expandIngestTemplate(item, doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				expanded := deepCloneIngestValue(expItem)
				appendSingleItem(expanded)
			}
			setIngestPath(doc, field, curSlice)
			mutated = true
		}
	case "convert":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		convType, _ := specMap["type"].(string)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" && convType != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			if arr, isArr := val.([]any); isArr {
				outArr := make([]any, len(arr))
				for idx, elem := range arr {
					if elem == nil {
						outArr[idx] = nil
						continue
					}
					cv, err := convertSingleIngestValue(elem, convType)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					outArr[idx] = cv
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			} else {
				cv, err := convertSingleIngestValue(val, convType)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, cv)
				mutated = true
			}
		}
	case "gsub":
		field, _ := specMap["field"].(string)
		if strings.Contains(field, "{{") {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		pat, _ := specMap["pattern"].(string)
		repl, _ := specMap["replacement"].(string)
		if strings.Contains(repl, "{{") {
			var err error
			repl, err = expandIngestTemplateStringR66(repl, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			if strings.Contains(tf, "{{") {
				var err error
				tf, err = expandIngestTemplateStringR66(tf, doc)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
			}
			target = tf
		}
		if field != "" && pat != "" {
			re, err := compileIngestJavaRegex(pat)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			if strVal, ok := val.(string); ok {
				replaced, err := applyIngestGsubReplacement(re, strVal, repl)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, replaced)
				mutated = true
			} else if arr, isArr := val.([]any); isArr {
				outArr := make([]any, len(arr))
				for idx, elem := range arr {
					if sElem, ok := elem.(string); ok {
						replaced, err := applyIngestGsubReplacement(re, sElem, repl)
						if err != nil {
							return false, false, procType, procTag, specMap, err
						}
						outArr[idx] = replaced
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			} else {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "json":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		rawTF, _ := specMap["target_field"].(string)
		addToRoot, _ := specMap["add_to_root"].(bool)
		if addToRoot && strings.TrimSpace(rawTF) != "" {
			return false, false, procType, procTag, specMap, fmt.Errorf("cannot specify both [target_field] and [add_to_root]")
		}
		target := field
		if rawTF != "" {
			target = expandIngestFieldName(rawTF, doc)
		}
		conflictStrategy, _ := specMap["add_to_root_conflict_strategy"].(string)
		allowDup, _ := specMap["allow_duplicate_keys"].(bool)
		strictParsing := true
		if sp, ok := specMap["strict_json_parsing"].(bool); ok {
			strictParsing = sp
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if !exists {
				ignoreMissing, _ := specMap["ignore_missing"].(bool)
				if !ignoreMissing {
					return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, field)
				}
				return false, false, procType, procTag, specMap, nil
			}
			if val == nil {
				return false, false, procType, procTag, specMap, nil
			}
			applyAddToRootMap := func(m map[string]any) {
				cleanM := make(map[string]any, len(m))
				for k, mv := range m {
					switch k {
					case "_ingest", "__internal_ingest_orig", "__internal_ingest_terminated", "__internal_ingest_rerouted", "_index", "_id", "_routing", "_version":
						continue
					}
					cleanM[k] = mv
				}
				if strings.EqualFold(strings.TrimSpace(conflictStrategy), "merge") {
					deepMergeIngestMap(doc, cleanM)
				} else {
					for k, mv := range cleanM {
						doc[k] = mv
					}
				}
				mutated = true
			}
			switch v := val.(type) {
			case string:
				if !allowDup {
					if err := validateJSONNoDuplicateKeys(v, strictParsing); err != nil {
						return false, false, procType, procTag, specMap, err
					}
				}
				dec := json.NewDecoder(strings.NewReader(v))
				dec.UseNumber()
				var parsed any
				if err := dec.Decode(&parsed); err != nil {
					return false, false, procType, procTag, specMap, err
				}
				if strictParsing {
					var extra any
					if err := dec.Decode(&extra); err != io.EOF {
						return false, false, procType, procTag, specMap, fmt.Errorf("unexpected trailing token in json field [%s]", field)
					}
				}
				parsed = normalizeJSONNumbersForIngestRound59(parsed)
				if addToRoot {
					m, ok := parsed.(map[string]any)
					if !ok {
						return false, false, procType, procTag, specMap, fmt.Errorf("json must be an object when [add_to_root] is true")
					}
					applyAddToRootMap(m)
				} else {
					setIngestPath(doc, target, parsed)
					mutated = true
				}
			case []any:
				if addToRoot {
					return false, false, procType, procTag, specMap, fmt.Errorf("cannot use [add_to_root] when field [%s] is an array", field)
				}
				allStrings := len(v) > 0
				for _, elem := range v {
					if _, ok := elem.(string); !ok {
						allStrings = false
						break
					}
				}
				if allStrings {
					outArr := make([]any, len(v))
					for i, elem := range v {
						sElem := elem.(string)
						if !allowDup {
							if err := validateJSONNoDuplicateKeys(sElem, strictParsing); err != nil {
								return false, false, procType, procTag, specMap, err
							}
						}
						dec := json.NewDecoder(strings.NewReader(sElem))
						dec.UseNumber()
						var parsed any
						if err := dec.Decode(&parsed); err != nil {
							return false, false, procType, procTag, specMap, err
						}
						if strictParsing {
							var extra any
							if err := dec.Decode(&extra); err != io.EOF {
								return false, false, procType, procTag, specMap, fmt.Errorf("unexpected trailing token in json field [%s]", field)
							}
						}
						outArr[i] = normalizeJSONNumbersForIngestRound59(parsed)
					}
					setIngestPath(doc, target, outArr)
					mutated = true
				} else {
					setIngestPath(doc, target, normalizeJSONNumbersForIngestRound59(deepCloneIngestValue(v)))
					mutated = true
				}
			default:
				normVal := normalizeJSONNumbersForIngestRound59(deepCloneIngestValue(val))
				if addToRoot {
					m, ok := normVal.(map[string]any)
					if !ok {
						return false, false, procType, procTag, specMap, fmt.Errorf("json must be an object when [add_to_root] is true")
					}
					applyAddToRootMap(m)
				} else {
					setIngestPath(doc, target, normVal)
					mutated = true
				}
			}
		}
	case "kv":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		fieldSplit, _ := specMap["field_split"].(string)
		valueSplit, _ := specMap["value_split"].(string)
		targetField, _ := specMap["target_field"].(string)
		targetField = expandIngestFieldName(targetField, doc)
		prefix, _ := specMap["prefix"].(string)
		prefix = expandIngestFieldName(prefix, doc)
		trimKey, _ := specMap["trim_key"].(string)
		trimVal, _ := specMap["trim_value"].(string)
		transformKey, _ := specMap["transform_key"].(string)
		stripBrackets, _ := specMap["strip_brackets"].(bool)
		var includeSet, excludeSet map[string]bool
		if incArr, ok := specMap["include_keys"].([]any); ok && len(incArr) > 0 {
			includeSet = make(map[string]bool, len(incArr))
			for _, item := range incArr {
				includeSet[fmt.Sprintf("%v", item)] = true
			}
		}
		if excArr, ok := specMap["exclude_keys"].([]any); ok && len(excArr) > 0 {
			excludeSet = make(map[string]bool, len(excArr))
			for _, item := range excArr {
				excludeSet[fmt.Sprintf("%v", item)] = true
			}
		}
		if field != "" && fieldSplit != "" && valueSplit != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			var strInputs []string
			switch v := val.(type) {
			case string:
				strInputs = []string{v}
			case []any:
				for _, elem := range v {
					strElem, isStr := elem.(string)
					if !isStr {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
					}
					strInputs = append(strInputs, strElem)
				}
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			var valSplitRe *regexp.Regexp
			if valueSplit != "=" && valueSplit != ":" && valueSplit != "|" && valueSplit != "." {
				var err error
				valSplitRe, err = compileIngestJavaRegex(valueSplit)
				if err != nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: invalid value_split [%s]: %v", valueSplit, err)
				}
			}
			hasMatchingOuterKVBrackets := func(s string, openB, closeB byte) bool {
				depth := 0
				inQuote := byte(0)
				escaped := false
				for i := 0; i < len(s); i++ {
					ch := s[i]
					if escaped {
						escaped = false
						continue
					}
					if ch == '\\' && inQuote != 0 {
						escaped = true
						continue
					}
					if inQuote != 0 {
						if ch == inQuote {
							inQuote = 0
						}
						continue
					}
					if ch == '"' || ch == '\'' {
						inQuote = ch
						continue
					}
					switch ch {
					case openB:
						depth++
					case closeB:
						depth--
						if depth == 0 {
							return i == len(s)-1
						}
					}
				}
				return false
			}
			stripKVEnclosingBrackets := func(s string) string {
				for len(s) >= 2 {
					first, last := s[0], s[len(s)-1]
					if ((first == '[' && last == ']') || (first == '(' && last == ')') || (first == '<' && last == '>') || (first == '{' && last == '}')) &&
						hasMatchingOuterKVBrackets(s, first, last) {
						s = s[1 : len(s)-1]
					} else {
						break
					}
				}
				return s
			}
			kvMap := make(map[string]any)
			for _, strVal := range strInputs {
				if stripBrackets {
					strVal = stripKVEnclosingBrackets(strings.TrimSpace(strVal))
				}
				pairs, splitErr := splitIngestKVPairs(strVal, fieldSplit)
				if splitErr != nil {
					return false, false, procType, procTag, specMap, splitErr
				}
				for _, pair := range pairs {
					pair = strings.TrimSpace(pair)
					if stripBrackets {
						pair = stripKVEnclosingBrackets(pair)
					}
					if pair == "" {
						continue
					}
					var k, v string
					if valSplitRe != nil {
						loc := valSplitRe.FindStringIndex(pair)
						if loc == nil || loc[0] <= 0 {
							continue
						}
						k = pair[:loc[0]]
						v = pair[loc[1]:]
					} else {
						idx := strings.Index(pair, valueSplit)
						if idx <= 0 {
							continue
						}
						k = pair[:idx]
						v = pair[idx+len(valueSplit):]
					}
					k = strings.TrimSpace(k)
					if stripBrackets {
						k = stripKVEnclosingBrackets(k)
					}
					if trimKey != "" {
						k = strings.Trim(k, trimKey)
					}
					switch transformKey {
					case "lowercase":
						k = strings.ToLower(k)
					case "uppercase":
						k = strings.ToUpper(k)
					}
					if includeSet != nil && !includeSet[k] {
						continue
					}
					if excludeSet != nil && excludeSet[k] {
						continue
					}
					v = strings.TrimSpace(v)
					if len(v) >= 2 {
						first, last := v[0], v[len(v)-1]
						if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
							v = unescapeKVQuotedString(v[1 : len(v)-1])
						} else if stripBrackets {
							v = stripKVEnclosingBrackets(v)
						}
					}
					if trimVal != "" {
						v = strings.Trim(v, trimVal)
					}
					fullKey := prefix + k
					if prev, hasPrev := kvMap[fullKey]; hasPrev {
						if prevArr, isArr := prev.([]any); isArr {
							kvMap[fullKey] = append(prevArr, v)
						} else {
							kvMap[fullKey] = []any{prev, v}
						}
					} else {
						kvMap[fullKey] = v
					}
				}
			}
			if targetField != "" {
				if existing, ok := getIngestPath(doc, targetField); !ok || existing == nil {
					setIngestPath(doc, targetField, map[string]any{})
				} else if _, isMap := existing.(map[string]any); !isMap {
					setIngestPath(doc, targetField, map[string]any{})
				}
				for k, v := range kvMap {
					setIngestPath(doc, targetField+"."+k, v)
				}
			} else {
				for k, v := range kvMap {
					setIngestPath(doc, k, v)
				}
			}
			mutated = true
		}
	case "dot_expander":
		field, _ := specMap["field"].(string)
		if strings.Contains(field, "{{") {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		subPath, _ := specMap["path"].(string)
		if strings.Contains(subPath, "{{") {
			var err error
			subPath, err = expandIngestTemplateStringR66(subPath, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		override := true
		if ov, hasOv := specMap["override"].(bool); hasOv {
			override = ov
		}
		if field != "" {
			targetMap := doc
			if subPath != "" {
				if subAny, exists := getIngestPath(doc, subPath); exists {
					if sm, ok := subAny.(map[string]any); ok {
						targetMap = sm
					} else {
						targetMap = nil
					}
				} else {
					targetMap = nil
				}
			}
			expandKeyInMap := func(m map[string]any, k string) bool {
				val, exists := m[k]
				if !exists {
					return false
				}
				if !override {
					firstSeg := k
					if dotIdx := strings.IndexByte(k, '.'); dotIdx > 0 {
						firstSeg = k[:dotIdx]
					}
					if existing, hasEx := m[firstSeg]; hasEx {
						if _, isMap := existing.(map[string]any); !isMap {
							return false
						}
					}
					if strings.Contains(k, ".") {
						segs := strings.Split(k, ".")
						cur := m
						leafConflict := false
						for i, seg := range segs {
							ex, hasEx := cur[seg]
							if !hasEx {
								break
							}
							if i == len(segs)-1 {
								if _, isMap := ex.(map[string]any); !isMap {
									leafConflict = true
								} else if _, valIsMap := val.(map[string]any); !valIsMap {
									leafConflict = true
								}
								break
							}
							nextMap, isMap := ex.(map[string]any)
							if !isMap {
								return false
							}
							cur = nextMap
						}
						if leafConflict {
							delete(m, k)
							return true
						}
					}
				}
				delete(m, k)
				setIngestPathMergeWithOverride(m, k, expandDottedIngestValueWithOverride(val, override), override)
				return true
			}
			if targetMap != nil {
				if field == "*" {
					var dottedKeys []string
					for k := range targetMap {
						if strings.Contains(k, ".") {
							dottedKeys = append(dottedKeys, k)
						}
					}
					sort.Strings(dottedKeys)
					for _, k := range dottedKeys {
						if expandKeyInMap(targetMap, k) {
							mutated = true
						}
					}
					for k, v := range targetMap {
						if k == "_ingest" || k == "_id" || k == "_index" {
							continue
						}
						switch v.(type) {
						case map[string]any, []any:
							targetMap[k] = expandDottedIngestValueWithOverride(v, override)
							mutated = true
						}
					}
				} else if expandKeyInMap(targetMap, field) {
					mutated = true
				} else if strings.Contains(field, ".") {
					parts := strings.Split(field, ".")
					curMap := targetMap
					for i := 0; i < len(parts)-1; i++ {
						nextMap, ok := curMap[parts[i]].(map[string]any)
						if !ok {
							break
						}
						remKey := strings.Join(parts[i+1:], ".")
						if strings.Contains(remKey, ".") {
							if expandKeyInMap(nextMap, remKey) {
								mutated = true
								break
							}
						}
						curMap = nextMap
					}
				}
			}
		}
	case "urlencode", "url_encode", "URLEncode":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, url.QueryEscape(v))
				mutated = true
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					if sEl, ok := el.(string); ok {
						outArr[idx] = url.QueryEscape(sEl)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "urldecode", "url_decode", "URLDecode":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				decoded, err := url.QueryUnescape(v)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, decoded)
				mutated = true
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					if sEl, ok := el.(string); ok {
						decoded, err := url.QueryUnescape(sEl)
						if err != nil {
							return false, false, procType, procTag, specMap, err
						}
						outArr[idx] = decoded
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "bytes":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					bVal, err := parseStrictIngestBytesElementRound59(field, el)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					outArr[idx] = bVal
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				bVal, err := parseStrictIngestBytesElementRound59(field, v)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, bVal)
				mutated = true
			}
		}
	case "html_strip":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		escapedTags := make(map[string]bool)
		if rawEsc, ok := specMap["escaped_tags"].([]any); ok {
			for _, t := range rawEsc {
				if ts, ok := t.(string); ok && ts != "" {
					escapedTags[strings.ToLower(strings.TrimSpace(ts))] = true
				}
			}
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case string:
				setIngestPath(doc, target, stripIngestHTMLRound60(v, escapedTags))
				mutated = true
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					if sEl, ok := el.(string); ok {
						outArr[idx] = stripIngestHTMLRound60(sEl, escapedTags)
					} else {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] contains non-string element", field)
					}
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
		}
	case "date":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := "@timestamp"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		formats, _ := specMap["formats"].([]any)
		tzName, _ := specMap["timezone"].(string)
		if tzName != "" {
			var err error
			tzName, err = expandIngestTemplateStringR66(tzName, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		rawLocale, _ := specMap["locale"].(string)
		if rawLocale != "" {
			var err error
			rawLocale, err = expandIngestTemplateStringR66(rawLocale, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		outFmt, _ := specMap["output_format"].(string)
		if outFmt != "" {
			var err error
			outFmt, err = expandIngestTemplateStringR66(outFmt, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if err := validateESDateFormatPatternRound59(outFmt); err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		formatOneDate := func(rawVal any) (string, error) {
			parsedTime, lang, err := parseIngestDateValueWithLocaleRound59(formatIngestDateInput(rawVal), formats, tzName, rawLocale)
			if err != nil {
				return "", err
			}
			if outFmt != "" {
				if wyOut, okWY := formatIngestDateWithWeekYearRound61(parsedTime, outFmt); okWY {
					return localizeFormattedDateOutputRound59(wyOut, outFmt, lang, parsedTime), nil
				}
				layouts := convertESDateFormatToGoLayouts(outFmt)
				switch layouts[0] {
				case "UNIX_MS":
					return strconv.FormatInt(parsedTime.UnixMilli(), 10), nil
				case "UNIX":
					return strconv.FormatInt(parsedTime.Unix(), 10), nil
				default:
					return localizeFormattedDateOutputRound59(parsedTime.Format(layouts[0]), outFmt, lang, parsedTime), nil
				}
			}
			return parsedTime.Format("2006-01-02T15:04:05.000Z07:00"), nil
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case []any:
				outArr := make([]any, len(v))
				for idx, el := range v {
					formatted, err := formatOneDate(el)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					outArr[idx] = formatted
				}
				setIngestPath(doc, target, outArr)
				mutated = true
			default:
				formatted, err := formatOneDate(v)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, formatted)
				mutated = true
			}
		}
	case "date_index_name":
		field, _ := specMap["field"].(string)
		prefix, _ := specMap["index_name_prefix"].(string)
		if prefix != "" {
			var err error
			prefix, err = expandIngestTemplateStringR66(prefix, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		dateRounding, _ := specMap["date_rounding"].(string)
		idxFmt, _ := specMap["index_name_format"].(string)
		if idxFmt != "" {
			var err error
			idxFmt, err = expandIngestTemplateStringR66(idxFmt, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if err := validateESDateFormatPatternRound59(idxFmt); err != nil {
				return false, false, procType, procTag, specMap, err
			}
		} else {
			idxFmt = "yyyy-MM-dd"
		}
		formats, _ := specMap["formats"].([]any)
		if len(formats) == 0 {
			if df, ok := specMap["date_formats"].([]any); ok {
				formats = df
			}
		}
		tzName, _ := specMap["timezone"].(string)
		if tzName != "" {
			var err error
			tzName, err = expandIngestTemplateStringR66(tzName, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		rawLocale, _ := specMap["locale"].(string)
		if rawLocale != "" {
			var err error
			rawLocale, err = expandIngestTemplateStringR66(rawLocale, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
		}
		if field != "" {
			var err error
			field, err = expandIngestTemplateStringR66(field, doc)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			effFormats := formats
			if len(effFormats) == 0 && isNumericIngestDateValue(val) {
				effFormats = []any{"ISO8601", "UNIX_MS", "UNIX"}
			}
			parsedTime, lang, err := parseIngestDateValueWithLocaleRound59(formatIngestDateInput(val), effFormats, tzName, rawLocale)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			switch dateRounding {
			case "y":
				parsedTime = time.Date(parsedTime.Year(), 1, 1, 0, 0, 0, 0, parsedTime.Location())
			case "M":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), 1, 0, 0, 0, 0, parsedTime.Location())
			case "w":
				wd := int(parsedTime.Weekday())
				if wd == 0 {
					wd = 7
				}
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day()-(wd-1), 0, 0, 0, 0, parsedTime.Location())
			case "d":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day(), 0, 0, 0, 0, parsedTime.Location())
			case "h":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day(), parsedTime.Hour(), 0, 0, 0, parsedTime.Location())
			case "m":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day(), parsedTime.Hour(), parsedTime.Minute(), 0, 0, parsedTime.Location())
			case "s":
				parsedTime = time.Date(parsedTime.Year(), parsedTime.Month(), parsedTime.Day(), parsedTime.Hour(), parsedTime.Minute(), parsedTime.Second(), 0, parsedTime.Location())
			}
			var formattedDate string
			if wyOut, okWY := formatIngestDateWithWeekYearRound61(parsedTime, idxFmt); okWY {
				formattedDate = localizeFormattedDateOutputRound59(wyOut, idxFmt, lang, parsedTime)
			} else {
				layouts := convertESDateFormatToGoLayouts(idxFmt)
				switch layouts[0] {
				case "UNIX_MS":
					formattedDate = strconv.FormatInt(parsedTime.UnixMilli(), 10)
				case "UNIX":
					formattedDate = strconv.FormatInt(parsedTime.Unix(), 10)
				default:
					formattedDate = localizeFormattedDateOutputRound59(parsedTime.Format(layouts[0]), idxFmt, lang, parsedTime)
				}
			}
			target := "_index"
			if tf, _ := specMap["target_field"].(string); tf != "" {
				target = expandIngestFieldName(tf, doc)
			}
			setIngestPath(doc, target, prefix+formattedDate)
			mutated = true
		}
	case "grok":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		patterns, _ := specMap["patterns"].([]any)
		customDefs, defsErr := buildEffectiveGrokDefs("grok", specMap)
		if defsErr != nil {
			return false, false, procType, procTag, specMap, defsErr
		}
		keepEmptyCaptures, _ := specMap["keep_empty_captures"].(bool)
		targetField, _ := specMap["target_field"].(string)
		targetField = expandIngestFieldName(targetField, doc)
		if field != "" && len(patterns) > 0 {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			var strInputs []string
			switch v := val.(type) {
			case string:
				strInputs = []string{v}
			case []any:
				for _, elem := range v {
					strElem, isStr := elem.(string)
					if !isStr {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
					}
					strInputs = append(strInputs, strElem)
				}
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			ecsCompat, _ := specMap["ecs_compatibility"].(string)
			ecsV1 := strings.EqualFold(strings.TrimSpace(ecsCompat), "v1")
			traceMatch, _ := specMap["trace_match"].(bool)
			extracted := make(map[string]any)
			var extractedOrder []string
			for _, strVal := range strInputs {
				if len(strVal) > maxIngestGrokDissectBytesRound63 {
					if len(patterns) > 0 {
						if ps, okS := patterns[0].(string); okS && ps != "" {
							if _, err := ExtractGrokCheckedRound63(ps, strVal); err != nil {
								return false, false, procType, procTag, specMap, err
							}
						}
					}
					return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: input text length [%d] exceeds maximum allowed grok input size [%d]", len(strVal), maxIngestGrokDissectBytesRound63)
				}
				matched := false
				for patIdx, patAny := range patterns {
					patStr, ok := patAny.(string)
					if !ok || patStr == "" {
						continue
					}
					re, grpMap, grpTypes, grpPatNames, err := compileGrokRegexWithMetaR65(patStr, customDefs)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					m := re.FindStringSubmatch(strVal)
					loc := re.FindStringSubmatchIndex(strVal)
					if m == nil || loc == nil {
						continue
					}
					matched = true
					if traceMatch {
						ingestMeta, _ := doc["_ingest"].(map[string]any)
						if ingestMeta == nil {
							ingestMeta = make(map[string]any)
							doc["_ingest"] = ingestMeta
						}
						ingestMeta["_grok_match_index"] = strconv.Itoa(patIdx)
					}
					names := re.SubexpNames()
					for i, grpID := range names {
						if i == 0 || grpID == "" || i >= len(m) || 2*i >= len(loc) {
							continue
						}
						fieldName := grpMap[grpID]
						if fieldName == "" {
							continue
						}
						if strings.HasPrefix(fieldName, "[") && strings.HasSuffix(fieldName, "]") {
							fieldName = strings.ReplaceAll(strings.Trim(fieldName, "[]"), "][", ".")
						}
						capStr := m[i]
						if ecsV1 && (grpPatNames[grpID] == "QS" || grpPatNames[grpID] == "QUOTEDSTRING") && len(capStr) >= 2 {
							if (capStr[0] == '"' && capStr[len(capStr)-1] == '"') || (capStr[0] == '\'' && capStr[len(capStr)-1] == '\'') {
								q := capStr[0]
								capStr = capStr[1 : len(capStr)-1]
								if q == '"' {
									capStr = strings.ReplaceAll(capStr, `\"`, `"`)
								} else {
									capStr = strings.ReplaceAll(capStr, `\'`, `'`)
								}
							}
						}
						isEmptyCapture := loc[2*i] < 0 || capStr == ""
						if isEmptyCapture && !keepEmptyCaptures {
							continue
						}
						var finalVal any
						if !isEmptyCapture {
							finalVal = capStr
							if convT := grpTypes[grpID]; convT != "" {
								cv, err := convertSingleIngestValue(capStr, convT)
								if err != nil {
									return false, false, procType, procTag, specMap, err
								}
								finalVal = cv
							}
						}
						if prev, hasPrev := extracted[fieldName]; hasPrev {
							if prevArr, isArr := prev.([]any); isArr {
								extracted[fieldName] = append(prevArr, finalVal)
							} else {
								extracted[fieldName] = []any{prev, finalVal}
							}
						} else {
							extracted[fieldName] = finalVal
							extractedOrder = append(extractedOrder, fieldName)
						}
					}
					break
				}
				if !matched {
					return false, false, procType, procTag, specMap, fmt.Errorf("provided Grok expressions do not match field value: [%s]", strVal)
				}
			}
			for _, fieldName := range extractedOrder {
				finalVal := extracted[fieldName]
				if targetField != "" {
					setIngestPath(doc, targetField+"."+fieldName, finalVal)
				} else {
					setIngestPath(doc, fieldName, finalVal)
				}
			}
			mutated = true
		}
	case "sort":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		order, _ := specMap["order"].(string)
		desc := strings.EqualFold(order, "desc")
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			arr, ok := val.([]any)
			if !ok {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not an array", field)
			}
			sorted := make([]any, len(arr))
			copy(sorted, arr)
			sort.SliceStable(sorted, func(i, j int) bool {
				cmp := compareAny(sorted[i], sorted[j])
				if desc {
					return cmp > 0
				}
				return cmp < 0
			})
			setIngestPath(doc, target, sorted)
			mutated = true
		}
	case "compact":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			switch v := val.(type) {
			case []any:
				setIngestPath(doc, target, compactIngestSlice(v))
				mutated = true
			case map[string]any:
				setIngestPath(doc, target, compactIngestMap(v))
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is neither an array nor an object", field)
			}
		}
	case "dedup", "dedupe":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		ignoreEmpty, _ := specMap["ignore_empty"].(bool)
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			arr, ok := val.([]any)
			if !ok {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not an array", field)
			}
			deduped := make([]any, 0, len(arr))
			for _, el := range arr {
				if ignoreEmpty && (el == nil || el == "") {
					continue
				}
				seen := false
				for _, prev := range deduped {
					if ingestValuesEqual(prev, el) {
						seen = true
						break
					}
				}
				if !seen {
					deduped = append(deduped, el)
				}
			}
			setIngestPath(doc, target, deduped)
			mutated = true
		}
	case "fingerprint":
		fieldsAny, hasFields := specMap["fields"].([]any)
		excludeFieldsAny, hasExclude := specMap["exclude_fields"].([]any)
		if hasFields && hasExclude && (len(fieldsAny) > 0 || len(excludeFieldsAny) > 0) {
			return false, false, procType, procTag, specMap, fmt.Errorf("cannot specify both [fields] and [exclude_fields]")
		}
		target := "fingerprint"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		method, _ := specMap["method"].(string)
		salt, _ := specMap["salt"].(string)
		excludeSet := make(map[string]bool, len(excludeFieldsAny))
		for _, ef := range excludeFieldsAny {
			if efs, ok := ef.(string); ok && efs != "" {
				excludeSet[expandIngestFieldName(efs, doc)] = true
			}
		}
		isExcludedPath := func(p string) bool {
			if excludeSet[p] {
				return true
			}
			for ex := range excludeSet {
				if strings.HasPrefix(p, ex+".") {
					return true
				}
			}
			return false
		}
		var fields []string
		if len(fieldsAny) > 0 {
			for _, f := range fieldsAny {
				if fs, ok := f.(string); ok && fs != "" {
					expF := expandIngestFieldName(fs, doc)
					if !isExcludedPath(expF) {
						fields = append(fields, expF)
					}
				}
			}
		} else {
			var collectLeafPaths func(prefix string, m map[string]any)
			collectLeafPaths = func(prefix string, m map[string]any) {
				for k, v := range m {
					if prefix == "" {
						switch k {
						case "_ingest", "__internal_ingest_orig", "_index", "_id", "_routing", "_version":
							continue
						}
					}
					fullPath := k
					if prefix != "" {
						fullPath = prefix + "." + k
					}
					if isExcludedPath(fullPath) || v == nil {
						continue
					}
					if subM, ok := v.(map[string]any); ok {
						collectLeafPaths(fullPath, subM)
					} else {
						fields = append(fields, fullPath)
					}
				}
			}
			collectLeafPaths("", doc)
		}
		if len(fields) > 0 {
			sort.Strings(fields)
			var buf strings.Builder
			if salt != "" {
				buf.WriteString(salt)
			}
			hasAny := false
			for _, f := range fields {
				if val, exists := getIngestPath(doc, f); exists && val != nil {
					hasAny = true
					buf.WriteString("|")
					buf.WriteString(f)
					buf.WriteString("|")
					_, _ = fmt.Fprintf(&buf, "%v", val)
				} else if isExplicitIgnoreMissingFalse(specMap) {
					return false, false, procType, procTag, specMap, missingIngestPathErrorRound60(doc, f)
				}
			}
			if hasAny {
				buf.WriteString("|")
				var digest []byte
				switch normalizeFingerprintMethod(method) {
				case "MD5":
					// #nosec G401 -- Elasticsearch ingest fingerprint processor supports MD5
					sum := md5.Sum([]byte(buf.String()))
					digest = sum[:]
				case "SHA-1":
					// #nosec G401 -- Elasticsearch ingest fingerprint processor supports SHA-1
					sum := sha1.Sum([]byte(buf.String()))
					digest = sum[:]
				case "", "SHA-256":
					sum := sha256.Sum256([]byte(buf.String()))
					digest = sum[:]
				case "SHA-384":
					sum := sha512.Sum384([]byte(buf.String()))
					digest = sum[:]
				case "SHA-512":
					sum := sha512.Sum512([]byte(buf.String()))
					digest = sum[:]
				case "MURMUR3":
					sum := murmur3Sum128([]byte(buf.String()))
					digest = sum[:]
				default:
					return false, false, procType, procTag, specMap, fmt.Errorf("unsupported fingerprint method [%s]", method)
				}
				setIngestPath(doc, target, hex.EncodeToString(digest))
				mutated = true
			}
		}
	case "redact":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		patterns, _ := specMap["patterns"].([]any)
		customDefs, defsErr := buildEffectiveGrokDefs("redact", specMap)
		if defsErr != nil {
			return false, false, procType, procTag, specMap, defsErr
		}
		prefix := "<"
		if p, ok := specMap["prefix"].(string); ok {
			prefix = p
		}
		suffix := ">"
		if sfx, ok := specMap["suffix"].(string); ok {
			suffix = sfx
		}
		if field != "" && len(patterns) > 0 {
			val, exists := getIngestPath(doc, field)
			if !exists || val == nil {
				if ignoreMissing, _ := specMap["ignore_missing"].(bool); ignoreMissing {
					return false, false, procType, procTag, specMap, nil
				}
				return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: field [%s] is null or missing", field)
			}
			redactOneString := func(strVal string) (string, error) {
				for _, patAny := range patterns {
					patStr, ok := patAny.(string)
					if !ok || patStr == "" {
						continue
					}
					re, grpMap, _, err := compileGrokRegex(patStr, customDefs)
					if err != nil {
						return "", err
					}
					subexpNames := re.SubexpNames()
					locs := re.FindAllStringSubmatchIndex(strVal, -1)
					if len(locs) == 0 {
						continue
					}
					var b strings.Builder
					lastPos := 0
					for _, loc := range locs {
						if loc[0] < lastPos {
							continue
						}
						b.WriteString(strVal[lastPos:loc[0]])
						type subSpan struct {
							start int
							end   int
							label string
						}
						var spans []subSpan
						for si := 1; si < len(subexpNames) && 2*si+1 < len(loc); si++ {
							gID := subexpNames[si]
							lbl := grpMap[gID]
							if lbl == "" || loc[2*si] < 0 || loc[2*si+1] < loc[2*si] {
								continue
							}
							if len(spans) > 0 && loc[2*si] < spans[len(spans)-1].end {
								continue
							}
							spans = append(spans, subSpan{start: loc[2*si], end: loc[2*si+1], label: lbl})
						}
						if len(spans) == 0 {
							b.WriteString(prefix + "REDACTED" + suffix)
						} else {
							cur := loc[0]
							for _, sp := range spans {
								if sp.start > cur {
									b.WriteString(strVal[cur:sp.start])
								}
								b.WriteString(prefix + sp.label + suffix)
								cur = sp.end
							}
							if cur < loc[1] {
								b.WriteString(strVal[cur:loc[1]])
							}
						}
						lastPos = loc[1]
					}
					b.WriteString(strVal[lastPos:])
					strVal = b.String()
				}
				return strVal, nil
			}
			switch tv := val.(type) {
			case string:
				redacted, err := redactOneString(tv)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, redacted)
				mutated = true
			case []any:
				outSlice := make([]any, len(tv))
				for idx, elem := range tv {
					elemStr, ok := elem.(string)
					if !ok {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] element at index [%d] is not a string", field, idx)
					}
					redacted, err := redactOneString(elemStr)
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					outSlice[idx] = redacted
				}
				setIngestPath(doc, target, outSlice)
				mutated = true
			default:
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] of type [%T] is not supported for redact processor", field, val)
			}
		}
	case "attachment":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := "attachment"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		removeBinary, _ := specMap["remove_binary"].(bool)
		indexedChars := 100000
		if ic, ok := toInt64(specMap["indexed_chars"]); ok {
			indexedChars = int(ic)
		}
		if icField, _ := specMap["indexed_chars_field"].(string); strings.TrimSpace(icField) != "" {
			if icVal, exists := getIngestPath(doc, expandIngestFieldName(icField, doc)); exists && icVal != nil {
				if ic, ok := toInt64(icVal); ok {
					indexedChars = int(ic)
				}
			}
		}
		var allowedProps map[string]bool
		if propsAny, ok := specMap["properties"].([]any); ok && len(propsAny) > 0 {
			allowedProps = make(map[string]bool, len(propsAny))
			for _, p := range propsAny {
				if ps, ok := p.(string); ok && strings.TrimSpace(ps) != "" {
					allowedProps[strings.TrimSpace(ps)] = true
				}
			}
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			rawB64 := strings.TrimSpace(fmt.Sprintf("%v", val))
			var propsSlice []string
			if propsAny, okP := specMap["properties"].([]any); okP {
				for _, p := range propsAny {
					if ps, okS := p.(string); okS && strings.TrimSpace(ps) != "" {
						propsSlice = append(propsSlice, strings.TrimSpace(ps))
					}
				}
			}
			isES8Att := s == nil || s.isES8Mode(nil)
			if rich, okRich := ExtractIngestAttachmentRound63(rawB64, int64(indexedChars), propsSlice, isES8Att); okRich {
				setIngestPath(doc, target, rich)
				if removeBinary && field != target {
					deleteIngestPath(doc, field)
				}
				mutated = true
				break
			}
			decoded, err := base64.StdEncoding.DecodeString(rawB64)
			if err != nil {
				decoded, err = base64.RawStdEncoding.DecodeString(rawB64)
			}
			if err != nil {
				decoded, err = base64.URLEncoding.DecodeString(rawB64)
			}
			if err != nil {
				decoded, err = base64.RawURLEncoding.DecodeString(rawB64)
			}
			if err != nil {
				return false, false, procType, procTag, specMap, fmt.Errorf("failed to base64-decode attachment field [%s]: %w", field, err)
			}
			rawStr := string(decoded)
			isPlainText := utf8.Valid(decoded) && !bytes.HasPrefix(decoded, []byte{0xd0, 0xcf, 0x11, 0xe0}) &&
				!bytes.HasPrefix(decoded, []byte("PK\x03\x04")) && !bytes.HasPrefix(decoded, []byte("%PDF"))
			var attMap map[string]any
			if isPlainText {
				tikaStream := rawStr
				if !strings.HasSuffix(tikaStream, "\n") {
					tikaStream += "\n"
				}
				runes := []rune(tikaStream)
				if indexedChars >= 0 && len(runes) > indexedChars {
					runes = runes[:indexedChars]
				}
				contentLen := len(runes)
				content := strings.TrimRight(string(runes), "\r\n")
				allLatin1 := true
				for _, rn := range runes {
					if rn > 0xff {
						allLatin1 = false
						break
					}
				}
				ct := "text/plain; charset=UTF-8"
				if allLatin1 {
					ct = "text/plain; charset=ISO-8859-1"
				}
				attMap = map[string]any{
					"content":        content,
					"content_length": contentLen,
					"content_type":   ct,
					"language":       "en",
				}
			} else {
				content := rawStr
				runes := []rune(content)
				origRuneLen := len(runes)
				if indexedChars >= 0 && len(runes) > indexedChars {
					content = string(runes[:indexedChars])
				}
				attMap = map[string]any{
					"content":        content,
					"content_length": origRuneLen,
					"content_type":   http.DetectContentType(decoded),
				}
			}
			if allowedProps != nil {
				for k := range attMap {
					if !allowedProps[k] {
						delete(attMap, k)
					}
				}
			}
			setIngestPath(doc, target, attMap)
			if removeBinary && field != target {
				deleteIngestPath(doc, field)
			}
			mutated = true
		}
	case "csv":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		targetFields, _ := specMap["target_fields"].([]any)
		sepStr, _ := specMap["separator"].(string)
		quoteStr, _ := specMap["quote"].(string)
		trimFlag, _ := specMap["trim"].(bool)
		emptyVal, hasEmptyVal := specMap["empty_value"]
		if field != "" && len(targetFields) > 0 {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			strVal, isStr := val.(string)
			if !isStr {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			if strVal == "\n" || strVal == "\r\n" {
				return false, false, procType, procTag, specMap, nil
			}
			if strVal == "" {
				if hasEmptyVal {
					for _, tf := range targetFields {
						if tfName, ok := tf.(string); ok && tfName != "" {
							setIngestPath(doc, expandIngestFieldName(tfName, doc), emptyVal)
						}
					}
					return true, false, procType, procTag, specMap, nil
				}
				return false, false, procType, procTag, specMap, nil
			}
			comma := ','
			if len(sepStr) > 0 {
				if r, sz := utf8.DecodeRuneInString(sepStr); sz > 0 && r != utf8.RuneError {
					comma = r
				} else {
					comma = rune(sepStr[0])
				}
			}
			quoteChar := '"'
			if len(quoteStr) > 0 {
				if r, sz := utf8.DecodeRuneInString(quoteStr); sz > 0 && r != utf8.RuneError {
					quoteChar = r
				} else {
					quoteChar = rune(quoteStr[0])
				}
			}
			record, quotedFlags, err := parseIngestCSVLine(strVal, comma, quoteChar, trimFlag)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			for idx := 0; idx < len(targetFields) && idx < len(record); idx++ {
				tfName, ok := targetFields[idx].(string)
				if !ok || tfName == "" {
					continue
				}
				tfName = expandIngestFieldName(tfName, doc)
				cell := record[idx]
				isQuoted := quotedFlags[idx]
				if trimFlag && !isQuoted {
					cell = strings.TrimSpace(cell)
				}
				if cell == "" {
					if hasEmptyVal {
						setIngestPath(doc, tfName, emptyVal)
					} else if isQuoted {
						setIngestPath(doc, tfName, "")
					}
					continue
				}
				setIngestPath(doc, tfName, cell)
			}
			mutated = true
		}
	case "user_agent":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := "user_agent"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			uaStr := fmt.Sprintf("%v", val)
			extractUATokenVersion := func(s, prefix string) string {
				idx := strings.Index(s, prefix)
				if idx < 0 {
					return ""
				}
				rem := s[idx+len(prefix):]
				end := 0
				for end < len(rem) && ((rem[end] >= '0' && rem[end] <= '9') || rem[end] == '.' || rem[end] == '_') {
					end++
				}
				return strings.Trim(strings.ReplaceAll(rem[:end], "_", "."), ".")
			}
			uaMap := map[string]any{
				"original": uaStr,
				"name":     "Other",
				"os":       map[string]any{"name": "Other"},
				"device":   map[string]any{"name": "Other"},
			}
			var browserVer string
			switch {
			case strings.Contains(uaStr, "Edg/"):
				uaMap["name"] = "Edge"
				browserVer = extractUATokenVersion(uaStr, "Edg/")
			case strings.Contains(uaStr, "Chrome/"):
				uaMap["name"] = "Chrome"
				browserVer = extractUATokenVersion(uaStr, "Chrome/")
			case strings.Contains(uaStr, "Firefox/"):
				uaMap["name"] = "Firefox"
				browserVer = extractUATokenVersion(uaStr, "Firefox/")
			case strings.Contains(uaStr, "Safari/") && !strings.Contains(uaStr, "Chrome/"):
				uaMap["name"] = "Safari"
				browserVer = extractUATokenVersion(uaStr, "Version/")
				if browserVer == "" {
					browserVer = extractUATokenVersion(uaStr, "Safari/")
				}
			case strings.Contains(uaStr, "curl/"):
				uaMap["name"] = "curl"
				browserVer = extractUATokenVersion(uaStr, "curl/")
			}
			if browserVer != "" {
				uaMap["version"] = browserVer
				vParts := strings.Split(browserVer, ".")
				if len(vParts) >= 1 && vParts[0] != "" {
					uaMap["major"] = vParts[0]
				}
				if len(vParts) >= 2 && vParts[1] != "" {
					uaMap["minor"] = vParts[1]
				}
				if len(vParts) >= 3 && vParts[2] != "" {
					uaMap["patch"] = vParts[2]
				}
			}
			osMap := map[string]any{"name": "Other"}
			var osVer string
			switch {
			case strings.Contains(uaStr, "iPhone") || strings.Contains(uaStr, "iPad") || strings.Contains(uaStr, "iPod"):
				osMap["name"] = "iOS"
				if ver := extractUATokenVersion(uaStr, "OS "); ver != "" {
					osVer = ver
					osMap["version"] = ver
					osMap["full"] = "iOS " + ver
				}
			case strings.Contains(uaStr, "Android"):
				osMap["name"] = "Android"
				if ver := extractUATokenVersion(uaStr, "Android "); ver != "" {
					osVer = ver
					osMap["version"] = ver
					osMap["full"] = "Android " + ver
				}
			case strings.Contains(uaStr, "Mac OS X"):
				osMap["name"] = "Mac OS X"
				if ver := extractUATokenVersion(uaStr, "Mac OS X "); ver != "" {
					osVer = ver
					osMap["version"] = ver
					osMap["full"] = "Mac OS X " + ver
				}
			case strings.Contains(uaStr, "Windows"):
				osMap["name"] = "Windows"
				if ver := extractUATokenVersion(uaStr, "Windows NT "); ver != "" {
					osVer = ver
					osMap["version"] = ver
					osMap["full"] = "Windows " + ver
				}
			case strings.Contains(uaStr, "Linux"):
				osMap["name"] = "Linux"
			}
			if osVer != "" {
				osParts := strings.Split(osVer, ".")
				if len(osParts) >= 1 && osParts[0] != "" {
					osMap["major"] = osParts[0]
				}
				if len(osParts) >= 2 && osParts[1] != "" {
					osMap["minor"] = osParts[1]
				}
				if len(osParts) >= 3 && osParts[2] != "" {
					osMap["patch"] = osParts[2]
				}
			}
			uaMap["os"] = osMap
			switch {
			case strings.Contains(uaStr, "iPhone"):
				uaMap["device"] = map[string]any{"name": "iPhone"}
			case strings.Contains(uaStr, "iPad"):
				uaMap["device"] = map[string]any{"name": "iPad"}
			case strings.Contains(uaStr, "Macintosh"):
				uaMap["device"] = map[string]any{"name": "Mac"}
			}
			NormalizeIngestUserAgentRound63(uaMap, uaStr, specMap)
			if propsAny, ok := specMap["properties"].([]any); ok && len(propsAny) > 0 {
				allowed := make(map[string]bool, len(propsAny))
				for _, p := range propsAny {
					if ps, ok := p.(string); ok && strings.TrimSpace(ps) != "" {
						allowed[strings.ToLower(strings.TrimSpace(ps))] = true
					}
				}
				filtered := make(map[string]any)
				if allowed["original"] {
					filtered["original"] = uaMap["original"]
				}
				if allowed["name"] {
					filtered["name"] = uaMap["name"]
				}
				if allowed["version"] && uaMap["version"] != nil {
					filtered["version"] = uaMap["version"]
				}
				if allowed["major"] && uaMap["major"] != nil {
					filtered["major"] = uaMap["major"]
				}
				if allowed["minor"] && uaMap["minor"] != nil {
					filtered["minor"] = uaMap["minor"]
				}
				if allowed["patch"] && uaMap["patch"] != nil {
					filtered["patch"] = uaMap["patch"]
				}
				if allowed["device"] {
					filtered["device"] = uaMap["device"]
				}
				if allowed["os"] {
					filtered["os"] = osMap
				} else if allowed["os_name"] || allowed["os_major"] || allowed["os_minor"] {
					subOS := make(map[string]any)
					if allowed["os_name"] && osMap["name"] != nil {
						subOS["name"] = osMap["name"]
					}
					if allowed["os_major"] && osMap["major"] != nil {
						subOS["major"] = osMap["major"]
					}
					if allowed["os_minor"] && osMap["minor"] != nil {
						subOS["minor"] = osMap["minor"]
					}
					if len(subOS) > 0 {
						filtered["os"] = subOS
					}
				}
				uaMap = filtered
			}
			setIngestPath(doc, target, uaMap)
			mutated = true
		}
	case "uri_parts":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := "url"
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		keepOrig := true
		if ko, hasKO := specMap["keep_original"].(bool); hasKO {
			keepOrig = ko
		}
		removeIfSuccess, _ := specMap["remove_if_successful"].(bool)
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			rawURI, isStr := val.(string)
			if !isStr {
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
			}
			parseInput := rawURI
			syntheticScheme := false
			if !strings.Contains(rawURI, "://") {
				slashIdx := strings.IndexByte(rawURI, '/')
				authority := rawURI
				if slashIdx >= 0 {
					authority = rawURI[:slashIdx]
				}
				opaqueScheme := false
				if cIdx := strings.IndexByte(rawURI, ':'); cIdx > 0 {
					switch strings.ToLower(rawURI[:cIdx]) {
					case "mailto", "urn", "tel", "data", "sip", "sips", "xmpp", "news", "about", "javascript", "magnet", "geo", "sms", "blob":
						opaqueScheme = true
					}
				}
				if !opaqueScheme {
					if strings.Contains(authority, "@") {
						parseInput = "http://" + rawURI
						syntheticScheme = true
					} else if colonIdx := strings.IndexByte(authority, ':'); colonIdx > 0 && colonIdx+1 < len(authority) && authority[colonIdx+1] >= '0' && authority[colonIdx+1] <= '9' {
						parseInput = "http://" + rawURI
						syntheticScheme = true
					}
				}
			}
			u, err := url.Parse(parseInput)
			if err != nil {
				return false, false, procType, procTag, specMap, err
			}
			if syntheticScheme {
				u.Scheme = ""
			}
			parts := map[string]any{}
			if keepOrig {
				parts["original"] = rawURI
			}
			if u.Scheme != "" {
				parts["scheme"] = u.Scheme
			}
			if h := u.Hostname(); h != "" {
				parts["domain"] = h
			}
			if p := u.Port(); p != "" {
				if pInt, err := strconv.Atoi(p); err == nil {
					parts["port"] = pInt
				}
			}
			if u.Path != "" {
				parts["path"] = u.Path
				lastSlash := strings.LastIndexByte(u.Path, '/')
				if dotIdx := strings.LastIndexByte(u.Path, '.'); dotIdx > lastSlash+1 && dotIdx+1 < len(u.Path) {
					parts["extension"] = u.Path[dotIdx+1:]
				}
			} else if u.Opaque != "" {
				parts["path"] = u.Opaque
				if strings.EqualFold(u.Scheme, "mailto") {
					if atIdx := strings.IndexByte(u.Opaque, '@'); atIdx > 0 && atIdx+1 < len(u.Opaque) {
						parts["username"] = u.Opaque[:atIdx]
						parts["domain"] = u.Opaque[atIdx+1:]
					}
				}
			}
			if u.RawQuery != "" {
				parts["query"] = u.RawQuery
			}
			if u.Fragment != "" {
				parts["fragment"] = u.Fragment
			}
			if u.User != nil {
				if ui := u.User.String(); ui != "" {
					parts["user_info"] = ui
				}
				if un := u.User.Username(); un != "" {
					parts["username"] = un
				}
				if pw, ok := u.User.Password(); ok {
					parts["password"] = pw
				}
			}
			if removeIfSuccess && field != target {
				deleteIngestPath(doc, field)
			}
			if existingVal, hasExisting := getIngestPath(doc, target); hasExisting {
				if existingMap, ok := existingVal.(map[string]any); ok && existingMap != nil {
					for k, v := range parts {
						existingMap[k] = v
					}
					setIngestPath(doc, target, existingMap)
				} else {
					setIngestPath(doc, target, parts)
				}
			} else {
				setIngestPath(doc, target, parts)
			}
			mutated = true
		}
	case "registered_domain":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		target := field
		if tf, _ := specMap["target_field"].(string); tf != "" {
			target = expandIngestFieldName(tf, doc)
		}
		if field != "" {
			val, exists := getIngestPath(doc, field)
			if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
				return false, false, procType, procTag, specMap, err
			}
			fqdn := strings.TrimRight(strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", val))), ".")
			labels := strings.Split(fqdn, ".")
			out := map[string]any{"domain": fqdn}
			isIP := net.ParseIP(strings.Trim(fqdn, "[]")) != nil
			isSecondLevelPublicSuffix := func(sld string) bool {
				switch sld {
				case "co", "com", "org", "gov", "govt", "ac", "net", "edu", "mil",
					"or", "ne", "go", "ed", "gr", "lg", "gob", "nom", "ind",
					"res", "ernet", "nic", "gen", "biz", "info", "per", "id", "asn", "me",
					"sch", "nhs", "police", "mod", "ltd", "plc", "geek", "kiwi", "maori", "iwi", "cri", "health":
					return true
				}
				return false
			}
			if !isIP && len(labels) >= 2 && labels[0] != "" && labels[len(labels)-1] != "" {
				tld := labels[len(labels)-1]
				if len(labels) == 2 && len(tld) == 2 && len(labels[0]) <= 5 && isSecondLevelPublicSuffix(labels[0]) {
					out["top_level_domain"] = labels[0] + "." + tld
				} else {
					regDom := labels[len(labels)-2] + "." + tld
					if len(labels) >= 3 && len(tld) == 2 && len(labels[len(labels)-2]) <= 5 && isSecondLevelPublicSuffix(labels[len(labels)-2]) {
						tld = labels[len(labels)-2] + "." + labels[len(labels)-1]
						regDom = labels[len(labels)-3] + "." + tld
						if len(labels) > 3 {
							out["subdomain"] = strings.Join(labels[:len(labels)-3], ".")
						}
					} else if len(labels) > 2 {
						out["subdomain"] = strings.Join(labels[:len(labels)-2], ".")
					}
					out["top_level_domain"] = tld
					out["registered_domain"] = regDom
				}
			}
			setIngestPath(doc, target, out)
			mutated = true
		}
	case "network_direction":
		m, err := executeNetworkDirectionProcessor(doc, specMap)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if m {
			mutated = true
		}
	case "community_id":
		m, err := executeCommunityIDProcessor(doc, specMap)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if m {
			mutated = true
		}
	case "geoip":
		m, err := executeGeoIPProcessor(doc, specMap)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if m {
			mutated = true
		}
	case "enrich":
		m, err := executeEnrichProcessor(s, doc, specMap)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		if m {
			mutated = true
		}
	case "foreach":
		field, _ := specMap["field"].(string)
		field = expandIngestFieldName(field, doc)
		ignoreMissing, _ := specMap["ignore_missing"].(bool)
		var subProcs []any
		if subProc, ok := specMap["processor"].(map[string]any); ok && subProc != nil {
			subProcs = []any{subProc}
		} else if sps, ok := specMap["processors"].([]any); ok {
			subProcs = sps
		}
		if field != "" && len(subProcs) > 0 {
			if val, exists := getIngestPath(doc, field); exists && val != nil {
				var prevVal, prevKey any
				var hadPrevVal, hadPrevKey bool
				if origIngest, ok := doc["_ingest"].(map[string]any); ok && origIngest != nil {
					prevVal, hadPrevVal = origIngest["_value"]
					prevKey, hadPrevKey = origIngest["_key"]
				}
				restoreIngestVal := func() {
					if curIngest, ok := doc["_ingest"].(map[string]any); ok && curIngest != nil {
						if hadPrevVal {
							curIngest["_value"] = prevVal
						} else {
							delete(curIngest, "_value")
						}
						if hadPrevKey {
							curIngest["_key"] = prevKey
						} else {
							delete(curIngest, "_key")
						}
					}
				}
				switch coll := val.(type) {
				case []any:
					outArr := make([]any, len(coll))
					copy(outArr, coll)
					elemChanged := false
					for idx, elem := range coll {
						ingestMeta, _ := doc["_ingest"].(map[string]any)
						if ingestMeta == nil {
							ingestMeta = make(map[string]any)
						}
						initVal := deepCloneIngestValue(elem)
						initValSnapshot := deepCloneIngestValue(elem)
						ingestMeta["_value"] = initVal
						delete(ingestMeta, "_key")
						doc["_ingest"] = ingestMeta
						subMut, subDropped, subErr := runIngestProcessorList(s, doc, subProcs, depth+1, trace)
						if subMut {
							mutated = true
						}
						if subErr != nil {
							if elemChanged {
								if _, stillExists := getIngestPath(doc, field); stillExists {
									setIngestPath(doc, field, outArr)
									mutated = true
								}
							}
							return mutated, false, procType, procTag, specMap, subErr
						}
						if subDropped {
							restoreIngestVal()
							return mutated, true, procType, procTag, specMap, nil
						}
						if curIngest, ok := doc["_ingest"].(map[string]any); ok {
							outArr[idx] = curIngest["_value"]
						} else {
							outArr[idx] = elem
						}
						if !reflect.DeepEqual(outArr[idx], initValSnapshot) {
							elemChanged = true
							if _, stillExists := getIngestPath(doc, field); stillExists {
								setIngestPath(doc, field, outArr)
								mutated = true
							}
						}
						if term, _ := doc["__internal_ingest_terminated"].(bool); term {
							break
						}
						if rer, _ := doc["__internal_ingest_rerouted"].(bool); rer {
							break
						}
					}
					restoreIngestVal()
					if elemChanged {
						if _, stillExists := getIngestPath(doc, field); stillExists {
							setIngestPath(doc, field, outArr)
							mutated = true
						}
					}
				case map[string]any:
					keys := make([]string, 0, len(coll))
					for k := range coll {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					changedEntries := make(map[string]any)
					deletedKeys := make(map[string]bool)
					for _, k := range keys {
						elem := coll[k]
						ingestMeta, _ := doc["_ingest"].(map[string]any)
						if ingestMeta == nil {
							ingestMeta = make(map[string]any)
						}
						initVal := deepCloneIngestValue(elem)
						initValSnapshot := deepCloneIngestValue(elem)
						ingestMeta["_key"] = k
						ingestMeta["_value"] = initVal
						doc["_ingest"] = ingestMeta
						subMut, subDropped, subErr := runIngestProcessorList(s, doc, subProcs, depth+1, trace)
						if subMut {
							mutated = true
						}
						if subErr != nil {
							return mutated, false, procType, procTag, specMap, subErr
						}
						if subDropped {
							restoreIngestVal()
							return mutated, true, procType, procTag, specMap, nil
						}
						if curIngest, ok := doc["_ingest"].(map[string]any); ok {
							newVal, hasVal := curIngest["_value"]
							rawKey, hasKey := curIngest["_key"]
							if !hasVal || !hasKey || rawKey == nil {
								deletedKeys[k] = true
							} else {
								newKey := fmt.Sprintf("%v", rawKey)
								if newKey != k {
									deletedKeys[k] = true
									changedEntries[newKey] = newVal
								} else if !reflect.DeepEqual(newVal, initValSnapshot) {
									changedEntries[k] = newVal
								}
							}
						}
						if term, _ := doc["__internal_ingest_terminated"].(bool); term {
							break
						}
						if rer, _ := doc["__internal_ingest_rerouted"].(bool); rer {
							break
						}
					}
					restoreIngestVal()
					if len(changedEntries) > 0 || len(deletedKeys) > 0 {
						if curMapAny, stillExists := getIngestPath(doc, field); stillExists {
							if curMap, okM := curMapAny.(map[string]any); okM {
								for dk := range deletedKeys {
									delete(curMap, dk)
								}
								for k, v := range changedEntries {
									curMap[k] = v
								}
								mutated = true
							}
						}
					}
				default:
					return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is neither an array nor an object", field)
				}
			} else if !ignoreMissing {
				if exists && val == nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is null, cannot iterate over it", field)
				}
				return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is missing", field)
			}
		}
	case "script":
		resolvedSpec := specMap
		if s != nil {
			if rawID, _ := specMap["id"].(string); strings.TrimSpace(rawID) != "" {
				if src, _ := specMap["source"].(string); strings.TrimSpace(src) == "" {
					if inl, _ := specMap["inline"].(string); strings.TrimSpace(inl) == "" {
						if _, ok := s.lookupStoredScript(strings.TrimSpace(rawID)); !ok {
							return false, false, procType, procTag, specMap, fmt.Errorf("cannot execute stored script [%s] because it does not exist", strings.TrimSpace(rawID))
						}
					}
				}
			}
			if m, ok := s.resolveStoredScriptSpec(specMap).(map[string]any); ok {
				resolvedSpec = m
			}
		}
		src, _ := resolvedSpec["source"].(string)
		if src == "" {
			src, _ = resolvedSpec["inline"].(string)
		}
		params, _ := resolvedSpec["params"].(map[string]any)
		if src != "" {
			origMetaIndex, _ := doc["_index"].(string)
			origMetaID := ""
			if v, ok := doc["_id"]; ok && v != nil {
				origMetaID = fmt.Sprintf("%v", v)
			}
			origMetaRouting := ""
			if v, ok := doc["_routing"]; ok && v != nil {
				origMetaRouting = fmt.Sprintf("%v", v)
			}
			origMetaVersion, hadOrigVersion := toInt64(doc["_version"])
			origVerTypeVal, hadOrigVerType := doc["_version_type"]
			origVerTypeStr := ""
			if hadOrigVerType && origVerTypeVal != nil {
				origVerTypeStr = fmt.Sprintf("%v", origVerTypeVal)
			}
			_, hadOrigIfSeq := doc["_if_seq_no"]
			_, hadOrigIfPT := doc["_if_primary_term"]
			savedIngestOrig := doc["__internal_ingest_orig"]
			savedIngestMeta := doc["_ingest"]
			origMetaMap, _ := savedIngestOrig.(map[string]any)
			hadUserIndex, _ := origMetaMap["_had_orig_index"].(bool)
			hadUserID, _ := origMetaMap["_had_orig_id"].(bool)
			hadUserRouting, _ := origMetaMap["_had_orig_routing"].(bool)

			cleanDoc := make(map[string]any, len(doc)+1)
			for k, v := range doc {
				switch k {
				case "__internal_ingest_orig", "_version":
					continue
				case "_index":
					if !hadUserIndex {
						continue
					}
				case "_id":
					if !hadUserID {
						continue
					}
				case "_routing":
					if !hadUserRouting {
						continue
					}
				case "_ingest":
					if ingMap, ok := v.(map[string]any); ok {
						ingCopy := make(map[string]any, len(ingMap))
						for ik, iv := range ingMap {
							if ik != "pipeline" {
								ingCopy[ik] = iv
							}
						}
						cleanDoc[k] = ingCopy
						continue
					}
				}
				cleanDoc[k] = v
			}
			_, hadOrigOp := cleanDoc["op"]
			normSrc := rewriteIngestCtxReferencesWithOp(src, !hadOrigOp)
			docBytes, err := json.Marshal(cleanDoc)
			if err == nil {
				upd := &painless.UpdateRequest{
					Script: &painless.ScriptSpec{
						Source: normSrc,
						Params: params,
					},
					MetaID:            origMetaID,
					MetaIndex:         origMetaIndex,
					MetaRouting:       origMetaRouting,
					MetaVersion:       origMetaVersion,
					AllowMetaMutation: true,
				}
				mutatedBytes, opRes, err := painless.ApplyUpdateWithResult(docBytes, upd, true)
				if err != nil {
					if errors.Is(err, painless.ErrSelfReferencingIterable) {
						return false, false, procType, procTag, specMap, fmt.Errorf("%w: %v", errIngestCyclicSourceRound61, err)
					}
					return false, false, procType, procTag, specMap, err
				}
				if opRes == "deleted" {
					return false, true, procType, procTag, specMap, nil
				}
				applyMetaToTarget := func(target map[string]any) bool {
					metaChanged := upd.MetaIndex != origMetaIndex
					if upd.MetaIndex == "" {
						if !hadUserIndex {
							delete(target, "_index")
						}
					} else {
						target["_index"] = upd.MetaIndex
					}
					if upd.MetaID != origMetaID {
						metaChanged = true
					}
					if upd.MetaID == "" {
						if !hadUserID {
							delete(target, "_id")
						}
					} else {
						target["_id"] = upd.MetaID
					}
					if upd.MetaRouting != origMetaRouting {
						metaChanged = true
					}
					if upd.MetaRouting == "" {
						if !hadUserRouting {
							delete(target, "_routing")
						}
					} else {
						target["_routing"] = upd.MetaRouting
					}
					if upd.MetaVersionMutated {
						metaChanged = true
						if upd.MetaVersionNil {
							delete(target, "_version")
							if origMetaMap != nil {
								delete(origMetaMap, "__mutated_version")
							}
						} else {
							target["_version"] = upd.MetaVersion
							if origMetaMap != nil {
								origMetaMap["__mutated_version"] = upd.MetaVersion
							}
						}
					} else if hadOrigVersion {
						target["_version"] = origMetaVersion
					}
					if vt, okVT := target["_version_type"]; okVT && vt != nil {
						vtStr := fmt.Sprintf("%v", vt)
						if !hadOrigVerType || vtStr != origVerTypeStr {
							if origMetaMap != nil {
								origMetaMap["__mutated_version_type"] = vtStr
							}
							if !hadOrigVerType {
								delete(target, "_version_type")
							}
							metaChanged = true
						}
					}
					if !hadOrigIfSeq {
						if sn, okSN := toInt64(target["_if_seq_no"]); okSN {
							if origMetaMap != nil {
								origMetaMap["__mutated_if_seq_no"] = sn
							}
							delete(target, "_if_seq_no")
							metaChanged = true
						}
					}
					if !hadOrigIfPT {
						if pt, okPT := toInt64(target["_if_primary_term"]); okPT {
							if origMetaMap != nil {
								origMetaMap["__mutated_if_primary_term"] = pt
							}
							delete(target, "_if_primary_term")
							metaChanged = true
						}
					}
					if savedIngestOrig != nil {
						target["__internal_ingest_orig"] = savedIngestOrig
					}
					if target["_ingest"] == nil && savedIngestMeta != nil {
						target["_ingest"] = savedIngestMeta
					} else if savedMap, ok := savedIngestMeta.(map[string]any); ok {
						if curMap, ok2 := target["_ingest"].(map[string]any); ok2 {
							if pipeName, hasPipe := savedMap["pipeline"]; hasPipe {
								curMap["pipeline"] = pipeName
							}
						}
					}
					return metaChanged
				}
				if opRes == "noop" {
					if applyMetaToTarget(doc) {
						mutated = true
					}
				} else {
					var nextDoc map[string]any
					dec2 := json.NewDecoder(bytes.NewReader(mutatedBytes))
					dec2.UseNumber()
					if err := dec2.Decode(&nextDoc); err == nil && nextDoc != nil {
						_ = applyMetaToTarget(nextDoc)
						for k := range doc {
							delete(doc, k)
						}
						for k, v := range nextDoc {
							doc[k] = v
						}
						mutated = true
					}
				}
				if cycErr := painless.ValidateAcyclicValue(doc); cycErr != nil {
					return false, false, procType, procTag, specMap, fmt.Errorf("%w: %v", errIngestCyclicSourceRound61, cycErr)
				}
			}
		}
	case "inference":
		modelID, _ := specMap["model_id"].(string)
		expModelID, err := expandIngestTemplateStringR66(modelID, doc)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		modelID = strings.TrimSpace(expModelID)
		if modelID == "" {
			return false, false, procType, procTag, specMap, fmt.Errorf("[model_id] required property is missing")
		}
		targetField, _ := specMap["target_field"].(string)
		targetField = strings.TrimSpace(expandIngestFieldName(targetField, doc))
		if targetField == "" {
			targetField = "ml.inference"
		}
		fieldMap, _ := specMap["field_map"].(map[string]any)
		var inputVal any
		hasInput := false
		if len(fieldMap) > 0 {
			for srcField := range fieldMap {
				if v, ok := getIngestPath(doc, srcField); ok && v != nil {
					inputVal = v
					hasInput = true
					break
				}
			}
			if !hasInput {
				if ignoreMissing, _ := specMap["ignore_missing"].(bool); ignoreMissing {
					return false, false, procType, procTag, specMap, nil
				}
			}
		}
		resultObj := map[string]any{
			"model_id":        modelID,
			"predicted_value": inputVal,
		}
		if resultObj["predicted_value"] == nil {
			resultObj["predicted_value"] = modelID
		}
		setIngestPath(doc, targetField, resultObj)
		mutated = true
	case "set_security_user":
		field, _ := specMap["field"].(string)
		field = strings.TrimSpace(expandIngestFieldName(field, doc))
		if field == "" {
			return false, false, procType, procTag, specMap, fmt.Errorf("[field] required property is missing")
		}
		var principal *securityPrincipalR67
		if om, okOM := doc["__internal_ingest_orig"].(map[string]any); okOM && om != nil {
			principal, _ = om["_security_principal"].(*securityPrincipalR67)
		}
		userObj := s.buildSetSecurityUserObjectR70(principal)
		if userObj == nil {
			return false, false, procType, procTag, specMap, fmt.Errorf("security_exception: no authenticated user for [set_security_user] processor")
		}
		if props, ok := specMap["properties"].([]any); ok && len(props) > 0 {
			allowed := make(map[string]bool, len(props))
			for _, p := range props {
				if ps, ok := p.(string); ok {
					allowed[ps] = true
				}
			}
			for k := range userObj {
				if !allowed[k] {
					delete(userObj, k)
				}
			}
		}
		setIngestPath(doc, field, userObj)
		mutated = true
	case "circle":
		field, _ := specMap["field"].(string)
		field = strings.TrimSpace(expandIngestFieldName(field, doc))
		targetField, _ := specMap["target_field"].(string)
		targetField = strings.TrimSpace(expandIngestFieldName(targetField, doc))
		if targetField == "" {
			targetField = field
		}
		shapeType, _ := specMap["shape_type"].(string)
		if shapeType == "" {
			shapeType = "geo_shape"
		}
		errorDist, okED := toFloat64(specMap["error_distance"])
		if !okED || errorDist <= 0 {
			errorDist = 10.0
		}
		val, exists := getIngestPath(doc, field)
		if skip, err := checkIngestFieldMissingOrNullRound60(doc, field, val, exists, specMap); skip {
			return false, false, procType, procTag, specMap, err
		}
		polyVal, err := convertIngestCircleToPolygon(val, shapeType, errorDist)
		if err != nil {
			return false, false, procType, procTag, specMap, err
		}
		setIngestPath(doc, targetField, polyVal)
		mutated = true
	case "geo_grid":
		if ggErr := ApplyGeoGridProcessorR64(doc, specMap); ggErr != nil {
			return false, false, procType, procTag, specMap, ggErr
		}
		mutated = true
	case "terminate":
		doc["__internal_ingest_terminated"] = true
	case "reroute":
		rMut, rErr := executeRerouteProcessorRound58(doc, specMap)
		if rErr != nil {
			return false, false, procType, procTag, specMap, rErr
		}
		if rMut {
			mutated = true
		}
	default:
		return false, false, procType, procTag, specMap, fmt.Errorf("no processor type exists with name [%s]", procType)
	}
	return mutated, false, procType, procTag, specMap, nil
}

// buildSetSecurityUserObjectR70 constructs the `set_security_user` ingest payload from the active
// authenticated principal (including API key ID/name/metadata when authenticated via ApiKey).
func (s *Server) buildSetSecurityUserObjectR70(p *securityPrincipalR67) map[string]any {
	if p == nil {
		if s != nil && s.hasAuthConfiguredR68() {
			return nil
		}
		return map[string]any{
			"username":  "elastic",
			"roles":     []any{"superuser"},
			"full_name": nil,
			"email":     nil,
			"metadata":  map[string]any{},
			"enabled":   true,
			"authentication_realm": map[string]any{
				"name": "default_native",
				"type": "native",
			},
			"lookup_realm": map[string]any{
				"name": "default_native",
				"type": "native",
			},
			"authentication_type": "realm",
		}
	}
	rolesAny := make([]any, 0, len(p.roles))
	for _, rName := range p.roles {
		rolesAny = append(rolesAny, rName)
	}
	var fullNameVal any
	if p.fullName != "" {
		fullNameVal = p.fullName
	}
	var emailVal any
	if p.email != "" {
		emailVal = p.email
	}
	meta := map[string]any{}
	if len(p.metadata) > 0 && p.apiKeyID == "" {
		meta = deepCloneDocMap(p.metadata)
	}
	realmName := p.realm
	if realmName == "" {
		realmName = "default_native"
	}
	realmType := "native"
	authType := "realm"
	if p.apiKeyID != "" || strings.EqualFold(p.authType, "api_key") {
		authType = "api_key"
		if realmName == "_es_api_key" {
			realmType = "api_key"
		}
	}
	userObj := map[string]any{
		"username":  p.username,
		"roles":     rolesAny,
		"full_name": fullNameVal,
		"email":     emailVal,
		"metadata":  meta,
		"enabled":   true,
		"authentication_realm": map[string]any{
			"name": realmName,
			"type": realmType,
		},
		"lookup_realm": map[string]any{
			"name": realmName,
			"type": realmType,
		},
		"authentication_type": authType,
	}
	if p.apiKeyID != "" {
		akName := p.apiKeyName
		var akMeta map[string]any
		if s != nil {
			s.mu.RLock()
			if kObj := s.securityAPIKeys[p.apiKeyID]; kObj != nil {
				if akName == "" {
					akName, _ = kObj["name"].(string)
				}
				if km, okKM := kObj["metadata"].(map[string]any); okKM && len(km) > 0 {
					akMeta = deepCloneDocMap(km)
				}
			}
			s.mu.RUnlock()
		} else if len(p.metadata) > 0 {
			akMeta = deepCloneDocMap(p.metadata)
		}
		akObj := map[string]any{
			"id":   p.apiKeyID,
			"name": akName,
		}
		if len(akMeta) > 0 {
			akObj["metadata"] = akMeta
		}
		userObj["api_key"] = akObj
	}
	return userObj
}

func parseIngestCircleRadius(raw any, shapeType string) (float64, error) {
	if fv, ok := toFloat64(raw); ok {
		if fv <= 0 {
			return 0, fmt.Errorf("circle radius must be positive")
		}
		if shapeType == "geo_shape" {
			return fv / 111320.0, nil
		}
		return fv, nil
	}
	s := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", raw)))
	if s == "" {
		return 0, fmt.Errorf("circle radius is empty")
	}
	mult := 1.0
	numPart := s
	switch {
	case strings.HasSuffix(s, "km"):
		mult = 1000.0
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "km"))
	case strings.HasSuffix(s, "mi"):
		mult = 1609.344
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "mi"))
	case strings.HasSuffix(s, "yd"):
		mult = 0.9144
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "yd"))
	case strings.HasSuffix(s, "ft"):
		mult = 0.3048
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "ft"))
	case strings.HasSuffix(s, "cm"):
		mult = 0.01
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "cm"))
	case strings.HasSuffix(s, "mm"):
		mult = 0.001
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "mm"))
	case strings.HasSuffix(s, "m"):
		mult = 1.0
		numPart = strings.TrimSpace(strings.TrimSuffix(s, "m"))
	}
	fv, err := strconv.ParseFloat(numPart, 64)
	if err != nil || fv <= 0 {
		return 0, fmt.Errorf("invalid circle radius [%v]", raw)
	}
	distMeters := fv * mult
	if shapeType == "geo_shape" {
		return distMeters / 111320.0, nil
	}
	return distMeters, nil
}

func convertIngestCircleToPolygon(val any, shapeType string, errorDist float64) (any, error) {
	steps := 16
	if errorDist > 0 && errorDist < 1.0 {
		steps = 32
	}
	switch v := val.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		upper := strings.ToUpper(trimmed)
		if !strings.HasPrefix(upper, "CIRCLE") {
			return nil, fmt.Errorf("illegal_argument_exception: invalid WKT circle [%s]", v)
		}
		openIdx := strings.IndexByte(trimmed, '(')
		closeIdx := strings.LastIndexByte(trimmed, ')')
		if openIdx < 0 || closeIdx <= openIdx {
			return nil, fmt.Errorf("illegal_argument_exception: invalid WKT circle [%s]", v)
		}
		inner := strings.TrimSpace(trimmed[openIdx+1 : closeIdx])
		inner = strings.ReplaceAll(inner, ",", " ")
		parts := strings.Fields(inner)
		if len(parts) < 3 {
			return nil, fmt.Errorf("illegal_argument_exception: WKT circle requires (x y radius), got [%s]", v)
		}
		cx, err1 := strconv.ParseFloat(parts[0], 64)
		cy, err2 := strconv.ParseFloat(parts[1], 64)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("illegal_argument_exception: invalid circle center coordinates in [%s]", v)
		}
		radStr := strings.Join(parts[2:], "")
		degRad, err := parseIngestCircleRadius(radStr, shapeType)
		if err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: %v", err)
		}
		coords := make([]string, 0, steps+1)
		var firstPt string
		for i := 0; i < steps; i++ {
			angle := 2.0 * math.Pi * float64(i) / float64(steps)
			px := cx + degRad*math.Cos(angle)
			py := cy + degRad*math.Sin(angle)
			pt := fmt.Sprintf("%.6f %.6f", px, py)
			if i == 0 {
				firstPt = pt
			}
			coords = append(coords, pt)
		}
		coords = append(coords, firstPt)
		return "POLYGON ((" + strings.Join(coords, ", ") + "))", nil

	case map[string]any:
		tStr, _ := v["type"].(string)
		if !strings.EqualFold(strings.TrimSpace(tStr), "circle") {
			return nil, fmt.Errorf("illegal_argument_exception: expected GeoJSON Circle, got [%s]", tStr)
		}
		rawCoords, ok := v["coordinates"].([]any)
		if !ok || len(rawCoords) < 2 {
			return nil, fmt.Errorf("illegal_argument_exception: circle coordinates must be [lon, lat]")
		}
		cx, ok1 := toFloat64(rawCoords[0])
		cy, ok2 := toFloat64(rawCoords[1])
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("illegal_argument_exception: invalid circle coordinates")
		}
		degRad, err := parseIngestCircleRadius(v["radius"], shapeType)
		if err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: %v", err)
		}
		ring := make([]any, 0, steps+1)
		var firstCoord []any
		for i := 0; i < steps; i++ {
			angle := 2.0 * math.Pi * float64(i) / float64(steps)
			px := math.Round((cx+degRad*math.Cos(angle))*1e6) / 1e6
			py := math.Round((cy+degRad*math.Sin(angle))*1e6) / 1e6
			pt := []any{px, py}
			if i == 0 {
				firstCoord = pt
			}
			ring = append(ring, pt)
		}
		ring = append(ring, firstCoord)
		return map[string]any{
			"type":        "Polygon",
			"coordinates": []any{ring},
		}, nil

	default:
		return nil, fmt.Errorf("illegal_argument_exception: unsupported circle value type")
	}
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

func runIngestProcessorList(s *Server, doc map[string]any, procs []any, depth int, trace *[]map[string]any) (bool, bool, error) {
	mutated := false
	for procIdx, p := range procs {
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
		m, dropped, _, _, _, procErr := executeSingleIngestProcessor(s, doc, pMap, depth, trace)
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
				subMut, subDropped, subErr := runIngestProcessorList(s, doc, onFail, depth+1, trace)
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
	mutated, dropped, procErr := runIngestProcessorList(s, doc, procs, 0, tracePtr)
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
			subMut, subDropped, subErr := runIngestProcessorList(s, doc, pipeOnFail, 1, tracePtr)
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

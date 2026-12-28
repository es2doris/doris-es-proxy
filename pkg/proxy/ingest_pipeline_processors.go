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

	"github.com/es2doris/doris-es-proxy/pkg/painless"
)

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
		subPipe := deepCloneDocMap(s.pipelines[name])
		s.mu.RUnlock()
		if subPipe == nil {
			_ = s.syncCatalogFromBackend(context.Background())
			s.mu.RLock()
			subPipe = deepCloneDocMap(s.pipelines[name])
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

func executeSingleIngestProcessorBudgetedR81(s *Server, doc map[string]any, pMap map[string]any, depth int, trace *[]map[string]any, steps *int) (mutated bool, dropped bool, procType string, procTag string, specMap map[string]any, procErr error) {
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
		subMut, subDropped, subErr := runIngestProcessorListBudgetedR81(s, doc, subProcs, depth+1, trace, steps)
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
				fMut, fDrop, fErr := runIngestProcessorListBudgetedR81(s, doc, pipeOnFail, depth+1, trace, steps)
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
			const maxIngestSplitPartsR87 = 10_000
			splitOne := func(strVal string, remaining int) ([]any, error) {
				if remaining <= 0 {
					return nil, fmt.Errorf("illegal_argument_exception: split processor exceeded maximum [%d] elements", maxIngestSplitPartsR87)
				}
				var parts []string
				if splitRe != nil {
					parts = splitRe.Split(strVal, remaining+1)
				} else {
					parts = strings.SplitN(strVal, sep, remaining+1)
				}
				if !preserveTrailing && strVal != "" {
					for len(parts) > 0 && parts[len(parts)-1] == "" {
						parts = parts[:len(parts)-1]
					}
				}
				if len(parts) > remaining {
					return nil, fmt.Errorf("illegal_argument_exception: split processor exceeded maximum [%d] elements", maxIngestSplitPartsR87)
				}
				out := make([]any, len(parts))
				for i, pt := range parts {
					out[i] = pt
				}
				return out, nil
			}
			switch v := val.(type) {
			case string:
				parts, err := splitOne(v, maxIngestSplitPartsR87)
				if err != nil {
					return false, false, procType, procTag, specMap, err
				}
				setIngestPath(doc, target, parts)
				mutated = true
			case []any:
				var out []any
				for _, elem := range v {
					strElem, isStr := elem.(string)
					if !isStr {
						return false, false, procType, procTag, specMap, fmt.Errorf("field [%s] is not a string", field)
					}
					parts, err := splitOne(strElem, maxIngestSplitPartsR87-len(out))
					if err != nil {
						return false, false, procType, procTag, specMap, err
					}
					out = append(out, parts...)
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
				const maxIngestJoinBytesR87 = 4 << 20
				strs := make([]string, len(arr))
				var totalBytes int64
				for i, el := range arr {
					s := fmt.Sprintf("%v", el)
					if i > 0 {
						totalBytes += int64(len(sep))
					}
					totalBytes += int64(len(s))
					if totalBytes > maxIngestJoinBytesR87 {
						return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: join processor output exceeded maximum [%d] bytes", maxIngestJoinBytesR87)
					}
					strs[i] = s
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
			const maxIngestAppendItemsR87 = 10_000
			canonicalNumKeyR96 := func(f float64) string {
				if f == 0 {
					return "n:0"
				}
				return "n:" + strconv.FormatFloat(f, 'g', -1, 64)
			}
			scalarKeyR89 := func(v any) (string, bool) {
				switch tv := v.(type) {
				case string:
					return "s:" + tv, true
				case bool:
					if tv {
						return "b:1", true
					}
					return "b:0", true
				case int:
					return "n:" + strconv.FormatInt(int64(tv), 10), true
				case int8:
					return "n:" + strconv.FormatInt(int64(tv), 10), true
				case int16:
					return "n:" + strconv.FormatInt(int64(tv), 10), true
				case int32:
					return "n:" + strconv.FormatInt(int64(tv), 10), true
				case int64:
					return "n:" + strconv.FormatInt(tv, 10), true
				case uint:
					return "n:" + strconv.FormatUint(uint64(tv), 10), true
				case uint8:
					return "n:" + strconv.FormatUint(uint64(tv), 10), true
				case uint16:
					return "n:" + strconv.FormatUint(uint64(tv), 10), true
				case uint32:
					return "n:" + strconv.FormatUint(uint64(tv), 10), true
				case uint64:
					return "n:" + strconv.FormatUint(tv, 10), true
				case float32:
					fv := float64(tv)
					if math.IsNaN(fv) || math.IsInf(fv, 0) {
						return "n:" + strconv.FormatFloat(fv, 'g', -1, 64), true
					}
					if fv == math.Trunc(fv) && fv >= -9007199254740992 && fv <= 9007199254740992 {
						return "n:" + strconv.FormatInt(int64(fv), 10), true
					}
					return canonicalNumKeyR96(fv), true
				case float64:
					if math.IsNaN(tv) || math.IsInf(tv, 0) {
						return "n:" + strconv.FormatFloat(tv, 'g', -1, 64), true
					}
					if tv == math.Trunc(tv) && tv >= -9007199254740992 && tv <= 9007199254740992 {
						return "n:" + strconv.FormatInt(int64(tv), 10), true
					}
					return canonicalNumKeyR96(tv), true
				case json.Number:
					if iv, err := tv.Int64(); err == nil {
						return "n:" + strconv.FormatInt(iv, 10), true
					}
					if uv, err := strconv.ParseUint(tv.String(), 10, 64); err == nil {
						return "n:" + strconv.FormatUint(uv, 10), true
					}
					if fv, err := tv.Float64(); err == nil {
						if !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv == math.Trunc(fv) && fv >= -9007199254740992 && fv <= 9007199254740992 {
							return "n:" + strconv.FormatInt(int64(fv), 10), true
						}
						return canonicalNumKeyR96(fv), true
					}
					return "n:" + tv.String(), true
				case nil:
					return "z:", true
				}
				return "", false
			}
			var scalarSeen map[string]struct{}
			if !allowDups {
				scalarSeen = make(map[string]struct{}, len(curSlice))
				for _, ex := range curSlice {
					if k, ok := scalarKeyR89(ex); ok {
						scalarSeen[k] = struct{}{}
					}
				}
			}
			appendSingleItem := func(val any) error {
				if !allowDups {
					if k, ok := scalarKeyR89(val); ok {
						if _, dup := scalarSeen[k]; dup {
							return nil
						}
					} else {
						for _, ex := range curSlice {
							if steps != nil {
								*steps++
								if *steps > maxIngestProcessorStepsR81 {
									return fmt.Errorf("ingest processor execution count exceeds max [%d]", maxIngestProcessorStepsR81)
								}
							}
							if ingestValuesEqual(ex, val) {
								return nil
							}
						}
					}
				}
				if len(curSlice) >= maxIngestAppendItemsR87 {
					return fmt.Errorf("illegal_argument_exception: append processor exceeded maximum [%d] elements", maxIngestAppendItemsR87)
				}
				curSlice = append(curSlice, val)
				if scalarSeen != nil {
					if k, ok := scalarKeyR89(val); ok {
						scalarSeen[k] = struct{}{}
					}
				}
				return nil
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
									if err := appendSingleItem(deepCloneIngestValue(el)); err != nil {
										return false, false, procType, procTag, specMap, err
									}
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
				if err := appendSingleItem(expanded); err != nil {
					return false, false, procType, procTag, specMap, err
				}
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
				const maxIngestGsubArrayOutputBytes = 4 << 20
				totalOutBytes := 0
				outArr := make([]any, len(arr))
				for idx, elem := range arr {
					if sElem, ok := elem.(string); ok {
						replaced, err := applyIngestGsubReplacement(re, sElem, repl)
						if err != nil {
							return false, false, procType, procTag, specMap, err
						}
						totalOutBytes += len(replaced)
						if totalOutBytes > maxIngestGsubArrayOutputBytes {
							return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: gsub array output exceeds maximum allowed bytes (%d)", maxIngestGsubArrayOutputBytes)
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
				if len(strVal) > maxIngestGrokDissectBytesRound63 {
					return "", fmt.Errorf("illegal_argument_exception: redact input exceeds maximum allowed size of %d bytes", maxIngestGrokDissectBytesRound63)
				}
				const maxRedactOutputBytes = 4 << 20
				const maxRedactMatches = 100_000
				const maxRedactSlots = 400_000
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
					nGroups := re.NumSubexp() + 1
					maxAllowed := maxRedactMatches
					if nGroups > 0 && maxRedactSlots/nGroups < maxAllowed {
						maxAllowed = max(1, maxRedactSlots/nGroups)
					}
					locs := re.FindAllStringSubmatchIndex(strVal, maxAllowed+1)
					if len(locs) > maxAllowed {
						return "", fmt.Errorf("illegal_argument_exception: redact match count exceeds maximum allowed limit (%d)", maxAllowed)
					}
					if len(locs) == 0 {
						continue
					}
					var b strings.Builder
					writeBounded := func(chunk string) error {
						if b.Len()+len(chunk) > maxRedactOutputBytes {
							return fmt.Errorf("illegal_argument_exception: redact output exceeds maximum allowed size of %d bytes", maxRedactOutputBytes)
						}
						b.WriteString(chunk)
						return nil
					}
					lastPos := 0
					for _, loc := range locs {
						if loc[0] < lastPos {
							continue
						}
						if err := writeBounded(strVal[lastPos:loc[0]]); err != nil {
							return "", err
						}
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
							if err := writeBounded(prefix + "REDACTED" + suffix); err != nil {
								return "", err
							}
						} else {
							cur := loc[0]
							for _, sp := range spans {
								if sp.start > cur {
									if err := writeBounded(strVal[cur:sp.start]); err != nil {
										return "", err
									}
								}
								if err := writeBounded(prefix + sp.label + suffix); err != nil {
									return "", err
								}
								cur = sp.end
							}
							if cur < loc[1] {
								if err := writeBounded(strVal[cur:loc[1]]); err != nil {
									return "", err
								}
							}
						}
						lastPos = loc[1]
					}
					if err := writeBounded(strVal[lastPos:]); err != nil {
						return "", err
					}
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
			if len(rawB64) > maxIngestAttachmentBase64Bytes {
				return false, false, procType, procTag, specMap, fmt.Errorf("illegal_argument_exception: attachment field [%s] exceeds maximum base64 length (%d)", field, maxIngestAttachmentBase64Bytes)
			}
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
						subMut, subDropped, subErr := runIngestProcessorListBudgetedR81(s, doc, subProcs, depth+1, trace, steps)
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
						subMut, subDropped, subErr := runIngestProcessorListBudgetedR81(s, doc, subProcs, depth+1, trace, steps)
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

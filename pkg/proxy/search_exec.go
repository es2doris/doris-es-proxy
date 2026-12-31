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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	if rawIdx := r.PathValue("index"); strings.Contains(rawIdx, "<") {
		r.SetPathValue("index", resolveCommaDateMathTokensR62Search(rawIdx))
	}
	var req esast.SearchRequest
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	if r.Context().Value(searchPipelineCtxKeyR72{}) == nil {
		var spTargets []string
		if rawIdx := strings.TrimSpace(r.PathValue("index")); rawIdx != "" {
			resolvedTargets := s.resolveTargetIndices(rawIdx)
			if len(resolvedTargets) > 0 {
				if authTargets, rbacSt, _, _ := s.filterAuthorizedTargetsStatusR68(r, rawIdx, resolvedTargets, []string{"read", "manage", "all"}); rbacSt == 0 {
					spTargets = authTargets
				}
			}
		}
		if spID, explicitNone := s.resolveEffectiveSearchPipelineIDR73(r, spTargets); !explicitNone && spID != "" {
			if s.interceptSearchWithPipelineR71(w, r, spID, bodyBytes) {
				return
			}
		}
	}
	origRawSearchBody := append([]byte(nil), bodyBytes...)
	isES8Mode := s.isES8Mode(r)
	emitRawBodyDeprecationWarningsR63(w, s, r, origRawSearchBody)
	if bytes.Contains(bodyBytes, []byte(`"slice"`)) {
		bodyBytes = normalizeSearchSliceBodyR62Search(bodyBytes)
	}
	if bytes.Contains(bodyBytes, []byte("more_like_this")) {
		bodyBytes = normalizeMLTDocIDsInRawJSONRound60(bodyBytes)
	}
	if bytes.Contains(bodyBytes, []byte(`"retriever"`)) {
		var stdRetSt int
		var stdRetType, stdRetReason string
		bodyBytes, stdRetSt, stdRetType, stdRetReason = s.validateAndRewriteStandardRetrieverRound61(bodyBytes)
		if stdRetSt != 0 {
			writeESError(w, stdRetSt, stdRetType, stdRetReason)
			return
		}
	}
	if bytes.Contains(bodyBytes, []byte(`"rule"`)) || bytes.Contains(bodyBytes, []byte(`"rule_query"`)) || bytes.Contains(bodyBytes, []byte(`"retriever"`)) {
		if rSt, rET, rER := s.validateRuleQueryTargetsExistR68(bodyBytes); rSt != 0 {
			writeESError(w, rSt, rET, rER)
			return
		}
		bodyBytes = s.rewriteSearchBodyQueryRules(bodyBytes)
	}
	if bytes.Contains(bodyBytes, []byte(`"semantic"`)) {
		bodyBytes, ok = s.preprocessSemanticQueriesR69(w, r, r.PathValue("index"), bodyBytes)
		if !ok {
			return
		}
	}
	if bytes.Contains(bodyBytes, []byte(`"aggs"`)) || bytes.Contains(bodyBytes, []byte(`"aggregations"`)) ||
		bytes.Contains(bodyBytes, []byte("query_vector_builder")) || bytes.Contains(bodyBytes, []byte("sparse_vector")) ||
		bytes.Contains(bodyBytes, []byte("text_expansion")) || bytes.Contains(bodyBytes, []byte(`"neural"`)) ||
		bytes.Contains(bodyBytes, []byte("neural_sparse")) {
		bodyBytes, ok = s.preprocessSearchBodyRound57(w, r.PathValue("index"), bodyBytes)
		if !ok {
			return
		}
	}
	isNegOneAccurate, tthErr := validateRestTotalHitsAsIntWithRawBody(r, bodyBytes, false)
	if tthErr != "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", tthErr)
		return
	}
	hasScroll, scrollTTL, scrollErr := s.extractAndValidateScrollParamRound60(r, bodyBytes)
	if scrollErr != "" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", scrollErr)
		return
	}
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if bytes.Contains(bodyBytes, []byte("random_sampler")) ||
			(bytes.Contains(bodyBytes, []byte("sigma")) && bytes.Contains(bodyBytes, []byte("extended_stats"))) ||
			(!isES8Mode && bytes.Contains(bodyBytes, []byte("document_type")) && bytes.Contains(bodyBytes, []byte("percolate"))) {
			var preNormSt int
			var preNormType, preNormReason string
			bodyBytes, preNormSt, preNormType, preNormReason = preNormalizeSearchBodyR63(bodyBytes, isES8Mode)
			if preNormSt != 0 {
				writeESError(w, preNormSt, preNormType, preNormReason)
				return
			}
		}
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			errMsg := err.Error()
			if et, er, okH := rewriteSignificantHeuristicParseErrorR62Search(bodyBytes, errMsg); okH {
				writeESError(w, http.StatusBadRequest, et, er)
				return
			}
			errMsg = strings.ReplaceAll(errMsg, "numberOfSignificantValueDigits must be", "[numberOfSignificantValueDigits] must be")
			if bytes.Contains(bodyBytes, []byte("median_absolute_deviation")) || bytes.Contains(bodyBytes, []byte("boxplot")) {
				errMsg = strings.ReplaceAll(errMsg, "Invalid execution mode for cardinality aggregation: [", "Invalid execution_hint [")
			}
			if bytes.Contains(bodyBytes, []byte("boxplot")) {
				errMsg = strings.ReplaceAll(errMsg, "[compression] must be greater than 0. Found [", "[compression] must be greater than or equal to 0. Found [")
			}
			if s.isES8Mode(r) {
				errMsg = strings.ReplaceAll(errMsg, "[from] parameter cannot be negative, found [", "[from] parameter cannot be negative but was [")
			}
			if s.hasExplicitTargetESVersion() && strings.HasPrefix(s.getTargetESVersion(), "8.") && strings.Contains(errMsg, "[cutoff_frequency] not allowed for type [bool_prefix]") {
				errMsg = "illegal_argument_exception: cutoff_freqency is not supported. The [multi_match] query can skip block of documents efficiently if the total number of hits is not tracked"
			}
			errType := "parsing_exception"
			switch {
			case strings.Contains(errMsg, "cannot unmarshal") && strings.Contains(errMsg, "sigma"):
				errType = "x_content_parse_exception"
			case strings.HasPrefix(errMsg, "action_request_validation_exception: "):
				errType = "action_request_validation_exception"
				errMsg = strings.TrimPrefix(errMsg, "action_request_validation_exception: ")
			case strings.HasPrefix(errMsg, "illegal_argument_exception: "):
				errType = "illegal_argument_exception"
				errMsg = strings.TrimPrefix(errMsg, "illegal_argument_exception: ")
				if strings.Contains(errMsg, "[collapse] second level of collapsing") {
					errType = "parse_exception"
				}
			case strings.HasPrefix(errMsg, "parse_exception: "):
				errType = "parse_exception"
				errMsg = strings.TrimPrefix(errMsg, "parse_exception: ")
			case strings.HasPrefix(errMsg, "x_content_parse_exception: "):
				errType = "x_content_parse_exception"
				errMsg = strings.TrimPrefix(errMsg, "x_content_parse_exception: ")
				if strings.HasPrefix(errMsg, "illegal_argument_exception: ") {
					causeReason := strings.TrimPrefix(errMsg, "illegal_argument_exception: ")
					writeJSONWithRequest(w, r, http.StatusBadRequest, map[string]any{
						"error": map[string]any{
							"root_cause": []map[string]any{{"type": errType, "reason": errMsg}},
							"type":       errType,
							"reason":     errMsg,
							"caused_by":  map[string]any{"type": "illegal_argument_exception", "reason": causeReason},
						},
						"status": http.StatusBadRequest,
					})
					return
				}
			case strings.HasPrefix(errMsg, "parsing_exception: "):
				errMsg = strings.TrimPrefix(errMsg, "parsing_exception: ")
				if strings.Contains(errMsg, "[collapse] unknown field [collapse]") {
					errType = "parse_exception"
				}
			}
			writeESError(w, http.StatusBadRequest, errType, errMsg)
			return
		}
		restoreRandomSamplerProbOneR63(req.EffectiveAggs())
		if !s.isES8Mode(r) && bytes.Contains(bodyBytes, []byte("indices_boost")) {
			var rawTop map[string]json.RawMessage
			if json.Unmarshal(bodyBytes, &rawTop) == nil {
				if ib, hasIB := rawTop["indices_boost"]; hasIB {
					ibTrim := bytes.TrimSpace(ib)
					if len(ibTrim) > 0 && ibTrim[0] == '{' {
						emitESDeprecationWarningRound61(w, s, r, "Object format in indices_boost is deprecated, please use array format instead")
					}
				}
			}
		}
	}
	if err := applyAndValidateURISearchParamsRound58(r, &req); err != nil {
		uriErr := err.Error()
		if s.isES8Mode(r) {
			uriErr = strings.ReplaceAll(uriErr, "[from] parameter cannot be negative, found [", "[from] parameter cannot be negative but was [")
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", uriErr)
		return
	}
	if rrfErr := req.ValidateRRFWindowSize(10); rrfErr != nil {
		eType, eReason := splitESExceptionErrorR61Search(rrfErr, "illegal_argument_exception")
		writeESError(w, http.StatusBadRequest, eType, eReason)
		return
	}
	if !s.isES8Mode(r) {
		for _, dv := range req.DocvalueFields {
			if strings.EqualFold(strings.TrimSpace(dv.Format), "use_field_mapping") {
				emitESDeprecationWarningRound61(w, s, r, "[use_field_mapping] is a special format that was only used to ease the transition to 7.x. It has become the default and shouldn't be set explicitly anymore.")
				break
			}
		}
	}
	if s.hasExplicitTargetESVersion() && !s.isES8Mode(r) && req.Collapse != nil && len(req.Rescore) > 0 {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "cannot use `collapse` in conjunction with `rescore`")
		return
	}
	if s.hasExplicitTargetESVersion() && s.isES8Mode(r) && req.Collapse != nil {
		for _, ih := range req.Collapse.InnerHits {
			if strings.TrimSpace(ih.Name) == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[inner_hits] requires a [name] when collapsing")
				return
			}
		}
	}
	if knnSt, knnType, knnReason := validateSearchKNNRequestR61Search(r, &req); knnSt != 0 {
		writeESError(w, knnSt, knnType, knnReason)
		return
	}
	if pitPathSt, pitPathType, pitPathReason := validatePITWithIndexPathR61Search(r.PathValue("index"), &req); pitPathSt != 0 {
		writeESError(w, pitPathSt, pitPathType, pitPathReason)
		return
	}
	includeNamedQueriesScore := false
	if r.URL.Query().Has("include_named_queries_score") {
		rawINQS := r.URL.Query().Get("include_named_queries_score")
		parsedINQS, okINQS := parseStrictESBoolValueRound59(rawINQS)
		if !okINQS {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Failed to parse value [%s] as only [true] or [false] are allowed.", rawINQS))
			return
		}
		includeNamedQueriesScore = parsedINQS
	}
	rawIndexPre := strings.TrimSpace(r.PathValue("index"))
	if req.PIT == nil && rawIndexPre != "" {
		preTargets := s.resolveTargetIndices(rawIndexPre)
		if len(preTargets) == 0 && !hasExclusionOrWildcard(rawIndexPre) && rawIndexPre != "_all" {
			parts := strings.Split(rawIndexPre, ",")
			for _, pt := range parts {
				if pt = strings.TrimSpace(pt); pt != "" {
					preTargets = append(preTargets, pt)
				}
			}
		}
		if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, rawIndexPre, preTargets, []string{"read", "manage", "all"}); rbacSt != 0 {
			writeESError(w, rbacSt, rbacET, rbacER)
			return
		}
	}
	if tsSt, tsErrType, tsErrReason := s.validateTSDBAndLTRConstraintsR71(r, r.PathValue("index"), &req); tsSt != 0 {
		writeESError(w, tsSt, tsErrType, tsErrReason)
		return
	}
	if isNegOneAccurate {
		req.TrackTotalHits = true
	}
	rawEW := r.URL.Query().Get("expand_wildcards")
	ewOpen, ewClosed, ewHidden, ewNone, ewErr := parseExpandWildcardsFlags(rawEW)
	if ewErr != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", ewErr.Error())
		return
	}
	if hasScroll {
		if bTTH, isBoolTTH := req.TrackTotalHits.(bool); isBoolTTH && !bTTH && !isNegOneAccurate {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "disabling [track_total_hits] is not allowed in a scroll context")
			return
		}
		if req.From != nil && *req.From > 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "Cannot use `from` parameter in conjunction with `scroll`")
			return
		}
		if req.Size != nil && *req.Size == 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[size] cannot be [0] in a scroll context")
			return
		}
		if isTruthyBoolQueryParam(r, "request_cache") {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[request_cache] cannot be used in a scroll context")
			return
		}
		if req.PIT != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[scroll] cannot be used in conjunction with [pit]")
			return
		}
		if req.Collapse != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "cannot use `collapse` in a scroll context")
			return
		}
		if len(req.Sort) == 0 {
			req.Sort = append(req.Sort, esast.SortSpec{Entry: esast.SortFieldSpec{Field: "_score", Order: "desc"}})
		}
		hasIDSort := false
		for _, sp := range req.Sort {
			if sp.Entry.Field == "_id" || sp.Entry.Field == "_doc" {
				hasIDSort = true
				break
			}
		}
		if !hasIDSort {
			req.Sort = append(req.Sort, esast.SortSpec{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}})
		}
	}

	rawIndex := r.PathValue("index")
	if req.PIT != nil {
		pitIdx, pStatus, pType, pReason := s.validateAndResolvePITRequestWithReqR69(r, rawIndex, &req)
		if pStatus != 0 {
			writeESError(w, pStatus, pType, pReason)
			return
		}
		rawIndex = pitIdx
	} else {
		if strings.TrimSpace(rawIndex) == ".tasks" && s.hasPersistedTasksRecordsRound62() {
			s.emitSystemIndexTasksWarningIfNeededRound61(w, r, []string{rawIndex})
		} else if missingIdx := s.findMissingConcreteSearchIndexRound60(r.Context(), r, rawIndex, nil); missingIdx != "" {
			writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", missingIdx))
			return
		}
		if (rawIndex == "" || hasExclusionOrWildcard(rawIndex) || rawIndex == "_all") && (rawEW != "" || s.findClosedTargetIndex(r, rawIndex) != "") {
			allowNoIndices := !r.URL.Query().Has("allow_no_indices") || isTruthyBoolQueryParam(r, "allow_no_indices")
			if ewNone {
				if !allowNoIndices {
					writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawIndex+"]")
					return
				}
				resp := buildESResponse(rawIndex, nil, &req, nil, nil, 1, nil)
				resp["_shards"] = map[string]any{"total": 0, "successful": 0, "skipped": 0, "failed": 0}
				if hasScroll {
					tok := encodeScrollCursorWithFetched(rawIndex, &req, nil, 0, 0, true)
					resp["_scroll_id"] = tok
					if qSt, qET, qER := s.registerStatefulScrollForRequestR69(r, tok, rawIndex, &req, nil, 0, 0, true, scrollTTL); qSt != 0 {
						writeESError(w, qSt, qET, qER)
						return
					}
				}
				s.applyDocTypeToSearchResponseRound60(resp, r)
				if isTruthyBoolQueryParam(r, "rest_total_hits_as_int") {
					applyRestTotalHitsAsInt(resp, &req)
				}
				writeJSONWithRequest(w, r, http.StatusOK, resp)
				return
			}
			expTargets, expFilters := s.resolveTargetIndicesWithOptions(rawIndex, ewHidden)
			var stateFiltered []string
			for _, t := range expTargets {
				isClosed := s.isIndexClosed(t)
				if (isClosed && ewClosed) || (!isClosed && ewOpen) {
					stateFiltered = append(stateFiltered, t)
				}
			}
			if len(stateFiltered) == 0 {
				if !allowNoIndices {
					writeESError(w, http.StatusNotFound, "index_not_found_exception", "no such index ["+rawIndex+"]")
					return
				}
				resp := buildESResponse(rawIndex, nil, &req, nil, nil, 1, nil)
				resp["_shards"] = map[string]any{"total": 0, "successful": 0, "skipped": 0, "failed": 0}
				if hasScroll {
					tok := encodeScrollCursorWithFetched(rawIndex, &req, nil, 0, 0, true)
					resp["_scroll_id"] = tok
					if qSt, qET, qER := s.registerStatefulScrollForRequestR69(r, tok, rawIndex, &req, nil, 0, 0, true, scrollTTL); qSt != 0 {
						writeESError(w, qSt, qET, qER)
						return
					}
				}
				s.applyDocTypeToSearchResponseRound60(resp, r)
				if isTruthyBoolQueryParam(r, "rest_total_hits_as_int") {
					applyRestTotalHitsAsInt(resp, &req)
				}
				writeJSONWithRequest(w, r, http.StatusOK, resp)
				return
			}
			if (ewHidden || len(stateFiltered) < len(expTargets)) && len(expFilters) == 0 {
				rawIndex = strings.Join(stateFiltered, ",")
			}
		}
	}
	if !isTruthyBoolQueryParam(r, "ignore_unavailable") {
		if closedIdx := s.findClosedTargetIndex(r, rawIndex); closedIdx != "" {
			writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", closedIdx))
			return
		}
	}
	if _, blockReason := s.findReadBlockedTargetIndex(r, rawIndex); blockReason != "" {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", blockReason)
		return
	}
	resolvedSearchTargets := s.resolveTargetIndices(rawIndex)
	targetSchemasForVal := make([]*schema.IndexSchema, 0, len(resolvedSearchTargets))
	for _, tIdx := range resolvedSearchTargets {
		if sc := s.getOrCompileReadOnlySchema(r.Context(), tIdx); sc != nil {
			targetSchemasForVal = append(targetSchemasForVal, sc)
		}
	}
	forceSynSrc, fsSt, fsType, fsReason := validateAndResolveForceSyntheticSourceR61Search(r, targetSchemasForVal)
	if fsSt != 0 {
		writeESError(w, fsSt, fsType, fsReason)
		return
	}
	for _, depWarn := range collectAggDeprecationWarningsR61Search(req.EffectiveAggs(), s.isES8Mode(r)) {
		emitESDeprecationWarningRound61(w, s, r, depWarn)
	}
	s.emitSystemIndexTasksWarningIfNeededRound61(w, r, append(append([]string(nil), resolvedSearchTargets...), rawIndex))
	recordSearchFieldUsageRound61(s, resolvedSearchTargets, bodyBytes)
	if qStats := r.URL.Query()["stats"]; len(qStats) > 0 {
		recordSearchStatsGroupsRound61(s, resolvedSearchTargets, qStats)
	}
	isES8 := s.isES8Mode(r)
	_, hasFmtOpts := parseESResponseFormatOptionsRound61(r)
	shadowEnabled := false
	if s.shadowVerifier != nil {
		s.shadowVerifier.mu.RLock()
		shadowEnabled = s.shadowVerifier.targetURL != ""
		s.shadowVerifier.mu.RUnlock()
	}
	canServeRaw := isES8 && req.PIT == nil && !hasScroll && !shadowEnabled && !hasFmtOpts &&
		!isTruthyBoolQueryParam(r, "doris_explain") && !isTruthyBoolQueryParam(r, "_doris_explain") &&
		!isTruthyBoolQueryParam(r, "typed_keys") && !isTruthyBoolQueryParam(r, "rest_total_hits_as_int")
	execMeta := &searchExecMetaR61Search{
		httpReq:                  r,
		isES8:                    isES8,
		forceSyntheticSource:     forceSynSrc,
		includeNamedQueriesScore: includeNamedQueriesScore,
		allowRawCacheJSON:        canServeRaw,
		rawBody:                  origRawSearchBody,
	}
	searchCtx := withSearchExecMetaR61Search(r.Context(), execMeta)
	resp, status, errType, errReason := s.executeSearchRequest(searchCtx, rawIndex, &req)
	if execMeta.errPayload != nil {
		writeJSONWithRequest(w, r, status, execMeta.errPayload)
		return
	}
	if errType != "" {
		writeESError(w, status, errType, errReason)
		return
	}
	for _, mlWarn := range collectMLSearchDeprecationWarningsR71(&req) {
		emitESDeprecationWarningRound61(w, s, r, mlWarn)
	}
	if len(execMeta.cachedRawJSON) > 0 && resp == nil {
		if canServeRaw {
			ensureESCompatHeaders(w, r)
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(execMeta.cachedRawJSON)
			return
		}
		dec := json.NewDecoder(bytes.NewReader(execMeta.cachedRawJSON))
		dec.UseNumber()
		if err := dec.Decode(&resp); err != nil || resp == nil {
			writeESError(w, http.StatusInternalServerError, "search_phase_execution_exception", "failed to decode cached search response")
			return
		}
		resp["took"] = int64(1)
	}
	if req.PIT != nil && req.PIT.ID != "" {
		resp["pit_id"] = req.PIT.ID
	}

	if hasScroll {
		lastSort := extractLastHitSort(resp)
		total := extractRespTotalHits(resp)
		returnedNow := int64(extractRespReturnedHitsCount(resp))
		exhausted := len(lastSort) == 0 || (req.ShouldTrackTotalHits() && returnedNow >= total)
		tok := encodeScrollCursorWithFetched(rawIndex, &req, lastSort, total, returnedNow, exhausted)
		resp["_scroll_id"] = tok
		if qSt, qET, qER := s.registerStatefulScrollForRequestR69(r, tok, rawIndex, &req, lastSort, total, returnedNow, exhausted, scrollTTL); qSt != 0 {
			writeESError(w, qSt, qET, qER)
			return
		}
	}
	s.applyDocTypeToSearchResponseRound60(resp, r)
	if r.URL.Query().Get("doris_explain") == "true" || r.URL.Query().Get("doris_explain") == "1" ||
		r.URL.Query().Get("_doris_explain") == "true" || r.URL.Query().Get("_doris_explain") == "1" {
		resp["_doris_explain"] = s.buildDorisExplainObject(withHTTPRequestCtxR69(r.Context(), r), rawIndex, &req)
	}
	if isTruthyBoolQueryParam(r, "typed_keys") {
		if aggsMap, ok := resp["aggregations"].(map[string]any); ok {
			applyTypedKeysToAggregationsWithSchemaRound60(aggsMap, req.EffectiveAggs(), s.resolvePrimarySchemaForTypedKeysRound60(r.Context(), rawIndex))
		}
		if sugMap, ok := resp["suggest"].(map[string]any); ok {
			applyTypedKeysToSuggestions(sugMap, req.Suggest)
		}
	}
	if isTruthyBoolQueryParam(r, "rest_total_hits_as_int") {
		applyRestTotalHitsAsInt(resp, &req)
	}
	tookMs, _ := toInt64(resp["took"])
	syncShadow := r.URL.Query().Get("shadow_sync") == "true" || r.URL.Query().Get("shadow_sync") == "1"
	s.maybeRunShadowSearch(rawIndex, bodyBytes, resp, tookMs, syncShadow)

	writeJSONWithRequest(w, r, http.StatusOK, resp)
}

func isTableNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "unknown table") || strings.Contains(lower, "unknown database") {
		return true
	}
	if strings.Contains(lower, "1146 (42s02)") || strings.Contains(lower, "error 1146") ||
		strings.Contains(lower, "1049 (42000)") || strings.Contains(lower, "error 1049") {
		return true
	}
	if strings.Contains(lower, "doesn't exist") || strings.Contains(lower, "does not exist") {
		return strings.Contains(lower, "table") || strings.Contains(lower, "database")
	}
	return false
}

func convertInnerHitsTotalToInt(rawHits any) {
	handleHitMap := func(h map[string]any) {
		if h == nil {
			return
		}
		if ihMap, ok := h["inner_hits"].(map[string]any); ok {
			for _, ihVal := range ihMap {
				if ihEntry, ok := ihVal.(map[string]any); ok {
					convertTotalHitsToIntInMap(ihEntry)
				}
			}
		}
	}
	switch list := rawHits.(type) {
	case []map[string]any:
		for _, h := range list {
			handleHitMap(h)
		}
	case []any:
		for _, item := range list {
			if h, ok := item.(map[string]any); ok {
				handleHitMap(h)
			}
		}
	}
}

func convertTotalHitsToIntInMap(m map[string]any) {
	if m == nil {
		return
	}
	if hitsMap, ok := m["hits"].(map[string]any); ok {
		if totalObj, ok := hitsMap["total"].(map[string]any); ok {
			if val, hasVal := totalObj["value"]; hasVal {
				hitsMap["total"] = val
			}
		}
		convertInnerHitsTotalToInt(hitsMap["hits"])
	}
	for k, v := range m {
		if k == "hits" {
			continue
		}
		switch sub := v.(type) {
		case map[string]any:
			convertTotalHitsToIntInMap(sub)
		case []map[string]any:
			for _, item := range sub {
				convertTotalHitsToIntInMap(item)
			}
		case []any:
			for _, item := range sub {
				if itemMap, ok := item.(map[string]any); ok {
					convertTotalHitsToIntInMap(itemMap)
				}
			}
		}
	}
}

func applyRestTotalHitsAsInt(resp map[string]any, req *esast.SearchRequest) {
	if resp == nil {
		return
	}
	if hitsObj, ok := resp["hits"].(map[string]any); ok {
		if req != nil && !req.ShouldTrackTotalHits() {
			hitsObj["total"] = int64(-1)
		} else if totalObj, ok := hitsObj["total"].(map[string]any); ok {
			if val, hasVal := totalObj["value"]; hasVal {
				hitsObj["total"] = val
			}
		}
		convertInnerHitsTotalToInt(hitsObj["hits"])
	}
	if aggsMap, ok := resp["aggregations"].(map[string]any); ok {
		convertTotalHitsToIntInMap(aggsMap)
	}
}

func (s *Server) handleDorisExplain(w http.ResponseWriter, r *http.Request) {
	var req esast.SearchRequest
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	bodyBytes = s.rewriteSearchBodyQueryRules(bodyBytes)
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		var preNormSt int
		var preNormType, preNormReason string
		bodyBytes, preNormSt, preNormType, preNormReason = preNormalizeSearchBodyR63(bodyBytes, s.isES8Mode(r))
		if preNormSt != 0 {
			writeESError(w, preNormSt, preNormType, preNormReason)
			return
		}
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			errMsg := err.Error()
			if et, er, okH := rewriteSignificantHeuristicParseErrorR62Search(bodyBytes, errMsg); okH {
				writeESError(w, http.StatusBadRequest, et, er)
				return
			}
			errMsg = strings.ReplaceAll(errMsg, "numberOfSignificantValueDigits must be", "[numberOfSignificantValueDigits] must be")
			if bytes.Contains(bodyBytes, []byte("median_absolute_deviation")) || bytes.Contains(bodyBytes, []byte("boxplot")) {
				errMsg = strings.ReplaceAll(errMsg, "Invalid execution mode for cardinality aggregation: [", "Invalid execution_hint [")
			}
			if bytes.Contains(bodyBytes, []byte("boxplot")) {
				errMsg = strings.ReplaceAll(errMsg, "[compression] must be greater than 0. Found [", "[compression] must be greater than or equal to 0. Found [")
			}
			if s.isES8Mode(r) {
				errMsg = strings.ReplaceAll(errMsg, "[from] parameter cannot be negative, found [", "[from] parameter cannot be negative but was [")
			}
			if s.hasExplicitTargetESVersion() && strings.HasPrefix(s.getTargetESVersion(), "8.") && strings.Contains(errMsg, "[cutoff_frequency] not allowed for type [bool_prefix]") {
				errMsg = "illegal_argument_exception: cutoff_freqency is not supported. The [multi_match] query can skip block of documents efficiently if the total number of hits is not tracked"
			}
			errType := "parsing_exception"
			switch {
			case strings.Contains(errMsg, "cannot unmarshal") && strings.Contains(errMsg, "sigma"):
				errType = "x_content_parse_exception"
			case strings.HasPrefix(errMsg, "action_request_validation_exception: "):
				errType = "action_request_validation_exception"
				errMsg = strings.TrimPrefix(errMsg, "action_request_validation_exception: ")
			case strings.HasPrefix(errMsg, "illegal_argument_exception: "):
				errType = "illegal_argument_exception"
				errMsg = strings.TrimPrefix(errMsg, "illegal_argument_exception: ")
				if strings.Contains(errMsg, "[collapse] second level of collapsing") {
					errType = "parse_exception"
				}
			case strings.HasPrefix(errMsg, "parse_exception: "):
				errType = "parse_exception"
				errMsg = strings.TrimPrefix(errMsg, "parse_exception: ")
			case strings.HasPrefix(errMsg, "x_content_parse_exception: "):
				errType = "x_content_parse_exception"
				errMsg = strings.TrimPrefix(errMsg, "x_content_parse_exception: ")
				if strings.HasPrefix(errMsg, "illegal_argument_exception: ") {
					causeReason := strings.TrimPrefix(errMsg, "illegal_argument_exception: ")
					writeJSONWithRequest(w, r, http.StatusBadRequest, map[string]any{
						"error": map[string]any{
							"root_cause": []map[string]any{{"type": errType, "reason": errMsg}},
							"type":       errType,
							"reason":     errMsg,
							"caused_by":  map[string]any{"type": "illegal_argument_exception", "reason": causeReason},
						},
						"status": http.StatusBadRequest,
					})
					return
				}
			case strings.HasPrefix(errMsg, "parsing_exception: "):
				errMsg = strings.TrimPrefix(errMsg, "parsing_exception: ")
				if strings.Contains(errMsg, "[collapse] unknown field [collapse]") {
					errType = "parse_exception"
				}
			}
			writeESError(w, http.StatusBadRequest, errType, errMsg)
			return
		}
		restoreRandomSamplerProbOneR63(req.EffectiveAggs())
		if !s.isES8Mode(r) && bytes.Contains(bodyBytes, []byte("indices_boost")) {
			var rawTop map[string]json.RawMessage
			if json.Unmarshal(bodyBytes, &rawTop) == nil {
				if ib, hasIB := rawTop["indices_boost"]; hasIB {
					ibTrim := bytes.TrimSpace(ib)
					if len(ibTrim) > 0 && ibTrim[0] == '{' {
						emitESDeprecationWarningRound61(w, s, r, "Object format in indices_boost is deprecated, please use array format instead")
					}
				}
			}
		}
	}
	if err := applyAndValidateURISearchParamsRound58(r, &req); err != nil {
		uriErr := err.Error()
		if s.isES8Mode(r) {
			uriErr = strings.ReplaceAll(uriErr, "[from] parameter cannot be negative, found [", "[from] parameter cannot be negative but was [")
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", uriErr)
		return
	}
	if rrfErr := req.ValidateRRFWindowSize(10); rrfErr != nil {
		eType, eReason := splitESExceptionErrorR61Search(rrfErr, "illegal_argument_exception")
		writeESError(w, http.StatusBadRequest, eType, eReason)
		return
	}
	if !s.isES8Mode(r) {
		for _, dv := range req.DocvalueFields {
			if strings.EqualFold(strings.TrimSpace(dv.Format), "use_field_mapping") {
				emitESDeprecationWarningRound61(w, s, r, "[use_field_mapping] is a special format that was only used to ease the transition to 7.x. It has become the default and shouldn't be set explicitly anymore.")
				break
			}
		}
	}
	if s.hasExplicitTargetESVersion() && !s.isES8Mode(r) && req.Collapse != nil && len(req.Rescore) > 0 {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "cannot use `collapse` in conjunction with `rescore`")
		return
	}
	if s.hasExplicitTargetESVersion() && s.isES8Mode(r) && req.Collapse != nil {
		for _, ih := range req.Collapse.InnerHits {
			if strings.TrimSpace(ih.Name) == "" {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[inner_hits] requires a [name] when collapsing")
				return
			}
		}
	}
	explainCtx := withSearchExecMetaR61Search(withHTTPRequestCtxR69(r.Context(), r), &searchExecMetaR61Search{
		httpReq: r,
		isES8:   s.isES8Mode(r),
	})
	explainObj := s.buildDorisExplainObject(explainCtx, r.PathValue("index"), &req)
	if errObj, hasErr := explainObj["error"].(map[string]any); hasErr {
		st := http.StatusForbidden
		if rawSt, ok := explainObj["status"].(int); ok && rawSt >= 400 {
			st = rawSt
		}
		writeESError(w, st, strVal(errObj["type"]), strVal(errObj["reason"]))
		return
	}
	writeJSON(w, http.StatusOK, explainObj)
}

func (s *Server) handleDorisDDL(w http.ResponseWriter, r *http.Request) {
	indexName := s.resolveIndexName(r.PathValue("index"))
	idxSchema := s.getOrCompileReadOnlySchema(r.Context(), indexName)
	ddl := schema.GenerateCreateTableDDLWithOptions(idxSchema.CloneIndexSchema(), s.DorisDDLOptions())
	fmtParam := requestQueryValuesR67(r).Get("format")
	if fmtParam == "txt" || fmtParam == "sql" {
		ensureESCompatHeaders(w, r)
		w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		// #nosec G705 -- Content-Type is text/plain with X-Content-Type-Options: nosniff
		_, _ = w.Write([]byte(ddl + "\n"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"index":            indexName,
		"doris_database":   idxSchema.DorisDB,
		"doris_table":      idxSchema.DorisTable,
		"create_table_ddl": ddl,
	})
}

func (s *Server) buildDorisExplainObject(ctx context.Context, rawIndexPattern string, req *esast.SearchRequest) map[string]any {
	if req != nil {
		rawIndexPattern = extractPITIndex(rawIndexPattern, req.PIT)
	}
	targets, aliasFilters := s.resolveTargetIndicesWithFilters(rawIndexPattern)
	if len(targets) == 0 && !hasExclusionOrWildcard(rawIndexPattern) {
		targets = []string{s.resolveIndexName(rawIndexPattern)}
	}
	r := httpRequestFromContextR69(ctx)
	if r != nil {
		authTargets, statusCode, errType, errReason := s.filterAuthorizedTargetsStatusR68(r, rawIndexPattern, targets, []string{"read", "manage", "all"})
		if statusCode != 0 {
			return map[string]any{
				"status": statusCode,
				"error": map[string]any{
					"type":   errType,
					"reason": errReason,
				},
			}
		}
		targets = authTargets
		if len(aliasFilters) > 0 {
			allowedSet := make(map[string]struct{}, len(targets))
			for _, t := range targets {
				allowedSet[t] = struct{}{}
			}
			for k := range aliasFilters {
				if _, ok := allowedSet[k]; !ok {
					delete(aliasFilters, k)
				}
			}
		}
		baseAliasFilters := make(map[string]*esast.Query, len(aliasFilters))
		for k, v := range aliasFilters {
			if v != nil {
				baseAliasFilters[k] = v
			}
		}
		dlsOnlyFilters := s.applyDynamicDLSFiltersR67(r, targets, nil)
		aliasFilters = baseAliasFilters
		_ = dlsOnlyFilters
	}
	if req != nil {
		s.resolveStoredScriptsInSearchRequest(req)
		if hasTermsLookupInSearchRequest(req) {
			req = s.resolveTermsLookupsInSearchRequest(ctx, req)
		}
		if hasSpecialLookupInSearchRequest(req) {
			_ = s.preResolveSpecialQueriesInSearchRequestWithFiltersR97(ctx, targets, aliasFilters, rawIndexPattern, req)
		}
	}
	aliasFilters = s.resolveTermsLookupsInAliasFilters(ctx, aliasFilters)
	var flsByTarget map[string]flsRuleR68
	if r != nil {
		flsByTarget = s.effectiveFLSRulesForTargetsR73(r, targets, rawIndexPattern)
	}
	var plans []map[string]any
	for _, indexName := range targets {
		idxSchema := s.getOrCompileReadOnlySchema(ctx, indexName)
		var reqRT map[string]esast.FieldProperty
		if req != nil {
			reqRT = req.RuntimeMappings
		}
		subReq := applyIndexAliasFilter(req, aliasFilters[indexName])
		if len(flsByTarget) > 0 && subReq != nil {
			subReq = redactSearchRequestForFLSR74(subReq, indexName, flsByTarget, targets)
		}
		trOpts := s.effectiveTranspileOptsForIndexR62Search(r, indexName, idxSchema, reqRT)
		s.populateCorpusBM25StatsIfNeededR66(ctx, idxSchema, subReq, &trOpts)
		tr := transpiler.NewTranspiler(idxSchema, trOpts)
		plan, err := tr.BuildSearchPlan(subReq)
		fieldBindings := make(map[string]any, len(idxSchema.Fields))
		rule, hasFLSRule := flsByTarget[indexName]
		for esPath, fb := range idxSchema.Fields {
			if hasFLSRule && !flsRuleAllowsFieldR74(esPath, rule) {
				continue
			}
			fieldBindings[esPath] = map[string]any{
				"column":            fb.ColumnName,
				"doris_type":        fb.DorisType,
				"keyword_companion": fb.KeywordCompanion,
				"prefilter_array":   fb.PrefilterArrayCol,
				"nested_path":       fb.NestedPath,
			}
		}
		ddlSchema := idxSchema.CloneIndexSchema()
		if hasFLSRule && ddlSchema != nil {
			for esPath := range ddlSchema.Fields {
				if !flsRuleAllowsFieldR74(esPath, rule) {
					delete(ddlSchema.Fields, esPath)
				}
			}
			for nr := range ddlSchema.NestedRoots {
				if !flsRuleAllowsFieldR74(nr, rule) {
					delete(ddlSchema.NestedRoots, nr)
				}
			}
			if len(ddlSchema.NestedRootSpecs) > 0 {
				filtered := ddlSchema.NestedRootSpecs[:0]
				for _, spec := range ddlSchema.NestedRootSpecs {
					if flsRuleAllowsFieldR74(spec.Path, rule) {
						filtered = append(filtered, spec)
					}
				}
				ddlSchema.NestedRootSpecs = filtered
			}
		}
		var hitsSQL, aggsSQL string
		var unindexedVariantFields []string
		if plan != nil {
			hitsSQL = plan.HitsSQL
			aggsSQL = plan.AggsSQL
			unindexedVariantFields = plan.UnindexedVariantFields
		}
		entry := map[string]any{
			"index":                    indexName,
			"doris_database":           idxSchema.DorisDB,
			"doris_table":              idxSchema.DorisTable,
			"create_table_ddl":         schema.GenerateCreateTableDDLWithOptions(ddlSchema, s.DorisDDLOptions()),
			"hits_sql":                 hitsSQL,
			"hits_sql_normalized":      NormalizeDorisSQL(hitsSQL),
			"aggs_sql":                 aggsSQL,
			"aggs_sql_normalized":      NormalizeDorisSQL(aggsSQL),
			"field_bindings":           fieldBindings,
			"unindexed_variant_fields": unindexedVariantFields,
		}
		if err != nil {
			entry["error"] = err.Error()
		}
		plans = append(plans, entry)
	}
	out := map[string]any{
		"resolved_indices": targets,
		"doris_database":   s.dorisDB,
		"plans":            plans,
	}
	if len(plans) == 1 {
		out["hits_sql"] = plans[0]["hits_sql"]
		out["hits_sql_normalized"] = plans[0]["hits_sql_normalized"]
		out["aggs_sql"] = plans[0]["aggs_sql"]
		out["aggs_sql_normalized"] = plans[0]["aggs_sql_normalized"]
		out["create_table_ddl"] = plans[0]["create_table_ddl"]
		out["doris_table"] = plans[0]["doris_table"]
		out["unindexed_variant_fields"] = plans[0]["unindexed_variant_fields"]
	}
	return out
}

func (s *Server) handleMSearch(w http.ResponseWriter, r *http.Request) {
	msearchStart := time.Now()
	defaultIndex := r.PathValue("index")
	if r.Body == nil {
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"took": 1, "responses": []any{}})
		return
	}
	maxConcurrent := min(max(4, runtime.GOMAXPROCS(0)*2), 64)
	if r.URL != nil {
		if rawMCS := strings.TrimSpace(r.URL.Query().Get("max_concurrent_searches")); rawMCS != "" {
			v, err := strconv.Atoi(rawMCS)
			if err != nil || v <= 0 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("[max_concurrent_searches] must be greater than 0, got [%s]", rawMCS))
				return
			}
			maxConcurrent = min(v, 64)
		}
	}

	scanner := bufio.NewScanner(r.Body)
	scanner.Buffer(make([]byte, 0, 16*1024), 64*1024*1024)

	buildMSearchErrItem := func(status int, eType, eReason, errIdx string) map[string]any {
		return s.buildMSearchErrItemR61CRUD(status, eType, eReason, errIdx)
	}

	type msearchParsedItemR79 struct {
		idx       int
		errResp   map[string]any
		targetIdx string
		hdr       struct {
			Index              any
			Indices            any
			SearchType         string
			SearchPipeline     string
			Routing            any
			RestTotalHitsAsInt any
			TypedKeys          any
			FilterPath         string
			TerminateAfter     *int
			IgnoreUnavailable  any
			AllowNoIndices     any
			ExpandWildcards    string
		}
		effRestTotalHits  bool
		msearchPipeline   map[string]any
		req               esast.SearchRequest
		bodyLine          []byte
		forceSynSrc       bool
		resolvedMSTargets []string
		depWarnings       []string
	}

	const maxMSearchSubRequestsR67 = 1024
	var items []msearchParsedItemR79
	for {
		var headerLine []byte
		for scanner.Scan() {
			trimmed := bytes.TrimSpace(scanner.Bytes())
			if len(trimmed) > 0 {
				headerLine = append([]byte(nil), trimmed...)
				break
			}
		}
		if len(headerLine) == 0 {
			break
		}
		if len(items) >= maxMSearchSubRequestsR67 {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception",
				fmt.Sprintf("Validation Failed: 1: too many sub-requests in _msearch (%d exceeds max %d);", len(items)+1, maxMSearchSubRequestsR67))
			return
		}
		var bodyLine []byte
		hasBodyLine := false
		for scanner.Scan() {
			trimmed := bytes.TrimSpace(scanner.Bytes())
			if len(trimmed) > 0 {
				bodyLine = append([]byte(nil), trimmed...)
				hasBodyLine = true
				break
			}
		}
		if !hasBodyLine {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: no requests added;")
			return
		}

		var hdr struct {
			Index              any    `json:"index"`
			Indices            any    `json:"indices"`
			SearchType         string `json:"search_type"`
			SearchPipeline     string `json:"search_pipeline"`
			Routing            any    `json:"routing"`
			RestTotalHitsAsInt any    `json:"rest_total_hits_as_int"`
			TypedKeys          any    `json:"typed_keys"`
			FilterPath         string `json:"filter_path"`
			TerminateAfter     *int   `json:"terminate_after"`
			IgnoreUnavailable  any    `json:"ignore_unavailable"`
			AllowNoIndices     any    `json:"allow_no_indices"`
			ExpandWildcards    string `json:"expand_wildcards"`
		}
		if err := json.Unmarshal(headerLine, &hdr); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		targetIdx := defaultIndex
		idxField := hdr.Index
		if idxField == nil {
			idxField = hdr.Indices
		}
		switch v := idxField.(type) {
		case string:
			if v != "" {
				targetIdx = v
			}
		case []any:
			var parts []string
			for _, item := range v {
				parts = append(parts, fmt.Sprintf("%v", item))
			}
			if len(parts) > 0 {
				targetIdx = strings.Join(parts, ",")
			}
		}

		targetIdx = resolveCommaDateMathTokensR62Search(targetIdx)
		hdrRestTotalHits, hasHdrRestTotalHits := parseOptionalBoolAny(hdr.RestTotalHitsAsInt)
		effRestTotalHits := (hasHdrRestTotalHits && hdrRestTotalHits) || (!hasHdrRestTotalHits && isTruthyBoolQueryParam(r, "rest_total_hits_as_int"))

		itemIdx := len(items)
		addErrItem := func(resp map[string]any) {
			items = append(items, msearchParsedItemR79{idx: itemIdx, errResp: resp})
		}

		var msearchPipeline map[string]any
		hdrPipe := strings.TrimSpace(hdr.SearchPipeline)
		var spID string
		var explicitNone bool
		switch {
		case hdrPipe == "_none":
			explicitNone = true
		case hdrPipe != "":
			spID = hdrPipe
		case r.URL != nil && r.URL.Query().Has("search_pipeline"):
			spID, explicitNone = s.resolveEffectiveSearchPipelineIDR73(r, nil)
		default:
			var spTargets []string
			resolvedSPTargets := s.resolveTargetIndices(targetIdx)
			if len(resolvedSPTargets) > 0 {
				if authSP, rbacSt, _, _ := s.filterAuthorizedTargetsStatusR68(r, targetIdx, resolvedSPTargets, []string{"read", "manage", "all"}); rbacSt == 0 {
					spTargets = authSP
				}
			}
			spID, explicitNone = s.resolveEffectiveSearchPipelineIDR73(r, spTargets)
		}
		if !explicitNone && spID != "" {
			pl := s.getSearchPipelineCopyR71(spID)
			if pl == nil {
				addErrItem(buildMSearchErrItem(http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("search pipeline [%s] not found", spID), ""))
				continue
			}
			msearchPipeline = pl
			bodyLine = applySearchPipelineRequestProcessorsR71(pl, bodyLine)
		}

		var req esast.SearchRequest
		msearchES8 := s.isES8Mode(r)
		if bytes.Contains(bodyLine, []byte(`"slice"`)) {
			bodyLine = normalizeSearchSliceBodyR62Search(bodyLine)
		}
		if bytes.Contains(bodyLine, []byte("more_like_this")) {
			bodyLine = normalizeMLTDocIDsInRawJSONRound60(bodyLine)
		}
		if bytes.Contains(bodyLine, []byte(`"retriever"`)) {
			var stdRetSt int
			var stdRetType, stdRetReason string
			bodyLine, stdRetSt, stdRetType, stdRetReason = s.validateAndRewriteStandardRetrieverRound61(bodyLine)
			if stdRetSt != 0 {
				addErrItem(buildMSearchErrItem(stdRetSt, stdRetType, stdRetReason, ""))
				continue
			}
		}
		if bytes.Contains(bodyLine, []byte(`"rule"`)) || bytes.Contains(bodyLine, []byte(`"rule_query"`)) || bytes.Contains(bodyLine, []byte(`"retriever"`)) {
			bodyLine = s.rewriteSearchBodyQueryRules(bodyLine)
		}
		if bytes.Contains(bodyLine, []byte(`"semantic"`)) {
			semW := newBufferedResponseWriter()
			var okSem bool
			bodyLine, okSem = s.preprocessSemanticQueriesR69(semW, r, targetIdx, bodyLine)
			if !okSem {
				addErrItem(decodeBufferedESErrorToMSearchItemR74(semW))
				continue
			}
		}
		if bytes.Contains(bodyLine, []byte(`"aggs"`)) || bytes.Contains(bodyLine, []byte(`"aggregations"`)) ||
			bytes.Contains(bodyLine, []byte("query_vector_builder")) || bytes.Contains(bodyLine, []byte("sparse_vector")) ||
			bytes.Contains(bodyLine, []byte("text_expansion")) || bytes.Contains(bodyLine, []byte(`"neural"`)) ||
			bytes.Contains(bodyLine, []byte("neural_sparse")) {
			preW := newBufferedResponseWriter()
			var okPre bool
			bodyLine, okPre = s.preprocessSearchBodyRound57(preW, targetIdx, bodyLine)
			if !okPre {
				addErrItem(decodeBufferedESErrorToMSearchItemR74(preW))
				continue
			}
		}
		isNegOneAccurate, tthErr := validateRestTotalHitsAsIntWithRawBody(r, bodyLine, effRestTotalHits)
		if tthErr != "" {
			if isTruthyBoolQueryParam(r, "rest_total_hits_as_int") && !hasHdrRestTotalHits {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", tthErr)
				return
			}
			addErrItem(buildMSearchErrItem(http.StatusBadRequest, "illegal_argument_exception", tthErr, ""))
			continue
		}
		if len(bodyLine) > 0 {
			if bytes.Contains(bodyLine, []byte("random_sampler")) ||
				(bytes.Contains(bodyLine, []byte("sigma")) && bytes.Contains(bodyLine, []byte("extended_stats"))) ||
				(!msearchES8 && bytes.Contains(bodyLine, []byte("document_type")) && bytes.Contains(bodyLine, []byte("percolate"))) {
				var preNormSt int
				var preNormType, preNormReason string
				bodyLine, preNormSt, preNormType, preNormReason = preNormalizeSearchBodyR63(bodyLine, msearchES8)
				if preNormSt != 0 {
					addErrItem(buildMSearchErrItem(preNormSt, preNormType, preNormReason, ""))
					continue
				}
			}
			if err := json.Unmarshal(bodyLine, &req); err != nil {
				if et, er, okH := rewriteSignificantHeuristicParseErrorR62Search(bodyLine, err.Error()); okH {
					addErrItem(buildMSearchErrItem(http.StatusBadRequest, et, er, ""))
					continue
				}
				addErrItem(buildMSearchErrItem(http.StatusBadRequest, "parsing_exception", err.Error(), ""))
				continue
			}
		}
		if err := applyAndValidateURISearchParamsRound58(r, &req); err != nil {
			addErrItem(buildMSearchErrItem(http.StatusBadRequest, "illegal_argument_exception", err.Error(), ""))
			continue
		}
		if knnSt, knnType, knnReason := validateSearchKNNRequestR61Search(r, &req); knnSt != 0 {
			addErrItem(buildMSearchErrItem(knnSt, knnType, knnReason, ""))
			continue
		}
		if strings.TrimSpace(hdr.SearchType) != "" && len(req.KNN) > 0 {
			addErrItem(buildMSearchErrItem(http.StatusBadRequest, "illegal_argument_exception", "Cannot specify search_type when performing a knn search", ""))
			continue
		}
		if pitPathSt, pitPathType, pitPathReason := validatePITWithIndexPathR61Search(targetIdx, &req); pitPathSt != 0 {
			writeESError(w, pitPathSt, pitPathType, pitPathReason)
			return
		}
		if isNegOneAccurate {
			req.TrackTotalHits = true
		}
		switch rv := hdr.Routing.(type) {
		case string:
			if strings.TrimSpace(rv) != "" {
				req.Routing = strings.TrimSpace(rv)
			}
		case float64, json.Number, bool:
			if sv, okS := stringifyScalarIDOrRouting(rv); okS && strings.TrimSpace(sv) != "" {
				req.Routing = strings.TrimSpace(sv)
			}
		case []any:
			var rParts []string
			for _, item := range rv {
				if s := strings.TrimSpace(fmt.Sprintf("%v", item)); s != "" {
					rParts = append(rParts, s)
				}
			}
			if len(rParts) > 0 {
				req.Routing = strings.Join(rParts, ",")
			}
		}
		if strings.EqualFold(hdr.SearchType, "count") || (hdr.SearchType == "" && strings.EqualFold(r.URL.Query().Get("search_type"), "count")) {
			zero := 0
			req.Size = &zero
			if req.TrackTotalHits == nil {
				req.TrackTotalHits = true
			}
		}
		if rrfErr := req.ValidateRRFWindowSize(10); rrfErr != nil {
			eType, eReason := splitESExceptionErrorR61Search(rrfErr, "illegal_argument_exception")
			addErrItem(buildMSearchErrItem(http.StatusBadRequest, eType, eReason, targetIdx))
			continue
		}
		if hdr.TerminateAfter != nil {
			if *hdr.TerminateAfter <= 0 {
				addErrItem(buildMSearchErrItem(http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("[terminate_after] must be greater than 0, got [%d]", *hdr.TerminateAfter), ""))
				continue
			}
			req.TerminateAfter = hdr.TerminateAfter
		}

		if req.PIT != nil {
			pitIdx, pStatus, pType, pReason := s.validateAndResolvePITRequestWithReqR69(r, targetIdx, &req)
			if pStatus != 0 {
				addErrItem(buildMSearchErrItem(pStatus, pType, pReason, targetIdx))
				continue
			}
			targetIdx = pitIdx
			pitTargets := s.resolveTargetIndices(targetIdx)
			if len(pitTargets) == 0 && targetIdx != "" && !hasExclusionOrWildcard(targetIdx) {
				pitTargets = []string{s.resolveIndexName(targetIdx)}
			}
			if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, targetIdx, pitTargets, []string{"read", "manage", "all"}); rbacSt != 0 {
				addErrItem(buildMSearchErrItem(rbacSt, rbacET, rbacER, targetIdx))
				continue
			}
		} else {
			earlyTargets := s.resolveTargetIndices(targetIdx)
			if len(earlyTargets) == 0 && targetIdx != "" && !hasExclusionOrWildcard(targetIdx) {
				earlyTargets = []string{s.resolveIndexName(targetIdx)}
			}
			if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, targetIdx, earlyTargets, []string{"read", "manage", "all"}); rbacSt != 0 {
				addErrItem(buildMSearchErrItem(rbacSt, rbacET, rbacER, targetIdx))
				continue
			}
			hdrIgn, hasHdrIgn := parseOptionalBoolAny(hdr.IgnoreUnavailable)
			hdrAllowNo, hasHdrAllowNo := parseOptionalBoolAny(hdr.AllowNoIndices)
			effAllowNoIndices := !r.URL.Query().Has("allow_no_indices") || isTruthyBoolQueryParam(r, "allow_no_indices")
			if hasHdrAllowNo {
				effAllowNoIndices = hdrAllowNo
			}
			effEW := strings.TrimSpace(hdr.ExpandWildcards)
			if effEW == "" && r.URL != nil {
				effEW = strings.TrimSpace(r.URL.Query().Get("expand_wildcards"))
			}
			if ewOpen, ewClosed, ewHidden, ewNone, ewErr := parseExpandWildcardsFlags(effEW); ewErr != nil {
				addErrItem(buildMSearchErrItem(http.StatusBadRequest, "illegal_argument_exception", ewErr.Error(), ""))
				continue
			} else {
				var ignOverride *bool
				if hasHdrIgn {
					ignOverride = &hdrIgn
				}
				if missingIdx := s.findMissingConcreteSearchIndexRound60(r.Context(), r, targetIdx, ignOverride); missingIdx != "" {
					addErrItem(buildMSearchErrItem(http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", missingIdx), missingIdx))
					continue
				}
				if (targetIdx == "" || hasExclusionOrWildcard(targetIdx) || targetIdx == "_all") && (effEW != "" || s.findClosedTargetIndex(r, targetIdx) != "") {
					if ewNone {
						if !effAllowNoIndices {
							addErrItem(buildMSearchErrItem(http.StatusNotFound, "index_not_found_exception", "no such index ["+targetIdx+"]", targetIdx))
							continue
						}
						emptyResp := buildESResponse(targetIdx, nil, &req, nil, nil, 1, nil)
						emptyResp["_shards"] = map[string]any{"total": 0, "successful": 0, "skipped": 0, "failed": 0}
						emptyResp["status"] = http.StatusOK
						addErrItem(emptyResp)
						continue
					}
					expTargets, expFilters := s.resolveTargetIndicesWithOptions(targetIdx, ewHidden)
					var stateFiltered []string
					for _, t := range expTargets {
						isClosed := s.isIndexClosed(t)
						if (isClosed && ewClosed) || (!isClosed && ewOpen) {
							stateFiltered = append(stateFiltered, t)
						}
					}
					if authFiltered, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, targetIdx, stateFiltered, []string{"read", "manage", "all"}); rbacSt != 0 {
						addErrItem(buildMSearchErrItem(rbacSt, rbacET, rbacER, targetIdx))
						continue
					} else {
						stateFiltered = authFiltered
					}
					if len(stateFiltered) == 0 {
						if !effAllowNoIndices {
							addErrItem(buildMSearchErrItem(http.StatusNotFound, "index_not_found_exception", "no such index ["+targetIdx+"]", targetIdx))
							continue
						}
						emptyResp := buildESResponse(targetIdx, nil, &req, nil, nil, 1, nil)
						emptyResp["_shards"] = map[string]any{"total": 0, "successful": 0, "skipped": 0, "failed": 0}
						emptyResp["status"] = http.StatusOK
						addErrItem(emptyResp)
						continue
					}
					if (ewHidden || len(stateFiltered) < len(expTargets)) && len(expFilters) == 0 {
						targetIdx = strings.Join(stateFiltered, ",")
					}
				}
			}
		}
		hdrIgnClosed, hasHdrIgnClosed := parseOptionalBoolAny(hdr.IgnoreUnavailable)
		effIgnoreUnavailForClosed := (hasHdrIgnClosed && hdrIgnClosed) || (!hasHdrIgnClosed && isTruthyBoolQueryParam(r, "ignore_unavailable"))
		if !effIgnoreUnavailForClosed {
			if closedIdx := s.findClosedTargetIndex(r, targetIdx); closedIdx != "" {
				addErrItem(buildMSearchErrItem(http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", closedIdx), closedIdx))
				continue
			}
		}
		if blockedIdx, blockReason := s.findReadBlockedTargetIndex(r, targetIdx); blockReason != "" {
			addErrItem(buildMSearchErrItem(http.StatusForbidden, "cluster_block_exception", blockReason, blockedIdx))
			continue
		}
		resolvedMSTargets := s.resolveTargetIndices(targetIdx)
		msSchemas := make([]*schema.IndexSchema, 0, len(resolvedMSTargets))
		for _, tName := range resolvedMSTargets {
			if sc := s.getOrCompileReadOnlySchema(r.Context(), tName); sc != nil {
				msSchemas = append(msSchemas, sc)
			}
		}
		forceSynSrc, fsSt, fsType, fsReason := validateAndResolveForceSyntheticSourceR61Search(r, msSchemas)
		if fsSt != 0 {
			addErrItem(buildMSearchErrItem(fsSt, fsType, fsReason, targetIdx))
			continue
		}

		var item msearchParsedItemR79
		item.idx = itemIdx
		item.targetIdx = targetIdx
		item.hdr.Index = hdr.Index
		item.hdr.Indices = hdr.Indices
		item.hdr.SearchType = hdr.SearchType
		item.hdr.SearchPipeline = hdr.SearchPipeline
		item.hdr.Routing = hdr.Routing
		item.hdr.RestTotalHitsAsInt = hdr.RestTotalHitsAsInt
		item.hdr.TypedKeys = hdr.TypedKeys
		item.hdr.FilterPath = hdr.FilterPath
		item.hdr.TerminateAfter = hdr.TerminateAfter
		item.hdr.IgnoreUnavailable = hdr.IgnoreUnavailable
		item.hdr.AllowNoIndices = hdr.AllowNoIndices
		item.hdr.ExpandWildcards = hdr.ExpandWildcards
		item.effRestTotalHits = effRestTotalHits
		item.msearchPipeline = msearchPipeline
		item.req = req
		item.bodyLine = bodyLine
		item.forceSynSrc = forceSynSrc
		item.resolvedMSTargets = resolvedMSTargets
		item.depWarnings = collectAggDeprecationWarningsR61Search(req.EffectiveAggs(), s.isES8Mode(r))
		items = append(items, item)
	}
	if err := scanner.Err(); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeESError(w, http.StatusRequestEntityTooLarge, "circuit_breaking_exception", "msearch request body exceeded max allowed size: "+err.Error())
			return
		}
		writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
		return
	}

	parentIS8 := s.isES8Mode(r)
	parentIncludeNamed := isTruthyBoolQueryParam(r, "include_named_queries_score")
	parentTypedKeys := isTruthyBoolQueryParam(r, "typed_keys")
	responses := make([]map[string]any, len(items))

	execMSearchItem := func(it *msearchParsedItemR79) map[string]any {
		if it.errResp != nil {
			return it.errResp
		}
		recordSearchFieldUsageRound61(s, it.resolvedMSTargets, it.bodyLine)
		itemReq := r.Clone(r.Context())
		if itemReq.URL != nil {
			clonedURL := *itemReq.URL
			if hasHdrIgnForReq, hdrIgnVal := func() (bool, bool) { b, ok := parseOptionalBoolAny(it.hdr.IgnoreUnavailable); return ok, b }(); hasHdrIgnForReq || it.hdr.AllowNoIndices != nil || it.hdr.ExpandWildcards != "" {
				qv := clonedURL.Query()
				if hasHdrIgnForReq {
					qv.Set("ignore_unavailable", strconv.FormatBool(hdrIgnVal))
				}
				if bAllow, okA := parseOptionalBoolAny(it.hdr.AllowNoIndices); okA {
					qv.Set("allow_no_indices", strconv.FormatBool(bAllow))
				}
				if it.hdr.ExpandWildcards != "" {
					qv.Set("expand_wildcards", it.hdr.ExpandWildcards)
				}
				clonedURL.RawQuery = qv.Encode()
			}
			itemReq.URL = &clonedURL
		}
		if it.hdr.SearchPipeline != "" {
			itemReq = itemReq.Clone(context.WithValue(itemReq.Context(), searchPipelineCtxKeyR72{}, it.hdr.SearchPipeline))
		}
		msExecMeta := &searchExecMetaR61Search{
			httpReq:                  itemReq,
			isES8:                    parentIS8,
			forceSyntheticSource:     it.forceSynSrc,
			includeNamedQueriesScore: parentIncludeNamed,
			rawBody:                  it.bodyLine,
		}
		msCtx := withSearchExecMetaR61Search(itemReq.Context(), msExecMeta)
		itemStart := time.Now()
		resp, status, errType, errReason := s.executeSearchRequest(msCtx, it.targetIdx, &it.req)
		if msExecMeta.errPayload != nil {
			if _, hasSt := msExecMeta.errPayload["status"]; !hasSt {
				msExecMeta.errPayload["status"] = status
			}
			return msExecMeta.errPayload
		}
		if errType != "" {
			errIdx := ""
			if errType == "index_not_found_exception" || errType == "index_closed_exception" || errType == "cluster_block_exception" {
				errIdx = s.resolveIndexName(it.targetIdx)
			}
			return buildMSearchErrItem(status, errType, errReason, errIdx)
		}
		if _, hasTook := resp["took"]; !hasTook {
			resp["took"] = max(int64(1), time.Since(itemStart).Milliseconds())
		}
		if it.req.PIT != nil && it.req.PIT.ID != "" {
			resp["pit_id"] = it.req.PIT.ID
		}
		resp["status"] = http.StatusOK
		if it.msearchPipeline != nil {
			if rawProcs, hasProcs := it.msearchPipeline["response_processors"].([]any); hasProcs && len(rawProcs) > 0 {
				filteredProcs := rawProcs
				if requestBodyHasHybridQueryR78(it.bodyLine) {
					filteredProcs = make([]any, 0, len(rawProcs))
					for _, rp := range rawProcs {
						if _, isNorm := unwrapSearchProcessorConfigR71(rp, "normalization-processor"); isNorm {
							continue
						}
						if _, isRank := unwrapSearchProcessorConfigR71(rp, "score-ranker-processor"); isRank {
							continue
						}
						filteredProcs = append(filteredProcs, rp)
					}
				}
				if len(filteredProcs) > 0 {
					applySearchPipelineResponseProcessorsWithBodyR75(filteredProcs, it.bodyLine, resp)
				}
			}
		}
		s.applyDocTypeToSearchResponseRound60(resp, itemReq)
		hdrTypedKeys, hasHdrTypedKeys := parseOptionalBoolAny(it.hdr.TypedKeys)
		if (hasHdrTypedKeys && hdrTypedKeys) || (!hasHdrTypedKeys && parentTypedKeys) {
			if aggsMap, ok := resp["aggregations"].(map[string]any); ok {
				applyTypedKeysToAggregationsWithSchemaRound60(aggsMap, it.req.EffectiveAggs(), s.resolvePrimarySchemaForTypedKeysRound60(itemReq.Context(), it.targetIdx))
			}
			if sugMap, ok := resp["suggest"].(map[string]any); ok {
				applyTypedKeysToSuggestions(sugMap, it.req.Suggest)
			}
		}
		if it.effRestTotalHits {
			applyRestTotalHitsAsInt(resp, &it.req)
		}
		if fp := strings.TrimSpace(it.hdr.FilterPath); fp != "" {
			var subPaths []string
			for _, p := range strings.Split(fp, ",") {
				if p = strings.TrimSpace(p); p != "" {
					subPaths = append(subPaths, p)
				}
			}
			if filtered, ok := applyFilterPathRound61(resp, subPaths).(map[string]any); ok {
				resp = filtered
			}
		}
		return resp
	}

	if len(items) <= 1 || maxConcurrent <= 1 {
		for i := range items {
			responses[i] = execMSearchItem(&items[i])
		}
	} else {
		sem := make(chan struct{}, min(maxConcurrent, len(items)))
		var wg sync.WaitGroup
		for i := range items {
			it := &items[i]
			if it.errResp != nil {
				responses[i] = it.errResp
				continue
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(idx int, itemPtr *msearchParsedItemR79) {
				defer func() {
					if rec := recover(); rec != nil {
						responses[idx] = buildMSearchErrItem(http.StatusInternalServerError, "search_phase_execution_exception", fmt.Sprintf("search panic: %v", rec), "")
					}
					<-sem
					wg.Done()
				}()
				responses[idx] = execMSearchItem(itemPtr)
			}(i, it)
		}
		wg.Wait()
	}

	for i := range items {
		for _, depWarn := range items[i].depWarnings {
			emitESDeprecationWarningRound61(w, s, r, depWarn)
		}
	}

	totalTook := max(int64(1), time.Since(msearchStart).Milliseconds())
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"took":      totalTook,
		"responses": responses,
	})
}

type indexSearchLimitsSnapshotR97 struct {
	maxDocvalueFieldsSearch    int
	hasMaxDocvalueFieldsSearch bool
	maxScriptFields            int
	hasMaxScriptFields         bool
	maxRegexLength             int
	hasMaxRegexLength          bool
	maxSlicesPerScroll         int
	hasMaxSlicesPerScroll      bool
	highlightMaxAnalyzedOffset int
	hasHighlightMaxOffset      bool
	maxResultWindow            int
	hasMaxResultWindow         bool
}

func (l indexSearchLimitsSnapshotR97) isEmpty() bool {
	return !l.hasMaxDocvalueFieldsSearch && !l.hasMaxScriptFields &&
		!l.hasMaxRegexLength && !l.hasMaxSlicesPerScroll &&
		!l.hasHighlightMaxOffset && !l.hasMaxResultWindow
}

func (l indexSearchLimitsSnapshotR97) toSettingsMap() map[string]any {
	m := make(map[string]any, 6)
	if l.hasMaxDocvalueFieldsSearch {
		m["index.max_docvalue_fields_search"] = l.maxDocvalueFieldsSearch
	}
	if l.hasMaxScriptFields {
		m["index.max_script_fields"] = l.maxScriptFields
	}
	if l.hasMaxRegexLength {
		m["index.max_regex_length"] = l.maxRegexLength
	}
	if l.hasMaxSlicesPerScroll {
		m["index.max_slices_per_scroll"] = l.maxSlicesPerScroll
	}
	if l.hasHighlightMaxOffset {
		m["index.highlight.max_analyzed_offset"] = l.highlightMaxAnalyzedOffset
	}
	if l.hasMaxResultWindow {
		m["index.max_result_window"] = l.maxResultWindow
	}
	return m
}

func extractIndexSearchLimitsSnapshotR97(cs map[string]any) indexSearchLimitsSnapshotR97 {
	var snap indexSearchLimitsSnapshotR97
	if len(cs) == 0 {
		return snap
	}
	if n, ok := extractIntSettingR62Search(cs, "index.max_docvalue_fields_search", "max_docvalue_fields_search"); ok && n >= 0 {
		snap.maxDocvalueFieldsSearch = n
		snap.hasMaxDocvalueFieldsSearch = true
	}
	if n, ok := extractIntSettingR62Search(cs, "index.max_script_fields", "max_script_fields"); ok && n >= 0 {
		snap.maxScriptFields = n
		snap.hasMaxScriptFields = true
	}
	if n, ok := extractIntSettingR62Search(cs, "index.max_regex_length", "max_regex_length"); ok && n >= 0 {
		snap.maxRegexLength = n
		snap.hasMaxRegexLength = true
	}
	if n, ok := extractIntSettingR62Search(cs, "index.max_slices_per_scroll", "max_slices_per_scroll"); ok && n > 0 {
		snap.maxSlicesPerScroll = n
		snap.hasMaxSlicesPerScroll = true
	}
	if n, ok := parseMaxAnalyzedOffsetFromSettingsMapR61Search(cs); ok {
		snap.highlightMaxAnalyzedOffset = n
		snap.hasHighlightMaxOffset = true
	}
	if n, ok := extractIntSettingR62Search(cs, "index.max_result_window", "max_result_window"); ok && n >= 0 {
		snap.maxResultWindow = n
		snap.hasMaxResultWindow = true
	}
	return snap
}

func (s *Server) executeSearchRequest(
	ctx context.Context,
	rawIndexPattern string,
	req *esast.SearchRequest,
) (map[string]any, int, string, string) {
	start := time.Now()
	if strings.Contains(rawIndexPattern, "<") {
		rawIndexPattern = resolveCommaDateMathTokensR62Search(rawIndexPattern)
	}
	if req != nil {
		rawIndexPattern = extractPITIndex(rawIndexPattern, req.PIT)
	}
	execMetaEarly := searchExecMetaFromCtxR61Search(ctx)
	if execMetaEarly == nil {
		if ctxHTTPReq := httpRequestFromContextR69(ctx); ctxHTTPReq != nil {
			execMetaEarly = &searchExecMetaR61Search{
				httpReq: ctxHTTPReq,
				isES8:   s.isES8Mode(ctxHTTPReq),
			}
			ctx = withSearchExecMetaR61Search(ctx, execMetaEarly)
		}
	}
	if s.hasAuthConfiguredR68() && (execMetaEarly == nil || (execMetaEarly.httpReq == nil && !execMetaEarly.skipTargetRBAC)) {
		return nil, http.StatusForbidden, "security_exception",
			fmt.Sprintf("action [indices:data/read/search] is unauthorized for [%s]", rawIndexPattern)
	}
	if strings.TrimSpace(rawIndexPattern) == ".tasks" {
		var tasksHTTPReq *http.Request
		if execMetaEarly != nil {
			tasksHTTPReq = execMetaEarly.httpReq
		}
		if tasksHTTPReq != nil {
			if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(tasksHTTPReq, ".tasks", []string{".tasks"}, []string{"read", "manage", "all"}); rbacSt != 0 {
				return nil, rbacSt, rbacET, rbacER
			}
		}
		s.mu.RLock()
		_, hasTasksIdx := s.indices[".tasks"]
		s.mu.RUnlock()
		if !hasTasksIdx {
			taskHits := s.synthesizeTasksIndexHitsR62Search(tasksHTTPReq)
			var dlsQ *esast.Query
			if tasksHTTPReq != nil {
				if dlsMap := s.applyDynamicDLSFiltersR67(tasksHTTPReq, []string{".tasks"}, nil); len(dlsMap) > 0 {
					dlsQ = dlsMap[".tasks"]
				}
			}
			var matched []HitRow
			for _, th := range taskHits {
				docMap := decodeHitDocMapRound60(th)
				if dlsQ != nil && !evalBranchMatchesDoc(nil, docMap, dlsQ) {
					continue
				}
				if req == nil || req.Query == nil || evalBranchMatchesDoc(nil, docMap, req.Query) {
					matched = append(matched, th)
				}
			}
			tot := int64(len(matched))
			for i := range matched {
				matched[i].TotalHits = tot
			}
			resp := buildESResponse(".tasks", nil, req, matched, []AggRow{{AggName: "__meta_total", DocCount: tot, Value: float64(tot)}}, 1, nil)
			if tasksHTTPReq != nil {
				var aggSpecs map[string]esast.AggSpec
				if req != nil {
					aggSpecs = req.EffectiveAggs()
				}
				s.applyDynamicFLSOnResponseWithSortAndAggsR69(tasksHTTPReq, []string{".tasks"}, resp, nil, aggSpecs)
			}
			return resp, http.StatusOK, "", ""
		}
	}
	targets, aliasFilters := s.resolveTargetIndicesWithFilters(rawIndexPattern)
	ignoreUnavailSearch := execMetaEarly != nil && execMetaEarly.httpReq != nil && isTruthyBoolQueryParam(execMetaEarly.httpReq, "ignore_unavailable")
	if len(targets) > 0 && (ignoreUnavailSearch || rawIndexPattern == "" || rawIndexPattern == "_all" || rawIndexPattern == "*" || hasExclusionOrWildcard(rawIndexPattern)) {
		openTargets := make([]string, 0, len(targets))
		for _, t := range targets {
			if !s.isIndexClosed(t) {
				openTargets = append(openTargets, t)
			}
		}
		targets = openTargets
	}
	if len(targets) == 0 {
		// If wildcard/all/empty pattern or ignore_unavailable matched nothing, still enforce search request parameter/ES8 construct validation before returning 200.
		if ignoreUnavailSearch || hasExclusionOrWildcard(rawIndexPattern) || rawIndexPattern == "" || rawIndexPattern == "_all" || s.hasAuthoritativeIndexCatalog() {
			if execMetaEarly != nil && execMetaEarly.httpReq != nil && !execMetaEarly.skipTargetRBAC {
				if _, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(execMetaEarly.httpReq, rawIndexPattern, nil, []string{"read", "manage", "all"}); rbacSt != 0 {
					return nil, rbacSt, rbacET, rbacER
				}
			}
			if req != nil {
				var httpReqEarly *http.Request
				if execMetaEarly != nil {
					httpReqEarly = execMetaEarly.httpReq
				}
				hasScrollEarly := httpReqEarly != nil && httpReqEarly.URL != nil && httpReqEarly.URL.Query().Has("scroll")
				if limSt, limType, limReason := s.validateSearchLimitsAndParamsR62Search(ctx, httpReqEarly, req, nil, nil, hasScrollEarly); limSt != 0 {
					return nil, limSt, limType, limReason
				}
			}
			emptyResp := buildESResponse(rawIndexPattern, nil, req, nil, nil, 1, nil)
			emptyResp["_shards"] = map[string]any{"total": 0, "successful": 0, "skipped": 0, "failed": 0}
			return emptyResp, http.StatusOK, "", ""
		}
		targets = []string{s.resolveIndexName(rawIndexPattern)}
	}
	if execMetaEarly != nil && execMetaEarly.httpReq != nil && !execMetaEarly.skipTargetRBAC {
		var rbacSt int
		var rbacET, rbacER string
		targets, rbacSt, rbacET, rbacER = s.filterAuthorizedTargetsStatusR68(execMetaEarly.httpReq, rawIndexPattern, targets, []string{"read", "manage", "all"})
		if rbacSt != 0 {
			return nil, rbacSt, rbacET, rbacER
		}
		if len(targets) == 0 {
			emptyResp := buildESResponse(rawIndexPattern, nil, req, nil, nil, 1, nil)
			emptyResp["_shards"] = map[string]any{"total": 0, "successful": 0, "skipped": 0, "failed": 0}
			return emptyResp, http.StatusOK, "", ""
		}
	}

	execMeta := searchExecMetaFromCtxR61Search(ctx)
	var httpReq *http.Request
	var rawSearchBody []byte
	if execMeta != nil {
		httpReq = execMeta.httpReq
		rawSearchBody = execMeta.rawBody
	}
	isES8 := s.isES8Mode(httpReq)
	if execMeta != nil {
		isES8 = execMeta.isES8
	}

	rawSchemasForVal := make([]*schema.IndexSchema, 0, len(targets))
	rawSchemaTargetsR66 := make([]string, 0, len(targets))
	customSettingsByIdx := make(map[string]map[string]any, len(targets))
	s.mu.RLock()
	for _, tName := range targets {
		if snap := extractIndexSearchLimitsSnapshotR97(s.indexCustomSettings[tName]); !snap.isEmpty() {
			customSettingsByIdx[tName] = snap.toSettingsMap()
		}
	}
	s.mu.RUnlock()
	for _, tName := range targets {
		sc := s.getOrCompileReadOnlySchema(ctx, tName)
		if sc != nil {
			if execMeta != nil && execMeta.forceSyntheticSource && !sc.SyntheticSource {
				cpSc := *sc
				cpSc.SyntheticSource = true
				sc = &cpSc
			}
			rawSchemasForVal = append(rawSchemasForVal, sc)
			rawSchemaTargetsR66 = append(rawSchemaTargetsR66, tName)
		}
	}
	searchScope := newActiveSearchScopeR63(ctx, s, rawSearchBody, req)
	ctx = withActiveSearchScopeR63(ctx, searchScope)
	if httpReq != nil {
		httpReq = httpReq.WithContext(ctx)
	}

	var dsFailedIdxMapR66 map[string]error
	var topHitsSortFailedIdxMapR66 map[string]error
	allowPartialSearchResults := httpReq == nil || httpReq.URL == nil || !strings.EqualFold(strings.TrimSpace(httpReq.URL.Query().Get("allow_partial_search_results")), "false")
	if req != nil {
		if req.HasStoredFieldsNone() && len(req.Fields) > 0 {
			return nil, http.StatusBadRequest, "action_request_validation_exception",
				"Validation Failed: 1: Cannot specify both [fields] and [stored_fields: _none_];"
		}
		hasScrollReq := httpReq != nil && httpReq.URL != nil && httpReq.URL.Query().Has("scroll")
		if limSt, limType, limReason := s.validateSearchLimitsAndParamsR62Search(ctx, httpReq, req, rawSchemasForVal, customSettingsByIdx, hasScrollReq); limSt != 0 {
			return nil, limSt, limType, limReason
		}
		if req.Slice != nil {
			if req.Slice.ID < 0 || req.Slice.Max <= 1 || req.Slice.ID >= req.Slice.Max {
				return nil, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("invalid slice: id [%d] must be >= 0 and < max [%d] (with max > 1)", req.Slice.ID, req.Slice.Max)
			}
			if slSt, slType, slReason := validateSearchSliceMaxPerScrollR62Search(req, customSettingsByIdx); slSt != 0 {
				return nil, slSt, slType, slReason
			}
		}
		if len(targets) == 1 {
			var pSc *schema.IndexSchema
			if len(rawSchemasForVal) > 0 {
				pSc = rawSchemasForVal[0]
			}
			req = s.applyIndexDefaultSortR62Search(targets[0], pSc, req)
		}
		expectedSortLen := len(req.Sort)
		if req.PIT != nil && expectedSortLen > 0 {
			lastF := req.Sort[expectedSortLen-1].Entry.Field
			if (lastF == "_shard_doc" || lastF == "_id") && len(req.SearchAfter) == expectedSortLen-1 {
				expectedSortLen--
			}
		}
		if len(req.SearchAfter) > 0 && expectedSortLen > 0 && len(req.SearchAfter) < expectedSortLen {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("search_after has %d value(s) but sort has %d field(s)", len(req.SearchAfter), expectedSortLen)
		}
		if pipeSt, pipeType, pipeReason := validatePipelineAndSamplerAggsR61Search(req.EffectiveAggs()); pipeSt != 0 {
			return nil, pipeSt, pipeType, pipeReason
		}
		if spSt, spType, spReason := validateSpatialAndTimeSeriesAggTreeR64(req.EffectiveAggs(), false); spSt != 0 {
			return nil, spSt, spType, spReason
		}
		var rawAggsForDownsampleVal map[string]any
		needDownsampleAggVal := false
		if len(req.EffectiveAggs()) > 0 {
			for _, sc := range rawSchemasForVal {
				if sc == nil {
					continue
				}
				if schemaHasDownsampleFixedIntervalR66(sc) {
					needDownsampleAggVal = true
					break
				}
				for _, fb := range sc.Fields {
					if strings.EqualFold(fb.ESType, "aggregate_metric_double") {
						needDownsampleAggVal = true
						break
					}
				}
				if needDownsampleAggVal {
					break
				}
			}
		}
		if needDownsampleAggVal {
			if len(rawSearchBody) > 0 {
				var rawBodyMap map[string]any
				if json.Unmarshal(rawSearchBody, &rawBodyMap) == nil {
					if a, okA := rawBodyMap["aggs"].(map[string]any); okA && len(a) > 0 {
						rawAggsForDownsampleVal = a
					} else if a2, okA2 := rawBodyMap["aggregations"].(map[string]any); okA2 && len(a2) > 0 {
						rawAggsForDownsampleVal = a2
					}
				}
			}
			if rawAggsForDownsampleVal == nil {
				if b, mErr := json.Marshal(req.EffectiveAggs()); mErr == nil {
					_ = json.Unmarshal(b, &rawAggsForDownsampleVal)
				}
			}
		}
		dsFailedIdxMapR66 = make(map[string]error)
		var firstDSErrVal error
		for tIdx, sc := range rawSchemasForVal {
			if qErrSt, qErrType, qErrReason := validateGeoGridQueryFieldsR64(sc, req.Query); qErrSt != 0 {
				return nil, qErrSt, qErrType, qErrReason
			}
			if pfErrSt, pfErrType, pfErrReason := validateGeoGridQueryFieldsR64(sc, req.PostFilter); pfErrSt != 0 {
				return nil, pfErrSt, pfErrType, pfErrReason
			}
			if tsAggErr := validateTSDBPositionMetricAggsR63(sc, req.EffectiveAggs()); tsAggErr != nil {
				et, er := splitSchemaErrorPrefixR61CRUD(tsAggErr, "illegal_argument_exception")
				return nil, http.StatusBadRequest, et, er
			}
			if len(rawAggsForDownsampleVal) > 0 {
				if dsErrVal := ValidateDownsampleAggsSpecMapR64(rawAggsForDownsampleVal, sc); dsErrVal != nil {
					tName := ""
					if tIdx < len(rawSchemaTargetsR66) {
						tName = rawSchemaTargetsR66[tIdx]
					}
					if firstDSErrVal == nil {
						firstDSErrVal = dsErrVal
					}
					if tName != "" && allowPartialSearchResults && len(targets) > 1 {
						dsFailedIdxMapR66[tName] = dsErrVal
					} else {
						var dsErr *DownsampleAggValidationErrorR64
						if errors.As(dsErrVal, &dsErr) && dsErr != nil {
							return nil, dsErr.Status, dsErr.Type, dsErr.Reason
						}
						return nil, http.StatusBadRequest, "unsupported_aggregation_on_downsampled_index", dsErrVal.Error()
					}
				}
			}
		}
		if len(dsFailedIdxMapR66) > 0 && len(dsFailedIdxMapR66) >= len(targets) && firstDSErrVal != nil {
			var dsErr *DownsampleAggValidationErrorR64
			if errors.As(firstDSErrVal, &dsErr) && dsErr != nil {
				return nil, dsErr.Status, dsErr.Type, dsErr.Reason
			}
			return nil, http.StatusBadRequest, "unsupported_aggregation_on_downsampled_index", firstDSErrVal.Error()
		}
		if errMsg := validatePipelineAggs(req.EffectiveAggs()); errMsg != "" {
			pipeErrType := "illegal_argument_exception"
			if strings.HasPrefix(errMsg, "Validation Failed:") {
				pipeErrType = "action_request_validation_exception"
			}
			return nil, http.StatusBadRequest, pipeErrType, errMsg
		}
		if hlSt, hlType, hlReason := validateHighlightRequestR61Search(req, rawSchemasForVal, customSettingsByIdx); hlSt != 0 {
			return nil, hlSt, hlType, hlReason
		}
		if smSt, smType, smReason := validateScriptedMetricAllowListR62Search(s, req.EffectiveAggs()); smSt != 0 {
			return nil, smSt, smType, smReason
		}
		if missingID := s.validateStoredScriptsInSearchRequest(req); missingID != "" {
			return nil, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("cannot execute stored script [%s] because it does not exist", missingID)
		}
		s.resolveStoredScriptsInSearchRequest(req)
		defaultScriptIdx := "_index"
		if len(targets) > 0 && targets[0] != "" {
			defaultScriptIdx = targets[0]
		}
		if scSt, scPayload := compileValidateQueryScriptScoreR61Search(defaultScriptIdx, req.Query); scSt != 0 {
			if execMeta != nil {
				execMeta.errPayload = scPayload
			}
			return nil, scSt, "search_phase_execution_exception", "all shards failed"
		}
		if scSt, scPayload := compileValidateQueryScriptScoreR61Search(defaultScriptIdx, req.PostFilter); scSt != 0 {
			if execMeta != nil {
				execMeta.errPayload = scPayload
			}
			return nil, scSt, "search_phase_execution_exception", "all shards failed"
		}
		if len(req.ScriptFields) > 0 {
			if _, sfSt, sfPayload := evalSearchScriptFieldsR61Search(s, httpReq, nil, nil, req); sfSt != 0 {
				if execMeta != nil {
					execMeta.errPayload = sfPayload
				}
				return nil, sfSt, "search_phase_execution_exception", "all shards failed"
			}
		}
		if err := validateSearchRequestScriptsLazyR62(req, true); err != nil {
			return nil, http.StatusBadRequest, "search_phase_execution_exception", err.Error()
		}
		if hasTermsLookupInSearchRequest(req) {
			if tlSt, tlType, tlReason := s.validateTermsLookupsExistForReqR81(httpReq, req); tlSt != 0 {
				return nil, tlSt, tlType, tlReason
			}
			req = s.resolveTermsLookupsInSearchRequest(ctx, req)
		}
	}
	aliasFilters = s.resolveTermsLookupsInAliasFilters(ctx, aliasFilters)
	dlsHTTPReq := httpReq
	if dlsHTTPReq != nil && strings.TrimSpace(rawIndexPattern) != "" && (execMetaEarly == nil || !execMetaEarly.skipTargetRBAC) {
		dlsHTTPReq = dlsHTTPReq.WithContext(withRequestedTargetCtxR71(dlsHTTPReq.Context(), rawIndexPattern))
	}
	aliasFilters = s.applyDynamicDLSFiltersR67(dlsHTTPReq, targets, aliasFilters)
	flsRules := s.resolveFLSRulesForRequestR70(dlsHTTPReq, targets)
	var reqRouting string
	if req != nil {
		reqRouting = strings.TrimSpace(req.Routing)
	}
	aliasFilters = s.applySearchRoutingToAliasFilters(rawIndexPattern, targets, reqRouting, aliasFilters)
	if req != nil && req.PIT != nil {
		aliasFilters = s.applyPITContextFilters(req.PIT.ID, targets, aliasFilters)
	}
	if req != nil && hasSpecialLookupInSearchRequest(req) {
		defaultScriptIdx := "_index"
		if len(targets) > 0 && targets[0] != "" {
			defaultScriptIdx = targets[0]
		}
		if hasJoiningQueryInSearchRequestR62Search(req) {
			var pSc *schema.IndexSchema
			if len(rawSchemasForVal) > 0 {
				pSc = rawSchemasForVal[0]
			}
			if s.effectiveTranspileOptsForIndexR62Search(httpReq, defaultScriptIdx, pSc, req.RuntimeMappings).DisallowExpensiveQueries {
				return nil, http.StatusBadRequest, "search_phase_execution_exception",
					"all_shards_failed|illegal_argument_exception|[joining] queries cannot be executed when 'search.allow_expensive_queries' is set to false."
			}
		}
		if err := s.preResolveSpecialQueriesInSearchRequestWithFiltersR97(ctx, targets, aliasFilters, rawIndexPattern, req); err != nil {
			return nil, http.StatusBadRequest, "search_phase_execution_exception", err.Error()
		}
	}

	bypassCache := (execMeta != nil && (execMeta.forceSyntheticSource || execMeta.includeNamedQueriesScore)) ||
		(req != nil && (req.Profile || req.PIT != nil)) ||
		(httpReq != nil && httpReq.URL != nil && (httpReq.URL.Query().Has("pre_filter_shard_size") || httpReq.URL.Query().Has("batched_reduce_size")))

	cacheTargets := targets
	aliasHasNow := false
	if len(aliasFilters) > 0 || (rawIndexPattern != "" && rawIndexPattern != strings.Join(targets, ",")) {
		cacheTargets = make([]string, 0, len(targets)+1)
		cacheTargets = append(cacheTargets, "__alias_raw:"+rawIndexPattern)
		for _, t := range targets {
			if af := aliasFilters[t]; af != nil {
				if queryContainsNow(af) {
					aliasHasNow = true
				}
				if afBytes, err := json.Marshal(af); err == nil {
					cacheTargets = append(cacheTargets, t+"\x00af:"+string(afBytes))
					continue
				}
			}
			cacheTargets = append(cacheTargets, t)
		}
	}
	shardReqCacheEnabled := s.isShardRequestCacheEnabledForSearchR63(httpReq, targets, req, rawSearchBody, aliasHasNow, bypassCache)
	var shardReqCacheKey string
	var shardReqCacheStartGen uint64
	var queryCacheAuthScope string
	var queryCacheDigest QueryCacheDigestKeyR80
	var preAuthDigest string
	if execMeta != nil {
		preAuthDigest = execMeta.precomputedAuthDigest
	}
	if shardReqCacheEnabled {
		shardReqCacheStartGen = s.shardRequestCacheGenR84()
		shardReqCacheKey = s.buildShardRequestCacheKeyWithAuthR71(httpReq, preAuthDigest, cacheTargets, targets, req, rawSearchBody)
		if cachedRaw, cachedUnindexed, hit := s.lookupAndRecordShardRequestCacheRawR77(shardReqCacheKey, targets); hit {
			if len(cachedUnindexed) > 0 && len(targets) > 0 {
				threshold := s.getAutoPromoteThreshold()
				toPromote := s.slowTracker.recordWithThreshold(SlowQueryEntry{
					Timestamp:              time.Now().UTC().Format(time.RFC3339),
					Index:                  targets[0],
					TookMs:                 1,
					UnindexedVariantFields: cachedUnindexed,
				}, threshold)
				for _, fieldToPromote := range toPromote {
					s.scheduleAutoPromoteFieldR73(targets[0], fieldToPromote)
				}
			}
			if execMeta != nil && execMeta.allowRawCacheJSON && (req == nil || req.PIT == nil) {
				execMeta.cachedRawJSON = cachedRaw
				return nil, http.StatusOK, "", ""
			}
			var cachedResp map[string]any
			dec := json.NewDecoder(bytes.NewReader(cachedRaw))
			dec.UseNumber()
			if err := dec.Decode(&cachedResp); err == nil && cachedResp != nil {
				cachedResp["took"] = int64(1)
				return cachedResp, http.StatusOK, "", ""
			}
		}
	} else if !aliasHasNow && !bypassCache && s.queryCache != nil && s.queryCache.Enabled() {
		queryCacheAuthScope = preAuthDigest
		if queryCacheAuthScope == "" {
			queryCacheAuthScope = s.buildQueryCacheAuthScopeR66(httpReq)
		}
		queryCacheDigest = s.queryCache.BuildKeyDigestForAuthWithParams(cacheTargets, req, queryCacheAuthScope, nil)
		if execMeta != nil && execMeta.allowRawCacheJSON && (req == nil || req.PIT == nil) {
			if cachedRaw, cachedUnindexed, hit := s.queryCache.GetRawByDigestWithMeta(queryCacheDigest); hit {
				if len(cachedUnindexed) > 0 && len(targets) > 0 {
					threshold := s.getAutoPromoteThreshold()
					toPromote := s.slowTracker.recordWithThreshold(SlowQueryEntry{
						Timestamp:              time.Now().UTC().Format(time.RFC3339),
						Index:                  targets[0],
						TookMs:                 1,
						UnindexedVariantFields: cachedUnindexed,
					}, threshold)
					for _, fieldToPromote := range toPromote {
						s.scheduleAutoPromoteFieldR73(targets[0], fieldToPromote)
					}
				}
				execMeta.cachedRawJSON = cachedRaw
				return nil, http.StatusOK, "", ""
			}
		} else if cachedResp, cachedUnindexed, hit := s.queryCache.GetByDigestWithMeta(queryCacheDigest); hit {
			cachedResp["took"] = int64(1)
			if len(cachedUnindexed) > 0 && len(targets) > 0 {
				threshold := s.getAutoPromoteThreshold()
				toPromote := s.slowTracker.recordWithThreshold(SlowQueryEntry{
					Timestamp:              time.Now().UTC().Format(time.RFC3339),
					Index:                  targets[0],
					TookMs:                 1,
					UnindexedVariantFields: cachedUnindexed,
				}, threshold)
				for _, fieldToPromote := range toPromote {
					s.scheduleAutoPromoteFieldR73(targets[0], fieldToPromote)
				}
			}
			return cachedResp, http.StatusOK, "", ""
		}
	}

	if req != nil && req.Retriever != nil && req.Retriever.Rule != nil {
		return s.executeRuleRetrieverSearchR74(ctx, httpReq, rawIndexPattern, targets, req, start)
	}
	if req != nil && req.Retriever != nil && req.Retriever.TextSimilarityReranker != nil {
		return s.executeTextSimilarityRerankerSearchR70(ctx, httpReq, rawIndexPattern, targets, req, start)
	}
	if req != nil && req.Retriever != nil && req.Retriever.Linear != nil {
		return s.executeLinearRetrieverSearchR72(ctx, httpReq, rawIndexPattern, targets, req, start)
	}
	if hyb, extraFilter, hasHyb := extractHybridFromQueryR73(req.Query); hasHyb {
		reqCopy := *req
		hybCopy := *hyb
		if extraFilter != nil {
			if hybCopy.Filter != nil {
				combined := esast.Query{
					Bool: &esast.BoolQuery{
						Filter: esast.QuerySlice{*hybCopy.Filter, *extraFilter},
					},
				}
				hybCopy.Filter = &combined
			} else {
				hybCopy.Filter = extraFilter
			}
		}
		reqCopy.Query = &esast.Query{Hybrid: &hybCopy}
		return s.executeHybridQuerySearchR72(ctx, httpReq, rawIndexPattern, targets, &reqCopy, start)
	}
	if req != nil && req.Rank != nil && req.Rank.RRF != nil {
		return s.executeRRFSearchR62Search(ctx, httpReq, rawIndexPattern, targets, req, start)
	}
	if req != nil && len(req.EffectiveAggs()) > 0 {
		if eType, eReason, hasErr := validateTermsOrderPathsR65(s, req.EffectiveAggs()); hasErr {
			return nil, http.StatusBadRequest, eType, eReason
		}
	}

	from := 0
	if req.From != nil && *req.From > 0 && len(req.SearchAfter) == 0 {
		from = *req.From
	}
	size := 10
	if req.Size != nil {
		size = *req.Size
	}
	combinedRuntimeFields := make(map[string]esast.FieldProperty, len(req.RuntimeMappings))
	for k, v := range req.RuntimeMappings {
		combinedRuntimeFields[k] = v
	}
	rawSchemasByIdxR78 := make(map[string]*schema.IndexSchema, len(rawSchemasForVal))
	for i, sc := range rawSchemasForVal {
		if sc != nil && i < len(rawSchemaTargetsR66) {
			rawSchemasByIdxR78[rawSchemaTargetsR66[i]] = sc
			if sc.RawMapping != nil {
				for k, v := range sc.RawMapping.Runtime {
					if _, exists := combinedRuntimeFields[k]; !exists {
						combinedRuntimeFields[k] = v
					}
				}
			}
		}
	}
	var autoDateIntervalsR78 map[string]string
	reqHasRuntimeMappings := len(combinedRuntimeFields) > 0 && searchRequestUsesRuntimeFieldsR77(req, nil, aliasFilters, combinedRuntimeFields)
	if len(flsRules) == 0 && !reqHasRuntimeMappings && !queryHasRuntimeScript(req.Query) && !aliasFiltersHaveRuntimeScript(aliasFilters) &&
		!queryHasRuntimeScript(req.PostFilter) && !sortsHaveScript(req.Sort) && !searchReqNeedsSpatialEvalR64(targets, rawSchemasForVal, req, aliasFilters) &&
		!aggsHaveRuntimeScript(req.EffectiveAggs()) && !aggsHaveTSDBCounterRateR66(rawSchemasForVal, req.EffectiveAggs()) &&
		!aggsHaveStringStatsR65(req.EffectiveAggs()) && !aggsHaveHDRPercentilesRound60(req.EffectiveAggs()) &&
		!aggsHaveCumulativeCardinalityR65(req.EffectiveAggs()) && (!schemasHaveDocCountOrDownsampleR66(rawSchemasForVal) || len(req.EffectiveAggs()) == 0) {
		if rwReq, ivs := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, httpReq, targets, req, aliasFilters, rawSchemasByIdxR78); rwReq != nil {
			req = rwReq
			autoDateIntervalsR78 = ivs
		}
	}
	canPushSliceR78 := req.Slice != nil && s.canPushSliceRequestR78(targets, rawSchemasByIdxR78, req)
	needsRuntimeScriptEval := (req.Slice != nil && !canPushSliceR78) || reqHasRuntimeMappings || queryHasRuntimeScript(req.Query) || aliasFiltersHaveRuntimeScript(aliasFilters) || queryHasRuntimeScript(req.PostFilter) || sortsHaveScript(req.Sort) || aggsHaveRuntimeScript(req.EffectiveAggs()) || aggsHaveTSDBCounterRateR66(rawSchemasForVal, req.EffectiveAggs()) || aggsHaveAutoDateOrSignificantTextR62Search(req.EffectiveAggs()) || aggsHaveStringStatsR65(req.EffectiveAggs()) || aggsHaveHDRPercentilesRound60(req.EffectiveAggs()) || aggsHaveCumulativeCardinalityR65(req.EffectiveAggs()) || (schemasHaveDocCountOrDownsampleR66(rawSchemasForVal) && len(req.EffectiveAggs()) > 0) || searchReqNeedsSpatialEvalR64(targets, rawSchemasForVal, req, aliasFilters) || queryHasMinScore(req.Query) || aliasFiltersHaveMinScore(aliasFilters) || (req.MinScore != nil && ((size == 0 && queryUsesFulltextBM25ScoringR78(req.Query)) || queryHasRuntimeScript(req.Query) || aliasFiltersHaveRuntimeScript(aliasFilters) || queryHasNestedScoring(req.Query) || len(req.IndicesBoost) > 0)) || (queryHasNestedScoring(req.Query) && (req.Collapse != nil || len(req.SearchAfter) > 0))

	var allHits []HitRow
	var allFetchedHits []HitRow
	var allPostFilterHits []HitRow
	var allAggRows []AggRow
	var totalHitsSum int64
	var totalQueryHitsSum int64
	var collapseMaxScore float64
	var hasCollapseMaxScore bool
	perIdxQueryTotal := make(map[string]int64, len(targets))
	hasIdxTermsZero := req != nil && aggsHaveIndexTermsMinDocCountZeroR64(req.EffectiveAggs())
	perIdxHasDocs := make(map[string]bool, len(targets))
	var terminatedEarly bool
	var singleTargetPushedOffset bool
	var primarySchema *schema.IndexSchema
	schemasByIndex := make(map[string]*schema.IndexSchema, len(targets))
	var allUnindexedFields []string
	seenUnindexed := make(map[string]struct{})
	rescoreWin := maxRescoreWindow(req, from+size)
	rawSchemasByIdxR65 := make(map[string]*schema.IndexSchema, len(targets))
	for _, tName := range targets {
		rawSchemasByIdxR65[tName] = s.getOrCompileReadOnlySchema(ctx, tName)
	}
	vtFailedMapR65 := detectCrossIndexTermsValueTypeShardFailureMapR65(targets, rawSchemasByIdxR65, req.EffectiveAggs())
	if thFailed, thFirstErr := detectCrossIndexTopHitsSortShardFailureMapR66(s, targets, rawSchemasByIdxR65, req); len(thFailed) > 0 {
		if !allowPartialSearchResults || len(thFailed) >= len(targets) {
			return nil, http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|illegal_argument_exception|" + thFirstErr.Error()
		}
		topHitsSortFailedIdxMapR66 = thFailed
	}
	if msErrMsg := validateMatrixStatsCrossIndexFieldsR66(s, targets, rawSchemasByIdxR65, req, req.EffectiveAggs()); msErrMsg != "" {
		return nil, http.StatusBadRequest, "search_phase_execution_exception", msErrMsg
	}
	s.populateSparseVectorPruningPartitionsWithFiltersR98(ctx, targets, aliasFilters, rawSchemasByIdxR65, req)

	type targetSearchResR68 struct {
		indexName           string
		rawIdxSchema        *schema.IndexSchema
		idxSchema           *schema.IndexSchema
		skippedByFailure    bool
		hits                []HitRow
		fetchedHits         []HitRow
		postFilterHits      []HitRow
		aggRows             []AggRow
		unindexedFields     []string
		idxTotal            int64
		idxQueryTotal       int64
		idxHasDocs          bool
		terminatedEarly     bool
		pushedOffset        bool
		collapseMaxScore    float64
		hasCollapseMaxScore bool
		hasSlowEntry        bool
		slowEntry           SlowQueryEntry
		errStatus           int
		errType             string
		errReason           string
		errPayload          map[string]any
	}
	var rawHistBounds map[string]transpiler.RawHistParamStrings
	if searchScope != nil && len(searchScope.rawBody) > 0 && len(req.EffectiveAggs()) > 0 && bytes.Contains(searchScope.rawBody, []byte("histogram")) {
		rawHistBounds = extractRawHistBoundsFromBodyR65(searchScope.rawBody)
	}
	runTarget := func(targetCtx context.Context, indexName string) (out targetSearchResR68) {
		out.indexName = indexName
		errRes := func(st int, et, er string, payload map[string]any) targetSearchResR68 {
			out.errStatus = st
			out.errType = et
			out.errReason = er
			out.errPayload = payload
			return out
		}
		rawIdxSchema := s.getOrCompileReadOnlySchema(targetCtx, indexName)
		out.rawIdxSchema = rawIdxSchema
		if req != nil && req.Source != nil && !req.Source.Disabled && isIndexSourceDisabledRound59(rawIdxSchema) {
			return errRes(http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("unable to fetch fields from _source field: _source is disabled in the mappings for index [%s]", indexName), nil)
		}
		if len(req.RuntimeMappings) > 0 && rawIdxSchema != nil {
			if rawIdxSchema.IndexMode == "time_series" {
				if tsRPErr := schema.ValidateTSDBRuntimeFieldsRoutingPath(rawIdxSchema.RoutingPath, req.RuntimeMappings); tsRPErr != nil {
					eType, eReason := splitESExceptionErrorR61Search(tsRPErr, "illegal_argument_exception")
					return errRes(http.StatusBadRequest, eType, eReason, nil)
				}
			}
			if tsShErr := schema.ValidateTSDBRuntimeShadowing(rawIdxSchema, req.RuntimeMappings); tsShErr != nil {
				eType, eReason := splitESExceptionErrorR61Search(tsShErr, "illegal_argument_exception")
				return errRes(http.StatusBadRequest, eType, eReason, nil)
			}
		}
		if rtValErr := ValidateRuntimeMappingsPainlessRound61(rawIdxSchema, req.RuntimeMappings); rtValErr != nil {
			var compErr *painless.ScriptCompileError
			if errors.As(rtValErr, &compErr) && compErr != nil {
				st, payload := FormatScriptFieldsPhaseErrorRound61(indexName, "", "", rtValErr)
				return errRes(st, "search_phase_execution_exception", "all shards failed", payload)
			}
			eType, eReason := splitESExceptionErrorR61Search(rtValErr, "script_exception")
			return errRes(http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|"+eType+"|"+eReason, nil)
		}
		idxSchema := s.augmentSchemaWithRuntimeMappings(rawIdxSchema, req.RuntimeMappings)
		effRT := effectiveRuntimeMappings(rawIdxSchema, req.RuntimeMappings)
		hasRuntimeMappings := len(effRT) > 0 && searchRequestUsesRuntimeFieldsR77(req, aliasFilters[indexName], nil, effRT)
		out.idxSchema = idxSchema
		if vtFailedMapR65[indexName] != "" {
			out.skippedByFailure = true
			return out
		}
		if _, dsFailed := dsFailedIdxMapR66[indexName]; dsFailed {
			out.skippedByFailure = true
			return out
		}
		if _, thFailed := topHitsSortFailedIdxMapR66[indexName]; thFailed {
			out.skippedByFailure = true
			return out
		}
		effWinSize := size
		if effWinSize < 0 {
			effWinSize = 0
		}
		maxWin := transpiler.DefaultMaxResultWindow
		if s.transpileOpts.MaxResultWindow > 0 {
			maxWin = s.transpileOpts.MaxResultWindow
		}
		if idxSchema != nil && idxSchema.MaxResultWindow > 0 {
			maxWin = idxSchema.MaxResultWindow
		}
		if len(req.SearchAfter) == 0 && from+effWinSize > maxWin {
			return errRes(http.StatusBadRequest, "search_phase_execution_exception",
				fmt.Sprintf("illegal_argument_exception: Result window is too large, from + size must be less than or equal to: [%d] but was [%d]. See the scroll api for a more efficient way to request large data sets. This limit can be set by changing the [index.max_result_window] index level setting.", maxWin, from+effWinSize), nil)
		}
		if rescoreWin > maxWin {
			return errRes(http.StatusBadRequest, "search_phase_execution_exception",
				fmt.Sprintf("illegal_argument_exception: Rescore window [%d] is too large. It must be less than [%d].", rescoreWin, maxWin), nil)
		}
		flsBaseReq := req
		if len(flsRules) > 0 && req != nil {
			flsBaseReq = redactSearchRequestForFLSR74(req, indexName, flsRules, nil)
		}
		idxNeedsSpatial := queryNeedsRuntimeSpatialEvalR64(flsBaseReq.Query, idxSchema) || queryNeedsRuntimeSpatialEvalR64(aliasFilters[indexName], idxSchema) || queryNeedsRuntimeSpatialEvalR64(flsBaseReq.PostFilter, idxSchema)
		subReq := *flsBaseReq
		var rtNames map[string]struct{}
		if len(effRT) > 0 {
			rtNames = make(map[string]struct{}, len(effRT))
			for rk := range effRT {
				if rk != "" {
					rtNames[rk] = struct{}{}
				}
			}
		}
		var indexRTNames map[string]struct{}
		if rawIdxSchema != nil && rawIdxSchema.RawMapping != nil && len(rawIdxSchema.RawMapping.Runtime) > 0 {
			indexRTNames = make(map[string]struct{}, len(rawIdxSchema.RawMapping.Runtime))
			for rk := range rawIdxSchema.RawMapping.Runtime {
				if rk != "" {
					indexRTNames[rk] = struct{}{}
				}
			}
		}
		if needsRuntimeScriptEval {
			zero := 0
			fetchAll := 10000
			subReq.From = &zero
			subReq.Size = &fetchAll
			subReq.SearchAfter = nil
			subReq.Collapse = nil
			subReq.PostFilter = nil
			subReq.MinScore = nil
			subReq.Slice = nil
			if hasRuntimeMappings {
				if aggsHaveTopMetricsR65(req.EffectiveAggs()) {
					valAggReq := esast.SearchRequest{
						Aggs:            req.EffectiveAggs(),
						RuntimeMappings: req.RuntimeMappings,
					}
					valTr := transpiler.NewTranspiler(rawIdxSchema, s.effectiveTranspileOptsForIndexR62Search(httpReq, indexName, rawIdxSchema, req.RuntimeMappings))
					if _, valErr := valTr.BuildSearchPlan(&valAggReq); valErr != nil {
						eType, eReason := splitESExceptionErrorR61Search(valErr, "illegal_argument_exception")
						return errRes(http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|"+eType+"|"+eReason, nil)
					}
				}
				prunedQ := pruneRuntimeClausesFromQueryR79(flsBaseReq.Query, rtNames)
				if idxNeedsSpatial {
					prunedQ = pruneSpatialClausesFromQueryR79(idxSchema, prunedQ)
				}
				subReq.Query = prunedQ
				subReq.Sort = nil
				subReq.Aggs = nil
				subReq.Aggregations = nil
			} else if idxNeedsSpatial {
				valReq := applyIndexAliasFilter(&subReq, aliasFilters[indexName])
				valTr := transpiler.NewTranspiler(idxSchema, s.effectiveTranspileOptsForIndexR62Search(httpReq, indexName, idxSchema, req.RuntimeMappings))
				if _, valErr := valTr.BuildSearchPlan(valReq); valErr != nil {
					msg := rewriteTranspilerMaxRegexLengthErrorR63(valErr.Error())
					if msg != valErr.Error() || strings.HasPrefix(msg, "all_shards_failed|") {
						return errRes(http.StatusBadRequest, "search_phase_execution_exception", msg, nil)
					}
					eType, eReason := splitESExceptionErrorR61Search(valErr, "illegal_argument_exception")
					return errRes(http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|"+eType+"|"+eReason, nil)
				}
				subReq.Query = pruneSpatialClausesFromQueryR79(idxSchema, flsBaseReq.Query)
				subReq.PostFilter = pruneSpatialClausesFromQueryR79(idxSchema, flsBaseReq.PostFilter)
			}
		} else if len(targets) > 1 && size > 0 {
			zero := 0
			fetchSize := from + size
			if rescoreWin > fetchSize {
				fetchSize = rescoreWin
			}
			if queryHasNestedScoring(req.Query) && (len(req.Sort) == 0 || sortSpecsUseScore(req.Sort)) && fetchSize < 1000 {
				fetchSize = 1000
			}
			if rescoreWin > 0 {
				subReq.SearchAfter = nil
			}
			if req.Collapse != nil && req.Collapse.Field != "" {
				if rescoreWin > 0 {
					if fetchSize < 10000 {
						fetchSize = 10000
					}
					subReq.Collapse = nil
				} else if fetchSize < from+size+100 {
					fetchSize = from + size + 100
				}
				subReq.SearchAfter = nil
			}
			subReq.From = &zero
			subReq.Size = &fetchSize
		} else if len(targets) == 1 && rescoreWin > 0 && size > 0 {
			zero := 0
			fetchSize := from + size
			if rescoreWin > fetchSize {
				fetchSize = rescoreWin
			}
			if queryHasNestedScoring(req.Query) && (len(req.Sort) == 0 || sortSpecsUseScore(req.Sort)) && fetchSize < 1000 {
				fetchSize = 1000
			}
			if req.Collapse != nil && req.Collapse.Field != "" {
				if fetchSize < 10000 {
					fetchSize = 10000
				}
				subReq.Collapse = nil
			}
			subReq.SearchAfter = nil
			subReq.From = &zero
			subReq.Size = &fetchSize
		} else if len(targets) == 1 && (from > 0 || queryHasNestedScoring(req.Query)) && size > 0 && len(req.SearchAfter) == 0 && req.TerminateAfter == nil {
			effOffsetSorts := transpiler.EffectiveSortsForRequest(req)
			trackScoresOffset := req != nil && req.TrackScores != nil && *req.TrackScores
			omitScoresOffset := len(effOffsetSorts) > 0 && !sortSpecsUseScore(effOffsetSorts) && !trackScoresOffset
			canPushSingleOffset := from > 0 &&
				!queryHasNestedScoring(req.Query) &&
				!queryHasRuntimeScript(req.Query) &&
				(omitScoresOffset || req.Query == nil || isPureMatchAllQueryR64(req.Query)) &&
				req.MinScore == nil &&
				req.Collapse == nil &&
				len(req.KNN) == 0 &&
				rescoreWin == 0 &&
				req.PostFilter == nil &&
				len(req.IndicesBoost) == 0 &&
				len(s.getUnrefreshedDocsForIndex(indexName)) == 0 &&
				len(req.Suggest) == 0 &&
				!req.Profile &&
				len(req.EffectiveAggs()) == 0
			if canPushSingleOffset {
				fromCopy := from
				sizeCopy := size
				subReq.From = &fromCopy
				subReq.Size = &sizeCopy
				out.pushedOffset = true
			} else {
				zero := 0
				fetchSize := from + size
				if queryHasNestedScoring(req.Query) && (len(req.Sort) == 0 || sortSpecsUseScore(req.Sort)) && fetchSize < 1000 {
					fetchSize = 1000
				}
				subReq.From = &zero
				subReq.Size = &fetchSize
			}
		}
		if len(subReq.Sort) == 0 && s.isSnapshotIndexWithDateTimestampR68(indexName, rawIdxSchema) {
			subReq.Sort = []esast.SortSpec{{
				Entry: esast.SortFieldSpec{
					Field:   "@timestamp",
					Order:   "desc",
					Missing: "_last",
				},
			}}
		}
		var subReqPtr *esast.SearchRequest
		if hasRuntimeMappings || idxNeedsSpatial {
			if af := aliasFilters[indexName]; af != nil &&
				!queryHasRuntimeScript(af) &&
				!queryUsesRuntimeFieldR77(af, indexRTNames) &&
				!queryHasSpatialLeafR64(af) &&
				!queryNeedsRuntimeSpatialEvalR64(af, idxSchema) {
				subReqPtr = applyIndexAliasFilter(&subReq, af)
			} else {
				subReqPtr = &subReq
			}
		} else {
			subReqPtr = applyIndexAliasFilter(&subReq, aliasFilters[indexName])
		}

		idxStart := time.Now()
		sqlSchema := idxSchema
		if hasRuntimeMappings {
			sqlSchema = rawIdxSchema
		}
		trOpts := s.effectiveTranspileOptsForIndexR62Search(httpReq, indexName, sqlSchema, req.RuntimeMappings)
		trOpts.CallerSize = size
		if len(rawHistBounds) > 0 {
			trOpts.RawHistBounds = rawHistBounds
		}
		if subReqPtr != nil && subReqPtr.Size != nil && *subReqPtr.Size > maxWin {
			if sqlSchema != nil && sqlSchema.MaxResultWindow > 0 {
				schemaCopy := *sqlSchema
				schemaCopy.MaxResultWindow = 0
				sqlSchema = &schemaCopy
			}
			if *subReqPtr.Size > trOpts.MaxResultWindow {
				trOpts.MaxResultWindow = *subReqPtr.Size
			}
		}
		s.populateCorpusBM25StatsIfNeededR66(targetCtx, sqlSchema, subReqPtr, &trOpts)
		trOpts.MultiIndex = len(targets) > 1
		_, hasFLS := flsRules[indexName]
		if subReqPtr != nil && subReqPtr.Source != nil && subReqPtr.Source.Disabled &&
			subReqPtr.Highlight == nil && len(subReqPtr.ScriptFields) == 0 &&
			len(subReqPtr.Fields) == 0 && subReqPtr.StoredFields == nil && len(subReqPtr.DocvalueFields) == 0 &&
			!hasRuntimeMappings && !idxNeedsSpatial && !needsRuntimeScriptEval &&
			subReqPtr.Collapse == nil && subReqPtr.PostFilter == nil && len(subReqPtr.Rescore) == 0 &&
			aliasFilters[indexName] == nil && !hasFLS &&
			(rawIdxSchema == nil || !rawIdxSchema.SyntheticSource) &&
			!subReqPtr.Explain && (req == nil || !req.Explain) &&
			len(subReqPtr.Suggest) == 0 && (req == nil || len(req.Suggest) == 0) &&
			subReqPtr.Slice == nil && (req == nil || req.Slice == nil) &&
			len(subReqPtr.EffectiveAggs()) == 0 && (req == nil || len(req.EffectiveAggs()) == 0) &&
			!queryNeedsSourceR80(subReqPtr.Query) && (req == nil || !queryNeedsSourceR80(req.Query)) &&
			!knnSliceNeedsSourceR80(subReqPtr.KNN) && (req == nil || !knnSliceNeedsSourceR80(req.KNN)) &&
			!queryHasNestedScoring(subReqPtr.Query) && (flsBaseReq == nil || !queryHasNestedScoring(flsBaseReq.Query)) &&
			!queryHasNamedClauses(subReqPtr.Query) && !knnSliceHasNamedClauses(subReqPtr.KNN) &&
			(req == nil || (!queryHasNamedClauses(req.Query) && !knnSliceHasNamedClauses(req.KNN))) &&
			(execMeta == nil || !execMeta.includeNamedQueriesScore) &&
			canSkipSourceForSortsR80(transpiler.EffectiveSortsForRequest(subReqPtr)) &&
			(req == nil || canSkipSourceForSortsR80(transpiler.EffectiveSortsForRequest(req))) {
			trOpts.SkipSourceColumn = true
		}
		tr := transpiler.NewTranspiler(sqlSchema, trOpts)
		plan, err := tr.BuildSearchPlan(subReqPtr)
		if err != nil {
			msg := rewriteTranspilerMaxRegexLengthErrorR63(err.Error())
			if msg != err.Error() || strings.HasPrefix(msg, "all_shards_failed|") {
				return errRes(http.StatusBadRequest, "search_phase_execution_exception", msg, nil)
			}
			eType, eReason := splitESExceptionErrorR61Search(err, "illegal_argument_exception")
			return errRes(http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|"+eType+"|"+eReason, nil)
		}
		if plan.NeedsRuntimeEval && (!needsRuntimeScriptEval || trOpts.SkipSourceColumn) {
			zeroRT := 0
			fetchAllRT := 10000
			if from+size > fetchAllRT {
				fetchAllRT = from + size
			}
			rtSubReq := *subReqPtr
			rtSubReq.From = &zeroRT
			rtSubReq.Size = &fetchAllRT
			rtSubReq.Collapse = nil
			rtSubReq.SearchAfter = nil
			rtSubReq.PostFilter = nil
			rtTrOpts := trOpts
			rtTrOpts.SkipSourceColumn = false
			if rtSubReq.Size != nil && *rtSubReq.Size > maxWin {
				if sqlSchema != nil && sqlSchema.MaxResultWindow > 0 {
					scCopy := *sqlSchema
					scCopy.MaxResultWindow = 0
					sqlSchema = &scCopy
				}
				if *rtSubReq.Size > rtTrOpts.MaxResultWindow {
					rtTrOpts.MaxResultWindow = *rtSubReq.Size
				}
			}
			rtTr := transpiler.NewTranspiler(sqlSchema, rtTrOpts)
			if rtPlan, rtErr := rtTr.BuildSearchPlan(&rtSubReq); rtErr == nil {
				plan = rtPlan
				tr = rtTr
				subReqPtr = &rtSubReq
				out.pushedOffset = false
			}
		}
		unindexedFieldsForPlan := plan.UnindexedVariantFields
		if hasRuntimeMappings && req != nil {
			origReq := *req
			zeroFrom := 0
			smallSize := 10
			origReq.From = &zeroFrom
			origReq.Size = &smallSize
			rawTrOpts := trOpts
			rawTrOpts.RuntimeMappings = nil
			if rawPlan, rawErr := transpiler.NewTranspiler(rawIdxSchema, rawTrOpts).BuildSearchPlan(&origReq); rawErr == nil {
				seenPlanUF := make(map[string]struct{}, len(unindexedFieldsForPlan))
				for _, uf := range unindexedFieldsForPlan {
					seenPlanUF[uf] = struct{}{}
				}
				for _, uf := range rawPlan.UnindexedVariantFields {
					cleanUF := strings.TrimSuffix(uf, ".keyword")
					if req.RuntimeMappings != nil {
						if _, isEphemeral := req.RuntimeMappings[cleanUF]; isEphemeral {
							continue
						}
					}
					if rawIdxSchema != nil && rawIdxSchema.RawMapping != nil && rawIdxSchema.RawMapping.Runtime != nil {
						if rtProp, isRt := rawIdxSchema.RawMapping.Runtime[cleanUF]; isRt && rtProp.Script != nil {
							continue
						}
					}
					if _, dup := seenPlanUF[uf]; !dup {
						seenPlanUF[uf] = struct{}{}
						unindexedFieldsForPlan = append(unindexedFieldsForPlan, uf)
					}
				}
			}
		}
		out.unindexedFields = unindexedFieldsForPlan

		hitsCtx := targetCtx
		if rawIdxSchema != nil && !rawIdxSchema.SyntheticSource && !rawIdxSchema.SourceDisabled() && !schemaHasDerivedDocFieldsR68(rawIdxSchema) {
			inc, exc := rawIdxSchema.SourceIncludesExcludes()
			if len(inc) == 0 && len(exc) == 0 {
				hitsCtx = WithSkipRawDocProjection(targetCtx, true)
			}
		}
		var (
			hits               []HitRow
			aggRows            []AggRow
			collapseMaxRows    []map[string]any
			saCountRows        []AggRow
			hitsErr            error
			aggsErr            error
			collapseMaxErr     error
			saCountErr         error
			saCountSQL         string
			fetchedSACountSync bool
		)
		effReqSorts := transpiler.EffectiveSortsForRequest(req)
		trackScoresReq := req != nil && req.TrackScores != nil && *req.TrackScores
		omitScoresReq := len(effReqSorts) > 0 && !sortSpecsUseScore(effReqSorts) && !trackScoresReq
		var rowsBackend SQLRowsBackend
		if plan.CollapseMaxScoreSQL != "" && !omitScoresReq && !needsRuntimeScriptEval {
			if rb, okRB := s.backend.(SQLRowsBackend); okRB {
				rowsBackend = rb
			}
		}
		needsParallelCount := len(req.SearchAfter) > 0 || strings.Contains(plan.HitsSQL, "CAST(-1 AS BIGINT) AS `_total_hits`")
		if needsParallelCount && plan.HitsSQL != "" && plan.AggsSQL == "" && req.ShouldTrackTotalHits() && !hasRuntimeMappings && !needsRuntimeScriptEval && !plan.NeedsRuntimeEval {
			if plan.TotalCountSQL != "" {
				saCountSQL = plan.TotalCountSQL
			} else {
				zeroCnt := 0
				cntReq := *subReqPtr
				cntReq.From = &zeroCnt
				cntReq.Size = &zeroCnt
				cntReq.SearchAfter = nil
				if cntPlan, cErr := tr.BuildSearchPlan(&cntReq); cErr == nil && cntPlan.AggsSQL != "" {
					saCountSQL = cntPlan.AggsSQL
				}
			}
		}
		if plan.HitsSQL != "" && (plan.AggsSQL != "" || rowsBackend != nil || saCountSQL != "") {
			qCtx, qCancel := context.WithCancel(targetCtx)
			qHitsCtx := WithSkipRawDocProjection(qCtx, true)
			if rawIdxSchema == nil || rawIdxSchema.SyntheticSource || rawIdxSchema.SourceDisabled() || schemaHasDerivedDocFieldsR68(rawIdxSchema) {
				qHitsCtx = qCtx
			} else {
				inc, exc := rawIdxSchema.SourceIncludesExcludes()
				if len(inc) > 0 || len(exc) > 0 {
					qHitsCtx = qCtx
				}
			}
			var wg sync.WaitGroup
			if plan.HitsSQL != "" {
				wg.Add(1)
				go func() {
					defer func() {
						if rec := recover(); rec != nil {
							hitsErr = fmt.Errorf("search worker panic: %v", rec)
							qCancel()
						}
						wg.Done()
					}()
					hits, hitsErr = s.backend.QueryHits(qHitsCtx, plan.HitsSQL)
					if hitsErr != nil && !isTableNotFoundError(hitsErr) {
						qCancel()
					}
				}()
			}
			hasQueryLevelFilterPre := req.Slice != nil || idxNeedsSpatial || queryHasRuntimeScript(req.Query) || queryHasRuntimeScript(aliasFilters[indexName]) || req.MinScore != nil || queryHasMinScore(req.Query) || queryHasMinScore(aliasFilters[indexName])
			skipInitialAggs := (needsRuntimeScriptEval && !hasRuntimeMappings && len(req.EffectiveAggs()) > 0 && hasQueryLevelFilterPre) || (plan.NeedsRuntimeEval && len(req.EffectiveAggs()) > 0)
			if plan.AggsSQL != "" && !skipInitialAggs {
				wg.Add(1)
				go func() {
					defer func() {
						if rec := recover(); rec != nil {
							aggsErr = fmt.Errorf("aggs worker panic: %v", rec)
							qCancel()
						}
						wg.Done()
					}()
					aggRows, aggsErr = s.backend.QueryAggs(qCtx, plan.AggsSQL)
					if aggsErr != nil && !isTableNotFoundError(aggsErr) {
						qCancel()
					}
				}()
			}
			if saCountSQL != "" {
				fetchedSACountSync = true
				wg.Add(1)
				go func() {
					defer func() {
						if rec := recover(); rec != nil {
							saCountErr = fmt.Errorf("sa_count worker panic: %v", rec)
							qCancel()
						}
						wg.Done()
					}()
					saCountRows, saCountErr = s.backend.QueryAggs(qCtx, saCountSQL)
					if saCountErr != nil && !isTableNotFoundError(saCountErr) {
						qCancel()
					}
				}()
			}
			if rowsBackend != nil {
				wg.Add(1)
				go func() {
					defer func() {
						if rec := recover(); rec != nil {
							collapseMaxErr = fmt.Errorf("collapse_max worker panic: %v", rec)
						}
						wg.Done()
					}()
					collapseMaxRows, collapseMaxErr = rowsBackend.QueryRows(qCtx, plan.CollapseMaxScoreSQL)
				}()
			}
			wg.Wait()
			qCancel()
		} else if s.backend != nil && plan.HitsSQL != "" {
			hits, hitsErr = s.backend.QueryHits(hitsCtx, plan.HitsSQL)
		} else if s.backend != nil && plan.AggsSQL != "" {
			aggRows, aggsErr = s.backend.QueryAggs(targetCtx, plan.AggsSQL)
		}

		if hitsErr != nil && !isTableNotFoundError(hitsErr) {
			return errRes(http.StatusInternalServerError, "doris_query_exception", hitsErr.Error(), nil)
		}
		if aggsErr != nil && !isTableNotFoundError(aggsErr) {
			return errRes(http.StatusInternalServerError, "doris_aggs_exception", aggsErr.Error(), nil)
		}
		if saCountErr != nil && !isTableNotFoundError(saCountErr) {
			return errRes(http.StatusInternalServerError, "doris_aggs_exception", saCountErr.Error(), nil)
		}
		if collapseMaxErr == nil && len(collapseMaxRows) > 0 {
			if cmScore, okCM := sqlRowValToFloat64R66(collapseMaxRows[0]["_overall_max_score"]); okCM {
				if idxBoost, hasIdxBoost := s.resolveIndexBoostFirstMatchR62Search(searchScope.rawBody, indexName, req.IndicesBoost); hasIdxBoost {
					cmScore *= idxBoost
				}
				if !out.hasCollapseMaxScore || cmScore > out.collapseMaxScore {
					out.collapseMaxScore = cmScore
					out.hasCollapseMaxScore = true
				}
			}
		}

		var idxTotal int64
		if len(hits) > 0 {
			s.mu.RLock()
			rm := s.docRouting[indexName]
			sm := s.docSeqNos[indexName]
			for i := range hits {
				if rm != nil {
					if rt := rm[hits[i].ID]; rt != "" {
						hits[i].Routing = rt
					}
				}
				if sm != nil {
					if seq, has := sm[hits[i].ID]; has {
						hits[i].SeqNo = seq
						continue
					}
				}
				if hits[i].Version > 0 {
					hits[i].SeqNo = hits[i].Version - 1
				}
			}
			s.mu.RUnlock()
		}
		for i := range hits {
			hits[i].Index = indexName
			hits[i].HasSeqNo = true
			hits[i].SearchScope = searchScope
			if len(req.SearchAfter) == 0 && hits[i].TotalHits > idxTotal {
				idxTotal = hits[i].TotalHits
			}
		}
		if hasRuntimeMappings {
			if af := aliasFilters[indexName]; af != nil && !queryUsesRuntimeFieldR77(af, indexRTNames) && !queryHasRuntimeScript(af) && len(hits) > 0 {
				kept := make([]HitRow, 0, len(hits))
				for _, h := range hits {
					if s.docMatchesAliasFilterWithSchema(ctx, indexName, idxSchema, h.ID, h.EffectiveSource(), af) {
						kept = append(kept, h)
					}
				}
				hits = kept
			}
			if failedScriptSrc, rtErr := s.EvalRuntimeMappingsOnHitRowsLazyR62Search(httpReq, idxSchema, req.RuntimeMappings, req, aliasFilters[indexName], hits); rtErr != nil {
				if failedScriptSrc != "" {
					st, payload := FormatScriptFieldsPhaseErrorRound61(indexName, "", failedScriptSrc, rtErr)
					return errRes(st, "search_phase_execution_exception", "all shards failed", payload)
				}
				eType, eReason := splitESExceptionErrorR61Search(rtErr, "script_exception")
				return errRes(http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|"+eType+"|"+eReason, nil)
			}
		}
		if fetchedSACountSync {
			if saCountErr == nil {
				for _, cr := range saCountRows {
					if cr.AggName == "__meta_total" {
						idxTotal = cr.effectiveCount()
					}
				}
			}
		} else if ((len(hits) == 0 && from > 0) || len(req.SearchAfter) > 0 || strings.Contains(plan.HitsSQL, "CAST(-1 AS BIGINT) AS `_total_hits`")) && plan.AggsSQL == "" && req.ShouldTrackTotalHits() && !hasRuntimeMappings {
			zero := 0
			cntReq := *subReqPtr
			cntReq.From = &zero
			cntReq.Size = &zero
			cntReq.SearchAfter = nil
			if cntPlan, err := tr.BuildSearchPlan(&cntReq); err == nil && cntPlan.AggsSQL != "" {
				if cntRows, err := s.backend.QueryAggs(targetCtx, cntPlan.AggsSQL); err == nil {
					for _, cr := range cntRows {
						if cr.AggName == "__meta_total" {
							idxTotal = cr.effectiveCount()
						}
					}
				}
			}
		}
		hits, aggRows, idxTotal = s.overlayUnrefreshedDocsOnHitsRound60(ctx, indexName, rawIdxSchema, subReqPtr.Query, size, hits, aggRows, idxTotal)
		if st := s.getOrCreateIndexLiveStats(indexName); st != nil {
			st.searchQueryTotal.Add(1)
			if size > 0 {
				st.searchFetchTotal.Add(1)
			}
		}
		if plan.NeedsRuntimeEval {
			kept := make([]HitRow, 0, len(hits))
			for _, h := range hits {
				var docMap map[string]any
				if len(h.EffectiveSource()) > 0 {
					dec := json.NewDecoder(bytes.NewReader(h.EffectiveSource()))
					dec.UseNumber()
					_ = dec.Decode(&docMap)
				}
				if docMap == nil {
					docMap = make(map[string]any)
				}
				if evalNestedMultiValuedRangeOnDocR98(idxSchema, docMap, subReqPtr.Query, false) {
					kept = append(kept, h)
				}
			}
			hits = kept
			idxTotal = int64(len(hits))
			if !needsRuntimeScriptEval && plan.AggsSQL != "" && len(req.EffectiveAggs()) > 0 {
				matchedIDs := make([]string, 0, len(kept))
				for _, mh := range kept {
					matchedIDs = append(matchedIDs, mh.ID)
				}
				if len(matchedIDs) == 0 {
					matchedIDs = []string{"__NO_MATCHING_DOCS_AFTER_NESTED_RANGE__"}
				}
				aggSubReq := *subReqPtr
				aggSubReq.MinScore = nil
				aggSubReq.Query = combineQueryWithAliasFilter(&esast.Query{Ids: &esast.IdsQuery{Values: matchedIDs}}, aliasFilters[indexName])
				if aggPlan, aErr := tr.BuildSearchPlan(&aggSubReq); aErr == nil && aggPlan.AggsSQL != "" {
					if reAggRows, rErr := s.backend.QueryAggs(targetCtx, aggPlan.AggsSQL); rErr == nil {
						aggRows = reAggRows
					}
				}
			}
			if !needsRuntimeScriptEval && len(targets) == 1 && req.Collapse == nil && len(req.SearchAfter) == 0 && req.PostFilter == nil && req.TerminateAfter == nil {
				if size == 0 || from >= len(hits) {
					hits = nil
				} else {
					end := from + size
					if end > len(hits) {
						end = len(hits)
					}
					hits = hits[from:end]
				}
			}
		}
		if needsRuntimeScriptEval {
			var matchedQueryHits []HitRow
			var postFilteredHits []HitRow
			var globalHits []HitRow
			if hasRuntimeMappings && aggsHaveGlobalAgg(req.EffectiveAggs()) {
				for _, gh := range hits {
					if aliasFilters[indexName] != nil {
						var gDoc map[string]any
						if len(gh.EffectiveSource()) > 0 {
							dec := json.NewDecoder(bytes.NewReader(gh.EffectiveSource()))
							dec.UseNumber()
							_ = dec.Decode(&gDoc)
						}
						if gDoc == nil {
							gDoc = make(map[string]any)
						}
						gDoc["__meta_id"] = gh.ID
						if !evalBranchMatchesDoc(idxSchema, gDoc, aliasFilters[indexName]) {
							continue
						}
					}
					globalHits = append(globalHits, gh)
				}
			} else if (req.Query != nil && globalAggsHaveRuntimeScript(req.EffectiveAggs())) || aggsHaveSignificantTextR63(req.EffectiveAggs()) || aggsHavePValueSignificantTermsR71(req.EffectiveAggs()) || (req.Query != nil && aggsHaveChildrenOrParentR65(req.EffectiveAggs())) || ((queryHasRuntimeScript(aliasFilters[indexName]) || queryHasMinScore(aliasFilters[indexName])) && aggsHaveGlobalAgg(req.EffectiveAggs())) {
				zero := 0
				fetchAll := 10000
				gReq := esast.SearchRequest{
					From:  &zero,
					Size:  &fetchAll,
					Query: aliasFilters[indexName],
				}
				if gPlan, gErr := tr.BuildSearchPlan(&gReq); gErr == nil && gPlan.HitsSQL != "" {
					if gRows, qErr := s.backend.QueryHits(hitsCtx, gPlan.HitsSQL); qErr == nil {
						if len(gRows) > 0 {
							s.mu.RLock()
							rm := s.docRouting[indexName]
							for i := range gRows {
								if rm != nil {
									if rt := rm[gRows[i].ID]; rt != "" {
										gRows[i].Routing = rt
									}
								}
							}
							s.mu.RUnlock()
						}
						for i := range gRows {
							gRows[i].Index = indexName
							gRows[i].SearchScope = searchScope
						}
						if queryHasRuntimeScript(aliasFilters[indexName]) || queryHasMinScore(aliasFilters[indexName]) {
							for _, gh := range gRows {
								var gDoc map[string]any
								if len(gh.EffectiveSource()) > 0 {
									dec := json.NewDecoder(bytes.NewReader(gh.EffectiveSource()))
									dec.UseNumber()
									_ = dec.Decode(&gDoc)
								}
								if gDoc == nil {
									gDoc = make(map[string]any)
								}
								gDoc["__meta_id"] = gh.ID
								if evalQueryScriptFilterOnDocWithSchema(idxSchema, gDoc, aliasFilters[indexName]) {
									globalHits = append(globalHits, gh)
								}
							}
						} else {
							globalHits = gRows
						}
					}
				}
			}
			evalReq := applyIndexAliasFilter(flsBaseReq, aliasFilters[indexName])
			if evalReq.Slice != nil {
				filteredSliceHits := make([]HitRow, 0, len(hits))
				for _, h := range hits {
					if docMatchesScrollSliceR62Search(s, indexName, h.ID, h.Routing, evalReq.Slice.Field, h.EffectiveSource(), evalReq.Slice.ID, evalReq.Slice.Max) {
						filteredSliceHits = append(filteredSliceHits, h)
					}
				}
				hits = filteredSliceHits
				idxTotal = int64(len(hits))
				cpSlice := *evalReq
				cpSlice.Slice = nil
				evalReq = &cpSlice
			}
			if idxBoost, hasIdxBoost := s.resolveIndexBoostFactor(indexName, req.IndicesBoost); hasIdxBoost {
				cp := *evalReq
				cp.IndicesBoost = map[string]float64{"__current_index__": idxBoost}
				evalReq = &cp
			}
			if queryContainsScriptScoreR61Search(evalReq.Query) {
				var scriptHTTPReq *http.Request
				if m := searchExecMetaFromCtxR61Search(ctx); m != nil {
					scriptHTTPReq = m.httpReq
				}
				for _, h := range hits {
					doc := decodeHitDocMapRound60(h)
					if scriptHTTPReq != nil {
						doc = s.redactDocumentByFLSR68(scriptHTTPReq, indexName, doc)
					}
					baseSc := h.Score
					if math.IsNaN(baseSc) || math.IsInf(baseSc, 0) || baseSc <= -1e307 {
						baseSc = 1.0
					}
					if evalReq.Query != nil && ((evalReq.Query.ScriptScore != nil && evalReq.Query.ScriptScore.Query == nil) || (evalReq.Query.FunctionScore != nil && evalReq.Query.FunctionScore.Query == nil)) {
						baseSc = 1.0
					}
					if _, _, scSt, scPayload := evalAndValidateSearchScriptScoreWithServerR77(s, idxSchema, doc, evalReq.Query, baseSc, isES8); scSt != 0 {
						return errRes(scSt, "search_phase_execution_exception", "all shards failed", scPayload)
					}
				}
			}
			if err := validateCustomSearchScoresOnRuntimeHitsWithServerR77(s, idxSchema, evalReq.Query, hits); err != nil {
				return errRes(http.StatusBadRequest, "search_phase_execution_exception", err.Error(), nil)
			}
			if err := validateRuntimeSearchScriptsOnHitsWithFLSR79(idxSchema, evalReq, hits, []string{indexName}, flsRules); err != nil {
				return errRes(http.StatusBadRequest, "search_phase_execution_exception", err.Error(), nil)
			}
			hits, aggRows, idxTotal, matchedQueryHits, postFilteredHits = applyRuntimeSearchScriptsWithMatchedAndGlobal(hits, globalHits, aggRows, idxTotal, evalReq, idxSchema, len(targets) > 1)
			out.fetchedHits = matchedQueryHits
			out.postFilterHits = postFilteredHits
			hasQueryLevelFilter := req.Slice != nil || idxNeedsSpatial || queryHasRuntimeScript(req.Query) || queryHasRuntimeScript(aliasFilters[indexName]) || req.MinScore != nil || queryHasMinScore(req.Query) || queryHasMinScore(aliasFilters[indexName])
			if hasQueryLevelFilter && !hasRuntimeMappings && plan.AggsSQL != "" && len(req.EffectiveAggs()) > 0 {
				matchedIDs := make([]string, 0, len(matchedQueryHits))
				for _, mh := range matchedQueryHits {
					matchedIDs = append(matchedIDs, mh.ID)
				}
				if len(matchedIDs) == 0 {
					matchedIDs = []string{"__NO_MATCHING_DOCS_AFTER_RUNTIME_SCRIPT__"}
				}
				aggSubReq := *subReqPtr
				aggSubReq.MinScore = nil
				aggSubReq.Query = combineQueryWithAliasFilter(&esast.Query{Ids: &esast.IdsQuery{Values: matchedIDs}}, aliasFilters[indexName])
				if (queryHasRuntimeScript(aliasFilters[indexName]) || queryHasMinScore(aliasFilters[indexName])) && aggsHaveGlobalAgg(req.EffectiveAggs()) {
					globalIDs := make([]string, 0, len(globalHits))
					for _, gh := range globalHits {
						globalIDs = append(globalIDs, gh.ID)
					}
					if len(globalIDs) == 0 {
						globalIDs = []string{"__NO_MATCHING_DOCS_AFTER_RUNTIME_SCRIPT__"}
					}
					aggSubReq.AliasFilter = &esast.Query{Ids: &esast.IdsQuery{Values: globalIDs}}
				}
				if aggPlan, aErr := tr.BuildSearchPlan(&aggSubReq); aErr == nil && aggPlan.AggsSQL != "" {
					if reAggRows, rErr := s.backend.QueryAggs(targetCtx, aggPlan.AggsSQL); rErr == nil {
						aggRows = applyRuntimeScriptAggsOnlyWithGlobal(matchedQueryHits, globalHits, reAggRows, idxTotal, evalReq, idxSchema)
					}
				}
			}
		} else {
			if flsBaseReq != nil && len(flsBaseReq.ScriptFields) > 0 {
				if err := validateRuntimeSearchScriptsOnHitsWithFLSR79(idxSchema, flsBaseReq, hits, []string{indexName}, flsRules); err != nil {
					return errRes(http.StatusBadRequest, "search_phase_execution_exception", err.Error(), nil)
				}
			}
			if queryProducesCustomScoreRound59(subReqPtr.Query) {
				if len(hits) == 0 && size == 0 {
					zero := 0
					chkSize := 1000
					chkReq := *subReqPtr
					chkReq.From = &zero
					chkReq.Size = &chkSize
					chkReq.Aggs = nil
					chkReq.Aggregations = nil
					if chkPlan, cErr := tr.BuildSearchPlan(&chkReq); cErr == nil && chkPlan.HitsSQL != "" {
						if chkHits, qErr := s.backend.QueryHits(hitsCtx, chkPlan.HitsSQL); qErr == nil {
							if err := validateCustomSearchScoresOnSQLHitsRound59(subReqPtr.Query, chkHits); err != nil {
								return errRes(http.StatusBadRequest, "search_phase_execution_exception", err.Error(), nil)
							}
						}
					}
				} else if err := validateCustomSearchScoresOnSQLHitsRound59(subReqPtr.Query, hits); err != nil {
					return errRes(http.StatusBadRequest, "search_phase_execution_exception", err.Error(), nil)
				}
			}
			if flsBaseReq != nil && queryHasNestedScoring(flsBaseReq.Query) {
				for i := range hits {
					var docMap map[string]any
					if len(hits[i].EffectiveSource()) > 0 {
						dec := json.NewDecoder(bytes.NewReader(hits[i].EffectiveSource()))
						dec.UseNumber()
						_ = dec.Decode(&docMap)
					}
					if docMap == nil {
						docMap = make(map[string]any)
					}
					if len(flsRules) > 0 {
						docMap = redactDocMapForFLSR70(docMap, hits[i].Index, []string{indexName}, flsRules)
					}
					docMap["__meta_id"] = hits[i].ID
					hits[i].Score = evalQueryScriptScoreOnDocWithSchema(idxSchema, docMap, flsBaseReq.Query, hits[i].Score)
				}
				if err := validateCustomSearchScoresOnSQLHitsRound59(flsBaseReq.Query, hits); err != nil {
					return errRes(http.StatusBadRequest, "search_phase_execution_exception", err.Error(), nil)
				}
				if len(targets) == 1 && len(flsBaseReq.SearchAfter) == 0 && (len(flsBaseReq.Sort) == 0 || sortSpecsUseScore(flsBaseReq.Sort)) && len(hits) > 1 {
					sort.SliceStable(hits, func(i, j int) bool {
						if len(flsBaseReq.Sort) > 0 {
							if cmp := compareHitRowsBySort(hits[i], hits[j], flsBaseReq.Sort, idxSchema); cmp != 0 {
								return cmp < 0
							}
						}
						if hits[i].Score != hits[j].Score {
							return hits[i].Score > hits[j].Score
						}
						return hits[i].ID < hits[j].ID
					})
				}
			}
			if idxBoost, hasIdxBoost := s.resolveIndexBoostFirstMatchR62Search(searchScope.rawBody, indexName, req.IndicesBoost); hasIdxBoost {
				for i := range hits {
					hits[i].Score *= idxBoost
				}
			}
			out.fetchedHits = hits
			out.postFilterHits = hits
		}
		var hasNonZeroAggRow bool
		var idxQueryTotal int64
		bucketCounts := make(map[string]int64, len(aggRows))
		for _, r := range aggRows {
			if r.AggName == "__meta_total" {
				if idxTotal == 0 {
					idxTotal = r.effectiveCount()
				}
				continue
			}
			if r.AggName == "__meta_query_total" {
				idxQueryTotal = r.effectiveCount()
				continue
			}
			if r.effectiveCount() != 0 || r.effectiveValue() != 0 || strings.Contains(r.BucketKey, "\x00") {
				hasNonZeroAggRow = true
			}
			bucketCounts[r.AggName+"\x00"+r.BucketKey] = r.effectiveCount()
		}
		if !req.ShouldTrackTotalHits() && idxTotal == 0 && len(hits) > 0 {
			idxTotal = int64(len(hits))
		}
		if idxQueryTotal == 0 {
			idxQueryTotal = idxTotal
		}
		if req != nil && req.TerminateAfter != nil && *req.TerminateAfter > 0 {
			ta := int64(*req.TerminateAfter)
			if idxTotal > ta {
				idxTotal = ta
				out.terminatedEarly = true
			}
			if idxQueryTotal > ta {
				idxQueryTotal = ta
			}
			if !needsRuntimeScriptEval && len(targets) == 1 && from > 0 && len(req.SearchAfter) == 0 && rescoreWin == 0 {
				if from >= *req.TerminateAfter {
					hits = nil
					out.terminatedEarly = true
				} else if from+len(hits) > *req.TerminateAfter {
					hits = hits[:*req.TerminateAfter-from]
					out.terminatedEarly = true
				}
			} else if int64(len(hits)) > ta {
				hits = hits[:*req.TerminateAfter]
				out.terminatedEarly = true
			}
			for i := range hits {
				if hits[i].TotalHits > ta {
					hits[i].TotalHits = ta
				}
			}
			for i := range aggRows {
				if aggRows[i].AggName == "__meta_total" && aggRows[i].effectiveCount() > ta {
					aggRows[i].DocCount = ta
					aggRows[i].Value = float64(ta)
					out.terminatedEarly = true
				}
			}
		}
		out.hits = hits
		effAggs := req.EffectiveAggs()
		var hasGlobalAggRow bool
		if idxQueryTotal == 0 && len(effAggs) > 0 {
			for _, r := range aggRows {
				if isUnderGlobalAgg(effAggs, r.AggName) {
					hasGlobalAggRow = true
					break
				}
			}
		}
		if len(targets) > 1 && idxQueryTotal == 0 && !hasGlobalAggRow && (req.PostFilter == nil || !hasNonZeroAggRow) {
			for _, r := range aggRows {
				if r.AggName == "__meta_total" || r.AggName == "__meta_query_total" {
					out.aggRows = append(out.aggRows, r)
				}
			}
		} else if len(targets) > 1 {
			emptyStatsAggs := make(map[string]bool)
			emptySubStatsBuckets := make(map[string]bool)
			statsCounts := make(map[string]int64)
			avgWeights := make(map[string]int64)
			for _, r := range aggRows {
				if r.BucketKey == "_avg_weight" {
					avgWeights[r.AggName] = r.effectiveCount()
				} else if strings.HasSuffix(r.AggName, "._avg_weight") {
					baseAgg := strings.TrimSuffix(r.AggName, "._avg_weight")
					avgWeights[baseAgg+"\x00"+r.BucketKey] = r.effectiveCount()
				} else if r.BucketKey == "_stats_count" || r.BucketKey == "_sstats_count" {
					statsCounts[r.AggName] = r.effectiveCount()
					if r.effectiveCount() == 0 {
						emptyStatsAggs[r.AggName] = true
					}
				} else if strings.HasSuffix(r.AggName, "._stats_count") || strings.HasSuffix(r.AggName, "._sstats_count") {
					baseAgg := strings.TrimSuffix(strings.TrimSuffix(r.AggName, "._stats_count"), "._sstats_count")
					statsCounts[baseAgg+"\x00"+r.BucketKey] = r.effectiveCount()
					if r.effectiveCount() == 0 {
						emptySubStatsBuckets[baseAgg+"\x00"+r.BucketKey] = true
					}
				}
			}
			for _, r := range aggRows {
				if r.BucketKey == "_avg_weight" || strings.HasSuffix(r.AggName, "._avg_weight") {
					continue
				}
				if idxQueryTotal == 0 && r.AggName != "__meta_total" && r.AggName != "__meta_query_total" && req.PostFilter == nil && !isUnderGlobalAgg(effAggs, r.AggName) {
					continue
				}
				if emptyStatsAggs[r.AggName] && r.BucketKey != "_stats_count" && r.BucketKey != "_sstats_count" {
					continue
				}
				if dot := strings.LastIndexByte(r.AggName, '.'); dot > 0 &&
					(strings.HasPrefix(r.AggName[dot+1:], "_stats_") || strings.HasPrefix(r.AggName[dot+1:], "_sstats_")) &&
					r.AggName[dot+1:] != "_stats_count" && r.AggName[dot+1:] != "_sstats_count" {
					if emptySubStatsBuckets[r.AggName[:dot]+"\x00"+r.BucketKey] {
						continue
					}
				}
				if r.BucketKey == "_stats_avg" || r.BucketKey == "_sstats_avg" || r.BucketKey == "_stats_entropy" || r.BucketKey == "_sstats_entropy" {
					if cnt := statsCounts[r.AggName]; cnt > 0 {
						r.Weight = cnt
					}
				} else if strings.HasSuffix(r.AggName, "._stats_avg") || strings.HasSuffix(r.AggName, "._sstats_avg") ||
					strings.HasSuffix(r.AggName, "._stats_entropy") || strings.HasSuffix(r.AggName, "._sstats_entropy") {
					baseAgg := r.AggName[:strings.LastIndexByte(r.AggName, '.')]
					if cnt := statsCounts[baseAgg+"\x00"+r.BucketKey]; cnt > 0 {
						r.Weight = cnt
					}
				}
				if r.AggName != "__meta_total" && r.AggName != "__meta_query_total" {
					spec := resolveAggSpecByPath(effAggs, r.AggName)
					if spec.TopHits != nil || spec.TopMetrics != nil {
						if sep := strings.LastIndex(r.BucketKey, "\x1f"); sep >= 0 {
							if !strings.Contains(r.BucketKey[sep+1:], "\x00") {
								r.BucketKey = r.BucketKey[:sep+1] + indexName + "\x00" + r.BucketKey[sep+1:]
							}
						} else if sep := strings.LastIndex(r.BucketKey, "\\x1f"); sep >= 0 {
							if !strings.Contains(r.BucketKey[sep+4:], "\x00") {
								r.BucketKey = r.BucketKey[:sep+4] + indexName + "\x00" + r.BucketKey[sep+4:]
							}
						} else if !strings.Contains(r.BucketKey, "\x00") {
							r.BucketKey = indexName + "\x00" + r.BucketKey
						}
					}
				}
				if r.AggName != "__meta_total" && r.AggName != "__meta_query_total" && r.Weight >= 0 {
					spec := resolveAggSpecByPath(effAggs, r.AggName)
					metricField := singleValueMetricField(spec)
					if metricField != "" || aggSpecHasDirectRuntimeScript(spec) {
						if metricField != "" && r.effectiveValue() == 0 && !metricAggHasMissing(spec) && !indexSchemaHasField(idxSchema, metricField) {
							continue
						}
						if r.Weight == 0 && spec.Avg != nil {
							var aw int64
							if r.BucketKey == "_metric" {
								aw = avgWeights[r.AggName]
							} else {
								aw = avgWeights[r.AggName+"\x00"+r.BucketKey]
							}
							if aw > 0 {
								r.Weight = aw
							}
						}
						parent := parentBucketAggPath(effAggs, r.AggName)
						var w int64
						if parent != "" {
							w = bucketCounts[parent+"\x00"+r.BucketKey]
							if w == 0 {
								w = bucketCounts[parent+":"+r.BucketKey+"\x00"+r.BucketKey]
							}
							if w == 0 {
								for _, sentinel := range []string{"_filter", "_missing", "_nested_doc_count", "_global", "_reverse_nested", "_sampler"} {
									if cw := bucketCounts[parent+"\x00"+sentinel]; cw > 0 {
										w = cw
										break
									}
								}
							}
							if w == 0 && r.Weight == 0 && (spec.Min != nil || spec.Max != nil || spec.Avg != nil || spec.Percentiles != nil || spec.PercentileRanks != nil || spec.Boxplot != nil) {
								continue
							}
						} else if idxQueryTotal > 0 {
							w = idxQueryTotal
						} else if !isUnderGlobalAgg(effAggs, r.AggName) && r.Weight == 0 && (spec.Min != nil || spec.Max != nil || spec.Avg != nil || spec.Percentiles != nil || spec.PercentileRanks != nil || spec.Boxplot != nil) {
							continue
						}
						if w > 0 && r.Weight == 0 && (spec.Avg != nil || spec.Percentiles != nil || spec.PercentileRanks != nil || spec.Boxplot != nil) {
							r.Weight = w
						}
					}
				}
				out.aggRows = append(out.aggRows, r)
			}
		} else {
			for _, r := range aggRows {
				if r.BucketKey == "_avg_weight" || strings.HasSuffix(r.AggName, "._avg_weight") {
					continue
				}
				out.aggRows = append(out.aggRows, r)
			}
		}

		idxTookMs := time.Since(idxStart).Milliseconds()
		if idxTookMs <= 0 {
			idxTookMs = 1
		}
		out.slowEntry = SlowQueryEntry{
			Timestamp:              time.Now().UTC().Format(time.RFC3339),
			Index:                  indexName,
			TookMs:                 idxTookMs,
			TotalHits:              idxTotal,
			HitsSQL:                plan.HitsSQL,
			AggsSQL:                plan.AggsSQL,
			UnindexedVariantFields: unindexedFieldsForPlan,
		}
		out.hasSlowEntry = true
		out.idxTotal = idxTotal
		out.idxQueryTotal = idxQueryTotal
		if idxQueryTotal > 0 {
			out.idxHasDocs = true
		} else if hasIdxTermsZero && rawIdxSchema != nil {
			zero := 0
			cntReq := esast.SearchRequest{From: &zero, Size: &zero, AliasFilter: aliasFilters[indexName]}
			var idxAllDocs int64
			if cntPlan, cErr := tr.BuildSearchPlan(&cntReq); cErr == nil && cntPlan.AggsSQL != "" {
				if cntRows, qErr := s.backend.QueryAggs(targetCtx, cntPlan.AggsSQL); qErr == nil {
					for _, cr := range cntRows {
						if cr.AggName == "__meta_total" {
							idxAllDocs = cr.effectiveCount()
							break
						}
					}
				}
			}
			_, _, idxAllDocs = s.overlayUnrefreshedDocsOnHitsRound60(targetCtx, indexName, rawIdxSchema, cntReq.Query, 0, nil, nil, idxAllDocs)
			if idxAllDocs > 0 {
				out.idxHasDocs = true
			}
		}
		return out
	}

	targetResults := make([]targetSearchResR68, len(targets))
	useParallelFanout := len(targets) > 1 && (req == nil || req.TerminateAfter == nil || *req.TerminateAfter <= 0)
	if !useParallelFanout {
		for i, indexName := range targets {
			targetResults[i] = runTarget(ctx, indexName)
		}
	} else {
		fanoutCtx, fanoutCancel := context.WithCancel(ctx)
		maxWorkers := 8
		if len(targets) < maxWorkers {
			maxWorkers = len(targets)
		}
		var nextTargetIdx atomic.Int64
		var fanoutWG sync.WaitGroup
		fanoutWG.Add(maxWorkers)
		for w := 0; w < maxWorkers; w++ {
			go func() {
				defer fanoutWG.Done()
				for {
					if fanoutCtx.Err() != nil {
						return
					}
					i := int(nextTargetIdx.Add(1) - 1)
					if i >= len(targets) {
						return
					}
					res := func() (out targetSearchResR68) {
						defer func() {
							if rec := recover(); rec != nil {
								out = targetSearchResR68{
									errStatus: http.StatusInternalServerError,
									errType:   "search_phase_execution_exception",
									errReason: fmt.Sprintf("search fanout panic: %v", rec),
								}
							}
						}()
						return runTarget(fanoutCtx, targets[i])
					}()
					targetResults[i] = res
					if res.errStatus != 0 {
						fanoutCancel()
						return
					}
				}
			}()
		}
		fanoutWG.Wait()
		fanoutCancel()
	}

	threshold := s.getAutoPromoteThreshold()
	for _, res := range targetResults {
		if res.errStatus != 0 {
			if res.errPayload != nil && execMeta != nil {
				execMeta.errPayload = res.errPayload
			}
			return nil, res.errStatus, res.errType, res.errReason
		}
	}
	for _, res := range targetResults {
		schemasByIndex[res.indexName] = res.idxSchema
		if res.skippedByFailure {
			continue
		}
		if primarySchema == nil {
			primarySchema = res.idxSchema
		}
		for _, uf := range res.unindexedFields {
			if _, ok := seenUnindexed[uf]; !ok {
				seenUnindexed[uf] = struct{}{}
				allUnindexedFields = append(allUnindexedFields, uf)
			}
		}
		if res.hasCollapseMaxScore && (!hasCollapseMaxScore || res.collapseMaxScore > collapseMaxScore) {
			collapseMaxScore = res.collapseMaxScore
			hasCollapseMaxScore = true
		}
		if res.terminatedEarly {
			terminatedEarly = true
		}
		if res.pushedOffset {
			singleTargetPushedOffset = true
		}
		allHits = append(allHits, res.hits...)
		allFetchedHits = append(allFetchedHits, res.fetchedHits...)
		allPostFilterHits = append(allPostFilterHits, res.postFilterHits...)
		allAggRows = append(allAggRows, res.aggRows...)
		if res.hasSlowEntry {
			toPromote := s.slowTracker.recordWithThreshold(res.slowEntry, threshold)
			for _, fieldToPromote := range toPromote {
				s.scheduleAutoPromoteFieldR73(res.indexName, fieldToPromote)
			}
		}
		totalHitsSum += res.idxTotal
		totalQueryHitsSum += res.idxQueryTotal
		perIdxQueryTotal[res.indexName] = res.idxQueryTotal
		if res.idxHasDocs {
			perIdxHasDocs[res.indexName] = true
		}
	}

	effReqForMulti := req
	if len(flsRules) > 0 && req != nil {
		for _, t := range targets {
			if _, ok := flsRules[t]; ok {
				effReqForMulti = redactSearchRequestForFLSR74(effReqForMulti, t, flsRules, targets)
			}
		}
	}
	effSorts := transpiler.EffectiveSortsForRequest(effReqForMulti)
	if len(targets) > 1 {
		sortHitRowsSchwartzianR75(allHits, effSorts, schemasByIndex, primarySchema, effReqForMulti == nil || len(effReqForMulti.Sort) == 0)
		collapseBeforeRescore := isES8 && s.hasExplicitTargetESVersion()
		if !collapseBeforeRescore && rescoreWin > 0 && len(allHits) > 0 {
			allHits = s.applyRescoreToHits(effReqForMulti, allHits, schemasByIndex, primarySchema, from+size)
			allPostFilterHits = append([]HitRow(nil), allHits...)
			if effReqForMulti.PostFilter == nil {
				allFetchedHits = append([]HitRow(nil), allHits...)
			}
		}
		if effReqForMulti.Collapse != nil && effReqForMulti.Collapse.Field != "" && len(allHits) > 0 {
			if collapseBeforeRescore || rescoreWin == 0 {
				allPostFilterHits = append([]HitRow(nil), allHits...)
				if effReqForMulti.PostFilter == nil {
					allFetchedHits = append([]HitRow(nil), allHits...)
				}
			}
			seenCollapse := make(map[string]struct{}, len(allHits))
			deduped := make([]HitRow, 0, len(allHits))
			collapseSort := []esast.SortSpec{{Entry: esast.SortEntry{Field: effReqForMulti.Collapse.Field}}}
			for _, h := range allHits {
				hSchema := schemasByIndex[h.Index]
				if hSchema == nil {
					hSchema = primarySchema
				}
				vals := extractHitSortValues(h, collapseSort, hSchema)
				if len(vals) > 0 && vals[0] != nil {
					ck := normalizeCollapseGroupKey(vals[0], effReqForMulti.Collapse.Field, primarySchema, hSchema)
					if _, exists := seenCollapse[ck]; exists {
						continue
					}
					seenCollapse[ck] = struct{}{}
				}
				deduped = append(deduped, h)
			}
			allHits = deduped
		}
		if collapseBeforeRescore && rescoreWin > 0 && len(allHits) > 0 {
			allHits = s.applyRescoreToHits(effReqForMulti, allHits, schemasByIndex, primarySchema, from+size)
			if effReqForMulti.Collapse == nil || effReqForMulti.Collapse.Field == "" {
				allPostFilterHits = append([]HitRow(nil), allHits...)
				if effReqForMulti.PostFilter == nil {
					allFetchedHits = append([]HitRow(nil), allHits...)
				}
			}
		}
		if len(req.SearchAfter) > 0 && ((req.Collapse != nil && req.Collapse.Field != "") || needsRuntimeScriptEval || rescoreWin > 0) && len(allHits) > 0 {
			afterFiltered := make([]HitRow, 0, len(allHits))
			for _, h := range allHits {
				hSchema := schemasByIndex[h.Index]
				if hSchema == nil {
					hSchema = primarySchema
				}
				if hitIsAfterSearchAfter(h, effSorts, req.SearchAfter, hSchema) {
					afterFiltered = append(afterFiltered, h)
				}
			}
			allHits = afterFiltered
		}
		if from >= len(allHits) {
			allHits = nil
		} else {
			end := from + size
			if end > len(allHits) {
				end = len(allHits)
			}
			allHits = allHits[from:end]
		}
		for i := range allHits {
			allHits[i].TotalHits = totalHitsSum
		}
		allAggRows = mergeMultiIndexAggRows(allAggRows, totalHitsSum, totalQueryHitsSum, req.EffectiveAggs())
		if aggsHaveAutoDateOrSignificantTextR62Search(req.EffectiveAggs()) {
			allAggRows = replaceAutoDateAggRowsAcrossIndicesR62Search(allAggRows, req.EffectiveAggs(), allFetchedHits, schemasByIndex, primarySchema)
		}
	} else if rescoreWin > 0 && len(allHits) > 0 {
		collapseBeforeRescore := isES8 && s.hasExplicitTargetESVersion()
		allPostFilterHits = append([]HitRow(nil), allHits...)
		if effReqForMulti == nil || effReqForMulti.PostFilter == nil {
			allFetchedHits = append([]HitRow(nil), allHits...)
		}
		if !collapseBeforeRescore {
			allHits = s.applyRescoreToHits(effReqForMulti, allHits, schemasByIndex, primarySchema, from+size)
			allPostFilterHits = append([]HitRow(nil), allHits...)
			if effReqForMulti == nil || effReqForMulti.PostFilter == nil {
				allFetchedHits = append([]HitRow(nil), allHits...)
			}
		}
		if effReqForMulti != nil && effReqForMulti.Collapse != nil && effReqForMulti.Collapse.Field != "" && len(allHits) > 0 {
			seenCollapse := make(map[string]struct{}, len(allHits))
			deduped := make([]HitRow, 0, len(allHits))
			collapseSort := []esast.SortSpec{{Entry: esast.SortEntry{Field: effReqForMulti.Collapse.Field}}}
			for _, h := range allHits {
				vals := extractHitSortValues(h, collapseSort, primarySchema)
				if len(vals) > 0 && vals[0] != nil {
					ck := normalizeCollapseGroupKey(vals[0], effReqForMulti.Collapse.Field, primarySchema, primarySchema)
					if _, exists := seenCollapse[ck]; exists {
						continue
					}
					seenCollapse[ck] = struct{}{}
				}
				deduped = append(deduped, h)
			}
			allHits = deduped
		}
		if collapseBeforeRescore && len(allHits) > 0 {
			allHits = s.applyRescoreToHits(effReqForMulti, allHits, schemasByIndex, primarySchema, from+size)
			if effReqForMulti == nil || effReqForMulti.Collapse == nil || effReqForMulti.Collapse.Field == "" {
				allPostFilterHits = append([]HitRow(nil), allHits...)
				if effReqForMulti == nil || effReqForMulti.PostFilter == nil {
					allFetchedHits = append([]HitRow(nil), allHits...)
				}
			}
		}
		if len(req.SearchAfter) > 0 && len(allHits) > 0 {
			afterFiltered := make([]HitRow, 0, len(allHits))
			for _, h := range allHits {
				if hitIsAfterSearchAfter(h, effSorts, req.SearchAfter, primarySchema) {
					afterFiltered = append(afterFiltered, h)
				}
			}
			allHits = afterFiltered
		}
		if from >= len(allHits) {
			allHits = nil
		} else {
			end := from + size
			if end > len(allHits) {
				end = len(allHits)
			}
			allHits = allHits[from:end]
		}
		for i := range allHits {
			allHits[i].TotalHits = totalHitsSum
		}
	} else if len(targets) == 1 && !needsRuntimeScriptEval && (from > 0 || queryHasNestedScoring(req.Query)) && size > 0 && len(req.SearchAfter) == 0 && req.TerminateAfter == nil {
		if !singleTargetPushedOffset {
			if from >= len(allHits) {
				allHits = nil
			} else {
				end := from + size
				if end > len(allHits) {
					end = len(allHits)
				}
				allHits = allHits[from:end]
			}
		} else if size < len(allHits) {
			allHits = allHits[:size]
		}
		for i := range allHits {
			allHits[i].TotalHits = totalHitsSum
		}
	} else if totalHitsSum > 0 && (len(req.SearchAfter) > 0 || (len(allHits) > 0 && allHits[0].TotalHits < 0)) {
		for i := range allHits {
			allHits[i].TotalHits = totalHitsSum
		}
	}

	if len(allHits) == 0 && totalHitsSum > 0 {
		hasMeta := false
		for _, r := range allAggRows {
			if r.AggName == "__meta_total" {
				hasMeta = true
				break
			}
		}
		if !hasMeta {
			allAggRows = append(allAggRows, AggRow{
				AggName:   "__meta_total",
				BucketKey: "_count",
				DocCount:  totalHitsSum,
				Value:     float64(totalHitsSum),
			})
		}
	}

	tookMs := time.Since(start).Milliseconds()
	if tookMs <= 0 {
		tookMs = 1
	}
	primaryIndex := targets[0]
	enrichHitRow := func(h *HitRow) *HitRow {
		if h == nil {
			return nil
		}
		if h.Schema == nil {
			if s, ok := schemasByIndex[h.Index]; ok && s != nil {
				h.Schema = s
			} else {
				h.Schema = primarySchema
			}
		}
		if h.Query == nil && req != nil {
			h.Query = req.Query
		}
		if h.Routing == "" && h.Index != "" && h.ID != "" {
			h.Routing = s.getDocRouting(h.Index, h.ID)
		}
		if h.SearchScope == nil {
			h.SearchScope = searchScope
		}
		return h
	}
	preloadedAggDocs := make(map[string]*HitRow)
	batchQueriedByIdx := make(map[string]map[string]bool)
	if len(allAggRows) > 0 && s.backend != nil && req != nil {
		effAggsForBatch := req.EffectiveAggs()
		haveHits := make(map[string]bool, len(allHits)+len(allFetchedHits))
		for i := range allHits {
			haveHits[allHits[i].Index+"\x00"+allHits[i].ID] = true
		}
		for i := range allFetchedHits {
			haveHits[allFetchedHits[i].Index+"\x00"+allFetchedHits[i].ID] = true
		}
		missingAggIDsByIdx := make(map[string][]string)
		seenMissingAggID := make(map[string]bool)
		for i := range allAggRows {
			r := &allAggRows[i]
			if r.BucketKey == "" || r.AggName == "__meta_total" || r.AggName == "__meta_query_total" {
				continue
			}
			spec := resolveAggSpecByPath(effAggsForBatch, r.AggName)
			if spec.TopHits == nil && spec.TopMetrics == nil {
				continue
			}
			keyTail := r.BucketKey
			if sep := strings.LastIndex(keyTail, "\x1f"); sep >= 0 {
				keyTail = keyTail[sep+1:]
			} else if sep := strings.LastIndex(keyTail, "\\x1f"); sep >= 0 {
				keyTail = keyTail[sep+4:]
			}
			tIdx, dID := "", keyTail
			if nul := strings.IndexByte(keyTail, '\x00'); nul > 0 {
				tIdx, dID = keyTail[:nul], keyTail[nul+1:]
			} else if nul == 0 {
				dID = keyTail[1:]
			}
			if dID == "" {
				continue
			}
			if tIdx != "" {
				fullKey := tIdx + "\x00" + dID
				if !haveHits[fullKey] && !seenMissingAggID[fullKey] {
					seenMissingAggID[fullKey] = true
					missingAggIDsByIdx[tIdx] = append(missingAggIDsByIdx[tIdx], dID)
				}
			} else {
				for _, tName := range targets {
					fullKey := tName + "\x00" + dID
					if !haveHits[fullKey] && !seenMissingAggID[fullKey] {
						seenMissingAggID[fullKey] = true
						missingAggIDsByIdx[tName] = append(missingAggIDsByIdx[tName], dID)
					}
				}
			}
		}
		for tName, batchIDs := range missingAggIDsByIdx {
			tSchema := schemasByIndex[tName]
			if tSchema == nil {
				tSchema = s.getOrCompileReadOnlySchema(ctx, tName)
			}
			if tSchema == nil || len(batchIDs) == 0 {
				continue
			}
			batchDocs, bErr := s.backend.GetDocsByIDs(s.pointLookupCtxR79(ctx, tSchema), tSchema.DorisDB, tSchema.DorisTable, batchIDs)
			if bErr != nil {
				continue
			}
			qMap := make(map[string]bool, len(batchIDs))
			for _, bid := range batchIDs {
				qMap[bid] = true
			}
			batchQueriedByIdx[tName] = qMap
			for id, h := range batchDocs {
				cp := h
				preloadedAggDocs[tName+"\x00"+id] = &cp
			}
		}
	}
	scoreAggDocLookupHit := func(tName string, tSchema *schema.IndexSchema, h *HitRow) *HitRow {
		if af := aliasFilters[tName]; af != nil && !s.docMatchesAliasFilter(ctx, tName, h.ID, h.Source, af) {
			return nil
		}
		if req != nil && req.Query != nil {
			var docMap map[string]any
			dec := json.NewDecoder(bytes.NewReader(h.Source))
			dec.UseNumber()
			_ = dec.Decode(&docMap)
			if docMap == nil {
				docMap = make(map[string]any)
			}
			docMap["__meta_id"] = h.ID
			if queryHasRuntimeScript(req.Query) || queryHasNestedScoring(req.Query) || req.Query.FunctionScore != nil {
				baseScore := s.scoreNonScriptDocWithCorpusR66(ctx, tName, tSchema, docMap, req.Query, httpReq, req.RuntimeMappings)
				h.Score = evalQueryScriptScoreOnDocWithSchema(tSchema, docMap, req.Query, baseScore)
			} else {
				h.Score = s.scoreNonScriptDocWithCorpusR66(ctx, tName, tSchema, docMap, req.Query, httpReq, req.RuntimeMappings)
			}
		} else {
			h.Score = 1.0
		}
		h.Index = tName
		h.Schema = tSchema
		if rt := s.getDocRouting(tName, h.ID); rt != "" {
			h.Routing = rt
		}
		return enrichHitRow(h)
	}
	hitLookupByIdxID := make(map[string]*HitRow, len(allHits)+len(allFetchedHits))
	hitLookupByBareID := make(map[string]*HitRow, len(allHits)+len(allFetchedHits))
	for i := range allHits {
		hPtr := &allHits[i]
		hitLookupByIdxID[hPtr.Index+"\x00"+hPtr.ID] = hPtr
		if _, exists := hitLookupByBareID[hPtr.ID]; !exists {
			hitLookupByBareID[hPtr.ID] = hPtr
		}
	}
	for i := range allFetchedHits {
		hPtr := &allFetchedHits[i]
		k := hPtr.Index + "\x00" + hPtr.ID
		if _, exists := hitLookupByIdxID[k]; !exists {
			hitLookupByIdxID[k] = hPtr
		}
		if _, exists := hitLookupByBareID[hPtr.ID]; !exists {
			hitLookupByBareID[hPtr.ID] = hPtr
		}
	}
	docLookup := func(id string) *HitRow {
		if id == r63DocLookupScopeSentinel {
			return &HitRow{SearchScope: searchScope}
		}
		var targetIdx string
		docID := id
		if nul := strings.IndexByte(id, '\x00'); nul >= 0 {
			targetIdx = id[:nul]
			docID = id[nul+1:]
		}
		if targetIdx != "" {
			if hPtr, ok := hitLookupByIdxID[targetIdx+"\x00"+docID]; ok {
				return enrichHitRow(hPtr)
			}
		} else if hPtr, ok := hitLookupByBareID[docID]; ok {
			return enrichHitRow(hPtr)
		}
		for _, tName := range targets {
			if targetIdx != "" && tName != targetIdx {
				continue
			}
			tSchema := s.getOrCompileReadOnlySchema(ctx, tName)
			if tSchema == nil {
				continue
			}
			if h, ok := preloadedAggDocs[tName+"\x00"+docID]; ok && h != nil {
				cp := *h
				if scored := scoreAggDocLookupHit(tName, tSchema, &cp); scored != nil {
					return scored
				}
				continue
			}
			if qMap := batchQueriedByIdx[tName]; qMap != nil && qMap[docID] {
				continue
			}
			if h, found, err := s.backend.GetDocByID(s.pointLookupCtxR79(ctx, tSchema), tSchema.DorisDB, tSchema.DorisTable, docID); err == nil && found && h != nil {
				if scored := scoreAggDocLookupHit(tName, tSchema, h); scored != nil {
					return scored
				}
			}
		}
		return nil
	}
	redactHitsForFLS := func(in []HitRow) []HitRow {
		if len(flsRules) == 0 || len(in) == 0 {
			return in
		}
		out := make([]HitRow, len(in))
		for i, h := range in {
			cp := h
			hIdx := cp.Index
			if hIdx == "" {
				hIdx = primaryIndex
			}
			if len(cp.Source) > 0 {
				cp.Source = s.applyFLSToRawDocBytesR68(dlsHTTPReq, hIdx, cp.Source)
			}
			if len(cp.RawSource) > 0 {
				cp.RawSource = s.applyFLSToRawDocBytesR68(dlsHTTPReq, hIdx, cp.RawSource)
			}
			out[i] = cp
		}
		return out
	}
	if effReqForMulti != nil && effReqForMulti.Highlight != nil && len(allHits) > 0 {
		hlGlobalLim := 1000000
		if effReqForMulti.Highlight.MaxAnalyzedOffset != nil && *effReqForMulti.Highlight.MaxAnalyzedOffset > 0 && *effReqForMulti.Highlight.MaxAnalyzedOffset < hlGlobalLim {
			hlGlobalLim = *effReqForMulti.Highlight.MaxAnalyzedOffset
		}
		for _, h := range allHits {
			hIdx := h.Index
			if hIdx == "" {
				hIdx = primaryIndex
			}
			hSchema := schemasByIndex[hIdx]
			if hSchema == nil {
				hSchema = primarySchema
			}
			idxMaxOffset := -1
			if v, hasLim := parseMaxAnalyzedOffsetFromSettingsMapR61Search(customSettingsByIdx[hIdx]); hasLim {
				idxMaxOffset = v
			}
			effLim := hlGlobalLim
			if idxMaxOffset > 0 && idxMaxOffset < effLim {
				effLim = idxMaxOffset
			}
			if (hSchema == nil || !hSchema.SyntheticSource) && idxMaxOffset < 0 && len(h.EffectiveSource()) <= effLim {
				continue
			}
			var docMap map[string]any
			if len(h.EffectiveSource()) > 0 {
				dec := json.NewDecoder(bytes.NewReader(h.EffectiveSource()))
				dec.UseNumber()
				_ = dec.Decode(&docMap)
			}
			if docMap == nil {
				docMap = map[string]any{}
			}
			if len(flsRules) > 0 {
				docMap = redactDocMapForFLSR70(docMap, hIdx, targets, flsRules)
			}
			docMap["__meta_id"] = h.ID
			if _, hlSt, hlType, hlReason := checkHighlightDocMaxAnalyzedOffsetR61Search(docMap, effReqForMulti, hSchema, idxMaxOffset); hlSt != 0 {
				return nil, hlSt, "search_phase_execution_exception", "all_shards_failed|" + hlType + "|" + hlReason
			}
		}
	}
	var partialFailedShards int
	var partialShardFailures []map[string]any
	var precomputedScriptFields map[int]map[string]any
	if req != nil && len(req.ScriptFields) > 0 {
		var sfSt, sfFailed int
		var sfPayload map[string]any
		var sfFailures []map[string]any
		allHits, precomputedScriptFields, sfFailed, sfFailures, sfSt, sfPayload = evalMultiIndexScriptFieldsWithPartialFailuresR63(
			s, httpReq, targets, primaryIndex, allHits, schemasByIndex, req,
		)
		if sfSt != 0 {
			if execMeta != nil {
				execMeta.errPayload = sfPayload
			}
			return nil, sfSt, "search_phase_execution_exception", "all shards failed"
		}
		if sfFailed > 0 {
			partialFailedShards += sfFailed
			partialShardFailures = append(partialShardFailures, sfFailures...)
		}
	}
	if execMeta != nil && execMeta.forceSyntheticSource && len(allHits) > 0 {
		for i := range allHits {
			hIdx := allHits[i].Index
			if hIdx == "" {
				hIdx = primaryIndex
			}
			hSchema := schemasByIndex[hIdx]
			if hSchema == nil {
				hSchema = primarySchema
			}
			allHits[i].Source = reconstructHitSyntheticSourceR61Search(allHits[i].Source, hSchema)
		}
	}
	computePrecomputedFields := func(targetHits []HitRow) ([]map[string][]any, int, string, string) {
		if effReqForMulti == nil || (len(effReqForMulti.Fields) == 0 && len(effReqForMulti.DocvalueFields) == 0) {
			return nil, 0, "", ""
		}
		if len(targetHits) == 0 {
			if _, fSt, fType, fReason := extractUnifiedFieldsR61Search(HitRow{Index: primaryIndex, SearchScope: searchScope}, primaryIndex, effReqForMulti, primarySchema, nil); fSt != 0 {
				return nil, fSt, "search_phase_execution_exception", "all_shards_failed|" + fType + "|" + fReason
			}
			return nil, 0, "", ""
		}
		out := make([]map[string][]any, len(targetHits))
		for i, h := range targetHits {
			hIdx := h.Index
			if hIdx == "" {
				hIdx = primaryIndex
			}
			hSchema := schemasByIndex[hIdx]
			if hSchema == nil {
				hSchema = primarySchema
			}
			hEval := h
			if len(flsRules) > 0 {
				if len(hEval.Source) > 0 {
					hEval.Source = s.applyFLSToRawDocBytesR68(dlsHTTPReq, hIdx, hEval.Source)
				}
				if len(hEval.RawSource) > 0 {
					hEval.RawSource = s.applyFLSToRawDocBytesR68(dlsHTTPReq, hIdx, hEval.RawSource)
				}
			}
			fm, fSt, fType, fReason := extractUnifiedFieldsR61Search(hEval, hIdx, effReqForMulti, hSchema, nil)
			if fSt != 0 {
				return nil, fSt, "search_phase_execution_exception", "all_shards_failed|" + fType + "|" + fReason
			}
			out[i] = fm
		}
		return out, 0, "", ""
	}
	precomputedFields, pfSt, pfType, pfReason := computePrecomputedFields(allHits)
	if pfSt != 0 {
		return nil, pfSt, pfType, pfReason
	}

	effAggsForEval := effReqForMulti.EffectiveAggs()
	flsRedactedFetchedHits := allFetchedHits
	if len(flsRules) > 0 && effReqForMulti != nil && len(effAggsForEval) > 0 {
		flsRedactedFetchedHits = redactHitsForFLS(allFetchedHits)
	}
	if effReqForMulti != nil && len(effAggsForEval) > 0 {
		if len(targets) > 1 {
			allAggRows = recomputeMultiIndexMatrixStatsRowsWave3R63(s, effAggsForEval, flsRedactedFetchedHits, schemasByIndex, primarySchema, allAggRows)
			allAggRows = recomputeMultiIndexSpatialAggsR64(effAggsForEval, flsRedactedFetchedHits, schemasByIndex, primarySchema, allAggRows)
			allAggRows = recomputeMultiIndexMultiTermsR65(effAggsForEval, flsRedactedFetchedHits, schemasByIndex, primarySchema, allAggRows)
			allAggRows = recomputeMultiIndexWeightedAvgAndTTestR98(effAggsForEval, flsRedactedFetchedHits, schemasByIndex, primarySchema, allAggRows)
			allAggRows = s.recomputeMultiIndexCardinalityR98(ctx, targets, aliasFilters, effReqForMulti, flsRedactedFetchedHits, totalHitsSum, schemasByIndex, primarySchema, allAggRows)
		}
		if hasIdxTermsZero {
			allAggRows = injectZeroIndexTermsAggRowsR64("", effAggsForEval, targets, perIdxHasDocs, allAggRows)
		}
		if s.hasExplicitTargetESVersion() && effReqForMulti.Query != nil {
			allAggRows = s.injectZeroFieldTermsAggRowsR65(ctx, effReqForMulti, targets, aliasFilters, allAggRows)
		}
		if waErr := checkWeightedAvgMultiWeightOnDocsR63(effAggsForEval, flsRedactedFetchedHits, schemasByIndex, primarySchema); waErr != nil {
			eType, eReason := splitESExceptionErrorR61Search(waErr, "illegal_argument_exception")
			return nil, http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|" + eType + "|" + eReason
		}
		if vtFailed, vtFailures := detectCrossIndexTermsValueTypeShardFailuresR63(targets, schemasByIndex, effAggsForEval); vtFailed > 0 {
			partialFailedShards += vtFailed
			partialShardFailures = append(partialShardFailures, vtFailures...)
		}
		if len(dsFailedIdxMapR66) > 0 {
			for shardIdx, tName := range targets {
				if dsErrVal, failed := dsFailedIdxMapR66[tName]; failed {
					eType := "unsupported_aggregation_on_downsampled_index"
					eReason := dsErrVal.Error()
					var dsErr *DownsampleAggValidationErrorR64
					if errors.As(dsErrVal, &dsErr) && dsErr != nil {
						eType = dsErr.Type
						eReason = dsErr.Reason
					}
					nShards, _, _ := s.getIndexShardAndReplicaCounts(tName)
					if nShards <= 0 {
						nShards = 1
					}
					partialFailedShards += nShards
					partialShardFailures = append(partialShardFailures, map[string]any{
						"shard": shardIdx,
						"index": tName,
						"node":  "doris-node-1",
						"reason": map[string]any{
							"type":   eType,
							"reason": eReason,
						},
					})
				}
			}
		}
		if len(topHitsSortFailedIdxMapR66) > 0 {
			for shardIdx, tName := range targets {
				if thErrVal, failed := topHitsSortFailedIdxMapR66[tName]; failed {
					nShards, _, _ := s.getIndexShardAndReplicaCounts(tName)
					if nShards <= 0 {
						nShards = 1
					}
					partialFailedShards += nShards
					partialShardFailures = append(partialShardFailures, map[string]any{
						"shard": shardIdx,
						"index": tName,
						"node":  "doris-node-1",
						"reason": map[string]any{
							"type":   "illegal_argument_exception",
							"reason": thErrVal.Error(),
						},
					})
				}
			}
		}
	}
	if searchScope != nil {
		searchScope.schemasByIndex = schemasByIndex
	}
	respReq := effReqForMulti
	if precomputedFields != nil && effReqForMulti != nil {
		cpReq := *effReqForMulti
		cpReq.Fields = nil
		cpReq.DocvalueFields = nil
		respReq = &cpReq
	}
	resp, bucketBudgetErr := buildESResponseWithSchemasAndBudgetR67(primaryIndex, primarySchema, schemasByIndex, respReq, allHits, allAggRows, tookMs, docLookup, s.effectiveSearchMaxBucketsRound60())
	if bucketBudgetErr != nil {
		return nil, http.StatusBadRequest, "search_phase_execution_exception", bucketBudgetErr.Error()
	}
	if effReqForMulti != nil && len(effReqForMulti.EffectiveAggs()) > 0 {
		if aggsOut, okAgg := resp["aggregations"].(map[string]any); okAgg {
			if _, qErr := stripAndApplyExactQuantilesR61Search(allAggRows, effReqForMulti.EffectiveAggs(), aggsOut, isES8); qErr != nil {
				if strings.Contains(qErr.Error(), "Histogram recorded value cannot be negative") {
					if recResp, recHits, recFail, recOK := s.tryRecoverHDRNegativeShardFailureWave3R63(
						httpReq, targets, primaryIndex, primarySchema, schemasByIndex, effReqForMulti, allHits, allAggRows, tookMs, docLookup, isES8,
					); recOK {
						resp = recResp
						allHits = recHits
						if precomputedFields != nil {
							if recPF, recSt, recType, recReason := computePrecomputedFields(allHits); recSt != 0 {
								return nil, recSt, recType, recReason
							} else {
								precomputedFields = recPF
							}
						}
						aggsOut, _ = resp["aggregations"].(map[string]any)
						partialFailedShards++
						partialShardFailures = append(partialShardFailures, recFail)
					} else {
						eType, eReason := splitESExceptionErrorR61Search(qErr, "illegal_argument_exception")
						return nil, http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|" + eType + "|" + eReason
					}
				} else {
					eType, eReason := splitESExceptionErrorR61Search(qErr, "illegal_argument_exception")
					return nil, http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|" + eType + "|" + eReason
				}
			}
			applyNestedTopHitsInAggsTreeR61Search(effReqForMulti.Query, effAggsForEval, aggsOut, flsRedactedFetchedHits, primarySchema)
			if aggsHaveCumulativeCardinalityR65(effAggsForEval) {
				applyTrueCumulativeCardinalityWithHitsR65(effAggsForEval, aggsOut, flsRedactedFetchedHits, primarySchema)
			}
			if pipeErr := reEvaluatePipelineAggsTreeR61Search(effAggsForEval, aggsOut); pipeErr != nil {
				eType, eReason := splitESExceptionErrorR61Search(pipeErr, "script_exception")
				return nil, http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|" + eType + "|" + eReason
			}
			for aggName, ivLabel := range autoDateIntervalsR78 {
				if aggMap, okM := aggsOut[aggName].(map[string]any); okM && aggMap != nil {
					aggMap["interval"] = ivLabel
				}
			}
			if mlPipeErr := validateMLPipelineRuntimeErrorsR71(effAggsForEval, aggsOut); mlPipeErr != nil {
				eType, eReason := splitESExceptionErrorR61Search(mlPipeErr, "illegal_argument_exception")
				return nil, http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|" + eType + "|" + eReason
			}
			if !req.Profile {
				stripFISProfileIfNotRequestedR71(effAggsForEval, aggsOut)
			}
			if stErr := validateStatsDateFormattingOverflowR65(aggsOut, effAggsForEval, schemasByIndex, primarySchema, isES8); stErr != nil {
				eType, eReason := splitESExceptionErrorR61Search(stErr, "illegal_argument_exception")
				return nil, http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|" + eType + "|" + eReason
			}
			if s.hasExplicitTargetESVersion() {
				if pipeValErr := validateTopHitsAndPipelineScriptErrorsR65(effAggsForEval, allAggRows, aggsOut, docLookup); pipeValErr != nil {
					eType, eReason := splitESExceptionErrorR61Search(pipeValErr, "script_exception")
					return nil, http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|" + eType + "|" + eReason
				}
				reEvaluatePercentilesBucketWithScopeR63(searchScope, effAggsForEval, aggsOut)
				if isES8 {
					reEvaluateES8NormalizeInAggsTreeR65(effAggsForEval, aggsOut)
				}
			}
		}
	}
	if req != nil && len(req.EffectiveAggs()) > 0 {
		if err := s.validateSearchMaxBucketsRound60(resp, req.EffectiveAggs()); err != nil {
			return nil, http.StatusBadRequest, "search_phase_execution_exception", err.Error()
		}
	}
	if hitsEnv, okH := resp["hits"].(map[string]any); okH {
		if esHitsSlice, okS := hitsEnv["hits"].([]map[string]any); okS && len(esHitsSlice) == len(allHits) {
			includeScores := execMeta != nil && execMeta.includeNamedQueriesScore
			for i, hm := range esHitsSlice {
				h := allHits[i]
				hIdx := h.Index
				if hIdx == "" {
					hIdx = primaryIndex
				}
				hSchema := schemasByIndex[hIdx]
				if hSchema == nil {
					hSchema = primarySchema
				}
				if i < len(precomputedFields) && len(precomputedFields[i]) > 0 {
					hasStoredNone := effReqForMulti != nil && effReqForMulti.HasStoredFieldsNone()
					if !hasStoredNone {
						fm, _ := hm["fields"].(map[string][]any)
						if fm == nil {
							fm = make(map[string][]any, len(precomputedFields[i]))
						}
						for k, v := range precomputedFields[i] {
							fm[k] = v
						}
						hm["fields"] = fm
					}
				}
				if sfHit := precomputedScriptFields[i]; len(sfHit) > 0 {
					fm, _ := hm["fields"].(map[string]any)
					if fm == nil {
						if fmSlice, okFS := hm["fields"].(map[string][]any); okFS {
							fm = make(map[string]any, len(fmSlice)+len(sfHit))
							for k, v := range fmSlice {
								fm[k] = v
							}
						} else {
							fm = make(map[string]any, len(sfHit))
						}
					}
					for k, v := range sfHit {
						fm[k] = v
					}
					hm["fields"] = fm
				}
				if effReqForMulti != nil {
					if knnIH := populateNestedKNNInnerHitsR61Search(&h, nil, hSchema, effReqForMulti); len(knnIH) > 0 {
						ihMap, _ := hm["inner_hits"].(map[string]any)
						if ihMap == nil {
							ihMap = make(map[string]any, len(knnIH))
						}
						for k, v := range knnIH {
							ihMap[k] = v
						}
						hm["inner_hits"] = ihMap
					}
				}
				if includeScores && effReqForMulti != nil && (queryHasNamedClauses(effReqForMulti.Query) || queryHasNamedClauses(effReqForMulti.PostFilter) || knnSliceHasNamedClauses(effReqForMulti.KNN)) {
					var docMap map[string]any
					if len(h.EffectiveSource()) > 0 {
						dec := json.NewDecoder(bytes.NewReader(h.EffectiveSource()))
						dec.UseNumber()
						_ = dec.Decode(&docMap)
					}
					if docMap == nil {
						docMap = map[string]any{}
					}
					if len(flsRules) > 0 {
						docMap = redactDocMapForFLSR70(docMap, h.Index, targets, flsRules)
					}
					docMap["__meta_id"] = h.ID
					if namedScores := collectAllMatchedQueriesWithScoresR61Search(hSchema, docMap, effReqForMulti, h.Score); len(namedScores) > 0 {
						hm["matched_queries"] = namedScores
					}
				}
			}
		}
	}
	totalTargetShards := 0
	zeroHitShards := 0
	for _, tName := range targets {
		nShards, _, _ := s.getIndexShardAndReplicaCounts(tName)
		totalTargetShards += nShards
		if perIdxQueryTotal[tName] == 0 {
			zeroHitShards += nShards
		}
	}
	if totalTargetShards > 0 {
		preFilterShardSize := 128
		if httpReq != nil && httpReq.URL != nil && httpReq.URL.Query().Has("pre_filter_shard_size") {
			if pfN, errPF := strconv.Atoi(strings.TrimSpace(httpReq.URL.Query().Get("pre_filter_shard_size"))); errPF == nil && pfN >= 1 {
				preFilterShardSize = pfN
			}
		}
		skippedShards := 0
		snapshotDatePruned := s.anySnapshotTargetR68(targets) && queryHasDateRangeOnMappedDateR68(req.Query, schemasByIndex, primarySchema)
		if (totalTargetShards > preFilterShardSize || snapshotDatePruned) && zeroHitShards > 0 && req != nil && req.Query != nil && !isPureMatchAllQueryR64(req.Query) && !aggsHaveMinDocCountZeroR64(req.EffectiveAggs()) && !queryUsesUnindexedFieldR64(req.Query, schemasByIndex, primarySchema) {
			skippedShards = zeroHitShards
			if skippedShards >= totalTargetShards {
				skippedShards = totalTargetShards - 1
			}
		}
		succShards := totalTargetShards - partialFailedShards
		if succShards < 0 {
			succShards = 0
		}
		shardsObj := map[string]any{"total": totalTargetShards, "successful": succShards, "skipped": skippedShards, "failed": partialFailedShards}
		if len(partialShardFailures) > 0 {
			shardsObj["failures"] = partialShardFailures
		}
		resp["_shards"] = shardsObj
		if httpReq != nil && httpReq.URL != nil && httpReq.URL.Query().Has("batched_reduce_size") {
			if bSize, errB := strconv.Atoi(strings.TrimSpace(httpReq.URL.Query().Get("batched_reduce_size"))); errB == nil && bSize >= 2 && totalTargetShards > bSize {
				resp["num_reduce_phases"] = (totalTargetShards + bSize - 3) / (bSize - 1)
			}
		}
	}
	trackScores := req != nil && req.TrackScores != nil && *req.TrackScores
	omitScores := len(effSorts) > 0 && !sortSpecsUseScore(effSorts) && !trackScores
	if size > 0 && req != nil && !omitScores && (len(allPostFilterHits) > 0 || hasCollapseMaxScore) {
		var maxFetchedScore float64
		for _, fh := range allPostFilterHits {
			if fh.Score > maxFetchedScore {
				maxFetchedScore = fh.Score
			}
		}
		if hasCollapseMaxScore && collapseMaxScore > maxFetchedScore {
			maxFetchedScore = collapseMaxScore
		}
		if hitsEnv, ok := resp["hits"].(map[string]any); ok {
			if curMax, _ := toFloat64(hitsEnv["max_score"]); maxFetchedScore > curMax || (hasCollapseMaxScore && (len(allHits) > 0 || totalHitsSum > 0) && hitsEnv["max_score"] == nil) {
				hitsEnv["max_score"] = maxFetchedScore
			}
		}
	}
	if req != nil && req.TerminateAfter != nil && *req.TerminateAfter > 0 {
		resp["terminated_early"] = terminatedEarly
	}
	if effReqForMulti != nil && effReqForMulti.Collapse != nil && effReqForMulti.Collapse.Field != "" && len(effReqForMulti.Collapse.InnerHits) > 0 && len(allHits) > 0 {
		s.populateCollapseInnerHits(ctx, targets, aliasFilters, schemasByIndex, primarySchema, effReqForMulti, allHits, resp)
	}
	if req != nil && len(req.Suggest) > 0 {
		sugOut, sugSt, sugType, sugReason := s.evaluateSearchSuggest(ctx, targets, aliasFilters, schemasByIndex, primarySchema, req, req.Suggest, allFetchedHits)
		if sugSt != 0 {
			return nil, sugSt, sugType, sugReason
		}
		resp["suggest"] = sugOut
	}
	if req != nil && req.Profile {
		prof := buildSearchProfilePayloadR61Search(primaryIndex, effReqForMulti, time.Since(start).Nanoseconds())
		aggsOutMap, _ := resp["aggregations"].(map[string]any)
		resp["profile"] = enrichSearchProfilePayloadWithReqR62Search(s, httpReq, targets, prof, primarySchema, effReqForMulti, aggsOutMap, totalQueryHitsSum, flsRedactedFetchedHits)
	}
	s.applyDynamicFLSOnResponseWithSortAndAggsR69(dlsHTTPReq, targets, resp, extractSearchSortFieldNamesR68(req), req.EffectiveAggs())
	if shardReqCacheEnabled && partialFailedShards == 0 {
		if rawBytes, mErr := json.Marshal(resp); mErr == nil {
			s.storeRawAndRecordShardRequestCacheMissWithGenR84(shardReqCacheKey, targets, rawBytes, allUnindexedFields, shardReqCacheStartGen)
			if execMeta != nil && execMeta.allowRawCacheJSON && (req == nil || req.PIT == nil) {
				execMeta.cachedRawJSON = rawBytes
			}
		}
	} else if !aliasHasNow && !bypassCache && partialFailedShards == 0 && queryCacheDigest.Valid {
		if rawBytes := s.queryCache.PutWithMetaByDigest(queryCacheDigest, cacheTargets, resp, allUnindexedFields); len(rawBytes) > 0 && execMeta != nil && execMeta.allowRawCacheJSON && (req == nil || req.PIT == nil) {
			execMeta.cachedRawJSON = rawBytes
		}
	}
	return resp, http.StatusOK, "", ""
}

func hasTermsLookupInSearchRequest(req *esast.SearchRequest) bool {
	if req == nil {
		return false
	}
	if hasTermsLookupInQuery(req.Query) || hasTermsLookupInQuery(req.PostFilter) || hasTermsLookupInQuery(req.AliasFilter) {
		return true
	}
	for i := range req.KNN {
		for j := range req.KNN[i].Filter {
			if hasTermsLookupInQuery(&req.KNN[i].Filter[j]) {
				return true
			}
		}
	}
	for i := range req.Rescore {
		if req.Rescore[i].Query != nil && hasTermsLookupInQuery(req.Rescore[i].Query.RescoreQuery) {
			return true
		}
	}
	if req.Highlight != nil {
		if hasTermsLookupInQuery(req.Highlight.HighlightQuery) {
			return true
		}
		for fname := range req.Highlight.Fields {
			fSpec := req.Highlight.FieldSpec(fname)
			if hasTermsLookupInQuery(fSpec.HighlightQuery) {
				return true
			}
		}
	}
	for i := range req.Sort {
		if req.Sort[i].Entry.Nested != nil && hasTermsLookupInQuery(req.Sort[i].Entry.Nested.Filter) {
			return true
		}
	}
	if req.Collapse != nil {
		for i := range req.Collapse.InnerHits {
			if hasTermsLookupInInnerHits(&req.Collapse.InnerHits[i]) {
				return true
			}
		}
	}
	for _, spec := range req.EffectiveAggs() {
		if hasTermsLookupInAggSpec(spec) {
			return true
		}
	}
	return false
}

func hasTermsLookupInInnerHits(ih *esast.InnerHitsSpec) bool {
	if ih == nil {
		return false
	}
	for i := range ih.Sort {
		if ih.Sort[i].Entry.Nested != nil && hasTermsLookupInQuery(ih.Sort[i].Entry.Nested.Filter) {
			return true
		}
	}
	if ih.Highlight != nil {
		if hasTermsLookupInQuery(ih.Highlight.HighlightQuery) {
			return true
		}
		for fname := range ih.Highlight.Fields {
			fSpec := ih.Highlight.FieldSpec(fname)
			if hasTermsLookupInQuery(fSpec.HighlightQuery) {
				return true
			}
		}
	}
	return false
}

func hasTermsLookupInAggSpec(spec esast.AggSpec) bool {
	if spec.Filter != nil && hasTermsLookupInQuery(spec.Filter) {
		return true
	}
	if tSpec := spec.EffectiveTerms(); tSpec != nil && tSpec.BackgroundFilter != nil && hasTermsLookupInQuery(tSpec.BackgroundFilter) {
		return true
	}
	if spec.Composite != nil {
		for _, srcMap := range spec.Composite.Sources {
			for _, srcSpec := range srcMap {
				if hasTermsLookupInAggSpec(srcSpec) {
					return true
				}
			}
		}
	}
	if spec.Filters != nil {
		for i := range spec.Filters.Filters {
			q := spec.Filters.Filters[i]
			if hasTermsLookupInQuery(&q) {
				return true
			}
		}
		for i := range spec.Filters.AnonymousFilters {
			if hasTermsLookupInQuery(&spec.Filters.AnonymousFilters[i]) {
				return true
			}
		}
	}
	if spec.AdjacencyMatrix != nil {
		for _, q := range spec.AdjacencyMatrix.Filters {
			qCopy := q
			if hasTermsLookupInQuery(&qCopy) {
				return true
			}
		}
	}
	if spec.TopHits != nil {
		for i := range spec.TopHits.Sort {
			if spec.TopHits.Sort[i].Entry.Nested != nil && hasTermsLookupInQuery(spec.TopHits.Sort[i].Entry.Nested.Filter) {
				return true
			}
		}
		if spec.TopHits.Highlight != nil {
			if hasTermsLookupInQuery(spec.TopHits.Highlight.HighlightQuery) {
				return true
			}
			for fname := range spec.TopHits.Highlight.Fields {
				fSpec := spec.TopHits.Highlight.FieldSpec(fname)
				if hasTermsLookupInQuery(fSpec.HighlightQuery) {
					return true
				}
			}
		}
	}
	if spec.TopMetrics != nil {
		for i := range spec.TopMetrics.Sort {
			if spec.TopMetrics.Sort[i].Entry.Nested != nil && hasTermsLookupInQuery(spec.TopMetrics.Sort[i].Entry.Nested.Filter) {
				return true
			}
		}
	}
	for _, sub := range spec.SubAggs() {
		if hasTermsLookupInAggSpec(sub) {
			return true
		}
	}
	return false
}

func hasTermsLookupInQuery(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.Terms != nil && len(q.Terms.Lookups) > 0 {
		return true
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if hasTermsLookupInQuery(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if hasTermsLookupInQuery(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if hasTermsLookupInQuery(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if hasTermsLookupInQuery(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	if q.ConstantScore != nil && hasTermsLookupInQuery(&q.ConstantScore.Filter) {
		return true
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if hasTermsLookupInQuery(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		if hasTermsLookupInQuery(&q.Boosting.Positive) || hasTermsLookupInQuery(&q.Boosting.Negative) {
			return true
		}
	}
	if q.Nested != nil {
		if hasTermsLookupInQuery(&q.Nested.Query) || hasTermsLookupInInnerHits(q.Nested.InnerHits) {
			return true
		}
	}
	if q.FunctionScore != nil {
		if hasTermsLookupInQuery(q.FunctionScore.Query) {
			return true
		}
		for i := range q.FunctionScore.Functions {
			if hasTermsLookupInQuery(q.FunctionScore.Functions[i].Filter) {
				return true
			}
		}
	}
	if q.ScriptScore != nil && hasTermsLookupInQuery(q.ScriptScore.Query) {
		return true
	}
	if q.KNN != nil {
		for i := range q.KNN.Filter {
			if hasTermsLookupInQuery(&q.KNN.Filter[i]) {
				return true
			}
		}
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil && hasTermsLookupInQuery(q.Wrapper.Decoded) {
		return true
	}
	if q.Pinned != nil && q.Pinned.Organic != nil && hasTermsLookupInQuery(q.Pinned.Organic) {
		return true
	}
	if q.HasChild != nil && hasTermsLookupInQuery(&q.HasChild.Query) {
		return true
	}
	if q.HasParent != nil && hasTermsLookupInQuery(&q.HasParent.Query) {
		return true
	}
	return false
}

func (s *Server) resolveTermsLookupsInSearchRequest(ctx context.Context, req *esast.SearchRequest) *esast.SearchRequest {
	if req == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Value(termsLookupDocCacheKey{}) == nil {
		ctx = context.WithValue(ctx, termsLookupDocCacheKey{}, make(map[string]*cachedTermsLookupEntry))
	}
	origAliasFilter := req.AliasFilter
	origRouting := req.Routing
	if raw, err := json.Marshal(req); err == nil {
		var cloned esast.SearchRequest
		if err := json.Unmarshal(raw, &cloned); err == nil {
			if origAliasFilter != nil {
				if afRaw, err := json.Marshal(origAliasFilter); err == nil {
					var afCloned esast.Query
					if err := json.Unmarshal(afRaw, &afCloned); err == nil {
						origAliasFilter = &afCloned
					}
				}
			}
			cloned.AliasFilter = origAliasFilter
			cloned.Routing = origRouting
			req = &cloned
		}
	}
	s.resolveTermsLookupsInQuery(ctx, req.Query)
	s.resolveTermsLookupsInQuery(ctx, req.PostFilter)
	s.resolveTermsLookupsInQuery(ctx, req.AliasFilter)
	for i := range req.KNN {
		for j := range req.KNN[i].Filter {
			s.resolveTermsLookupsInQuery(ctx, &req.KNN[i].Filter[j])
		}
	}
	for i := range req.Rescore {
		if req.Rescore[i].Query != nil {
			s.resolveTermsLookupsInQuery(ctx, req.Rescore[i].Query.RescoreQuery)
		}
	}
	if req.Highlight != nil {
		s.resolveTermsLookupsInQuery(ctx, req.Highlight.HighlightQuery)
		for fname := range req.Highlight.Fields {
			fSpec := req.Highlight.FieldSpec(fname)
			if fSpec.HighlightQuery != nil && hasTermsLookupInQuery(fSpec.HighlightQuery) {
				s.resolveTermsLookupsInQuery(ctx, fSpec.HighlightQuery)
				req.Highlight.Fields[fname] = fSpec
			}
		}
	}
	for i := range req.Sort {
		if req.Sort[i].Entry.Nested != nil && req.Sort[i].Entry.Nested.Filter != nil {
			s.resolveTermsLookupsInQuery(ctx, req.Sort[i].Entry.Nested.Filter)
		}
	}
	if req.Collapse != nil {
		for i := range req.Collapse.InnerHits {
			s.resolveTermsLookupsInInnerHits(ctx, &req.Collapse.InnerHits[i])
		}
	}
	for k, spec := range req.Aggs {
		s.resolveTermsLookupsInAggSpec(ctx, &spec)
		req.Aggs[k] = spec
	}
	for k, spec := range req.Aggregations {
		s.resolveTermsLookupsInAggSpec(ctx, &spec)
		req.Aggregations[k] = spec
	}
	return req
}

func (s *Server) resolveTermsLookupsInAliasFilters(ctx context.Context, aliasFilters map[string]*esast.Query) map[string]*esast.Query {
	if len(aliasFilters) == 0 {
		return aliasFilters
	}
	hasLookup := false
	for _, af := range aliasFilters {
		if hasTermsLookupInQuery(af) {
			hasLookup = true
			break
		}
	}
	if !hasLookup {
		return aliasFilters
	}
	out := make(map[string]*esast.Query, len(aliasFilters))
	for idx, af := range aliasFilters {
		if af != nil && hasTermsLookupInQuery(af) {
			if raw, err := json.Marshal(af); err == nil {
				var cloned esast.Query
				if err := json.Unmarshal(raw, &cloned); err == nil {
					s.resolveTermsLookupsInQuery(ctx, &cloned)
					out[idx] = &cloned
					continue
				}
			}
		}
		out[idx] = af
	}
	return out
}

type termsLookupDepthKey struct{}
type termsLookupDocCacheKey struct{}

type cachedTermsLookupEntry struct {
	hit   *HitRow
	found bool
}

func (s *Server) resolveTermsLookupsInInnerHits(ctx context.Context, ih *esast.InnerHitsSpec) {
	if ih == nil {
		return
	}
	for i := range ih.Sort {
		if ih.Sort[i].Entry.Nested != nil && ih.Sort[i].Entry.Nested.Filter != nil {
			s.resolveTermsLookupsInQuery(ctx, ih.Sort[i].Entry.Nested.Filter)
		}
	}
	if ih.Highlight != nil {
		s.resolveTermsLookupsInQuery(ctx, ih.Highlight.HighlightQuery)
		for fname := range ih.Highlight.Fields {
			fSpec := ih.Highlight.FieldSpec(fname)
			if fSpec.HighlightQuery != nil && hasTermsLookupInQuery(fSpec.HighlightQuery) {
				s.resolveTermsLookupsInQuery(ctx, fSpec.HighlightQuery)
				ih.Highlight.Fields[fname] = fSpec
			}
		}
	}
}

func (s *Server) resolveTermsLookupsInAggSpec(ctx context.Context, spec *esast.AggSpec) {
	if spec == nil {
		return
	}
	if spec.Filter != nil {
		s.resolveTermsLookupsInQuery(ctx, spec.Filter)
	}
	if tSpec := spec.EffectiveTerms(); tSpec != nil && tSpec.BackgroundFilter != nil {
		s.resolveTermsLookupsInQuery(ctx, tSpec.BackgroundFilter)
	}
	if spec.Composite != nil {
		for i, srcMap := range spec.Composite.Sources {
			for k, srcSpec := range srcMap {
				s.resolveTermsLookupsInAggSpec(ctx, &srcSpec)
				spec.Composite.Sources[i][k] = srcSpec
			}
		}
	}
	if spec.Filters != nil {
		for k, q := range spec.Filters.Filters {
			s.resolveTermsLookupsInQuery(ctx, &q)
			spec.Filters.Filters[k] = q
		}
		for i := range spec.Filters.AnonymousFilters {
			s.resolveTermsLookupsInQuery(ctx, &spec.Filters.AnonymousFilters[i])
		}
	}
	if spec.AdjacencyMatrix != nil {
		for k, q := range spec.AdjacencyMatrix.Filters {
			s.resolveTermsLookupsInQuery(ctx, &q)
			spec.AdjacencyMatrix.Filters[k] = q
		}
	}
	if spec.TopHits != nil {
		for i := range spec.TopHits.Sort {
			if spec.TopHits.Sort[i].Entry.Nested != nil && spec.TopHits.Sort[i].Entry.Nested.Filter != nil {
				s.resolveTermsLookupsInQuery(ctx, spec.TopHits.Sort[i].Entry.Nested.Filter)
			}
		}
		if spec.TopHits.Highlight != nil {
			s.resolveTermsLookupsInQuery(ctx, spec.TopHits.Highlight.HighlightQuery)
			for fname := range spec.TopHits.Highlight.Fields {
				fSpec := spec.TopHits.Highlight.FieldSpec(fname)
				if fSpec.HighlightQuery != nil && hasTermsLookupInQuery(fSpec.HighlightQuery) {
					s.resolveTermsLookupsInQuery(ctx, fSpec.HighlightQuery)
					spec.TopHits.Highlight.Fields[fname] = fSpec
				}
			}
		}
	}
	if spec.TopMetrics != nil {
		for i := range spec.TopMetrics.Sort {
			if spec.TopMetrics.Sort[i].Entry.Nested != nil && spec.TopMetrics.Sort[i].Entry.Nested.Filter != nil {
				s.resolveTermsLookupsInQuery(ctx, spec.TopMetrics.Sort[i].Entry.Nested.Filter)
			}
		}
	}
	for k, sub := range spec.Aggs {
		s.resolveTermsLookupsInAggSpec(ctx, &sub)
		spec.Aggs[k] = sub
	}
	for k, sub := range spec.Aggregations {
		s.resolveTermsLookupsInAggSpec(ctx, &sub)
		spec.Aggregations[k] = sub
	}
}

func (s *Server) resolveTermsLookupsInQuery(ctx context.Context, q *esast.Query) {
	if q == nil {
		return
	}
	depth, _ := ctx.Value(termsLookupDepthKey{}).(int)
	if depth >= 4 {
		return
	}
	ctx = context.WithValue(ctx, termsLookupDepthKey{}, depth+1)
	if q.Terms != nil && len(q.Terms.Lookups) > 0 {
		if q.Terms.Fields == nil {
			q.Terms.Fields = make(map[string][]any, len(q.Terms.Lookups))
		}
		var docCache map[string]*cachedTermsLookupEntry
		if c, ok := ctx.Value(termsLookupDocCacheKey{}).(map[string]*cachedTermsLookupEntry); ok {
			docCache = c
		}
		var lookupHTTPReq *http.Request
		if execMeta := searchExecMetaFromCtxR61Search(ctx); execMeta != nil && execMeta.httpReq != nil {
			lookupHTTPReq = execMeta.httpReq
		} else {
			lookupHTTPReq = httpRequestFromContextR69(ctx)
		}
		for field, lookup := range q.Terms.Lookups {
			var resolvedVals []any
			lookupIdx, aliasFilter, readErr := s.resolveReadDocIndexWithFilter(lookup.Index)
			var itemReq *http.Request
			if lookupHTTPReq != nil {
				rawItemTarget := strings.TrimSpace(lookup.Index)
				if rawItemTarget == "" {
					rawItemTarget = lookupIdx
				}
				itemReq = lookupHTTPReq.WithContext(withRequestedTargetCtxR71(lookupHTTPReq.Context(), rawItemTarget))
			}
			if readErr == nil && s.hasAuthConfiguredR68() && itemReq == nil {
				readErr = fmt.Errorf("security_exception: unauthorized terms lookup on index [%s]", lookupIdx)
			}
			if readErr == nil && itemReq != nil && !s.checkItemRBACR68(itemReq, lookupIdx, []string{"read"}) {
				readErr = fmt.Errorf("security_exception: unauthorized terms lookup on index [%s]", lookupIdx)
			}
			if readErr == nil && itemReq != nil {
				dlsFilters := s.applyDynamicDLSFiltersR67(itemReq, []string{lookupIdx}, map[string]*esast.Query{lookupIdx: aliasFilter})
				if len(dlsFilters) > 0 {
					aliasFilter = dlsFilters[lookupIdx]
				}
			}
			if readErr == nil {
				lookupSchema := s.getOrCompileReadOnlySchema(ctx, lookupIdx)
				if lookupSchema != nil {
					cacheKey := lookupIdx + "\x00" + lookup.ID
					var entry *cachedTermsLookupEntry
					if docCache != nil {
						entry = docCache[cacheKey]
					}
					if entry == nil {
						_ = s.coalescer.FlushTableIfDocPending(ctx, lookupSchema.DorisTable, lookup.ID)
						hit, found, err := s.backend.GetDocByID(s.pointLookupCtxR79(ctx, lookupSchema), lookupSchema.DorisDB, lookupSchema.DorisTable, lookup.ID)
						if err == nil {
							if st := s.getOrCreateIndexLiveStats(lookupIdx); st != nil {
								st.getTotal.Add(1)
								if found {
									st.getExistsTotal.Add(1)
								} else {
									st.getMissingTotal.Add(1)
								}
							}
							entry = &cachedTermsLookupEntry{hit: hit, found: found}
						} else {
							entry = &cachedTermsLookupEntry{}
						}
						if docCache != nil {
							docCache[cacheKey] = entry
						}
					}
					if entry.found && entry.hit != nil && len(entry.hit.Source) > 0 && s.docMatchesAliasFilter(ctx, lookupIdx, lookup.ID, entry.hit.Source, aliasFilter) && (lookup.Routing == "" || s.docMatchesRequestRouting(lookupIdx, lookup.ID, lookup.Routing)) {
						srcBytes := entry.hit.Source
						if itemReq != nil {
							srcBytes = s.applyFLSToRawDocBytesR68(itemReq, lookupIdx, srcBytes)
						}
						dec := json.NewDecoder(bytes.NewReader(srcBytes))
						dec.UseNumber()
						var doc map[string]any
						if err := dec.Decode(&doc); err == nil {
							rawVals := collectScalarValuesAtPath(doc, strings.Split(lookup.Path, "."))
							for _, v := range rawVals {
								if jn, ok := v.(json.Number); ok {
									if iv, err := jn.Int64(); err == nil {
										v = iv
									} else if fv, err := jn.Float64(); err == nil {
										v = fv
									} else {
										v = jn.String()
									}
								}
								resolvedVals = append(resolvedVals, v)
							}
						}
					}
				}
			}
			if resolvedVals == nil {
				resolvedVals = []any{}
			}
			q.Terms.Fields[field] = resolvedVals
		}
		q.Terms.Lookups = nil
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			s.resolveTermsLookupsInQuery(ctx, &q.Bool.Must[i])
		}
		for i := range q.Bool.Should {
			s.resolveTermsLookupsInQuery(ctx, &q.Bool.Should[i])
		}
		for i := range q.Bool.Filter {
			s.resolveTermsLookupsInQuery(ctx, &q.Bool.Filter[i])
		}
		for i := range q.Bool.MustNot {
			s.resolveTermsLookupsInQuery(ctx, &q.Bool.MustNot[i])
		}
	}
	if q.ConstantScore != nil {
		s.resolveTermsLookupsInQuery(ctx, &q.ConstantScore.Filter)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			s.resolveTermsLookupsInQuery(ctx, &q.DisMax.Queries[i])
		}
	}
	if q.Boosting != nil {
		s.resolveTermsLookupsInQuery(ctx, &q.Boosting.Positive)
		s.resolveTermsLookupsInQuery(ctx, &q.Boosting.Negative)
	}
	if q.Nested != nil {
		s.resolveTermsLookupsInQuery(ctx, &q.Nested.Query)
		s.resolveTermsLookupsInInnerHits(ctx, q.Nested.InnerHits)
	}
	if q.FunctionScore != nil {
		s.resolveTermsLookupsInQuery(ctx, q.FunctionScore.Query)
		for i := range q.FunctionScore.Functions {
			s.resolveTermsLookupsInQuery(ctx, q.FunctionScore.Functions[i].Filter)
		}
	}
	if q.ScriptScore != nil {
		s.resolveTermsLookupsInQuery(ctx, q.ScriptScore.Query)
	}
	if q.KNN != nil {
		for i := range q.KNN.Filter {
			s.resolveTermsLookupsInQuery(ctx, &q.KNN.Filter[i])
		}
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		s.resolveTermsLookupsInQuery(ctx, q.Wrapper.Decoded)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		s.resolveTermsLookupsInQuery(ctx, q.Pinned.Organic)
	}
	if q.HasChild != nil {
		s.resolveTermsLookupsInQuery(ctx, &q.HasChild.Query)
	}
	if q.HasParent != nil {
		s.resolveTermsLookupsInQuery(ctx, &q.HasParent.Query)
	}
}

func extractDocFieldFromScriptAny(script any) string {
	src, _ := extractScriptSourceAndParams(script)
	if src == "" {
		return ""
	}
	idx := strings.Index(src, "doc[")
	if idx < 0 {
		return ""
	}
	rest := src[idx+4:]
	if len(rest) < 2 {
		return ""
	}
	quote := rest[0]
	if quote != '\'' && quote != '"' {
		return ""
	}
	end := strings.IndexByte(rest[1:], quote)
	if end <= 0 {
		return ""
	}
	return rest[1 : 1+end]
}

func singleValueMetricField(spec esast.AggSpec) string {
	fieldOrScript := func(f string, script any) string {
		if f != "" {
			return f
		}
		return extractDocFieldFromScriptAny(script)
	}
	switch {
	case spec.Min != nil:
		return fieldOrScript(spec.Min.Field, spec.Min.Script)
	case spec.Max != nil:
		return fieldOrScript(spec.Max.Field, spec.Max.Script)
	case spec.Avg != nil:
		return fieldOrScript(spec.Avg.Field, spec.Avg.Script)
	case spec.Sum != nil:
		return fieldOrScript(spec.Sum.Field, spec.Sum.Script)
	case spec.Percentiles != nil:
		return fieldOrScript(spec.Percentiles.Field, spec.Percentiles.Script)
	case spec.PercentileRanks != nil:
		return fieldOrScript(spec.PercentileRanks.Field, spec.PercentileRanks.Script)
	case spec.Boxplot != nil:
		return fieldOrScript(spec.Boxplot.Field, spec.Boxplot.Script)
	default:
		return ""
	}
}

func metricAggHasMissing(spec esast.AggSpec) bool {
	switch {
	case spec.Min != nil:
		return spec.Min.Missing != nil
	case spec.Max != nil:
		return spec.Max.Missing != nil
	case spec.Avg != nil:
		return spec.Avg.Missing != nil
	case spec.Sum != nil:
		return spec.Sum.Missing != nil
	case spec.ValueCount != nil:
		return spec.ValueCount.Missing != nil
	case spec.Cardinality != nil:
		return spec.Cardinality.Missing != nil
	case spec.Percentiles != nil:
		return spec.Percentiles.Missing != nil
	case spec.PercentileRanks != nil:
		return spec.PercentileRanks.Missing != nil
	case spec.Boxplot != nil:
		return spec.Boxplot.Missing != nil
	case spec.EffectiveStats() != nil:
		return spec.EffectiveStats().Missing != nil
	default:
		return false
	}
}

func isUnderGlobalAgg(aggs map[string]esast.AggSpec, fullAggName string) bool {
	if len(aggs) == 0 || fullAggName == "" {
		return false
	}
	parts := strings.Split(fullAggName, ".")
	currMap := aggs
	for _, part := range parts {
		spec, ok := currMap[part]
		if !ok {
			return false
		}
		if spec.Global != nil {
			return true
		}
		currMap = spec.SubAggs()
	}
	return false
}

func parentBucketAggPath(aggs map[string]esast.AggSpec, fullAggName string) string {
	parts := strings.Split(fullAggName, ".")
	currMap := aggs
	var matched []string
	for _, part := range parts {
		spec, ok := currMap[part]
		if !ok {
			break
		}
		matched = append(matched, part)
		currMap = spec.SubAggs()
	}
	if len(matched) <= 1 {
		return ""
	}
	return strings.Join(matched[:len(matched)-1], ".")
}

func indexSchemaHasField(idxSchema *schema.IndexSchema, field string) bool {
	if idxSchema == nil || len(idxSchema.Fields) == 0 {
		return true
	}
	clean := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
	if _, ok := idxSchema.Fields[field]; ok {
		return true
	}
	if _, ok := idxSchema.Fields[clean]; ok {
		return true
	}
	return false
}

func parseIPv4SortUint32(v any) (uint32, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return 0, false
	}
	ip4 := ip.To4()
	if ip4 == nil || strings.Contains(s, ":") {
		return 0, false
	}
	return uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3]), true
}

func compareHitRowsBySort(a, b HitRow, sorts []esast.SortSpec, idxSchema *schema.IndexSchema) int {
	return compareHitRowsBySortWithSchemas(a, b, sorts, idxSchema, idxSchema)
}

func hitIsAfterSearchAfter(h HitRow, sorts []esast.SortSpec, searchAfter []any, idxSchema *schema.IndexSchema) bool {
	if len(searchAfter) == 0 {
		return true
	}
	effSorts := append([]esast.SortSpec(nil), sorts...)
	if len(effSorts) == 0 {
		effSorts = []esast.SortSpec{{Entry: esast.SortEntry{Field: "_score", Order: "desc"}}}
	}
	if len(searchAfter) > len(effSorts) {
		hasTiebreaker := false
		for _, sp := range effSorts {
			if sp.Entry.Field == "_id" || sp.Entry.Field == "_doc" {
				hasTiebreaker = true
				break
			}
		}
		if !hasTiebreaker {
			effSorts = append(effSorts, esast.SortSpec{Entry: esast.SortEntry{Field: "_id", Order: "asc"}})
		}
	}
	valsA := extractHitSortValues(h, effSorts, idxSchema)
	for idx, s := range effSorts {
		if idx >= len(valsA) || idx >= len(searchAfter) {
			break
		}
		va := valsA[idx]
		vb := searchAfter[idx]
		if jsonNum, ok := vb.(json.Number); ok {
			if iv, err := jsonNum.Int64(); err == nil {
				vb = iv
			} else if fv, err := jsonNum.Float64(); err == nil {
				vb = fv
			}
		}
		if strVal, ok := vb.(string); ok {
			if iv, err := strconv.ParseInt(strings.TrimSpace(strVal), 10, 64); err == nil {
				switch va.(type) {
				case int64, int, int32, uint64, float64:
					vb = iv
				}
			}
			if strings.EqualFold(s.Entry.Type, "boolean") {
				switch strings.ToLower(strings.TrimSpace(strVal)) {
				case "true", "1":
					vb = true
				case "false", "0":
					vb = false
				}
			}
			if idxSchema != nil {
				resolvedSortField := resolveSortEntryField(s, idxSchema)
				b := idxSchema.ResolveField(resolvedSortField)
				if b.ESType == "boolean" || b.DorisType == schema.DorisBoolean {
					switch strings.ToLower(strings.TrimSpace(strVal)) {
					case "true", "1":
						vb = true
					case "false", "0":
						vb = false
					}
				} else if b.EffectiveLowercase(true) {
					vb = strings.ToLower(strVal)
				} else if b.ESType == "date_nanos" {
					if ns, ok := parseDateNanosValueRound58(strVal, b.Format); ok {
						vb = ns
					}
				} else if b.ESType == "date" || (b.ESType == "" && b.DorisType == schema.DorisDateTimeV2) {
					if ms, ok := schema.ParseESDateToEpochMillis(strVal, time.Now().UTC()); ok {
						vb = ms
					}
				}
			}
		} else if iv, ok := vb.(int64); ok && idxSchema != nil {
			resolvedSortField := resolveSortEntryField(s, idxSchema)
			b := idxSchema.ResolveField(resolvedSortField)
			if b.ESType == "boolean" || b.DorisType == schema.DorisBoolean || strings.EqualFold(s.Entry.Type, "boolean") {
				vb = iv != 0
			} else if b.ESType == "date_nanos" {
				if ns, ok := parseDateNanosValueRound58(iv, b.Format); ok {
					vb = ns
				}
			}
		}
		if va == nil && vb == nil {
			continue
		}
		missingFirst := s.Entry.Missing != "" && strings.EqualFold(s.Entry.Missing, "_first")
		if va == nil {
			return !missingFirst
		}
		if vb == nil {
			return missingFirst
		}
		var cmp int
		if s.Entry.Field == "_tsid" {
			cmp = strings.Compare(transpiler.DecodeTSIDRawHex(fmt.Sprintf("%v", va)), transpiler.DecodeTSIDRawHex(fmt.Sprintf("%v", vb)))
		} else if strings.EqualFold(strings.TrimSpace(s.Entry.Type), "version") {
			cmp = transpiler.CompareSemverStrings(fmt.Sprintf("%v", va), fmt.Sprintf("%v", vb))
		} else if cmpIP, okIP := compareCanonicalIPValuesRound58(va, vb); okIP {
			cmp = cmpIP
		} else if ipA, okA := parseIPv4SortUint32(va); okA {
			if ipB, okB := parseIPv4SortUint32(vb); okB {
				if ipA < ipB {
					cmp = -1
				} else if ipA > ipB {
					cmp = 1
				}
			} else {
				cmp = compareAny(va, vb)
			}
		} else {
			cmp = compareAny(va, vb)
		}
		if cmp == 0 {
			continue
		}
		if strings.EqualFold(s.Entry.Order, "desc") {
			cmp = -cmp
		}
		return cmp > 0
	}
	return false
}

type preparedSortHitR75 struct {
	hit  HitRow
	vals []any
}

func sortHitRowsSchwartzianR75(
	hits []HitRow,
	effSorts []esast.SortSpec,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	tieBreakByIndex bool,
) {
	if len(hits) <= 1 {
		return
	}
	if len(effSorts) == 0 {
		sort.SliceStable(hits, func(i, j int) bool {
			if hits[i].Score != hits[j].Score {
				return hits[i].Score > hits[j].Score
			}
			if tieBreakByIndex && hits[i].Index != hits[j].Index {
				return hits[i].Index < hits[j].Index
			}
			return hits[i].ID < hits[j].ID
		})
		return
	}
	prepared := make([]preparedSortHitR75, len(hits))
	for i := range hits {
		sc := schemasByIndex[hits[i].Index]
		if sc == nil {
			sc = primarySchema
		}
		prepared[i] = preparedSortHitR75{
			hit:  hits[i],
			vals: extractHitSortValues(hits[i], effSorts, sc),
		}
	}
	sort.SliceStable(prepared, func(i, j int) bool {
		if cmp := comparePreparedSortKeysR75(prepared[i].vals, prepared[j].vals, effSorts); cmp != 0 {
			return cmp < 0
		}
		if prepared[i].hit.Score != prepared[j].hit.Score {
			return prepared[i].hit.Score > prepared[j].hit.Score
		}
		if tieBreakByIndex && prepared[i].hit.Index != prepared[j].hit.Index {
			return prepared[i].hit.Index < prepared[j].hit.Index
		}
		return prepared[i].hit.ID < prepared[j].hit.ID
	})
	for i := range prepared {
		hits[i] = prepared[i].hit
	}
}

func compareHitRowsBySortWithSchemas(a, b HitRow, sorts []esast.SortSpec, schemaA, schemaB *schema.IndexSchema) int {
	return comparePreparedSortKeysR75(extractHitSortValues(a, sorts, schemaA), extractHitSortValues(b, sorts, schemaB), sorts)
}

func comparePreparedSortKeysR75(valsA, valsB []any, sorts []esast.SortSpec) int {
	for idx, s := range sorts {
		if idx >= len(valsA) || idx >= len(valsB) {
			break
		}
		va, vb := valsA[idx], valsB[idx]
		if va == nil && vb == nil {
			continue
		}
		missingFirst := s.Entry.Missing != "" && strings.EqualFold(s.Entry.Missing, "_first")
		if va == nil {
			if missingFirst {
				return -1
			}
			return 1
		}
		if vb == nil {
			if missingFirst {
				return 1
			}
			return -1
		}
		var cmp int
		if s.Entry.Field == "_tsid" {
			cmp = strings.Compare(transpiler.DecodeTSIDRawHex(fmt.Sprintf("%v", va)), transpiler.DecodeTSIDRawHex(fmt.Sprintf("%v", vb)))
		} else if strings.EqualFold(strings.TrimSpace(s.Entry.Type), "version") {
			cmp = transpiler.CompareSemverStrings(fmt.Sprintf("%v", va), fmt.Sprintf("%v", vb))
		} else if cmpIP, okIP := compareCanonicalIPValuesRound58(va, vb); okIP {
			cmp = cmpIP
		} else if ipA, okA := parseIPv4SortUint32(va); okA {
			if ipB, okB := parseIPv4SortUint32(vb); okB {
				if ipA < ipB {
					cmp = -1
				} else if ipA > ipB {
					cmp = 1
				}
			} else {
				cmp = compareAny(va, vb)
			}
		} else {
			cmp = compareAny(va, vb)
		}
		if cmp == 0 {
			continue
		}
		if strings.EqualFold(s.Entry.Order, "desc") {
			return -cmp
		}
		return cmp
	}
	return 0
}

func resolveAggSpecByPath(aggs map[string]esast.AggSpec, fullAggName string) esast.AggSpec {
	if len(aggs) == 0 || fullAggName == "" {
		return esast.AggSpec{}
	}
	if spec, ok := aggs[fullAggName]; ok {
		return spec
	}
	parts := strings.Split(fullAggName, ".")
	currMap := aggs
	var spec esast.AggSpec
	for i, part := range parts {
		s, ok := currMap[part]
		if !ok {
			if i > 0 && (strings.HasPrefix(part, "_stats_") || strings.HasPrefix(part, "_sstats_") || isSignedASCIIDigits(part)) {
				return spec
			}
			return esast.AggSpec{}
		}
		spec = s
		if i < len(parts)-1 {
			currMap = spec.SubAggs()
		}
	}
	return spec
}

func mergeMultiIndexAggRows(rows []AggRow, totalHits int64, totalQueryHits int64, aggs map[string]esast.AggSpec) []AggRow {
	type key struct {
		agg    string
		bucket string
	}
	type mergeAcc struct {
		row            AggRow
		count          int
		weightSum      int64
		weightedVal    float64
		combinedStates []any
	}
	merged := make(map[key]*mergeAcc)
	var order []key
	lastStatCount := make(map[key]int64)
	lastStatSum := make(map[key]float64)
	hasExplicitSumSq := make(map[key]bool)
	for _, r := range rows {
		if r.BucketKey == "_stats_sum_sq" {
			hasExplicitSumSq[key{agg: r.AggName, bucket: ""}] = true
		} else if strings.HasSuffix(r.AggName, "._stats_sum_sq") {
			hasExplicitSumSq[key{agg: strings.TrimSuffix(r.AggName, "._stats_sum_sq"), bucket: r.BucketKey}] = true
		}
	}
	accumulateRow := func(r AggRow) {
		spec := resolveAggSpecByPath(aggs, r.AggName)
		k := key{agg: r.AggName, bucket: r.BucketKey}
		var hasSM bool
		var smCombVal any
		if spec.ScriptedMetric != nil {
			if lb, _, combVal, ok := parseScriptedMetricBucketKey(r.BucketKey); ok {
				k.bucket = lb
				hasSM = true
				smCombVal = combVal
			}
		}
		val := r.effectiveValue()
		if r.Weight < 0 {
			if _, ok := merged[k]; !ok {
				cp := r
				cp.DocCount = r.effectiveCount()
				cp.Value = val
				merged[k] = &mergeAcc{
					row:         cp,
					count:       0,
					weightSum:   0,
					weightedVal: 0,
				}
				order = append(order, k)
			}
			return
		}
		wasPlaceholder := false
		if existing, ok := merged[k]; ok && existing.row.Weight < 0 {
			delete(merged, k)
			wasPlaceholder = true
		}
		w := r.Weight
		if w <= 0 {
			w = 1
		}
		isMin := r.BucketKey == "_stats_min" || r.BucketKey == "_sstats_min" ||
			strings.HasSuffix(r.AggName, "._stats_min") || strings.HasSuffix(r.AggName, "._sstats_min") || spec.Min != nil ||
			(spec.Boxplot != nil && (r.BucketKey == "0.0" || strings.HasSuffix(r.AggName, ".0.0")))
		isMax := r.BucketKey == "_stats_max" || r.BucketKey == "_sstats_max" ||
			strings.HasSuffix(r.AggName, "._stats_max") || strings.HasSuffix(r.AggName, "._sstats_max") || spec.Max != nil ||
			(spec.Boxplot != nil && (r.BucketKey == "100.0" || strings.HasSuffix(r.AggName, ".100.0")))
		if existing, ok := merged[k]; ok {
			existing.count++
			existing.weightSum += w
			existing.weightedVal += val * float64(w)
			if hasSM {
				existing.combinedStates = append(existing.combinedStates, smCombVal)
			}
			switch {
			case isMin:
				if val < existing.row.Value {
					existing.row.Value = val
					existing.row.DocCount = int64(val)
				}
			case isMax:
				if val > existing.row.Value {
					existing.row.Value = val
					existing.row.DocCount = int64(val)
				}
			default:
				existing.row.DocCount += r.effectiveCount()
				existing.row.Value += val
			}
		} else {
			cp := r
			cp.DocCount = r.effectiveCount()
			cp.Value = val
			acc := &mergeAcc{
				row:         cp,
				count:       1,
				weightSum:   w,
				weightedVal: val * float64(w),
			}
			if hasSM {
				acc.combinedStates = []any{smCombVal}
			}
			merged[k] = acc
			if !wasPlaceholder {
				order = append(order, k)
			}
		}
	}
	var rawValueRows []AggRow
	for _, r := range rows {
		if r.AggName == "__meta_total" || r.AggName == "__meta_query_total" ||
			r.BucketKey == "_avg_weight" || strings.HasSuffix(r.AggName, "._avg_weight") {
			continue
		}
		if strings.HasPrefix(r.AggName, transpiler.RawValuesAggPrefix) {
			rawValueRows = append(rawValueRows, r)
			continue
		}
		switch {
		case r.BucketKey == "_stats_count" || r.BucketKey == "_sstats_count":
			lastStatCount[key{agg: r.AggName, bucket: ""}] = r.effectiveCount()
		case strings.HasSuffix(r.AggName, "._stats_count"):
			lastStatCount[key{agg: strings.TrimSuffix(r.AggName, "._stats_count"), bucket: r.BucketKey}] = r.effectiveCount()
		case strings.HasSuffix(r.AggName, "._sstats_count"):
			lastStatCount[key{agg: strings.TrimSuffix(r.AggName, "._sstats_count"), bucket: r.BucketKey}] = r.effectiveCount()
		case r.BucketKey == "_stats_min" || r.BucketKey == "_stats_max" || r.BucketKey == "_stats_avg" ||
			r.BucketKey == "_sstats_min" || r.BucketKey == "_sstats_max" || r.BucketKey == "_sstats_avg" || r.BucketKey == "_sstats_entropy":
			cnt := lastStatCount[key{agg: r.AggName, bucket: ""}]
			if cnt == 0 {
				r.Weight = -1
			} else if r.Weight <= 0 {
				r.Weight = cnt
			}
		case strings.HasSuffix(r.AggName, "._stats_min") || strings.HasSuffix(r.AggName, "._stats_max") || strings.HasSuffix(r.AggName, "._stats_avg") ||
			strings.HasSuffix(r.AggName, "._sstats_min") || strings.HasSuffix(r.AggName, "._sstats_max") || strings.HasSuffix(r.AggName, "._sstats_avg") || strings.HasSuffix(r.AggName, "._sstats_entropy"):
			dotIdx := strings.LastIndex(r.AggName, ".")
			baseAgg := r.AggName[:dotIdx]
			cnt := lastStatCount[key{agg: baseAgg, bucket: r.BucketKey}]
			if cnt == 0 {
				r.Weight = -1
			} else if r.Weight <= 0 {
				r.Weight = cnt
			}
		case r.BucketKey == "_stats_sum":
			lastStatSum[key{agg: r.AggName, bucket: ""}] = r.effectiveValue()
		case strings.HasSuffix(r.AggName, "._stats_sum"):
			lastStatSum[key{agg: strings.TrimSuffix(r.AggName, "._stats_sum"), bucket: r.BucketKey}] = r.effectiveValue()
		case r.BucketKey == "_stats_std":
			sk := key{agg: r.AggName, bucket: ""}
			cnt := lastStatCount[sk]
			if cnt == 0 {
				r.Weight = -1
			} else if r.Weight <= 0 {
				r.Weight = cnt
			}
			if !hasExplicitSumSq[sk] && cnt > 0 {
				avg := lastStatSum[sk] / float64(cnt)
				std := r.effectiveValue()
				sq := float64(cnt) * (std*std + avg*avg)
				accumulateRow(AggRow{AggName: r.AggName, BucketKey: "_stats_sum_sq", DocCount: int64(sq), Value: sq})
			}
		case strings.HasSuffix(r.AggName, "._stats_std"):
			baseAgg := strings.TrimSuffix(r.AggName, "._stats_std")
			sk := key{agg: baseAgg, bucket: r.BucketKey}
			cnt := lastStatCount[sk]
			if cnt == 0 {
				r.Weight = -1
			} else if r.Weight <= 0 {
				r.Weight = cnt
			}
			if !hasExplicitSumSq[sk] && cnt > 0 {
				avg := lastStatSum[sk] / float64(cnt)
				std := r.effectiveValue()
				sq := float64(cnt) * (std*std + avg*avg)
				accumulateRow(AggRow{AggName: baseAgg + "._stats_sum_sq", BucketKey: r.BucketKey, DocCount: int64(sq), Value: sq})
			}
		}
		accumulateRow(r)
	}
	out := []AggRow{{AggName: "__meta_total", BucketKey: "_count", DocCount: totalHits, Value: float64(totalHits)}}
	if totalQueryHits > 0 && totalQueryHits != totalHits {
		out = append(out, AggRow{AggName: "__meta_query_total", BucketKey: "_count", DocCount: totalQueryHits, Value: float64(totalQueryHits)})
	}
	if len(rawValueRows) > 0 {
		out = append(out, rawValueRows...)
	}
	for _, k := range order {
		acc := merged[k]
		spec := resolveAggSpecByPath(aggs, k.agg)
		if spec.ScriptedMetric != nil && len(acc.combinedStates) > 0 {
			smRes := evalScriptedMetricReduce(spec.ScriptedMetric, acc.combinedStates)
			rawReduced, _ := json.Marshal(smRes)
			acc.row.BucketKey = k.bucket + "\x00" + string(rawReduced)
			if fv, ok := toFloat64(smRes); ok {
				acc.row.Value = fv
				acc.row.DocCount = int64(fv)
			}
			out = append(out, acc.row)
			continue
		}
		if k.bucket == "_stats_avg" || strings.HasSuffix(k.agg, "._stats_avg") {
			cntKey := key{agg: k.agg, bucket: "_stats_count"}
			sumKey := key{agg: k.agg, bucket: "_stats_sum"}
			if strings.HasSuffix(k.agg, "._stats_avg") {
				baseAgg := strings.TrimSuffix(k.agg, "._stats_avg")
				cntKey = key{agg: baseAgg + "._stats_count", bucket: k.bucket}
				sumKey = key{agg: baseAgg + "._stats_sum", bucket: k.bucket}
			}
			if cntAcc, okC := merged[cntKey]; okC {
				if sumAcc, okS := merged[sumKey]; okS {
					if cnt := cntAcc.row.effectiveCount(); cnt > 0 {
						acc.row.Value = sumAcc.row.Value / float64(cnt)
						acc.row.DocCount = int64(acc.row.Value)
						out = append(out, acc.row)
						continue
					}
				}
			}
		}
		if k.bucket == "_stats_std" || strings.HasSuffix(k.agg, "._stats_std") {
			cntKey := key{agg: k.agg, bucket: "_stats_count"}
			sumKey := key{agg: k.agg, bucket: "_stats_sum"}
			sqKey := key{agg: k.agg, bucket: "_stats_sum_sq"}
			if strings.HasSuffix(k.agg, "._stats_std") {
				baseAgg := strings.TrimSuffix(k.agg, "._stats_std")
				cntKey = key{agg: baseAgg + "._stats_count", bucket: k.bucket}
				sumKey = key{agg: baseAgg + "._stats_sum", bucket: k.bucket}
				sqKey = key{agg: baseAgg + "._stats_sum_sq", bucket: k.bucket}
			}
			if cntAcc, okC := merged[cntKey]; okC {
				if sumAcc, okS := merged[sumKey]; okS {
					if sqAcc, okQ := merged[sqKey]; okQ {
						if cnt := cntAcc.row.effectiveCount(); cnt > 0 {
							avg := sumAcc.row.Value / float64(cnt)
							variance := (sqAcc.row.Value / float64(cnt)) - (avg * avg)
							if variance < 0 {
								variance = 0
							}
							acc.row.Value = math.Sqrt(variance)
							acc.row.DocCount = int64(acc.row.Value)
							out = append(out, acc.row)
							continue
						}
					}
				}
			}
		}
		isBoxplotQuartile := spec.Boxplot != nil && k.bucket != "0.0" && k.bucket != "100.0" &&
			!strings.HasSuffix(k.agg, ".0.0") && !strings.HasSuffix(k.agg, ".100.0")
		isAvgLike := k.bucket == "_stats_avg" || k.bucket == "_sstats_avg" ||
			k.bucket == "_stats_std" || k.bucket == "_stats_entropy" || k.bucket == "_sstats_entropy" ||
			strings.HasSuffix(k.agg, "._stats_avg") || strings.HasSuffix(k.agg, "._sstats_avg") ||
			strings.HasSuffix(k.agg, "._stats_std") || strings.HasSuffix(k.agg, "._stats_entropy") || strings.HasSuffix(k.agg, "._sstats_entropy") ||
			spec.Avg != nil || spec.Percentiles != nil || spec.PercentileRanks != nil || isBoxplotQuartile
		if isAvgLike && acc.count > 1 && acc.weightSum > 0 {
			acc.row.Value = acc.weightedVal / float64(acc.weightSum)
			acc.row.DocCount = int64(acc.row.Value)
		} else if isAvgLike && acc.count > 1 {
			acc.row.Value /= float64(acc.count)
			acc.row.DocCount = int64(acc.row.Value)
		}
		out = append(out, acc.row)
	}
	return out
}

func (s *Server) handleCount(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var req esast.SearchRequest
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	bodyBytes = normalizeMLTDocIDsInRawJSONRound60(bodyBytes)
	bodyBytes = s.rewriteSearchBodyQueryRules(bodyBytes)
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		var rawTop map[string]json.RawMessage
		if err := json.Unmarshal(bodyBytes, &rawTop); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
		for k := range rawTop {
			switch k {
			case "query", "pit", "runtime_mappings", "min_score":
			default:
				writeESError(w, http.StatusBadRequest, "parsing_exception", fmt.Sprintf("Unknown key for a START_OBJECT in [count]: [%s].", k))
				return
			}
		}
		if err := json.Unmarshal(bodyBytes, &req); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
			return
		}
	}
	if err := applyAndValidateURISearchParamsRound58(r, &req); err != nil {
		errMsg := err.Error()
		if strings.Contains(errMsg, "[terminate_after] must be greater than 0") {
			errMsg = "terminateAfter must be > 0"
		}
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", errMsg)
		return
	}
	zero := 0
	req.Size = &zero
	req.TrackTotalHits = true

	countIdx := resolveCommaDateMathTokensR62Search(r.PathValue("index"))
	if req.PIT != nil {
		pitIdx, pStatus, pType, pReason := s.validateAndResolvePITRequestWithReqR69(r, countIdx, &req)
		if pStatus != 0 {
			writeESError(w, pStatus, pType, pReason)
			return
		}
		req.Sort = nil
		countIdx = pitIdx
	} else if missingIdx := s.findMissingConcreteSearchIndexRound60(r.Context(), r, countIdx, nil); missingIdx != "" {
		writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", missingIdx))
		return
	}

	if closedIdx := s.findClosedTargetIndex(r, countIdx); closedIdx != "" {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", closedIdx))
		return
	}
	if _, blockReason := s.findReadBlockedTargetIndex(r, countIdx); blockReason != "" {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", blockReason)
		return
	}
	countCtx := withSearchExecMetaR61Search(r.Context(), &searchExecMetaR61Search{
		httpReq: r,
		isES8:   s.isES8Mode(r),
	})
	resp, status, errType, errReason := s.executeSearchRequest(countCtx, countIdx, &req)
	if errType != "" {
		writeESError(w, status, errType, errReason)
		return
	}
	for _, mlWarn := range collectMLSearchDeprecationWarningsR71(&req) {
		emitESDeprecationWarningRound61(w, s, r, mlWarn)
	}
	var count int64
	if hitsObj, ok := resp["hits"].(map[string]any); ok {
		if totalObj, ok := hitsObj["total"].(map[string]any); ok {
			if v, ok := toInt64(totalObj["value"]); ok {
				count = v
			}
		}
	}
	shardsMap := map[string]any{"total": 1, "successful": 1, "skipped": 0, "failed": 0}
	if respShards, ok := resp["_shards"].(map[string]any); ok {
		shardsMap = respShards
	}
	countResp := map[string]any{
		"count":   count,
		"_shards": shardsMap,
	}
	if termEarly, ok := resp["terminated_early"].(bool); ok {
		countResp["terminated_early"] = termEarly
	}
	writeJSONWithRequest(w, r, http.StatusOK, countResp)
}

func (s *Server) resolveIndexBoostFactor(indexName string, boosts map[string]float64) (float64, bool) {
	if len(boosts) == 0 || indexName == "" {
		return 1.0, false
	}
	if b, ok := boosts[indexName]; ok {
		return b, true
	}
	s.mu.RLock()
	for alias, targets := range s.aliases {
		if b, ok := boosts[alias]; ok {
			for _, t := range targets {
				if t == indexName {
					s.mu.RUnlock()
					return b, true
				}
			}
		}
	}
	s.mu.RUnlock()
	for pat, b := range boosts {
		if strings.ContainsAny(pat, "*?,") || strings.HasPrefix(pat, "-") || pat == "_all" {
			if matchMultiWildcardWithExclusions(pat, indexName) {
				return b, true
			}
		}
	}
	return 1.0, false
}

func applyTypedKeysToSuggestions(suggestOut map[string]any, specs map[string]esast.SuggestSpec) {
	if len(suggestOut) == 0 || len(specs) == 0 {
		return
	}
	for name, spec := range specs {
		if name == "text" && spec.Term == nil && spec.Phrase == nil && spec.Completion == nil {
			continue
		}
		val, exists := suggestOut[name]
		if !exists {
			continue
		}
		prefix := "term"
		switch {
		case spec.Completion != nil:
			prefix = "completion"
		case spec.Phrase != nil:
			prefix = "phrase"
		case spec.Term != nil:
			prefix = "term"
		}
		delete(suggestOut, name)
		suggestOut[prefix+"#"+name] = val
	}
}

func (s *Server) evaluateSearchSuggest(
	ctx context.Context,
	targets []string,
	aliasFilters map[string]*esast.Query,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	req *esast.SearchRequest,
	specs map[string]esast.SuggestSpec,
	fetchedHits []HitRow,
) (map[string]any, int, string, string) {
	candHits := fetchedHits
	if len(candHits) == 0 || (req != nil && (req.Query != nil || req.Size != nil)) {
		candHits = nil
		zero := 0
		fetchLimit := 1000
		for _, idxName := range targets {
			idxSchema := schemasByIndex[idxName]
			if idxSchema == nil {
				idxSchema = s.ensureIndexSchema(ctx, idxName)
			}
			tr := transpiler.NewTranspiler(idxSchema, s.effectiveTranspileOptsForIndexR62Search(nil, idxName, idxSchema, nil))
			sReq := esast.SearchRequest{
				From:  &zero,
				Size:  &fetchLimit,
				Query: aliasFilters[idxName],
			}
			if plan, err := tr.BuildSearchPlan(&sReq); err == nil && plan.HitsSQL != "" {
				if rows, qErr := s.backend.QueryHits(ctx, plan.HitsSQL); qErr == nil {
					for i := range rows {
						rows[i].Index = idxName
					}
					candHits = append(candHits, rows...)
				}
			}
		}
	}
	globalText := ""
	if gt, ok := specs["text"]; ok && gt.Term == nil && gt.Phrase == nil && gt.Completion == nil {
		globalText = gt.Text
	}
	type docParsed struct {
		hit    HitRow
		doc    map[string]any
		schema *schema.IndexSchema
	}
	var suggestHTTPReq *http.Request
	if m := searchExecMetaFromCtxR61Search(ctx); m != nil && m.httpReq != nil {
		suggestHTTPReq = m.httpReq
	} else {
		suggestHTTPReq = httpRequestFromContextR69(ctx)
	}
	if s != nil && s.hasAuthConfiguredR68() && suggestHTTPReq == nil {
		return map[string]any{}, 0, "", ""
	}
	suggestFLSRules := s.resolveFLSRulesForRequestR70(suggestHTTPReq, targets)

	parsedDocs := make([]docParsed, 0, len(candHits))
	for _, h := range candHits {
		var dm map[string]any
		if raw := h.EffectiveSource(); len(raw) > 0 {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			_ = dec.Decode(&dm)
		}
		if dm == nil {
			continue
		}
		hs := schemasByIndex[h.Index]
		if hs == nil {
			hs = primarySchema
		}
		if af := aliasFilters[h.Index]; af != nil && queryHasRuntimeScript(af) {
			dm["__meta_id"] = h.ID
			if !evalQueryScriptFilterOnDocWithSchema(hs, dm, af) {
				continue
			}
		}
		if len(suggestFLSRules) > 0 {
			dm = redactDocMapForFLSR70(dm, h.Index, targets, suggestFLSRules)
		}
		parsedDocs = append(parsedDocs, docParsed{hit: h, doc: dm, schema: hs})
	}
	fieldAllowedBySuggestFLS := func(hitIdx, field string) bool {
		if len(suggestFLSRules) == 0 || field == "" {
			return true
		}
		if rule, ok := suggestFLSRules[hitIdx]; ok {
			return flsRuleAllowsFieldR74(field, rule)
		}
		for _, t := range targets {
			if rule, ok := suggestFLSRules[t]; ok {
				return flsRuleAllowsFieldR74(field, rule)
			}
		}
		return true
	}
	extractFieldStrings := func(dp docParsed, field string) []string {
		if !fieldAllowedBySuggestFLS(dp.hit.Index, field) {
			return nil
		}
		clean := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
		segs := strings.Split(clean, ".")
		if dp.schema != nil {
			if b := dp.schema.ResolveField(field); len(b.SourceJSONPath) > 0 {
				segs = b.SourceJSONPath
			}
		}
		vals := collectSchemaAwareScalarValues(dp.doc, field, segs, dp.schema)
		out := make([]string, 0, len(vals))
		for _, v := range vals {
			if str, ok := v.(string); ok && strings.TrimSpace(str) != "" {
				out = append(out, str)
			} else if m, ok := v.(map[string]any); ok {
				if inp, exists := m["input"]; exists {
					switch tv := inp.(type) {
					case string:
						out = append(out, tv)
					case []any:
						for _, el := range tv {
							if s, okS := el.(string); okS {
								out = append(out, s)
							}
						}
					}
				}
			}
		}
		return out
	}
	tokenizeWords := func(text string) []string {
		return strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsNumber(r) && r != '_'
		})
	}
	levenshtein := func(a, b string) int {
		ra, rb := []rune(a), []rune(b)
		la, lb := len(ra), len(rb)
		if la == 0 {
			return lb
		}
		if lb == 0 {
			return la
		}
		dp := make([]int, lb+1)
		for j := 0; j <= lb; j++ {
			dp[j] = j
		}
		for i := 1; i <= la; i++ {
			prev := dp[0]
			dp[0] = i
			for j := 1; j <= lb; j++ {
				temp := dp[j]
				cost := 0
				if ra[i-1] != rb[j-1] {
					cost = 1
				}
				del := dp[j] + 1
				ins := dp[j-1] + 1
				sub := prev + cost
				m := del
				if ins < m {
					m = ins
				}
				if sub < m {
					m = sub
				}
				dp[j] = m
				prev = temp
			}
		}
		return dp[lb]
	}
	out := make(map[string]any, len(specs))
	for name, spec := range specs {
		if name == "text" && spec.Term == nil && spec.Phrase == nil && spec.Completion == nil {
			continue
		}
		text := spec.Text
		if text == "" {
			text = spec.Prefix
		}
		if text == "" {
			text = spec.Regex
		}
		if text == "" {
			text = globalText
		}
		switch {
		case spec.Completion != nil:
			entries, compSt, compType, compReason := evaluateCompletionSuggestSpecWithAliasesR61Search(s, ctx, targets, aliasFilters, globalText, spec)
			if compSt != 0 {
				return nil, compSt, compType, compReason
			}
			if req != nil && req.Source != nil {
				for _, entry := range entries {
					if optsList, okO := entry["options"].([]map[string]any); okO {
						for _, opt := range optsList {
							if req.Source.Disabled {
								delete(opt, "_source")
							} else if rawSrcMap, hasSrc := opt["_source"]; hasSrc && rawSrcMap != nil {
								if b, errM := json.Marshal(rawSrcMap); errM == nil {
									var filtered any
									dec := json.NewDecoder(bytes.NewReader(filterSourceJSON(b, req.Source)))
									dec.UseNumber()
									if dec.Decode(&filtered) == nil {
										opt["_source"] = filtered
									}
								}
							}
						}
					}
				}
			}
			out[name] = entries
		case spec.Phrase != nil:
			ps := spec.Phrase
			var rawDocStrings []string
			for _, dp := range parsedDocs {
				strs := extractFieldStrings(dp, ps.Field)
				if len(strs) == 0 && strings.Contains(ps.Field, ".") {
					if dot := strings.LastIndexByte(ps.Field, '.'); dot > 0 {
						strs = extractFieldStrings(dp, ps.Field[:dot])
					}
				}
				rawDocStrings = append(rawDocStrings, strs...)
			}
			phEntries, phSt, phET, phER := s.evaluatePhraseSuggestR62Search(targets, primarySchema, ps, text, rawDocStrings, tokenizeWords, levenshtein)
			if phSt != 0 {
				return nil, phSt, phET, phER
			}
			out[name] = phEntries
		default: // Term suggester
			ts := spec.Term
			field := ""
			limit := 5
			maxEdits := 2
			mode := "missing"
			if ts != nil {
				field = ts.Field
				if ts.Size > 0 {
					limit = ts.Size
				}
				if ts.MaxEdits > 0 {
					maxEdits = ts.MaxEdits
				}
				if ts.SuggestMode != "" {
					mode = strings.ToLower(ts.SuggestMode)
				}
			}
			vocabFreq := make(map[string]int)
			for _, dp := range parsedDocs {
				seenInDoc := make(map[string]bool)
				for _, str := range extractFieldStrings(dp, field) {
					for _, w := range tokenizeWords(str) {
						if !seenInDoc[w] {
							seenInDoc[w] = true
							vocabFreq[w]++
						}
					}
				}
			}
			tokens := tokenizeWords(text)
			entries := make([]map[string]any, 0, len(tokens))
			searchOffset := 0
			for _, tok := range tokens {
				tokOffset := searchOffset
				if idx := indexLowerFoldByteOffsetR92(text, searchOffset, tok); idx >= 0 {
					tokOffset = idx
					searchOffset = tokOffset + len(tok)
				}
				origFreq := vocabFreq[tok]
				type candOpt struct {
					word  string
					score float64
					freq  int
				}
				var cands []candOpt
				if mode != "missing" || origFreq == 0 {
					for cand, freq := range vocabFreq {
						if cand == tok {
							continue
						}
						if mode == "popular" && freq <= origFreq {
							continue
						}
						d := levenshtein(tok, cand)
						if d > 0 && d <= maxEdits {
							maxLen := utf8.RuneCountInString(tok)
							if candLen := utf8.RuneCountInString(cand); candLen > maxLen {
								maxLen = candLen
							}
							sc := 1.0 - float64(d)/float64(maxLen)
							cands = append(cands, candOpt{word: cand, score: math.Round(sc*100) / 100, freq: freq})
						}
					}
				}
				sort.SliceStable(cands, func(i, j int) bool {
					if cands[i].score != cands[j].score {
						return cands[i].score > cands[j].score
					}
					if cands[i].freq != cands[j].freq {
						return cands[i].freq > cands[j].freq
					}
					return cands[i].word < cands[j].word
				})
				if len(cands) > limit {
					cands = cands[:limit]
				}
				opts := make([]map[string]any, 0, len(cands))
				for _, c := range cands {
					opts = append(opts, map[string]any{
						"text":  c.word,
						"score": c.score,
						"freq":  c.freq,
					})
				}
				entries = append(entries, map[string]any{
					"text":    tok,
					"offset":  utf8.RuneCountInString(text[:tokOffset]),
					"length":  utf8.RuneCountInString(tok),
					"options": opts,
				})
			}
			out[name] = entries
		}
	}
	return out, 0, "", ""
}

func buildESResponse(indexName string, idxSchema *schema.IndexSchema, req *esast.SearchRequest, hits []HitRow, aggRows []AggRow, tookMs int64, docLookup func(string) *HitRow) map[string]any {
	return buildESResponseWithSchemas(indexName, idxSchema, nil, req, hits, aggRows, tookMs, docLookup)
}

func buildESResponseWithSchemas(indexName string, idxSchema *schema.IndexSchema, schemasByIndex map[string]*schema.IndexSchema, req *esast.SearchRequest, hits []HitRow, aggRows []AggRow, tookMs int64, docLookup func(string) *HitRow) map[string]any {
	resp, _ := buildESResponseWithSchemasAndBudgetR67(indexName, idxSchema, schemasByIndex, req, hits, aggRows, tookMs, docLookup, 0)
	return resp
}

func buildESResponseWithSchemasAndBudgetR67(indexName string, idxSchema *schema.IndexSchema, schemasByIndex map[string]*schema.IndexSchema, req *esast.SearchRequest, hits []HitRow, aggRows []AggRow, tookMs int64, docLookup func(string) *HitRow, maxBuckets int) (map[string]any, error) {
	if maxBuckets > 0 && req != nil && len(req.EffectiveAggs()) > 0 {
		sc := scopeFromDocLookupR63(docLookup)
		if sc == nil {
			localScope := &activeSearchScope{}
			origLookup := docLookup
			docLookup = func(id string) *HitRow {
				if id == r63DocLookupScopeSentinel {
					return &HitRow{SearchScope: localScope}
				}
				if origLookup != nil {
					return origLookup(id)
				}
				return nil
			}
			sc = localScope
		}
		budget := newHistBucketBudgetR67(maxBuckets)
		activeHistBudgetsR67.Store(sc, budget)
		defer activeHistBudgetsR67.Delete(sc)
	}
	var totalHits int64
	var maxScore float64
	esHits := make([]map[string]any, 0, len(hits))
	if tookMs <= 0 {
		tookMs = 1
	}
	effSorts := transpiler.EffectiveSortsForRequest(req)
	trackScores := req != nil && req.TrackScores != nil && *req.TrackScores
	omitScoresForCustomSort := len(effSorts) > 0 && !sortSpecsUseScore(effSorts) && !trackScores

	hlCacheR96 := newHighlightPlanCacheR96(req)
	for _, h := range hits {
		if h.TotalHits > totalHits {
			totalHits = h.TotalHits
		}
		if h.Score > maxScore {
			maxScore = h.Score
		}
		hitIdx := h.Index
		if hitIdx == "" {
			hitIdx = indexName
		}
		hitSchema := idxSchema
		if schemasByIndex != nil {
			if s, ok := schemasByIndex[hitIdx]; ok && s != nil {
				hitSchema = s
			}
		}
		var hitScore any = h.Score
		if omitScoresForCustomSort {
			hitScore = nil
		}
		var storedFieldsMap map[string][]any
		var suppressDefaultSrc, hasStoredNone bool
		if req != nil && req.StoredFields != nil {
			storedFieldsMap, suppressDefaultSrc, hasStoredNone = extractStoredFieldsOnlyR61Search(h, hitIdx, req.StoredFields, hitSchema)
		}
		hitMap := map[string]any{
			"_index": hitIdx,
			"_score": hitScore,
		}
		if !hasStoredNone {
			hitMap["_type"] = "_doc"
			hitMap["_id"] = h.ID
			if h.Routing != "" {
				hitMap["_routing"] = h.Routing
			}
		}
		if req != nil && req.Version {
			ver := h.Version
			if ver <= 0 {
				ver = 1
			}
			hitMap["_version"] = ver
		}
		if req != nil && req.SeqNoPrimaryTerm {
			seqNo := h.SeqNo
			if !h.HasSeqNo {
				if h.Version > 0 {
					seqNo = h.Version - 1
				} else {
					seqNo = 0
				}
			}
			hitMap["_seq_no"] = seqNo
			hitMap["_primary_term"] = 1
		}
		if req != nil && req.Explain {
			hitMap["_explanation"] = buildSearchHitExplanationR62Search(hitIdx, h, hitSchema, req)
		}
		if (req == nil || req.Source == nil || !req.Source.Disabled) && (!suppressDefaultSrc || (req != nil && req.Source != nil)) {
			srcBytes := h.Source
			if hitSchema != nil && hitSchema.SyntheticSource {
				srcBytes = reconstructHitSyntheticSourceR61Search(srcBytes, hitSchema)
			}
			var sf *esast.SourceFilter
			if req != nil {
				sf = req.Source
			}
			if filteredSrc, ok := filterDocumentSourceRound59(srcBytes, hitSchema, sf); ok {
				hitMap["_source"] = filteredSrc
			}
		}
		if req != nil && req.Highlight != nil && len(req.Highlight.Fields) > 0 {
			hlSrc := h.EffectiveSource()
			if hitSchema != nil && hitSchema.HasMappedPropertyScripts {
				hlSrc = enrichSourceBytesWithMappedScriptsR62Search(hitSchema, hlSrc)
			}
			var hlSrv *Server
			if h.SearchScope != nil {
				hlSrv = h.SearchScope.srv
			}
			if hl := buildHighlightMapWithCacheR96(hlSrv, hitIdx, hlSrc, req, hitSchema, hlCacheR96); len(hl) > 0 {
				hitMap["highlight"] = hl
			}
		}
		if len(effSorts) > 0 {
			hitMap["sort"] = extractHitSortValues(h, effSorts, hitSchema)
		}
		if !hasStoredNone {
			combinedFields := make(map[string][]any)
			for k, v := range storedFieldsMap {
				combinedFields[k] = v
			}
			if req != nil && (len(req.Fields) > 0 || len(req.DocvalueFields) > 0) {
				if fm, fSt, _, _ := extractUnifiedFieldsR61Search(h, hitIdx, req, hitSchema, nil); fSt == 0 && len(fm) > 0 {
					for k, v := range fm {
						combinedFields[k] = v
					}
				}
			}
			if len(combinedFields) > 0 {
				hitMap["fields"] = combinedFields
			}
		}
		if igFields := extractHitIgnoredFieldsR61Search(h, hitSchema); len(igFields) > 0 {
			hitMap["_ignored"] = igFields
			if (h.SearchScope == nil || !rawBodyDisablesIgnoredFieldValuesR63(h.SearchScope.rawBody)) && !hasStoredNone {
				if igVals := extractIgnoredFieldValuesMapR63(h, hitSchema); len(igVals) > 0 {
					hitMap["ignored_field_values"] = igVals
				}
			}
		}
		if req != nil && len(req.ScriptFields) > 0 {
			if sfm := evalHitScriptFields(h, req.ScriptFields, hitSchema); len(sfm) > 0 {
				fm, _ := hitMap["fields"].(map[string][]any)
				if fm == nil {
					fm = make(map[string][]any, len(sfm))
				}
				for k, v := range sfm {
					fm[k] = v
				}
				hitMap["fields"] = fm
			}
		}
		if req != nil && req.Collapse != nil && req.Collapse.Field != "" {
			collapseSort := []esast.SortSpec{{Entry: esast.SortEntry{Field: req.Collapse.Field}}}
			cVals := extractHitSortValues(h, collapseSort, hitSchema)
			if len(cVals) > 0 && cVals[0] != nil {
				fm, _ := hitMap["fields"].(map[string][]any)
				if fm == nil {
					fm = make(map[string][]any)
				}
				if _, exists := fm[req.Collapse.Field]; !exists {
					fm[req.Collapse.Field] = []any{cVals[0]}
				}
				hitMap["fields"] = fm
			}
		}
		if req != nil {
			var docForIH map[string]any
			var decodeOnce sync.Once
			getDoc := func() map[string]any {
				decodeOnce.Do(func() {
					rawSrc := h.EffectiveSource()
					if len(rawSrc) > 0 {
						dec := json.NewDecoder(bytes.NewReader(rawSrc))
						dec.UseNumber()
						_ = dec.Decode(&docForIH)
					}
					if docForIH == nil {
						docForIH = make(map[string]any)
					}
					docForIH["__meta_id"] = h.ID
				})
				return docForIH
			}
			var nestedWithIH []*esast.NestedQuery
			collectMatchingNestedQueriesWithInnerHits(hitSchema, getDoc, req.Query, &nestedWithIH)
			collectMatchingNestedQueriesWithInnerHits(hitSchema, getDoc, req.PostFilter, &nestedWithIH)
			if len(nestedWithIH) > 0 {
				ihMap, _ := hitMap["inner_hits"].(map[string]any)
				if ihMap == nil {
					ihMap = make(map[string]any, len(nestedWithIH))
				}
				ihNameCounts := make(map[string]int, len(nestedWithIH))
				ihSpecByName := make(map[string]*esast.InnerHitsSpec, len(nestedWithIH))
				ihPathByName := make(map[string]string, len(nestedWithIH))
				for _, nq := range nestedWithIH {
					ihName := nq.Path
					if nq.InnerHits.Name != "" {
						ihName = nq.InnerHits.Name
					}
					ihNameCounts[ihName]++
					nextSpec := nq.InnerHits
					if req.TrackScores != nil && *req.TrackScores && nextSpec != nil && nextSpec.TrackScores == nil {
						ihCopy := *nextSpec
						ihCopy.TrackScores = req.TrackScores
						nextSpec = &ihCopy
					}
					if prevSpec := ihSpecByName[ihName]; prevSpec != nil && nextSpec != nil {
						mergedSpec := *prevSpec
						if len(mergedSpec.Sort) == 0 && len(nextSpec.Sort) > 0 {
							mergedSpec.Sort = nextSpec.Sort
						}
						if mergedSpec.Size == nil && nextSpec.Size != nil {
							mergedSpec.Size = nextSpec.Size
						}
						if mergedSpec.From == 0 && nextSpec.From > 0 {
							mergedSpec.From = nextSpec.From
						}
						if mergedSpec.Source == nil && nextSpec.Source != nil {
							mergedSpec.Source = nextSpec.Source
						}
						if mergedSpec.StoredFields == nil && nextSpec.StoredFields != nil {
							mergedSpec.StoredFields = nextSpec.StoredFields
						}
						if len(mergedSpec.Fields) == 0 && len(nextSpec.Fields) > 0 {
							mergedSpec.Fields = nextSpec.Fields
						}
						if len(mergedSpec.DocvalueFields) == 0 && len(nextSpec.DocvalueFields) > 0 {
							mergedSpec.DocvalueFields = nextSpec.DocvalueFields
						}
						if len(mergedSpec.ScriptFields) == 0 && len(nextSpec.ScriptFields) > 0 {
							mergedSpec.ScriptFields = nextSpec.ScriptFields
						}
						if mergedSpec.Highlight == nil && nextSpec.Highlight != nil {
							mergedSpec.Highlight = nextSpec.Highlight
						}
						if mergedSpec.TrackScores == nil && nextSpec.TrackScores != nil {
							mergedSpec.TrackScores = nextSpec.TrackScores
						}
						ihSpecByName[ihName] = &mergedSpec
					} else {
						ihSpecByName[ihName] = nextSpec
					}
				}
				for _, nq := range nestedWithIH {
					ihName := nq.Path
					if nq.InnerHits.Name != "" {
						ihName = nq.InnerHits.Name
					}
					nqCopy := *nq
					if merged := ihSpecByName[ihName]; merged != nil {
						ihCopy := *merged
						if nq.InnerHits != nil && nq.InnerHits.Highlight != nil {
							ihCopy.Highlight = nq.InnerHits.Highlight
						}
						nqCopy.InnerHits = &ihCopy
					}
					ihPathByName[ihName] = nqCopy.Path
					skipPaging := ihNameCounts[ihName] > 1
					nextIH := buildNestedInnerHitsForHitWithOpts(h, hitIdx, hitSchema, &nqCopy, skipPaging)
					if prevIH, exists := ihMap[ihName].(map[string]any); exists {
						prevCnt := innerHitsTotalCount(prevIH)
						nextCnt := innerHitsTotalCount(nextIH)
						if prevCnt > 0 && nextCnt == 0 {
							continue
						}
						if prevCnt > 0 && nextCnt > 0 {
							ihMap[ihName] = mergeNestedInnerHitsEnvelopes(prevIH, nextIH, nqCopy.InnerHits)
							continue
						}
					}
					ihMap[ihName] = nextIH
				}
				for ihName, count := range ihNameCounts {
					if count > 1 {
						if curIH, ok := ihMap[ihName].(map[string]any); ok {
							ihMap[ihName] = finalizeMergedNestedInnerHits(curIH, ihSpecByName[ihName], hitSchema, ihPathByName[ihName])
						}
					}
				}
				hitMap["inner_hits"] = ihMap
			}
			var joinIdsWithIH []*esast.IdsQuery
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(req.Query, &joinIdsWithIH)
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(req.PostFilter, &joinIdsWithIH)
			if len(joinIdsWithIH) > 0 {
				ihMap, _ := hitMap["inner_hits"].(map[string]any)
				if ihMap == nil {
					ihMap = make(map[string]any, len(joinIdsWithIH))
				}
				for _, iq := range joinIdsWithIH {
					ihName := iq.JoinRelType
					if iq.InnerHitsSpec != nil && iq.InnerHitsSpec.Name != "" {
						ihName = iq.InnerHitsSpec.Name
					}
					if ihName == "" {
						ihName = "inner_hits"
					}
					if ihVal, ok := iq.ResolvedInnerHits[h.ID]; ok && ihVal != nil {
						ihMap[ihName] = ihVal
					} else if iq.InnerHitsSpec != nil {
						ihMap[ihName] = buildJoinInnerHitsEnvelope(nil, iq.InnerHitsSpec, hitSchema)
					}
				}
				if len(ihMap) > 0 {
					hitMap["inner_hits"] = ihMap
				}
			}
			if queryHasNamedClauses(req.Query) || queryHasNamedClauses(req.PostFilter) || knnSliceHasNamedClauses(req.KNN) {
				if matchedNames := collectMatchedQueryNamesForSearch(hitSchema, getDoc(), req.Query, req.PostFilter, req.KNN); len(matchedNames) > 0 {
					hitMap["matched_queries"] = matchedNames
				}
			}
			if queryHasPercolateMultiDocs(req.Query) {
				if slots := collectPercolateMatchedSlots(hitSchema, getDoc(), req.Query); len(slots) > 0 {
					fm, _ := hitMap["fields"].(map[string][]any)
					if fm == nil {
						fm = make(map[string][]any, 1)
					}
					slotAny := make([]any, len(slots))
					for i, sl := range slots {
						slotAny[i] = sl
					}
					fm["_percolator_document_slot"] = slotAny
					for mqKey, mqVals := range collectPercolateMultiDocMatchedQueriesMapR63(hitSchema, getDoc(), req.Query) {
						fm[mqKey] = mqVals
					}
					hitMap["fields"] = fm
				}
			} else if req.Query != nil {
				if slotMQ := collectPercolateMultiDocMatchedQueriesMapR63(hitSchema, getDoc(), req.Query); len(slotMQ) > 0 {
					fm, _ := hitMap["fields"].(map[string][]any)
					if fm == nil {
						fm = make(map[string][]any, len(slotMQ)+1)
					}
					if _, hasSlot := fm["_percolator_document_slot"]; !hasSlot {
						fm["_percolator_document_slot"] = []any{0}
					}
					for mqKey, mqVals := range slotMQ {
						fm[mqKey] = mqVals
					}
					hitMap["fields"] = fm
				}
			}
		}
		esHits = append(esHits, hitMap)
	}

	bucketsByAgg := make(map[string][]AggRow)
	var aggTotalHits int64
	for _, row := range aggRows {
		if row.AggName == "__meta_total" {
			if totalHits == 0 {
				totalHits = row.effectiveCount()
			}
			continue
		}
		if row.AggName == "__meta_query_total" {
			aggTotalHits = row.effectiveCount()
			continue
		}
		bucketsByAgg[row.AggName] = append(bucketsByAgg[row.AggName], row)
	}
	if aggTotalHits == 0 {
		aggTotalHits = totalHits
	}

	aggsOut := buildAggsMapWithSchema(indexName, "", req.EffectiveAggs(), bucketsByAgg, aggTotalHits, docLookup, idxSchema)
	if budget := histBudgetFromDocLookupR67(docLookup); budget != nil && budget.exceeded {
		return nil, budget.err()
	}

	reqSizeZero := req != nil && req.Size != nil && *req.Size == 0
	var envelopeMaxScore any = maxScore
	if omitScoresForCustomSort || reqSizeZero || (len(esHits) == 0 && totalHits == 0) {
		envelopeMaxScore = nil
	}
	hitsEnvelope := map[string]any{
		"max_score": envelopeMaxScore,
		"hits":      esHits,
	}
	if req.ShouldTrackTotalHits() {
		relation := "eq"
		reportedTotal := totalHits
		if thresh, ok := trackTotalHitsThreshold(req); ok && thresh > 0 && totalHits > thresh {
			reportedTotal = thresh
			relation = "gte"
		}
		hitsEnvelope["total"] = map[string]any{
			"value":    reportedTotal,
			"relation": relation,
		}
	}

	res := map[string]any{
		"took":      tookMs,
		"timed_out": false,
		"_shards":   map[string]any{"total": 1, "successful": 1, "skipped": 0, "failed": 0},
		"hits":      hitsEnvelope,
	}
	if len(aggsOut) > 0 {
		res["aggregations"] = aggsOut
	}
	return res, nil
}

type nestedElemCandidate struct {
	offset int
	obj    map[string]any
}

func collectMatchingNestedQueriesWithInnerHits(idxSchema *schema.IndexSchema, getDoc func() map[string]any, q *esast.Query, out *[]*esast.NestedQuery) {
	if q == nil {
		return
	}
	if q.Nested != nil {
		if q.Nested.InnerHits != nil {
			*out = append(*out, q.Nested)
		} else {
			collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, &q.Nested.Query, out)
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if !evalBranchMatchesDoc(idxSchema, getDoc(), &q.Bool.Must[i]) {
				return
			}
		}
		for i := range q.Bool.Filter {
			if !evalBranchMatchesDoc(idxSchema, getDoc(), &q.Bool.Filter[i]) {
				return
			}
		}
		for i := range q.Bool.MustNot {
			if evalBranchMatchesDoc(idxSchema, getDoc(), &q.Bool.MustNot[i]) {
				return
			}
		}
		var matchedShouldIdx []int
		if len(q.Bool.Should) > 0 {
			for i := range q.Bool.Should {
				if evalBranchMatchesDoc(idxSchema, getDoc(), &q.Bool.Should[i]) {
					matchedShouldIdx = append(matchedShouldIdx, i)
				}
			}
			reqMin := resolveMinimumShouldMatch(q.Bool.MinimumShouldMatch, len(q.Bool.Should), len(q.Bool.Must) == 0 && len(q.Bool.Filter) == 0)
			if len(matchedShouldIdx) < reqMin {
				return
			}
		}
		for i := range q.Bool.Must {
			collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, &q.Bool.Must[i], out)
		}
		for i := range q.Bool.Filter {
			collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, &q.Bool.Filter[i], out)
		}
		for _, i := range matchedShouldIdx {
			collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, &q.Bool.Should[i], out)
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if evalBranchMatchesDoc(idxSchema, getDoc(), &q.DisMax.Queries[i]) {
				collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, &q.DisMax.Queries[i], out)
			}
		}
	}
	if q.Boosting != nil {
		if evalBranchMatchesDoc(idxSchema, getDoc(), &q.Boosting.Positive) {
			collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, &q.Boosting.Positive, out)
		}
	}
	if q.ConstantScore != nil {
		if evalBranchMatchesDoc(idxSchema, getDoc(), &q.ConstantScore.Filter) {
			collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, &q.ConstantScore.Filter, out)
		}
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.Query != nil {
			collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, q.FunctionScore.Query, out)
		}
		for i := range q.FunctionScore.Functions {
			if q.FunctionScore.Functions[i].Filter == nil || evalBranchMatchesDoc(idxSchema, getDoc(), q.FunctionScore.Functions[i].Filter) {
				collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, q.FunctionScore.Functions[i].Filter, out)
			}
		}
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, q.ScriptScore.Query, out)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, q.Wrapper.Decoded, out)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		collectMatchingNestedQueriesWithInnerHits(idxSchema, getDoc, q.Pinned.Organic, out)
	}
}

func mergeNestedInnerHitsEnvelopes(prevIH, nextIH map[string]any, ihSpec *esast.InnerHitsSpec) map[string]any {
	prevHitsEnv, _ := prevIH["hits"].(map[string]any)
	nextHitsEnv, _ := nextIH["hits"].(map[string]any)
	if prevHitsEnv == nil {
		return nextIH
	}
	if nextHitsEnv == nil {
		return prevIH
	}
	prevList, _ := prevHitsEnv["hits"].([]map[string]any)
	nextList, _ := nextHitsEnv["hits"].([]map[string]any)
	seenOffset := make(map[int]int, len(prevList)+len(nextList))
	merged := make([]map[string]any, 0, len(prevList)+len(nextList))
	extractOffset := func(hm map[string]any) (int, bool) {
		if nm, ok := hm["_nested"].(map[string]any); ok {
			if off, okO := nm["offset"].(int); okO {
				return off, true
			}
			if f, okF := toFloat64(nm["offset"]); okF {
				return int(f), true
			}
		}
		return -1, false
	}
	for _, hm := range prevList {
		if off, ok := extractOffset(hm); ok {
			seenOffset[off] = len(merged)
		}
		merged = append(merged, hm)
	}
	for _, hm := range nextList {
		if off, ok := extractOffset(hm); ok {
			if idx, dup := seenOffset[off]; dup {
				hl1, _ := merged[idx]["highlight"].(map[string][]string)
				hl2, _ := hm["highlight"].(map[string][]string)
				var mergedHL map[string][]string
				if len(hl1) > 0 || len(hl2) > 0 {
					mergedHL = make(map[string][]string, len(hl1)+len(hl2))
					appendUniqueSnippets := func(f string, snips []string) {
						existing := mergedHL[f]
						for _, sn := range snips {
							found := false
							for _, ex := range existing {
								if ex == sn {
									found = true
									break
								}
							}
							if !found {
								existing = append(existing, sn)
							}
						}
						if len(existing) > 0 {
							mergedHL[f] = existing
						}
					}
					for f, snips := range hl1 {
						appendUniqueSnippets(f, snips)
					}
					for f, snips := range hl2 {
						appendUniqueSnippets(f, snips)
					}
				}
				s1, ok1 := toFloat64(merged[idx]["_score"])
				s2, ok2 := toFloat64(hm["_score"])
				if ok2 && (!ok1 || s2 > s1) {
					merged[idx] = hm
				}
				if len(mergedHL) > 0 {
					merged[idx]["highlight"] = mergedHL
				}
				continue
			}
			seenOffset[off] = len(merged)
		}
		merged = append(merged, hm)
	}
	totalVal := int64(len(merged))
	var maxScoreAny any
	var maxScore float64
	hasScore := false
	for _, hm := range merged {
		if sc, ok := toFloat64(hm["_score"]); ok {
			if !hasScore || sc > maxScore {
				maxScore = sc
				hasScore = true
			}
		}
	}
	if hasScore {
		maxScoreAny = maxScore
	}
	return map[string]any{
		"hits": map[string]any{
			"total":     map[string]any{"value": totalVal, "relation": "eq"},
			"max_score": maxScoreAny,
			"hits":      merged,
		},
	}
}

func finalizeMergedNestedInnerHits(ihEnv map[string]any, ihSpec *esast.InnerHitsSpec, idxSchema *schema.IndexSchema, nestedPath string) map[string]any {
	hitsEnv, _ := ihEnv["hits"].(map[string]any)
	if hitsEnv == nil {
		return ihEnv
	}
	hitList, _ := hitsEnv["hits"].([]map[string]any)
	extractOffset := func(hm map[string]any) int {
		if nm, ok := hm["_nested"].(map[string]any); ok {
			if off, okO := nm["offset"].(int); okO {
				return off
			}
			if f, okF := toFloat64(nm["offset"]); okF {
				return int(f)
			}
		}
		return 0
	}
	nestedSchema := deriveNestedEvalSchema(idxSchema, nestedPath)
	var elemSorts []esast.SortSpec
	if ihSpec != nil && len(ihSpec.Sort) > 0 {
		elemSorts = make([]esast.SortSpec, len(ihSpec.Sort))
		for i, s := range ihSpec.Sort {
			sc := s
			sc.Entry.Field = strings.TrimPrefix(sc.Entry.Field, nestedPath+".")
			elemSorts[i] = sc
		}
	}
	if len(hitList) > 1 {
		sort.SliceStable(hitList, func(i, j int) bool {
			if len(elemSorts) > 0 {
				ri, okI := hitList[i]["__raw_elem"].(HitRow)
				rj, okJ := hitList[j]["__raw_elem"].(HitRow)
				if okI && okJ {
					if cmp := compareHitRowsBySort(ri, rj, elemSorts, nestedSchema); cmp != 0 {
						return cmp < 0
					}
				}
			} else {
				s1, ok1 := toFloat64(hitList[i]["_score"])
				s2, ok2 := toFloat64(hitList[j]["_score"])
				if ok1 && ok2 && s1 != s2 {
					return s1 > s2
				}
			}
			return extractOffset(hitList[i]) < extractOffset(hitList[j])
		})
	}
	for _, hm := range hitList {
		delete(hm, "__raw_elem")
	}
	totalVal := int64(len(hitList))
	from := 0
	size := 3
	if ihSpec != nil {
		if ihSpec.From > 0 {
			from = ihSpec.From
		}
		size = ihSpec.EffectiveSize()
	}
	if from >= len(hitList) {
		hitList = []map[string]any{}
	} else {
		end := from + size
		if end > len(hitList) {
			end = len(hitList)
		}
		hitList = hitList[from:end]
	}
	hitsEnv["total"] = map[string]any{"value": totalVal, "relation": "eq"}
	hitsEnv["hits"] = hitList
	return ihEnv
}

func extractNestedElementsAtPath(node any, path []string) []nestedElemCandidate {
	if node == nil {
		return nil
	}
	if len(path) == 0 {
		switch tv := node.(type) {
		case []any:
			var out []nestedElemCandidate
			for idx, item := range tv {
				if m, ok := item.(map[string]any); ok {
					out = append(out, nestedElemCandidate{offset: idx, obj: m})
				}
			}
			return out
		case map[string]any:
			return []nestedElemCandidate{{offset: 0, obj: tv}}
		}
		return nil
	}
	switch tv := node.(type) {
	case map[string]any:
		return extractNestedElementsAtPath(tv[path[0]], path[1:])
	case []any:
		var out []nestedElemCandidate
		for _, item := range tv {
			out = append(out, extractNestedElementsAtPath(item, path)...)
		}
		return out
	}
	return nil
}

func buildSingleNestedElementDoc(pathSegs []string, elem map[string]any) map[string]any {
	root := make(map[string]any, len(elem)+1)
	for k, v := range elem {
		root[k] = v
	}
	curr := root
	for i := 0; i < len(pathSegs)-1; i++ {
		next := make(map[string]any)
		curr[pathSegs[i]] = next
		curr = next
	}
	if len(pathSegs) > 0 {
		curr[pathSegs[len(pathSegs)-1]] = []any{elem}
	}
	return root
}

func normalizeInnerHitsSourceFilter(sf *esast.SourceFilter, nestedPath string) *esast.SourceFilter {
	if sf == nil || nestedPath == "" {
		return sf
	}
	prefix := nestedPath + "."
	cp := *sf
	if len(sf.Includes) > 0 {
		cp.Includes = make([]string, 0, len(sf.Includes)*2)
		for _, inc := range sf.Includes {
			cp.Includes = append(cp.Includes, inc)
			if strings.HasPrefix(inc, prefix) {
				cp.Includes = append(cp.Includes, strings.TrimPrefix(inc, prefix))
			}
		}
	}
	if len(sf.Excludes) > 0 {
		cp.Excludes = make([]string, 0, len(sf.Excludes)*2)
		for _, exc := range sf.Excludes {
			cp.Excludes = append(cp.Excludes, exc)
			if strings.HasPrefix(exc, prefix) {
				cp.Excludes = append(cp.Excludes, strings.TrimPrefix(exc, prefix))
			}
		}
	}
	return &cp
}

func deriveNestedEvalSchema(base *schema.IndexSchema, nestedPath string) *schema.IndexSchema {
	if base == nil || nestedPath == "" {
		return base
	}
	cp := *base
	cp.Fields = make(map[string]schema.FieldBinding, len(base.Fields)*2)
	prefix := nestedPath + "."
	for k, b := range base.Fields {
		if b.NestedPath != nestedPath && !strings.HasPrefix(k, prefix) {
			b.NullValue = nil
		}
		cp.Fields[k] = b
	}
	for k, b := range base.Fields {
		if strings.HasPrefix(k, prefix) {
			relKey := strings.TrimPrefix(k, prefix)
			if _, exists := cp.Fields[relKey]; !exists {
				relB := b
				if len(b.RelativeJSONPath) > 0 {
					relB.SourceJSONPath = b.RelativeJSONPath
				}
				cp.Fields[relKey] = relB
			}
		}
	}
	cp.NestedEvalRoot = nestedPath
	return &cp
}

func deriveNestedScalarScoreSchema(base *schema.IndexSchema, nestedPath string) *schema.IndexSchema {
	if base == nil || nestedPath == "" {
		return base
	}
	cp := *base
	cp.Fields = make(map[string]schema.FieldBinding, len(base.Fields)*2)
	prefix := nestedPath + "."
	for k, b := range base.Fields {
		if b.NestedPath == nestedPath || strings.HasPrefix(k, prefix) {
			sb := b
			sb.Kind = schema.StorageDynamicVariant
			if len(b.RelativeJSONPath) > 0 {
				sb.SourceJSONPath = b.RelativeJSONPath
			}
			cp.Fields[k] = sb
			if strings.HasPrefix(k, prefix) {
				relKey := strings.TrimPrefix(k, prefix)
				if _, exists := cp.Fields[relKey]; !exists {
					cp.Fields[relKey] = sb
				}
			}
		} else {
			cp.Fields[k] = b
		}
	}
	return &cp
}

func innerHitsTotalCount(ihEnvelope map[string]any) int64 {
	if ihEnvelope == nil {
		return 0
	}
	hitsMap, _ := ihEnvelope["hits"].(map[string]any)
	if hitsMap == nil {
		return 0
	}
	totMap, _ := hitsMap["total"].(map[string]any)
	if totMap == nil {
		return 0
	}
	if v, ok := toFloat64(totMap["value"]); ok {
		return int64(v)
	}
	return 0
}

func collectCollapseCandidateValues(h HitRow, field string, idxSchema *schema.IndexSchema) []any {
	var doc map[string]any
	src := h.EffectiveSource()
	if len(src) > 0 {
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}
	cleanField := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
	pathSegs := strings.Split(cleanField, ".")
	if idxSchema != nil {
		b := idxSchema.ResolveField(field)
		if len(b.SourceJSONPath) > 0 {
			pathSegs = b.SourceJSONPath
		}
	}
	rawVals := collectSchemaAwareScalarValues(doc, field, pathSegs, idxSchema)
	out := make([]any, 0, len(rawVals))
	for _, v := range rawVals {
		if jsonNum, ok := v.(json.Number); ok {
			if idxSchema != nil {
				bNum := idxSchema.ResolveField(field)
				if bNum.ESType == "unsigned_long" || bNum.DorisType == schema.DorisLargeInt {
					if uv, err := strconv.ParseUint(jsonNum.String(), 10, 64); err == nil {
						v = uv
					}
				}
			}
			if _, stillNum := v.(json.Number); stillNum {
				if iv, err := jsonNum.Int64(); err == nil {
					v = iv
				} else if fv, err := jsonNum.Float64(); err == nil {
					v = fv
				}
			}
		}
		if idxSchema != nil {
			b := idxSchema.ResolveField(field)
			if b.ESType == "boolean" || b.DorisType == schema.DorisBoolean {
				switch tv := v.(type) {
				case string:
					switch strings.ToLower(strings.TrimSpace(tv)) {
					case "true", "1":
						v = true
					case "false", "0":
						v = false
					}
				case int64:
					v = tv != 0
				case float64:
					v = tv != 0
				}
			} else if b.ESType == "date_nanos" {
				if ns, ok := parseDateNanosValueRound58(v, b.Format); ok {
					v = ns
				}
			} else if strVal, ok := v.(string); ok {
				if b.EffectiveLowercase(true) {
					v = strings.ToLower(strVal)
				} else if b.ESType == "date" || (b.ESType == "" && b.DorisType == schema.DorisDateTimeV2) {
					if ms, ok := schema.ParseESDateToEpochMillis(strVal, time.Now().UTC()); ok {
						v = ms
					}
				}
			}
		}
		out = append(out, v)
	}
	return out
}

func sortSpecsUseScore(sorts []esast.SortSpec) bool {
	for _, s := range sorts {
		if s.Entry.Field == "_score" || scriptAnyUsesScoreR90(s.Entry.Script) {
			return true
		}
	}
	return false
}

// indexLowerFoldByteOffsetR92 finds the UTF-8 byte offset of lowercase token tok inside text[start:]
// using per-rune Unicode case folding without shifting byte offsets on expanding runes (e.g. U+0130).
func indexLowerFoldByteOffsetR92(text string, start int, tok string) int {
	if tok == "" || start < 0 || start >= len(text) {
		return -1
	}
	tokRunes := []rune(tok)
	pos := start
	for pos < len(text) {
		r, sz := utf8.DecodeRuneInString(text[pos:])
		if sz <= 0 {
			break
		}
		if unicode.ToLower(r) == tokRunes[0] {
			cur := pos + sz
			matched := true
			for i := 1; i < len(tokRunes); i++ {
				if cur >= len(text) {
					matched = false
					break
				}
				nr, nsz := utf8.DecodeRuneInString(text[cur:])
				if nsz <= 0 || unicode.ToLower(nr) != tokRunes[i] {
					matched = false
					break
				}
				cur += nsz
			}
			if matched {
				return pos
			}
		}
		pos += sz
	}
	return -1
}

func normalizeCollapseGroupKey(val any, field string, primarySchema, hitSchema *schema.IndexSchema) string {
	if val == nil {
		return ""
	}
	isDate := false
	isDateNanos := false
	var dateNanosFmt string
	isLower := false
	isBool := false
	for _, sc := range []*schema.IndexSchema{hitSchema, primarySchema} {
		if sc == nil {
			continue
		}
		b := sc.ResolveField(field)
		if b.ESType == "boolean" || b.DorisType == schema.DorisBoolean {
			isBool = true
		}
		if b.ESType == "date_nanos" {
			isDateNanos = true
			if dateNanosFmt == "" {
				dateNanosFmt = b.Format
			}
		} else if b.ESType == "date" || b.DorisType == schema.DorisBigInt {
			isDate = true
		}
		if b.EffectiveLowercase(true) {
			isLower = true
		}
	}
	if isBool {
		switch tv := val.(type) {
		case bool:
			if tv {
				return "true"
			}
			return "false"
		case string:
			switch strings.ToLower(strings.TrimSpace(tv)) {
			case "true", "1":
				return "true"
			case "false", "0":
				return "false"
			}
		default:
			if f, ok := toFloat64(val); ok {
				if f != 0 {
					return "true"
				}
				return "false"
			}
		}
	}
	if isDateNanos {
		if ns, ok := parseDateNanosValueRound58(val, dateNanosFmt); ok {
			return strconv.FormatInt(ns, 10)
		}
	}
	if strVal, ok := val.(string); ok {
		if isDate {
			if ms, ok := schema.ParseESDateToEpochMillis(strVal, time.Now().UTC()); ok {
				return strconv.FormatInt(ms, 10)
			}
		}
		if isLower {
			return strings.ToLower(strVal)
		}
		return strVal
	}
	return fmt.Sprintf("%v", val)
}

func buildNestedInnerHitsForHitWithOpts(h HitRow, hitIdx string, hitSchema *schema.IndexSchema, nq *esast.NestedQuery, skipPaging bool) map[string]any {
	emptyEnvelope := func() map[string]any {
		return map[string]any{
			"hits": map[string]any{
				"total":     map[string]any{"value": int64(0), "relation": "eq"},
				"max_score": nil,
				"hits":      []map[string]any{},
			},
		}
	}
	if nq == nil || nq.InnerHits == nil {
		return emptyEnvelope()
	}
	rawSrc := h.EffectiveSource()
	if len(rawSrc) == 0 {
		return emptyEnvelope()
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawSrc))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return emptyEnvelope()
	}
	pathSegs := strings.Split(nq.Path, ".")
	cands := extractNestedElementsAtPath(doc, pathSegs)
	if len(cands) == 0 {
		return emptyEnvelope()
	}

	evalSchema := hitSchema
	if evalSchema == nil || evalSchema.NestedRoots[nq.Path] == "" {
		var elemSamples []json.RawMessage
		for _, c := range cands {
			if b, err := json.Marshal(c.obj); err == nil {
				elemSamples = append(elemSamples, b)
			}
		}
		var elemProps map[string]esast.FieldProperty
		if inf := schema.InferMappingFromSampleDocs(elemSamples); inf != nil {
			elemProps = inf.Properties
		}
		nestedSpec := &esast.MappingSpec{
			Properties: buildNestedMappingProps(pathSegs, esast.FieldProperty{
				Type:       "nested",
				Properties: elemProps,
			}),
		}
		var baseRaw *esast.MappingSpec
		if hitSchema != nil {
			baseRaw = hitSchema.RawMapping
		}
		evalSchema = schema.CompileIndexSchema("es_compat", hitIdx, schema.MergeMappingSpecs(baseRaw, nestedSpec))
		if hitSchema != nil {
			evalSchema.ES8Mode = hitSchema.ES8Mode
		}
	}
	nestedEvalSchema := deriveNestedEvalSchema(evalSchema, nq.Path)
	elemScoreSchema := deriveNestedScalarScoreSchema(evalSchema, nq.Path)
	es8Compat := evalSchema == nil || evalSchema.ES8Mode

	tr := transpiler.NewTranspiler(nestedEvalSchema, transpiler.TranspilerOptions{ES8Compat: es8Compat})
	cq := tr.CompileQuery(&esast.Query{Nested: nq}, true, nil)
	scoreTr := transpiler.NewTranspiler(elemScoreSchema, transpiler.TranspilerOptions{ES8Compat: es8Compat})
	innerScoreCQ := scoreTr.CompileQuery(&nq.Query, true, nil)

	type matchedNestedElem struct {
		offset int
		hit    HitRow
	}
	var matched []matchedNestedElem
	for _, c := range cands {
		singleDoc := buildSingleNestedElementDoc(pathSegs, c.obj)
		singleBytes, _ := json.Marshal(singleDoc)
		shreddedBytes, err := schema.ShredDocument(evalSchema, h.ID, 1, false, singleBytes)
		if err != nil {
			continue
		}
		var row map[string]any
		rDec := json.NewDecoder(bytes.NewReader(shreddedBytes))
		rDec.UseNumber()
		_ = rDec.Decode(&row)
		singleDoc["__meta_id"] = h.ID
		row["_doc"] = singleDoc
		if !evalWhereExpr(row, cq.WhereSQL) {
			continue
		}
		if queryHasRuntimeScript(&nq.Query) && !evalQueryScriptFilterOnDocWithSchema(nestedEvalSchema, singleDoc, &nq.Query) {
			continue
		}
		score := evalNumericExpr(row, innerScoreCQ.ScoreSQL)
		if score == 0 && (innerScoreCQ.ScoreSQL == "1.0" || cq.ScoreSQL == "1.0") {
			score = 1.0
		}
		if queryHasRuntimeScript(&nq.Query) {
			score = evalQueryScriptScoreOnDocWithSchema(nestedEvalSchema, singleDoc, &nq.Query, score)
		}
		elemBytes, _ := json.Marshal(c.obj)
		matched = append(matched, matchedNestedElem{
			offset: c.offset,
			hit: HitRow{
				Index:     hitIdx,
				ID:        h.ID,
				Version:   h.Version,
				SeqNo:     h.SeqNo,
				HasSeqNo:  h.HasSeqNo,
				Source:    elemBytes,
				RawSource: singleBytes,
				Score:     score,
			},
		})
	}
	if len(matched) == 0 {
		return emptyEnvelope()
	}

	ih := nq.InnerHits
	if len(ih.Sort) > 0 && len(matched) > 1 {
		sort.SliceStable(matched, func(i, j int) bool {
			if cmp := compareHitRowsBySort(matched[i].hit, matched[j].hit, ih.Sort, nestedEvalSchema); cmp != 0 {
				return cmp < 0
			}
			return matched[i].offset < matched[j].offset
		})
	} else if len(matched) > 1 {
		sort.SliceStable(matched, func(i, j int) bool {
			if matched[i].hit.Score != matched[j].hit.Score {
				return matched[i].hit.Score > matched[j].hit.Score
			}
			return matched[i].offset < matched[j].offset
		})
	}

	var maxElemScore float64
	for _, m := range matched {
		if m.hit.Score > maxElemScore {
			maxElemScore = m.hit.Score
		}
	}
	totalMatched := int64(len(matched))
	if !skipPaging {
		from := ih.From
		if from < 0 {
			from = 0
		}
		size := ih.EffectiveSize()
		if from >= len(matched) {
			matched = nil
		} else {
			end := from + size
			if end > len(matched) {
				end = len(matched)
			}
			matched = matched[from:end]
		}
	}

	normSF := normalizeInnerHitsSourceFilter(ih.Source, nq.Path)
	ihFieldSpecs := ih.EffectiveFieldSpecs()
	var explicitFieldSpecs, bareWildcardFieldSpecs []esast.FieldRequestSpec
	for _, fs := range ihFieldSpecs {
		clean := strings.TrimSuffix(strings.TrimSuffix(fs.Field, ".keyword"), ".ngram")
		if strings.ContainsAny(clean, "*?") && !strings.HasPrefix(clean, nq.Path+".") {
			bareWildcardFieldSpecs = append(bareWildcardFieldSpecs, fs)
		} else {
			explicitFieldSpecs = append(explicitFieldSpecs, fs)
		}
	}
	trackScores := ih.TrackScores != nil && *ih.TrackScores
	outHits := make([]map[string]any, 0, len(matched))
	for _, m := range matched {
		var hitScore any = m.hit.Score
		if len(ih.Sort) > 0 && !sortSpecsUseScore(ih.Sort) && !trackScores {
			hitScore = nil
		}
		ihHitMap := map[string]any{
			"_index": hitIdx,
			"_id":    h.ID,
			"_nested": map[string]any{
				"field":  nq.Path,
				"offset": m.offset,
			},
			"_score": hitScore,
		}
		if ih.Version {
			ver := m.hit.Version
			if ver <= 0 {
				ver = 1
			}
			ihHitMap["_version"] = ver
		}
		if ih.SeqNoPrimaryTerm {
			seqNo := m.hit.SeqNo
			if !m.hit.HasSeqNo {
				if m.hit.Version > 0 {
					seqNo = m.hit.Version - 1
				} else {
					seqNo = 0
				}
			}
			ihHitMap["_seq_no"] = seqNo
			ihHitMap["_primary_term"] = int64(1)
		}
		if skipPaging {
			ihHitMap["__raw_elem"] = m.hit
		}
		ihStoredMap, ihSuppressSrc, ihHasNone := extractStoredFieldsOnlyR61Search(m.hit, hitIdx, ih.StoredFields, nestedEvalSchema)
		if !isIndexSourceDisabledRound59(hitSchema) && (normSF == nil || !normSF.Disabled) && (!ihSuppressSrc || ih.Source != nil) {
			var srcObj any
			sDec := json.NewDecoder(bytes.NewReader(filterSourceJSON(m.hit.Source, normSF)))
			sDec.UseNumber()
			if err := sDec.Decode(&srcObj); err == nil {
				ihHitMap["_source"] = srcObj
			} else {
				ihHitMap["_source"] = filterSourceJSON(m.hit.Source, normSF)
			}
		}
		if len(ih.Sort) > 0 {
			ihHitMap["sort"] = extractHitSortValues(m.hit, ih.Sort, nestedEvalSchema)
		}
		if !ihHasNone && (len(ihStoredMap) > 0 || len(ih.Fields) > 0 || len(ih.DocvalueFields) > 0) {
			fm := make(map[string][]any)
			for fk, fv := range ihStoredMap {
				fm[fk] = fv
			}
			if len(bareWildcardFieldSpecs) > 0 {
				elemOnlyHit := m.hit
				elemOnlyHit.RawSource = nil
				if ufm, st, _, _ := extractUnifiedFieldsR61Search(elemOnlyHit, hitIdx, &esast.SearchRequest{Fields: bareWildcardFieldSpecs}, nestedEvalSchema, nil); st == 0 {
					for fk, fv := range ufm {
						fm[fk] = fv
					}
				}
			}
			if len(explicitFieldSpecs) > 0 || len(ih.DocvalueFields) > 0 {
				var expF []esast.FieldRequestSpec
				var expDV []esast.FieldRequestSpec
				for _, sp := range ih.Fields {
					clean := strings.TrimSuffix(strings.TrimSuffix(sp.Field, ".keyword"), ".ngram")
					if !strings.ContainsAny(clean, "*?") || strings.HasPrefix(clean, nq.Path+".") {
						expF = append(expF, sp)
					}
				}
				expDV = ih.DocvalueFields
				if ufm, st, _, _ := extractUnifiedFieldsR61Search(m.hit, hitIdx, &esast.SearchRequest{Fields: expF, DocvalueFields: expDV}, nestedEvalSchema, nil); st == 0 {
					for fk, fv := range ufm {
						fm[fk] = fv
					}
				}
			}
			if len(fm) > 0 {
				ihHitMap["fields"] = fm
			}
		}
		if len(ih.ScriptFields) > 0 {
			if sfm := evalHitScriptFields(m.hit, ih.ScriptFields, nestedEvalSchema); len(sfm) > 0 {
				fm, _ := ihHitMap["fields"].(map[string][]any)
				if fm == nil {
					fm = make(map[string][]any, len(sfm))
				}
				for k, v := range sfm {
					fm[k] = v
				}
				ihHitMap["fields"] = fm
			}
		}
		if ih.Highlight != nil && len(ih.Highlight.Fields) > 0 {
			effHighlight := ih.Highlight
			if isIndexSourceDisabledRound59(hitSchema) {
				allowedHL := make(map[string]any)
				for hf, hv := range ih.Highlight.Fields {
					if fp, okP := lookupRawPropertyWithMultiFieldR61Search(hitSchema, hf); okP && fp.Store != nil && *fp.Store {
						allowedHL[hf] = hv
					}
				}
				hlCopy := *ih.Highlight
				hlCopy.Fields = allowedHL
				effHighlight = &hlCopy
			}
			if len(effHighlight.Fields) > 0 {
				hlSrc := m.hit.RawSource
				hasRelWildcard := false
				hasRelExplicit := false
				for hf := range effHighlight.Fields {
					if !strings.HasPrefix(hf, nq.Path+".") {
						if strings.Contains(hf, "*") {
							hasRelWildcard = true
						} else {
							hasRelExplicit = true
						}
					}
				}
				if hasRelWildcard {
					hlSrc = m.hit.Source
				} else if hasRelExplicit && len(m.hit.Source) > 0 && len(m.hit.RawSource) > 0 {
					var mergedHL map[string]any
					var elemHL map[string]any
					if json.Unmarshal(m.hit.RawSource, &mergedHL) == nil && json.Unmarshal(m.hit.Source, &elemHL) == nil && mergedHL != nil {
						for ek, ev := range elemHL {
							if _, exists := mergedHL[ek]; !exists {
								mergedHL[ek] = ev
							}
						}
						if mb, errM := json.Marshal(mergedHL); errM == nil {
							hlSrc = mb
						}
					}
				}
				if hl := buildHighlightMapWithSchema(hlSrc, &esast.SearchRequest{Query: &nq.Query, Highlight: effHighlight}, nestedEvalSchema); len(hl) > 0 {
					ihHitMap["highlight"] = hl
				}
			}
		}
		var childNestedIH []*esast.NestedQuery
		var elemFullDoc map[string]any
		getElemDoc := func() map[string]any {
			if elemFullDoc == nil {
				_ = json.Unmarshal(m.hit.RawSource, &elemFullDoc)
				if elemFullDoc == nil {
					elemFullDoc = map[string]any{}
				}
			}
			return elemFullDoc
		}
		collectMatchingNestedQueriesWithInnerHits(hitSchema, getElemDoc, &nq.Query, &childNestedIH)
		if len(childNestedIH) > 0 {
			subIHMap := make(map[string]any, len(childNestedIH))
			for _, cnq := range childNestedIH {
				cnqName := cnq.Path
				if cnq.InnerHits != nil && cnq.InnerHits.Name != "" {
					cnqName = cnq.InnerHits.Name
				}
				subIHMap[cnqName] = buildNestedInnerHitsForHitWithOpts(m.hit, hitIdx, hitSchema, cnq, false)
			}
			ihHitMap["inner_hits"] = subIHMap
		}
		outHits = append(outHits, ihHitMap)
	}

	var maxScoreAny any = maxElemScore
	if len(ih.Sort) > 0 && !sortSpecsUseScore(ih.Sort) && !trackScores {
		maxScoreAny = nil
	}
	return map[string]any{
		"hits": map[string]any{
			"total":     map[string]any{"value": totalMatched, "relation": "eq"},
			"max_score": maxScoreAny,
			"hits":      outHits,
		},
	}
}

func (s *Server) populateCollapseInnerHits(
	ctx context.Context,
	targets []string,
	aliasFilters map[string]*esast.Query,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	req *esast.SearchRequest,
	collapsedHits []HitRow,
	resp map[string]any,
) {
	hitsEnvelope, ok := resp["hits"].(map[string]any)
	if !ok {
		return
	}
	esHits, ok := hitsEnvelope["hits"].([]map[string]any)
	if !ok || len(esHits) == 0 {
		return
	}

	var uncollapsed []HitRow
	zero := 0
	fetchLimit := 10000
	var collapsePageVals []any
	var collapseHasNilVal bool
	if len(collapsedHits) > 0 && req.Collapse != nil && req.Collapse.Field != "" {
		cSort := []esast.SortSpec{{Entry: esast.SortEntry{Field: req.Collapse.Field}}}
		seenVal := make(map[string]struct{}, len(collapsedHits))
		for _, ch := range collapsedHits {
			hSchema := schemasByIndex[ch.Index]
			if hSchema == nil {
				hSchema = primarySchema
			}
			vals := extractHitSortValues(ch, cSort, hSchema)
			if len(vals) == 0 || vals[0] == nil {
				collapseHasNilVal = true
				continue
			}
			vk := fmt.Sprintf("%T:%v", vals[0], vals[0])
			if _, dup := seenVal[vk]; !dup {
				seenVal[vk] = struct{}{}
				collapsePageVals = append(collapsePageVals, vals[0])
			}
		}
	}
	var collapseValuesFilterQ *esast.Query
	if len(collapsePageVals) > 0 && len(collapsePageVals) <= 1024 {
		termsQ := esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{req.Collapse.Field: collapsePageVals}}}
		if collapseHasNilVal {
			collapseValuesFilterQ = &esast.Query{
				Bool: &esast.BoolQuery{
					Should: []esast.Query{
						termsQ,
						{Bool: &esast.BoolQuery{MustNot: []esast.Query{{Exists: &esast.ExistsQuery{Field: req.Collapse.Field}}}}},
					},
					MinimumShouldMatch: 1,
				},
			}
		} else {
			collapseValuesFilterQ = &termsQ
		}
	}
	for _, indexName := range targets {
		rawIdxSchema := s.getOrCompileReadOnlySchema(ctx, indexName)
		idxSchema := schemasByIndex[indexName]
		if idxSchema == nil {
			idxSchema = s.augmentSchemaWithRuntimeMappings(s.ensureIndexSchema(ctx, indexName), req.RuntimeMappings)
		} else {
			idxSchema = s.augmentSchemaWithRuntimeMappings(idxSchema, req.RuntimeMappings)
		}
		hasRuntimeMappings := len(effectiveRuntimeMappings(rawIdxSchema, req.RuntimeMappings)) > 0
		var collapseHTTPReq *http.Request
		if m := searchExecMetaFromCtxR61Search(ctx); m != nil {
			collapseHTTPReq = m.httpReq
		}
		collapseFLSRules := s.effectiveFLSRulesForTargetsR73(collapseHTTPReq, []string{indexName}, indexName)
		subReq := *req
		subReq.Collapse = nil
		subReq.Aggs = nil
		subReq.Aggregations = nil
		subReq.SearchAfter = nil
		subReq.TerminateAfter = nil
		subReq.From = &zero
		subReq.Size = &fetchLimit
		subReqPtr := redactSearchRequestForFLSR74(applyIndexAliasFilter(&subReq, aliasFilters[indexName]), indexName, collapseFLSRules, []string{indexName})
		if collapseValuesFilterQ != nil && !hasRuntimeMappings {
			if subReqPtr.Query == nil {
				subReqPtr.Query = collapseValuesFilterQ
			} else {
				subReqPtr.Query = &esast.Query{
					Bool: &esast.BoolQuery{
						Must:   []esast.Query{*subReqPtr.Query},
						Filter: []esast.Query{*collapseValuesFilterQ},
					},
				}
			}
		}
		needsScript := hasRuntimeMappings ||
			queryHasRuntimeScript(subReqPtr.Query) ||
			queryHasNestedScoring(subReqPtr.Query) ||
			queryHasRuntimeScript(subReqPtr.PostFilter) ||
			(subReqPtr.AliasFilter != nil && (queryHasRuntimeScript((*esast.Query)(subReqPtr.AliasFilter)) || queryHasMinScore((*esast.Query)(subReqPtr.AliasFilter)))) ||
			queryHasMinScore(subReqPtr.Query) ||
			req.MinScore != nil ||
			sortsHaveScript(subReqPtr.Sort)
		if needsScript {
			subReqPtr.PostFilter = nil
			subReqPtr.MinScore = nil
			if hasRuntimeMappings {
				subReqPtr.Query = nil
				subReqPtr.Sort = nil
				subReqPtr.AliasFilter = nil
			}
		}
		sqlSchema := idxSchema
		if hasRuntimeMappings && rawIdxSchema != nil {
			sqlSchema = rawIdxSchema
		}
		trOpts := s.effectiveTranspileOptsForIndexR62Search(nil, indexName, sqlSchema, req.RuntimeMappings)
		s.populateCorpusBM25StatsIfNeededR66(ctx, sqlSchema, subReqPtr, &trOpts)
		tr := transpiler.NewTranspiler(sqlSchema, trOpts)
		plan, err := tr.BuildSearchPlan(subReqPtr)
		if err != nil || plan.HitsSQL == "" {
			continue
		}
		rows, err := s.backend.QueryHits(ctx, plan.HitsSQL)
		if err != nil {
			continue
		}
		scopeForCollapse := activeSearchScopeFromCtxR63(ctx)
		for i := range rows {
			rows[i].Index = indexName
			if rt := s.getDocRouting(indexName, rows[i].ID); rt != "" {
				rows[i].Routing = rt
			}
			rows[i].SeqNo = s.getDocSeqNo(indexName, rows[i].ID, rows[i].Version)
			rows[i].HasSeqNo = true
			rows[i].Schema = idxSchema
			rows[i].Query = req.Query
			rows[i].SearchScope = scopeForCollapse
		}
		if hasRuntimeMappings && len(rows) > 0 {
			var httpReq *http.Request
			if m := searchExecMetaFromCtxR61Search(ctx); m != nil {
				httpReq = m.httpReq
			}
			_ = s.EvalRuntimeMappingsOnHitRowsTopologicalRound61(httpReq, idxSchema, req.RuntimeMappings, rows)
		}
		if needsScript {
			evalReq := *redactSearchRequestForFLSR74(applyIndexAliasFilter(req, aliasFilters[indexName]), indexName, collapseFLSRules, []string{indexName})
			evalReq.Collapse = nil
			evalReq.Aggs = nil
			evalReq.Aggregations = nil
			evalReq.SearchAfter = nil
			evalReq.TerminateAfter = nil
			evalReq.From = &zero
			evalReq.Size = &fetchLimit
			rows, _, _ = applyRuntimeSearchScripts(rows, nil, int64(len(rows)), &evalReq, idxSchema, true)
		}
		uncollapsed = append(uncollapsed, rows...)
	}
	effCollapseReq := req
	var collapseReqHTTP *http.Request
	if m := searchExecMetaFromCtxR61Search(ctx); m != nil {
		collapseReqHTTP = m.httpReq
	}
	effCollapseFLSRules := s.resolveFLSRulesForRequestR70(collapseReqHTTP, targets)
	if len(effCollapseFLSRules) > 0 && effCollapseReq != nil {
		for _, t := range targets {
			if _, ok := effCollapseFLSRules[t]; ok {
				effCollapseReq = redactSearchRequestForFLSR74(effCollapseReq, t, effCollapseFLSRules, targets)
			}
		}
	}
	if effCollapseReq == nil || effCollapseReq.Collapse == nil || effCollapseReq.Collapse.Field == "" {
		return
	}
	if len(targets) > 1 && len(uncollapsed) > 1 {
		effSorts := transpiler.EffectiveSortsForRequest(effCollapseReq)
		sortHitRowsSchwartzianR75(uncollapsed, effSorts, schemasByIndex, primarySchema, false)
	}
	if (!s.hasExplicitTargetESVersion() || !strings.HasPrefix(s.getTargetESVersion(), "8.")) && len(effCollapseReq.Rescore) > 0 && len(uncollapsed) > 0 {
		defaultWin := 10
		if effCollapseReq.Size != nil {
			from := 0
			if effCollapseReq.From != nil && *effCollapseReq.From > 0 {
				from = *effCollapseReq.From
			}
			defaultWin = from + *effCollapseReq.Size
		}
		uncollapsed = s.applyRescoreToHits(effCollapseReq, uncollapsed, schemasByIndex, primarySchema, defaultWin)
	}
	collapseSort := []esast.SortSpec{{Entry: esast.SortEntry{Field: effCollapseReq.Collapse.Field}}}
	byGroup := make(map[string][]HitRow)
	for _, cand := range uncollapsed {
		cSchema := schemasByIndex[cand.Index]
		if cSchema == nil {
			cSchema = primarySchema
		}
		allVals := collectCollapseCandidateValues(cand, effCollapseReq.Collapse.Field, cSchema)
		seenGroup := make(map[string]struct{}, len(allVals))
		for _, v := range allVals {
			if v == nil {
				continue
			}
			gk := normalizeCollapseGroupKey(v, effCollapseReq.Collapse.Field, primarySchema, cSchema)
			if _, dup := seenGroup[gk]; dup {
				continue
			}
			seenGroup[gk] = struct{}{}
			byGroup[gk] = append(byGroup[gk], cand)
		}
	}

	collapseForIH := *effCollapseReq.Collapse
	if effCollapseReq.TrackScores != nil && *effCollapseReq.TrackScores && len(collapseForIH.InnerHits) > 0 {
		copiedIH := append(collapseForIH.InnerHits[:0:0], collapseForIH.InnerHits...)
		for i := range copiedIH {
			if copiedIH[i].TrackScores == nil {
				copiedIH[i].TrackScores = effCollapseReq.TrackScores
			}
		}
		collapseForIH.InnerHits = copiedIH
	}

	for hitPos, h := range collapsedHits {
		if hitPos >= len(esHits) {
			break
		}
		hSchema := schemasByIndex[h.Index]
		if hSchema == nil {
			hSchema = primarySchema
		}
		cVals := extractHitSortValues(h, collapseSort, hSchema)
		var groupCands []HitRow
		if len(cVals) > 0 && cVals[0] != nil {
			gk := normalizeCollapseGroupKey(cVals[0], effCollapseReq.Collapse.Field, primarySchema, hSchema)
			groupCands = byGroup[gk]
		}
		ihMap, _ := esHits[hitPos]["inner_hits"].(map[string]any)
		if ihMap == nil {
			ihMap = make(map[string]any, len(effCollapseReq.Collapse.InnerHits))
		}
		for k, v := range expandCollapseInnerHitsAndSecondLevelR61Search(h, groupCands, &collapseForIH, hSchema, s) {
			ihMap[k] = v
		}
		esHits[hitPos]["inner_hits"] = ihMap
	}
}

func trackTotalHitsThreshold(req *esast.SearchRequest) (int64, bool) {
	if req == nil || req.TrackTotalHits == nil {
		return 0, false
	}
	switch v := req.TrackTotalHits.(type) {
	case int:
		return int64(v), true
	case int64:
		return v, true
	case float64:
		return int64(v), true
	case json.Number:
		if iv, err := v.Int64(); err == nil {
			return iv, true
		}
	}
	return 0, false
}

// canSkipSourceForSortsR80 reports whether all sort entries depend solely on row metadata
// rather than field values extracted from _source.
func canSkipSourceForSortsR80(sorts []esast.SortSpec) bool {
	for _, sp := range sorts {
		if sp.Entry.Script != nil || sp.Entry.Nested != nil {
			return false
		}
		switch strings.TrimSpace(sp.Entry.Field) {
		case "", "_id", "_doc", "_score", "_index", "_shard_doc":
		default:
			return false
		}
	}
	return true
}

func knnSliceNeedsSourceR80(knns []esast.KNNQuery) bool {
	for i := range knns {
		if knns[i].InnerHits != nil {
			return true
		}
		filters := knns[i].Filter
		for j := range filters {
			if queryNeedsSourceR80(&filters[j]) {
				return true
			}
		}
	}
	return false
}

// queryNeedsSourceR80 reports whether post-SQL evaluation of q (inner_hits, percolate)
// reads HitRow.EffectiveSource().
func queryNeedsSourceR80(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.Percolate != nil {
		return true
	}
	if q.Nested != nil && (q.Nested.InnerHits != nil || queryNeedsSourceR80(&q.Nested.Query)) {
		return true
	}
	if q.HasChild != nil && (q.HasChild.InnerHits != nil || queryNeedsSourceR80(&q.HasChild.Query)) {
		return true
	}
	if q.HasParent != nil && (q.HasParent.InnerHits != nil || queryNeedsSourceR80(&q.HasParent.Query)) {
		return true
	}
	if q.Ids != nil && (q.Ids.InnerHitsSpec != nil || len(q.Ids.ResolvedInnerHits) > 0) {
		return true
	}
	if q.KNN != nil && knnSliceNeedsSourceR80([]esast.KNNQuery{*q.KNN}) {
		return true
	}
	if q.Bool != nil {
		for _, clauses := range [][]esast.Query{q.Bool.Must, q.Bool.Filter, q.Bool.Should, q.Bool.MustNot} {
			for i := range clauses {
				if queryNeedsSourceR80(&clauses[i]) {
					return true
				}
			}
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryNeedsSourceR80(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil && (queryNeedsSourceR80(&q.Boosting.Positive) || queryNeedsSourceR80(&q.Boosting.Negative)) {
		return true
	}
	if q.ConstantScore != nil && queryNeedsSourceR80(&q.ConstantScore.Filter) {
		return true
	}
	if q.FunctionScore != nil {
		if queryNeedsSourceR80(q.FunctionScore.Query) {
			return true
		}
		for i := range q.FunctionScore.Functions {
			if queryNeedsSourceR80(q.FunctionScore.Functions[i].Filter) {
				return true
			}
		}
	}
	if q.ScriptScore != nil && queryNeedsSourceR80(q.ScriptScore.Query) {
		return true
	}
	if q.Pinned != nil && queryNeedsSourceR80(q.Pinned.Organic) {
		return true
	}
	if q.Wrapper != nil && queryNeedsSourceR80(q.Wrapper.Decoded) {
		return true
	}
	if q.Hybrid != nil {
		for i := range q.Hybrid.Queries {
			if queryNeedsSourceR80(&q.Hybrid.Queries[i]) {
				return true
			}
		}
		if queryNeedsSourceR80(q.Hybrid.Filter) {
			return true
		}
	}
	return false
}

func aggSpecHasWeightedAvgOrTTestR98(spec esast.AggSpec) bool {
	if spec.WeightedAvg != nil || spec.TTest != nil {
		return true
	}
	for _, sub := range spec.SubAggs() {
		if aggSpecHasWeightedAvgOrTTestR98(sub) {
			return true
		}
	}
	return false
}

func dropAggRowsForTreeR98(rows []AggRow, aggName string) []AggRow {
	prefix := aggName + "."
	out := make([]AggRow, 0, len(rows))
	for _, r := range rows {
		if r.AggName == aggName || strings.HasPrefix(r.AggName, prefix) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func recomputeMultiIndexWeightedAvgAndTTestR98(
	aggs map[string]esast.AggSpec,
	fetchedHits []HitRow,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	aggRows []AggRow,
) []AggRow {
	if len(aggs) == 0 || len(schemasByIndex) <= 1 || len(fetchedHits) == 0 {
		return aggRows
	}
	selected := make(map[string]esast.AggSpec)
	for name, spec := range aggs {
		if aggSpecHasWeightedAvgOrTTestR98(spec) {
			selected[name] = spec
			aggRows = dropAggRowsForTreeR98(aggRows, name)
		}
	}
	if len(selected) == 0 {
		return aggRows
	}
	matchedDocs := hitsToRuntimeMatchedDocsWithSchemasR64(fetchedHits, schemasByIndex, primarySchema)
	for name, spec := range selected {
		if spec.WeightedAvg != nil || spec.TTest != nil {
			emitRuntimeMetricAggRows(name, "", spec, matchedDocs, &aggRows)
			delete(selected, name)
		}
	}
	if len(selected) > 0 {
		aggRows = applyRuntimeScriptAggsForMap("", "", selected, matchedDocs, matchedDocs, aggRows, primarySchema)
	}
	return aggRows
}

func aggSpecHasCardinalityR98(spec esast.AggSpec) bool {
	if spec.Cardinality != nil {
		return true
	}
	for _, sub := range spec.SubAggs() {
		if aggSpecHasCardinalityR98(sub) {
			return true
		}
	}
	return false
}

func (s *Server) recomputeMultiIndexCardinalityR98(
	ctx context.Context,
	targets []string,
	aliasFilters map[string]*esast.Query,
	req *esast.SearchRequest,
	fetchedHits []HitRow,
	totalHits int64,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	aggRows []AggRow,
) []AggRow {
	if len(targets) <= 1 || req == nil {
		return aggRows
	}
	aggs := req.EffectiveAggs()
	if len(aggs) == 0 {
		return aggRows
	}
	hasAnyCard := false
	for _, sp := range aggs {
		if aggSpecHasCardinalityR98(sp) {
			hasAnyCard = true
			break
		}
	}
	if !hasAnyCard {
		return aggRows
	}
	sizeVal := 10
	if req.Size != nil {
		sizeVal = *req.Size
	}
	allFetched := sizeVal > 0 && totalHits >= 0 && int64(len(fetchedHits)) >= totalHits
	if allFetched {
		cardAggs := make(map[string]esast.AggSpec)
		for name, sp := range aggs {
			if aggSpecHasCardinalityR98(sp) {
				cardAggs[name] = sp
				aggRows = dropAggRowsForTreeR98(aggRows, name)
			}
		}
		if len(cardAggs) > 0 {
			matchedDocs := hitsToRuntimeMatchedDocsWithSchemasR64(fetchedHits, schemasByIndex, primarySchema)
			for name, sp := range cardAggs {
				if sp.Cardinality != nil {
					emitRuntimeMetricAggRows(name, "", sp, matchedDocs, &aggRows)
					delete(cardAggs, name)
				}
			}
			if len(cardAggs) > 0 {
				aggRows = applyRuntimeScriptAggsForMap("", "", cardAggs, matchedDocs, matchedDocs, aggRows, primarySchema)
			}
		}
		return aggRows
	}
	// Truncated or size=0: for top-level scalar field cardinality aggs without scripts,
	// run a cross-index UNION ALL COUNT(DISTINCT ...) query via s.backend.
	if s.backend == nil {
		return aggRows
	}
	for name, sp := range aggs {
		if sp.Cardinality == nil || sp.Cardinality.Script != nil || strings.TrimSpace(sp.Cardinality.Field) == "" {
			continue
		}
		field := strings.TrimSpace(sp.Cardinality.Field)
		var branches []string
		canRunSQL := true
		for _, tName := range targets {
			sc := schemasByIndex[tName]
			if sc == nil {
				sc = s.getOrCompileReadOnlySchema(ctx, tName)
			}
			if sc == nil || sc.DorisTable == "" {
				canRunSQL = false
				break
			}
			fb := sc.ResolveField(field)
			if fb.ColumnName == "" || fb.FromRuntime {
				canRunSQL = false
				break
			}
			trOpts := s.transpileOpts
			tr := transpiler.NewTranspiler(sc, trOpts)
			subReq := applyIndexAliasFilter(&esast.SearchRequest{Query: req.Query}, aliasFilters[tName])
			whereSQL := "1 = 1"
			if subReq.Query != nil {
				if cq := tr.CompileQuery(subReq.Query, true, nil); cq.WhereSQL != "" {
					whereSQL = cq.WhereSQL
				}
			}
			dbName := sc.DorisDB
			if dbName == "" {
				dbName = s.dorisDB
			}
			colExpr := "`" + schema.EscapeDorisBacktickIdent(fb.ColumnName) + "`"
			if sp.Cardinality.Missing != nil {
				if missLit, ok := formatSQLScalarLiteralR98(sp.Cardinality.Missing); ok {
					colExpr = "COALESCE(" + colExpr + ", " + missLit + ")"
				}
			}
			branches = append(branches, fmt.Sprintf("SELECT CAST(%s AS STRING) AS `__card_v` FROM `%s`.`%s` WHERE %s",
				colExpr,
				schema.EscapeDorisBacktickIdent(dbName),
				schema.EscapeDorisBacktickIdent(sc.DorisTable),
				whereSQL,
			))
		}
		if !canRunSQL || len(branches) == 0 {
			continue
		}
		unionSQL := fmt.Sprintf("SELECT '%s' AS `_agg_name`, '_metric' AS `_bucket_key`, COUNT(DISTINCT `__card_v`) AS `_doc_count`, CAST(COUNT(DISTINCT `__card_v`) AS DOUBLE) AS `_agg_val` FROM (%s) AS `__card_u`",
			strings.ReplaceAll(name, "'", "''"),
			strings.Join(branches, " UNION ALL "),
		)
		if rows, err := s.backend.QueryAggs(ctx, unionSQL); err == nil && len(rows) > 0 {
			aggRows = dropAggRowsForTreeR98(aggRows, name)
			aggRows = append(aggRows, AggRow{
				AggName:   name,
				BucketKey: "_metric",
				DocCount:  rows[0].effectiveCount(),
				Value:     float64(rows[0].effectiveCount()),
			})
		}
	}
	return aggRows
}

func formatSQLScalarLiteralR98(v any) (string, bool) {
	switch tv := v.(type) {
	case string:
		return "'" + strings.ReplaceAll(tv, "'", "''") + "'", true
	case int:
		return strconv.Itoa(tv), true
	case int64:
		return strconv.FormatInt(tv, 10), true
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return "", false
		}
		return strconv.FormatFloat(tv, 'g', -1, 64), true
	case bool:
		if tv {
			return "'true'", true
		}
		return "'false'", true
	default:
		return "", false
	}
}

func parseRateBucketKeyMillisR98(key string) (int64, bool) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return 0, false
	}
	if ms, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return ms, true
	}
	if f, err := strconv.ParseFloat(trimmed, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		return int64(f), true
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, trimmed); err == nil {
			return t.UnixMilli(), true
		}
	}
	return 0, false
}

func preScaleRateAggRows(aggs map[string]esast.AggSpec, prefix string, histSpec *esast.AggSpec, bucketsByAgg map[string][]AggRow, idxSchema *schema.IndexSchema) {
	if len(aggs) == 0 || len(bucketsByAgg) == 0 {
		return
	}
	for aggName, spec := range aggs {
		fullKey := aggName
		if prefix != "" {
			fullKey = prefix + "." + aggName
		}
		curHist := histSpec
		if spec.DateHistogram != nil || spec.Histogram != nil {
			specCopy := spec
			curHist = &specCopy
		} else if spec.AutoDateHistogram != nil {
			// Synthesize a DateHistogram holder for rate scaling propagation.
			synth := esast.AggSpec{DateHistogram: &esast.DateHistogramAggSpec{
				Field:    spec.AutoDateHistogram.Field,
				TimeZone: spec.AutoDateHistogram.TimeZone,
			}}
			curHist = &synth
		} else if spec.Composite != nil {
			for _, srcMap := range spec.Composite.Sources {
				for _, srcSpec := range srcMap {
					if srcSpec.DateHistogram != nil || srcSpec.Histogram != nil {
						srcCopy := srcSpec
						curHist = &srcCopy
						break
					}
				}
				if curHist != histSpec {
					break
				}
			}
		}
		if spec.Rate != nil && curHist != nil {
			if isTSDBCounterRateSpecR66(idxSchema, spec) {
				continue
			}
			if curHist.DateHistogram != nil && curHist.DateHistogram.EffectiveCalendarUnit() != "" {
				calUnit := curHist.DateHistogram.EffectiveCalendarUnit()
				if ratio, ok := calendarRateUnitRatioR98(calUnit, spec.Rate.Unit); ok {
					if ratio != 1.0 && ratio > 0 {
						if rows, okR := bucketsByAgg[fullKey]; okR {
							for i := range rows {
								rows[i].Value = rows[i].effectiveValue() * ratio
							}
							bucketsByAgg[fullKey] = rows
						}
					}
					continue
				}
				unitMs := rateUnitToMs(spec.Rate.Unit)
				if unitMs > 0 {
					if rows, okR := bucketsByAgg[fullKey]; okR {
						for i := range rows {
							if k, okK := parseRateBucketKeyMillisR98(rows[i].BucketKey); okK {
								durMs := stepDateHistogramBucketMillisRound59(k, curHist.DateHistogram) - k
								if durMs > 0 {
									rows[i].Value = rows[i].effectiveValue() * (float64(unitMs) / float64(durMs))
								}
							} else {
								scale := rateScaleFactor(spec.Rate, curHist)
								if scale != 1.0 && scale > 0 {
									rows[i].Value = rows[i].effectiveValue() * scale
								}
							}
						}
						bucketsByAgg[fullKey] = rows
					}
				}
				continue
			}
			scale := rateScaleFactor(spec.Rate, curHist)
			if scale != 1.0 && scale > 0 {
				if rows, ok := bucketsByAgg[fullKey]; ok {
					for i := range rows {
						rows[i].Value = rows[i].effectiveValue() * scale
					}
					bucketsByAgg[fullKey] = rows
				}
			}
			continue
		}
		if subAggs := spec.SubAggs(); len(subAggs) > 0 {
			preScaleRateAggRows(subAggs, fullKey, curHist, bucketsByAgg, idxSchema)
		}
	}
}

func evalNestedMultiValuedRangeOnDocR98(idxSchema *schema.IndexSchema, doc map[string]any, q *esast.Query, inNested bool) bool {
	if q == nil {
		return true
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if !evalNestedMultiValuedRangeOnDocR98(idxSchema, doc, &q.Bool.Must[i], inNested) {
				return false
			}
		}
		for i := range q.Bool.Filter {
			if !evalNestedMultiValuedRangeOnDocR98(idxSchema, doc, &q.Bool.Filter[i], inNested) {
				return false
			}
		}
		for i := range q.Bool.MustNot {
			if evalNestedMultiValuedRangeOnDocR98(idxSchema, doc, &q.Bool.MustNot[i], inNested) {
				return false
			}
		}
		if len(q.Bool.Should) > 0 {
			noMustOrFilter := len(q.Bool.Must) == 0 && len(q.Bool.Filter) == 0
			reqMatches := resolveMinimumShouldMatch(q.Bool.MinimumShouldMatch, len(q.Bool.Should), noMustOrFilter)
			matched := 0
			for i := range q.Bool.Should {
				if evalNestedMultiValuedRangeOnDocR98(idxSchema, doc, &q.Bool.Should[i], inNested) {
					matched++
				}
			}
			if matched < reqMatches {
				return false
			}
		}
		return true
	}
	if q.ConstantScore != nil {
		return evalNestedMultiValuedRangeOnDocR98(idxSchema, doc, &q.ConstantScore.Filter, inNested)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if evalNestedMultiValuedRangeOnDocR98(idxSchema, doc, &q.DisMax.Queries[i], inNested) {
				return true
			}
		}
		return len(q.DisMax.Queries) == 0
	}
	if q.Boosting != nil {
		return evalNestedMultiValuedRangeOnDocR98(idxSchema, doc, &q.Boosting.Positive, inNested)
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		return evalNestedMultiValuedRangeOnDocR98(idxSchema, doc, q.FunctionScore.Query, inNested)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		return evalNestedMultiValuedRangeOnDocR98(idxSchema, doc, q.ScriptScore.Query, inNested)
	}
	if q.Nested != nil && q.Nested.Path != "" {
		pathSegs := strings.Split(q.Nested.Path, ".")
		cands := extractNestedElementsAtPath(doc, pathSegs)
		nestedSchema := deriveNestedEvalSchema(idxSchema, q.Nested.Path)
		for _, cand := range cands {
			elemDoc := buildSingleNestedElementDoc(pathSegs, cand.obj)
			if evalNestedMultiValuedRangeOnDocR98(nestedSchema, elemDoc, &q.Nested.Query, true) {
				return true
			}
		}
		return false
	}
	if inNested && len(q.Range) > 0 {
		for field, rc := range q.Range {
			gt, gte, lt, lte := rc.GT, rc.GTE, rc.LT, rc.LTE
			if rc.From != nil && gt == nil && gte == nil {
				if rc.IncludeLower != nil && !*rc.IncludeLower {
					gt = rc.From
				} else {
					gte = rc.From
				}
			}
			if rc.To != nil && lt == nil && lte == nil {
				if rc.IncludeUpper != nil && !*rc.IncludeUpper {
					lt = rc.To
				} else {
					lte = rc.To
				}
			}
			hasLower := gt != nil || gte != nil
			hasUpper := lt != nil || lte != nil
			if !hasLower || !hasUpper {
				if !evalBranchMatchesDoc(idxSchema, doc, q) {
					return false
				}
				continue
			}
			gtF, hasGT := toFloat(gt)
			gteF, hasGTE := toFloat(gte)
			ltF, hasLT := toFloat(lt)
			lteF, hasLTE := toFloat(lte)
			if (gt != nil && !hasGT) || (gte != nil && !hasGTE) || (lt != nil && !hasLT) || (lte != nil && !hasLTE) {
				if !evalBranchMatchesDoc(idxSchema, doc, q) {
					return false
				}
				continue
			}
			vals := extractFieldValuesByPathR98(doc, strings.Split(field, "."))
			elemMatched := false
			for _, v := range vals {
				fv, ok := toFloat(v)
				if !ok {
					continue
				}
				if hasGT && !(fv > gtF) {
					continue
				}
				if hasGTE && !(fv >= gteF) {
					continue
				}
				if hasLT && !(fv < ltF) {
					continue
				}
				if hasLTE && !(fv <= lteF) {
					continue
				}
				elemMatched = true
				break
			}
			if !elemMatched {
				return false
			}
		}
		return true
	}
	return evalBranchMatchesDoc(idxSchema, doc, q)
}

func extractFieldValuesByPathR98(node any, segs []string) []any {
	if node == nil || len(segs) == 0 {
		if node == nil {
			return nil
		}
		if s, ok := node.([]any); ok {
			return s
		}
		return []any{node}
	}
	switch cur := node.(type) {
	case []any:
		var out []any
		for _, elem := range cur {
			out = append(out, extractFieldValuesByPathR98(elem, segs)...)
		}
		return out
	case map[string]any:
		next, ok := cur[segs[0]]
		if !ok {
			return nil
		}
		return extractFieldValuesByPathR98(next, segs[1:])
	default:
		return nil
	}
}

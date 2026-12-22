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
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// handleReindex implements `POST /_reindex` to copy documents between indices with optional query filtering and Painless script mutation.
func (s *Server) handleReindex(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.Method != "" && r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	start := time.Now()
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	rps, slicesCount, isAutoSlices, waitForCompletion, preflightMaxDocs, remMap, pfStatus, pfErrType, pfErrReason := s.validateReindexPreflightRound61(w, r, bodyBytes)
	if pfStatus != 0 {
		if pfStatus == http.StatusBadRequest && strings.Contains(pfErrReason, "Unsupported fields in [remote]") {
			pfErrReason = rewriteReindexRemoteUnknownFieldsOrderR63(bodyBytes, pfErrReason)
		}
		writeESError(w, pfStatus, pfErrType, pfErrReason)
		return
	}
	if remMap != nil {
		s.executeRemoteReindexRound61(w, r, start, bodyBytes, remMap, rps, waitForCompletion, preflightMaxDocs)
		return
	}
	var body struct {
		MaxDocs           *int       `json:"max_docs,omitempty"`
		Size              *int       `json:"size,omitempty"`
		Conflicts         string     `json:"conflicts,omitempty"`
		RequestsPerSecond any        `json:"requests_per_second,omitempty"`
		Slices            any        `json:"slices,omitempty"`
		Slice             *sliceSpec `json:"slice,omitempty"`
		Source            struct {
			Index   any                 `json:"index"`
			Query   *esast.Query        `json:"query,omitempty"`
			Size    *int                `json:"size,omitempty"`
			Source  *esast.SourceFilter `json:"_source,omitempty"`
			Sort    esast.SortSlice     `json:"sort,omitempty"`
			Routing any                 `json:"routing,omitempty"`
			Slice   *sliceSpec          `json:"slice,omitempty"`
		} `json:"source"`
		Dest struct {
			Index       string `json:"index"`
			Pipeline    string `json:"pipeline,omitempty"`
			OpType      string `json:"op_type,omitempty"`
			VersionType string `json:"version_type,omitempty"`
			Routing     string `json:"routing,omitempty"`
		} `json:"dest"`
		Script *painless.ScriptSpec `json:"script,omitempty"`
	}
	if err := json.Unmarshal(bodyBytes, &body); err != nil {
		writeESError(w, http.StatusBadRequest, "parsing_exception", err.Error())
		return
	}
	effSlice := body.Slice
	if effSlice == nil {
		effSlice = body.Source.Slice
	}
	var effSliceField string
	if effSlice != nil {
		effSliceField = effSlice.Field
	}
	sliceID, sliceMax, hasSlice, sliceErrStatus, sliceErrType, sliceErrReason := parseAndValidateSliceParams(r, body.Slices, effSlice)
	if sliceErrStatus != 0 {
		writeESError(w, sliceErrStatus, sliceErrType, sliceErrReason)
		return
	}
	if missingID := s.findMissingStoredScriptInRawBody(bodyBytes); missingID != "" {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("cannot execute stored script [%s] because it does not exist", missingID))
		return
	}
	if body.Source.Query != nil {
		if missingID := s.validateStoredScriptsInQuery(body.Source.Query); missingID != "" {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("cannot execute stored script [%s] because it does not exist", missingID))
			return
		}
	}
	s.resolvePainlessScriptSpecFromRaw(&body.Script, bodyBytes)
	if body.Conflicts == "" {
		body.Conflicts = r.URL.Query().Get("conflicts")
	}
	conflictsMode := strings.ToLower(strings.TrimSpace(body.Conflicts))
	if conflictsMode != "" && conflictsMode != "abort" && conflictsMode != "proceed" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("conflicts may only be \"abort\" or \"proceed\" but was [%s]", body.Conflicts))
		return
	}
	if body.Dest.Pipeline == "" {
		body.Dest.Pipeline = r.URL.Query().Get("pipeline")
	}
	if body.Dest.OpType == "" {
		body.Dest.OpType = r.URL.Query().Get("op_type")
	}
	destOpType := strings.ToLower(strings.TrimSpace(body.Dest.OpType))
	if destOpType != "" && destOpType != "index" && destOpType != "create" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("op_type must be 'index' or 'create', found: [%s]", body.Dest.OpType))
		return
	}
	destVerType := strings.ToLower(strings.TrimSpace(body.Dest.VersionType))
	if destVerType != "" && destVerType != "internal" && destVerType != "external" && destVerType != "external_gt" && destVerType != "external_gte" && destVerType != "force" {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("unknown version_type [%s] for reindex dest", body.Dest.VersionType))
		return
	}
	destRoutingMode := strings.TrimSpace(body.Dest.Routing)
	if destRoutingMode != "" && destRoutingMode != "keep" && destRoutingMode != "discard" && !strings.HasPrefix(destRoutingMode, "=") {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid routing mode [%s] for reindex dest", body.Dest.Routing))
		return
	}
	var srcRoutingFilter string
	switch rv := body.Source.Routing.(type) {
	case string:
		srcRoutingFilter = strings.TrimSpace(rv)
	case []any:
		var rParts []string
		for _, item := range rv {
			if rs := strings.TrimSpace(fmt.Sprintf("%v", item)); rs != "" {
				rParts = append(rParts, rs)
			}
		}
		srcRoutingFilter = strings.Join(rParts, ",")
	}

	var srcPattern string
	switch v := body.Source.Index.(type) {
	case string:
		srcPattern = v
	case []any:
		var parts []string
		for _, item := range v {
			parts = append(parts, fmt.Sprintf("%v", item))
		}
		srcPattern = strings.Join(parts, ",")
	}
	if srcPattern == "" || strings.TrimSpace(body.Dest.Index) == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "source.index and dest.index are required")
		return
	}
	if closedIdx := s.findClosedTargetIndex(r, srcPattern); closedIdx != "" {
		writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", closedIdx))
		return
	}
	if _, reason := s.findReadBlockedTargetIndex(r, srcPattern); reason != "" {
		writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
		return
	}
	var srcTargets []string
	var aliasFilters map[string]*esast.Query
	if s.hasAuthoritativeIndexCatalog() {
		var okSrc bool
		srcTargets, aliasFilters, okSrc = s.resolveValidatedReadTargets(w, r, srcPattern)
		if !okSrc {
			return
		}
	} else {
		srcTargets, aliasFilters = s.resolveTargetIndicesWithFilters(srcPattern)
		if len(srcTargets) == 0 && !hasExclusionOrWildcard(srcPattern) {
			srcTargets = []string{s.resolveIndexName(srcPattern)}
		}
	}
	var okAuthSrc bool
	srcTargets, okAuthSrc = s.filterAuthorizedTargetsForRequestR68(w, r, srcPattern, srcTargets, []string{"read"})
	if !okAuthSrc {
		return
	}
	dlsSrcReq := r
	if dlsSrcReq != nil && strings.TrimSpace(srcPattern) != "" {
		dlsSrcReq = dlsSrcReq.WithContext(withRequestedTargetCtxR71(dlsSrcReq.Context(), srcPattern))
	}
	aliasFilters = s.applyDynamicDLSFiltersR67(dlsSrcReq, srcTargets, aliasFilters)
	aliasFilters = s.resolveTermsLookupsInAliasFilters(withHTTPRequestCtxR69(r.Context(), r), aliasFilters)
	s.emitSystemIndexTasksWarningIfNeededRound61(w, r, srcTargets)
	for _, srcIdx := range srcTargets {
		if s.isIndexClosed(srcIdx) {
			writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", srcIdx))
			return
		}
		if blocked, reason := s.isIndexReadBlocked(srcIdx); blocked {
			writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
			return
		}
	}
	if isAutoSlices {
		slicesCount = s.resolveAutoSlicesForIndicesRound61(srcTargets)
	}
	if body.Script != nil && strings.TrimSpace(body.Script.Source) != "" && (strings.TrimSpace(body.Script.Lang) == "" || strings.EqualFold(strings.TrimSpace(body.Script.Lang), "painless")) {
		if err := painless.CompileValidate(body.Script.Source); err != nil {
			writePainlessScriptErrorRound60(w, http.StatusBadRequest, err)
			return
		}
	}

	maxDocs := preflightMaxDocs
	if maxDocs <= 0 {
		if body.MaxDocs != nil && *body.MaxDocs > 0 {
			maxDocs = *body.MaxDocs
		} else if body.Size != nil && *body.Size > 0 {
			maxDocs = *body.Size
		}
		if qMax := r.URL.Query().Get("max_docs"); qMax != "" {
			if parsed, err := strconv.Atoi(qMax); err == nil && parsed > 0 {
				maxDocs = parsed
			}
		} else if qSize := r.URL.Query().Get("size"); qSize != "" {
			if parsed, err := strconv.Atoi(qSize); err == nil && parsed > 0 {
				maxDocs = parsed
			}
		}
	}
	if maxDocs > 0 && slicesCount > 1 && maxDocs < slicesCount {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "[max_docs] should be >= [slices]")
		return
	}

	if !waitForCompletion {
		desc := fmt.Sprintf("reindex from [%s] to [%s]", srcPattern, body.Dest.Index)
		s.launchAsyncTaskRound60(w, r, bodyBytes, "indices:data/write/reindex", desc, rps, s.handleReindex)
		return
	}
	destRawTarget := strings.TrimSpace(body.Dest.Index)
	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.RLock()
	_, destIsIdx := s.indices[destRawTarget]
	_, destIsAlias := s.aliases[destRawTarget]
	_, destIsDS := s.dataStreams[destRawTarget]
	s.mu.RUnlock()
	destAlreadyExisted := destIsIdx || destIsAlias || destIsDS

	var destIndex string
	var destAliasFilter *esast.Query
	if destAlreadyExisted {
		if stCode, stType, stReason := s.prepareAutoCreateTargetRound58(r.Context(), body.Dest.Index, destOpType == "create"); stCode != 0 {
			writeESError(w, stCode, stType, stReason)
			return
		}
		if s.isDataStream(destRawTarget) && destOpType != "create" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams")
			return
		}
		var writeErr error
		destIndex, destAliasFilter, writeErr = s.resolveWriteIndexWithFilter(body.Dest.Index)
		if writeErr != nil {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", writeErr.Error())
			return
		}
		if !s.checkItemRBACR68(r, destIndex, []string{"write", "index", "create_index", "manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", destIndex))
			return
		}
		if destDLS := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{destIndex}, nil, []string{"write", "index", "create", "create_doc", "auto_configure", "create_index", "manage", "all", "read"}); destDLS != nil {
			if dlsF := destDLS[destIndex]; dlsF != nil {
				destAliasFilter = combineQueryWithAliasFilter(destAliasFilter, dlsF)
			}
		}
		if s.isIndexClosed(destIndex) {
			writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", destIndex))
			return
		}
		if blocked, reason := s.isIndexWriteBlocked(destIndex); blocked {
			writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
			return
		}
		if wfasStatus, wfasResp := s.checkByQueryWaitForActiveShardsRound61(r, []string{destIndex}, start, rps, slicesCount); wfasStatus != 0 {
			writeJSONWithRequest(w, r, wfasStatus, wfasResp)
			return
		}
	} else {
		if reason, valid := validateESIndexName(destRawTarget); !valid {
			writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", reason)
			return
		}
		destIndex = destRawTarget
		if !s.checkItemRBACR68(r, destIndex, []string{"write", "index", "create_index", "manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", destIndex))
			return
		}
		if destDLS := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{destIndex}, nil, []string{"write", "index", "create", "create_doc", "auto_configure", "create_index", "manage", "all", "read"}); destDLS != nil {
			if dlsF := destDLS[destIndex]; dlsF != nil {
				destAliasFilter = combineQueryWithAliasFilter(destAliasFilter, dlsF)
			}
		}
		if st, et, er := s.checkDestAutoCreateIndexExactRound61(destIndex); st != 0 {
			writeESError(w, st, et, er)
			return
		}
	}

	syncDesc := fmt.Sprintf("reindex from [%s] to [%s]", srcPattern, body.Dest.Index)
	r, syncTaskEntry, finishSyncTask := s.withSyncByQueryTaskRound61(r, "indices:data/write/reindex", syncDesc, rps, slicesCount)
	defer func() {
		if syncTaskEntry != nil {
			select {
			case <-syncTaskEntry.doneCh:
			default:
				finishSyncTask(nil)
			}
		}
	}()

	var destSchema *schema.IndexSchema
	aliasFilters = s.resolveTermsLookupsInAliasFilters(withHTTPRequestCtxR69(r.Context(), r), aliasFilters)

	var totalMatched, totalCreated, totalUpdated, totalDeleted, totalNoops, versionConflicts, batches int
	failures := make([]any, 0)
	deletedVerByIdx := make(map[string]map[string]int64)
	writtenDocsByIdx := make(map[string]map[string]HitRow)
	selfMutatedIDsByIdx := make(map[string]map[string]bool)
	snapVersions := s.snapshotIndexDocVersionsRound61(srcTargets)
	liveStartVersions := s.snapshotLiveIndexDocVersionsRound61(srcTargets)
	unrefBySrc := make(map[string]map[string]unrefreshedDocState, len(srcTargets))
	for _, sIdx := range srcTargets {
		if u := s.getUnrefreshedDocsForIndex(sIdx); len(u) > 0 {
			unrefBySrc[sIdx] = u
		}
	}

	buildAndFinishReindexResp := func() map[string]any {
		tookMs := time.Since(start).Milliseconds()
		if tookMs <= 0 {
			tookMs = 1
		}
		throttledMs := int64(0)
		effRPS := rps
		if te := taskFromContextRound60(r.Context()); te != nil {
			te.mu.Lock()
			throttledMs = te.throttledMillis
			if te.requestsPerSec != 0 {
				effRPS = te.requestsPerSec
			}
			te.mu.Unlock()
		}
		respMap := map[string]any{
			"took":                   tookMs,
			"timed_out":              false,
			"total":                  totalMatched,
			"updated":                totalUpdated,
			"created":                totalCreated,
			"deleted":                totalDeleted,
			"batches":                batches,
			"version_conflicts":      versionConflicts,
			"noops":                  totalNoops,
			"retries":                map[string]any{"bulk": 0, "search": 0},
			"throttled_millis":       throttledMs,
			"requests_per_second":    effRPS,
			"throttled_until_millis": 0,
			"failures":               failures,
		}
		if slicesCount > 1 {
			respMap["slices"] = buildByQuerySlicesBreakdown(slicesCount, totalMatched, totalUpdated, totalCreated, totalDeleted, versionConflicts, totalNoops, batches, effRPS)
		}
		finishSyncTask(respMap)
		return respMap
	}

	proceedOnConflict := strings.EqualFold(strings.TrimSpace(body.Conflicts), "proceed") ||
		strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("conflicts")), "proceed")
	updSpec := &painless.UpdateRequest{
		Script:            body.Script,
		AllowMetaMutation: true,
	}
	batchSize := 1000
	if body.Source.Size != nil && *body.Source.Size > 0 && *body.Source.Size < batchSize {
		batchSize = *body.Source.Size
	}
	if qScrollSize := r.URL.Query().Get("scroll_size"); qScrollSize != "" {
		if parsed, err := strconv.Atoi(qScrollSize); err == nil && parsed > 0 {
			batchSize = parsed
		}
	}

	s.resolveStoredScriptsInQuery(body.Source.Query)
	if rq, err := s.preResolveSpecialQueriesInQuery(withHTTPRequestCtxR69(r.Context(), r), srcTargets, body.Source.Query); err == nil {
		body.Source.Query = rq
	}
	s.resolveTermsLookupsInQuery(withHTTPRequestCtxR69(r.Context(), r), body.Source.Query)
	var effSort esast.SortSlice
	if len(body.Source.Sort) > 0 {
		effSort = append(effSort, body.Source.Sort...)
		hasIDTie := false
		for _, sp := range effSort {
			if sp.Entry.Field == "_id" {
				hasIDTie = true
				break
			}
		}
		if !hasIDTie {
			effSort = append(effSort, esast.SortSpec{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}})
		}
	} else {
		effSort = esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}}
	}
	if reindexFLS := s.effectiveFLSRulesForTargetsR73(r, srcTargets, srcPattern); len(reindexFLS) > 0 {
		if len(body.Source.Sort) > 0 {
			if sortsHaveScript(body.Source.Sort) {
				finishSyncTask(nil)
				writeESError(w, http.StatusForbidden, "security_exception",
					"action [indices:data/write/reindex] script sort is denied when field level security is active")
				return
			}
			for _, rule := range reindexFLS {
				effSort = filterSortSliceByFLSR78(effSort, rule)
			}
		}
		if hasSlice && effSliceField != "" && effSliceField != "_id" {
			for _, rule := range reindexFLS {
				if !flsRuleAllowsFieldR74(effSliceField, rule) {
					finishSyncTask(nil)
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:data/write/reindex] slice field [%s] is denied by field level security", effSliceField))
					return
				}
			}
		}
	}

	useGlobalSort := len(body.Source.Sort) > 0 && (len(srcTargets) > 1 || sortsHaveScript(effSort) || (sortSpecsUseScore(effSort) && (queryHasRuntimeScript(body.Source.Query) || queryHasNestedScoring(body.Source.Query) || aliasFiltersHaveRuntimeScript(aliasFilters))))
	var globalSortedHits []HitRow
	loopTargets := srcTargets
	if useGlobalSort {
		for _, srcIdx := range srcTargets {
			srcSchema := s.getOrCompileReadOnlySchema(r.Context(), srcIdx)
			_ = s.coalescer.FlushTable(r.Context(), srcSchema.DorisTable)
			tr := transpiler.NewTranspiler(srcSchema, s.effectiveTranspileOptsForIndexR62Search(r, srcIdx, srcSchema, nil))
			effQuery := combineQueryWithAliasFilter(body.Source.Query, aliasFilters[srcIdx])
			if srcFLS := s.effectiveFLSRulesForTargetsR73(r, []string{srcIdx}, srcIdx); len(srcFLS) > 0 && effQuery != nil {
				effQuery = redactSearchRequestForFLSR74(&esast.SearchRequest{Query: effQuery}, srcIdx, srcFLS, []string{srcIdx}).Query
			}
			hasRuntimeQueryScript := queryHasRuntimeScript(effQuery) || (effQuery != nil && ((effQuery.FunctionScore != nil && effQuery.FunctionScore.MinScore != nil) || (effQuery.ScriptScore != nil && effQuery.ScriptScore.MinScore != nil)))
			hasNestedScore := queryHasNestedScoring(effQuery)
			var sa []any
			chunkSz := 1000
			for {
				plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
					Query:          effQuery,
					Size:           &chunkSz,
					TrackTotalHits: false,
					Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
					SearchAfter:    sa,
				})
				if err != nil {
					s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
					return
				}
				hRows, err := s.backend.QueryHits(r.Context(), plan.HitsSQL)
				if err != nil {
					writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
					return
				}
				if len(hRows) == 0 {
					if len(sa) == 0 && hasRuntimeQueryScript {
						if err := s.checkRuntimeQueryScriptWhenZeroSQLHitsRound61(r.Context(), srcIdx, srcSchema, tr, aliasFilters[srcIdx], effQuery); err != nil {
							s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
							return
						}
					}
					break
				}
				for _, h := range hRows {
					if unrefMap := unrefBySrc[srcIdx]; unrefMap != nil {
						if st, isUnref := unrefMap[h.ID]; isUnref {
							if !st.existedBefore {
								continue
							}
							h.Source = st.prevHit.Source
							h.Version = st.prevHit.Version
						}
					}
					if hasSlice && !docMatchesSlice(h.ID, effSliceField, h.Source, sliceID, sliceMax) {
						continue
					}
					effSrcRouting := s.resolveEffectiveReadRouting(srcPattern, srcIdx, srcRoutingFilter)
					if effSrcRouting != "" && !s.docMatchesRequestRouting(srcIdx, h.ID, effSrcRouting) {
						continue
					}
					if hasRuntimeQueryScript || hasNestedScore {
						var rawMap map[string]any
						dec := json.NewDecoder(bytes.NewReader(h.Source))
						dec.UseNumber()
						_ = dec.Decode(&rawMap)
						if rawMap == nil {
							rawMap = make(map[string]any)
						}
						rawMap["__meta_id"] = h.ID
						rawMap["__meta_index"] = srcIdx
						rawMap["__meta_version"] = h.Version
						if hasRuntimeQueryScript {
							if err := checkRuntimeQueryScriptsOnDocRound60(srcSchema, rawMap, effQuery, h.Score); err != nil {
								s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
								return
							}
							if !evalQueryScriptFilterOnDocWithScore(srcSchema, rawMap, effQuery, h.Score) {
								continue
							}
						}
						baseScore := h.Score
						if effQuery != nil && ((effQuery.ScriptScore != nil && effQuery.ScriptScore.Query == nil) || (effQuery.FunctionScore != nil && effQuery.FunctionScore.Query == nil)) {
							baseScore = 1.0
						}
						h.Score = evalQueryScriptScoreOnDocWithSchema(srcSchema, rawMap, effQuery, baseScore)
					}
					h.Index = srcIdx
					h.Schema = srcSchema
					globalSortedHits = append(globalSortedHits, h)
				}
				sa = []any{hRows[len(hRows)-1].ID}
				if len(hRows) < chunkSz {
					break
				}
			}
		}
		sort.SliceStable(globalSortedHits, func(i, j int) bool {
			if cmp := compareHitRowsBySortWithSchemas(globalSortedHits[i], globalSortedHits[j], effSort, globalSortedHits[i].Schema, globalSortedHits[j].Schema); cmp != 0 {
				return cmp < 0
			}
			return globalSortedHits[i].ID < globalSortedHits[j].ID
		})
		if len(globalSortedHits) > 0 {
			loopTargets = []string{"__global_sorted__"}
		} else {
			loopTargets = nil
		}
	}

	for _, srcIdx := range loopTargets {
		var srcSchema *schema.IndexSchema
		var tr *transpiler.Transpiler
		var searchAfter []any
		var effQuery *esast.Query
		var hasRuntimeQueryScript bool
		if !useGlobalSort {
			srcSchema = s.getOrCompileReadOnlySchema(r.Context(), srcIdx)
			_ = s.coalescer.FlushTable(r.Context(), srcSchema.DorisTable)
			tr = transpiler.NewTranspiler(srcSchema, s.effectiveTranspileOptsForIndexR62Search(r, srcIdx, srcSchema, nil))
			effQuery = combineQueryWithAliasFilter(body.Source.Query, aliasFilters[srcIdx])
			if srcFLS := s.effectiveFLSRulesForTargetsR73(r, []string{srcIdx}, srcIdx); len(srcFLS) > 0 && effQuery != nil {
				effQuery = redactSearchRequestForFLSR74(&esast.SearchRequest{Query: effQuery}, srcIdx, srcFLS, []string{srcIdx}).Query
			}
			hasRuntimeQueryScript = queryHasRuntimeScript(effQuery) || (effQuery != nil && ((effQuery.FunctionScore != nil && effQuery.FunctionScore.MinScore != nil) || (effQuery.ScriptScore != nil && effQuery.ScriptScore.MinScore != nil)))
		}

		for {
			fetchSize := batchSize
			if !hasRuntimeQueryScript && !hasSlice && srcRoutingFilter == "" && len(unrefBySrc[srcIdx]) == 0 && maxDocs > 0 && totalMatched+fetchSize > maxDocs {
				fetchSize = maxDocs - totalMatched
			}
			if fetchSize <= 0 || (maxDocs > 0 && totalMatched >= maxDocs) {
				break
			}
			var hits []HitRow
			if useGlobalSort {
				if len(globalSortedHits) == 0 {
					break
				}
				take := fetchSize
				if take > len(globalSortedHits) {
					take = len(globalSortedHits)
				}
				hits = globalSortedHits[:take]
				globalSortedHits = globalSortedHits[take:]
			} else {
				plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
					Query:          effQuery,
					Size:           &fetchSize,
					TrackTotalHits: false,
					Sort:           effSort,
					SearchAfter:    searchAfter,
				})
				if err != nil {
					s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
					return
				}
				hits, err = s.backend.QueryHits(r.Context(), plan.HitsSQL)
				if err != nil {
					writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
					return
				}
				if len(hits) == 0 {
					if len(searchAfter) == 0 && hasRuntimeQueryScript {
						if err := s.checkRuntimeQueryScriptWhenZeroSQLHitsRound61(r.Context(), srcIdx, srcSchema, tr, aliasFilters[srcIdx], effQuery); err != nil {
							s.writeByQuerySearchPhaseFailureRound61(w, r, srcIdx, err)
							return
						}
					}
					break
				}
			}
			batches++
			type preparedDoc struct {
				id           string
				srcIndex     string
				srcID        string
				destIndex    string
				aliasFilter  *esast.Query
				source       json.RawMessage
				srcVer       int64
				scriptVerSet bool
				isDelete     bool
				isCreate     bool
				routing      string
			}
			var prepared []preparedDoc
			sampleDocsByIdx := make(map[string][]json.RawMessage)
			candIDsByIdx := make(map[string][]string)
			defaultIsCreate := strings.EqualFold(strings.TrimSpace(body.Dest.OpType), "create")
			for _, h := range hits {
				if maxDocs > 0 && totalMatched >= maxDocs {
					break
				}
				effSrcIdx := srcIdx
				effSrcSchema := srcSchema
				if effSrcIdx == "__global_sorted__" {
					effSrcIdx = h.Index
					effSrcSchema = h.Schema
				}
				if !useGlobalSort {
					if unrefMap := unrefBySrc[effSrcIdx]; unrefMap != nil {
						if st, isUnref := unrefMap[h.ID]; isUnref {
							if !st.existedBefore {
								continue
							}
							h.Source = st.prevHit.Source
							h.Version = st.prevHit.Version
						}
					}
					if hasSlice && !docMatchesSlice(h.ID, effSliceField, h.Source, sliceID, sliceMax) {
						continue
					}
				}
				effSrcRouting := s.resolveEffectiveReadRouting(srcPattern, effSrcIdx, srcRoutingFilter)
				if effSrcRouting != "" && !s.docMatchesRequestRouting(effSrcIdx, h.ID, effSrcRouting) {
					continue
				}
				if hasRuntimeQueryScript {
					var rawMap map[string]any
					dec := json.NewDecoder(bytes.NewReader(h.Source))
					dec.UseNumber()
					_ = dec.Decode(&rawMap)
					if rawMap == nil {
						rawMap = make(map[string]any)
					}
					rawMap["__meta_id"] = h.ID
					rawMap["__meta_index"] = effSrcIdx
					rawMap["__meta_version"] = h.Version
					if err := checkRuntimeQueryScriptsOnDocRound60(effSrcSchema, rawMap, effQuery, h.Score); err != nil {
						s.writeByQuerySearchPhaseFailureRound61(w, r, effSrcIdx, err)
						return
					}
					if !evalQueryScriptFilterOnDocWithScore(effSrcSchema, rawMap, effQuery, h.Score) {
						continue
					}
				}
				if stCode, stType, stReason := s.checkSourceStoredCheckRound61(r, effSrcIdx, h.ID, effSrcSchema); stCode != 0 {
					writeESError(w, stCode, stType, stReason)
					return
				}
				totalMatched++
				docID := h.ID
				docDestRawIdx := body.Dest.Index
				docDestIdx := destIndex
				docDestAliasFilter := destAliasFilter
				docSource := h.Source
				docSource = s.applyFLSToRawDocBytesR68(r, effSrcIdx, docSource)
				docSrcVer := h.Version
				docRouting := s.getDocRouting(effSrcIdx, h.ID)
				switch {
				case destRoutingMode == "discard":
					docRouting = ""
				case strings.HasPrefix(destRoutingMode, "="):
					docRouting = destRoutingMode[1:]
				}
				docIsCreate := defaultIsCreate
				scriptVerSet := false
				if body.Source.Source != nil {
					filtered := filterSourceJSON(docSource, body.Source.Source)
					if filtered == nil {
						docSource = json.RawMessage(`{}`)
					} else {
						docSource = filtered
					}
				}
				if body.Script != nil {
					updSpec.MetaID = docID
					updSpec.MetaIndex = docDestIdx
					updSpec.MetaRouting = docRouting
					updSpec.MetaVersion = docSrcVer
					updSpec.MetaVersionNil = false
					updSpec.MetaVersionMutated = false
					if docIsCreate {
						updSpec.MetaOp = "create"
					} else {
						updSpec.MetaOp = "index"
					}
					mutated, opRes, err := painless.ApplyUpdateWithResult(docSource, updSpec, true)
					if err != nil {
						writeESError(w, http.StatusBadRequest, updateScriptErrorType(err), err.Error())
						return
					}
					if opRes == "noop" {
						totalNoops++
						continue
					}
					docIsCreate = strings.EqualFold(updSpec.MetaOp, "create")
					if updSpec.MetaID != "" {
						docID = updSpec.MetaID
					} else {
						docID = esast.NextAutoID()
					}
					docRouting = updSpec.MetaRouting
					if sIdx := strings.TrimSpace(updSpec.MetaIndex); sIdx != "" && sIdx != docDestIdx {
						resolvedIdx, resolvedFilter, rErr := s.resolveWriteIndexWithFilter(sIdx)
						if rErr != nil {
							writeESError(w, http.StatusBadRequest, "illegal_argument_exception", rErr.Error())
							return
						}
						neededPrivs := []string{"write", "index", "create_index", "manage"}
						neededAction := "indices:data/write/index"
						if opRes == "deleted" {
							neededPrivs = []string{"delete", "write", "manage"}
							neededAction = "indices:data/write/delete"
						}
						if !s.checkItemRBACR68(r, resolvedIdx, neededPrivs) {
							writeESError(w, http.StatusForbidden, "security_exception",
								fmt.Sprintf("action [%s] is unauthorized for index [%s]", neededAction, resolvedIdx))
							return
						}
						if destDLS := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{resolvedIdx}, nil, []string{"write", "index", "create", "create_doc", "auto_configure", "create_index", "manage", "all", "read"}); destDLS != nil {
							if dlsF := destDLS[resolvedIdx]; dlsF != nil {
								resolvedFilter = combineQueryWithAliasFilter(resolvedFilter, dlsF)
							}
						}
						docDestRawIdx = sIdx
						docDestIdx = resolvedIdx
						docDestAliasFilter = resolvedFilter
					}
					if updSpec.MetaVersionNil {
						docSrcVer = 0
						scriptVerSet = false
					} else {
						docSrcVer = updSpec.MetaVersion
						scriptVerSet = updSpec.MetaVersionMutated
					}
					if opRes == "deleted" {
						effDelRouting := s.resolveEffectiveWriteRouting(docDestRawIdx, docDestIdx, "", docRouting)
						prepared = append(prepared, preparedDoc{id: docID, srcIndex: effSrcIdx, srcID: h.ID, destIndex: docDestIdx, aliasFilter: docDestAliasFilter, srcVer: docSrcVer, scriptVerSet: scriptVerSet, isDelete: true, routing: effDelRouting})
						candIDsByIdx[docDestIdx] = append(candIDsByIdx[docDestIdx], docID)
						if _, hasKey := sampleDocsByIdx[docDestIdx]; !hasKey {
							sampleDocsByIdx[docDestIdx] = nil
						}
						continue
					}
					docSource = mutated
				}
				prePipeRouting := docRouting
				if prePipeRouting == "" {
					prePipeRouting = s.resolveEffectiveIndexRouting(docDestRawIdx, "")
				}
				pipedDoc, nextDestIdx, nextDocID, pipeRouting, dropped, _, _, pipeErr := s.applyEffectiveAndFinalPipelinesWithPrincipalR70(docDestRawIdx, "", docID, body.Dest.Pipeline, "", prePipeRouting, docSource, securityPrincipalFromRequestR67(r))
				if pipeErr != nil {
					writeESError(w, http.StatusBadRequest, s.ingestErrorTypeForReqRound60(r, pipeErr), pipeErr.Error())
					return
				}
				if dropped {
					totalNoops++
					continue
				}
				if nextDocID != "" {
					docID = nextDocID
				}
				if nextDestIdx != "" && nextDestIdx != docDestRawIdx && nextDestIdx != docDestIdx {
					resolvedIdx, resolvedFilter, rErr := s.resolveWriteIndexWithFilter(nextDestIdx)
					if rErr != nil {
						writeESError(w, http.StatusBadRequest, "illegal_argument_exception", rErr.Error())
						return
					}
					if !s.checkItemRBACR68(r, resolvedIdx, []string{"write", "index", "create_index", "manage"}) {
						writeESError(w, http.StatusForbidden, "security_exception",
							fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", resolvedIdx))
						return
					}
					if destDLS := s.applyDynamicDLSFiltersWithPrivsR72(r, []string{resolvedIdx}, nil, []string{"write", "index", "create", "create_doc", "auto_configure", "create_index", "manage", "all", "read"}); destDLS != nil {
						if dlsF := destDLS[resolvedIdx]; dlsF != nil {
							resolvedFilter = combineQueryWithAliasFilter(resolvedFilter, dlsF)
						}
					}
					docDestRawIdx = nextDestIdx
					docDestIdx = resolvedIdx
					docDestAliasFilter = resolvedFilter
				}
				docSource = pipedDoc
				if destSc := s.ensureIndexSchema(r.Context(), docDestIdx); indexHasSemanticTextFieldsR69(destSc) {
					var st int
					var et, er string
					docSource, _, st, et, er = s.processSemanticTextForDocR69(r.Context(), r, docDestIdx, destSc, docSource)
					if st != 0 {
						if proceedOnConflict {
							failures = append(failures, map[string]any{
								"index":  docDestIdx,
								"type":   "_doc",
								"id":     docID,
								"status": st,
								"cause": map[string]any{
									"type":   et,
									"reason": er,
								},
							})
							continue
						}
						writeESError(w, st, et, er)
						return
					}
				}
				effRouting := s.resolveEffectiveWriteRouting(docDestRawIdx, docDestIdx, "", pipeRouting)
				if docDestAliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), docDestIdx, docID, docSource, docDestAliasFilter) {
					if proceedOnConflict {
						versionConflicts++
						failures = append(failures, map[string]any{
							"index":  docDestIdx,
							"type":   "_doc",
							"id":     docID,
							"status": http.StatusBadRequest,
							"cause": map[string]any{
								"type":   "illegal_argument_exception",
								"reason": "document does not match destination alias filter",
							},
						})
						continue
					}
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "document does not match destination alias filter")
					return
				}
				prepared = append(prepared, preparedDoc{id: docID, srcIndex: effSrcIdx, srcID: h.ID, destIndex: docDestIdx, aliasFilter: docDestAliasFilter, source: docSource, srcVer: docSrcVer, scriptVerSet: scriptVerSet, isCreate: docIsCreate, routing: effRouting})
				candIDsByIdx[docDestIdx] = append(candIDsByIdx[docDestIdx], docID)
				sampleDocsByIdx[docDestIdx] = append(sampleDocsByIdx[docDestIdx], docSource)
			}
			if throttleErr := applyTaskThrottleAndProgressRound60(r.Context(), len(hits), rps); throttleErr != nil {
				writeESError(w, http.StatusInternalServerError, "task_cancelled_exception", "Task cancelled by user request")
				return
			}
			if len(prepared) == 0 {
				if te := taskFromContextRound60(r.Context()); te != nil {
					te.mu.Lock()
					te.total = totalMatched
					te.created = totalCreated
					te.updated = totalUpdated
					te.deleted = totalDeleted
					te.versionConflicts = versionConflicts
					te.noops = totalNoops
					te.mu.Unlock()
				}
				if !useGlobalSort {
					nextSA := extractHitSortValues(hits[len(hits)-1], effSort, srcSchema)
					if len(nextSA) == 0 {
						nextSA = []any{hits[len(hits)-1].ID}
					}
					searchAfter = nextSA
				}
				if len(hits) < fetchSize || (maxDocs > 0 && totalMatched >= maxDocs) {
					break
				}
				continue
			}
			schemasByIdx := make(map[string]*schema.IndexSchema, len(sampleDocsByIdx))
			existingByIdx := make(map[string]map[string]HitRow, len(sampleDocsByIdx))
			if !destAlreadyExisted && len(sampleDocsByIdx[destIndex]) > 0 {
				if st, et, er := s.prepareAutoCreateTargetRound58(r.Context(), body.Dest.Index, destOpType == "create"); st != 0 {
					writeESError(w, st, et, er)
					return
				}
				if s.isDataStream(destRawTarget) && destOpType != "create" {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "only write ops with an op_type of create are allowed in data streams")
					return
				}
				resolvedDest, resolvedAliasFilter, writeErr := s.resolveWriteIndexWithFilter(body.Dest.Index)
				if writeErr != nil {
					writeESError(w, http.StatusBadRequest, "illegal_argument_exception", writeErr.Error())
					return
				}
				if destAliasFilter == nil && resolvedAliasFilter != nil {
					destAliasFilter = resolvedAliasFilter
				}
				if resolvedDest != destIndex {
					if sDocs := sampleDocsByIdx[destIndex]; len(sDocs) > 0 {
						sampleDocsByIdx[resolvedDest] = append(sampleDocsByIdx[resolvedDest], sDocs...)
						delete(sampleDocsByIdx, destIndex)
					}
					if cIDs := candIDsByIdx[destIndex]; len(cIDs) > 0 {
						candIDsByIdx[resolvedDest] = append(candIDsByIdx[resolvedDest], cIDs...)
						delete(candIDsByIdx, destIndex)
					}
					for pi := range prepared {
						if prepared[pi].destIndex == destIndex {
							prepared[pi].destIndex = resolvedDest
						}
					}
					destIndex = resolvedDest
				}
				if s.isIndexClosed(destIndex) {
					writeESError(w, http.StatusBadRequest, "index_closed_exception", fmt.Sprintf("closed [%s]", destIndex))
					return
				}
				if blocked, reason := s.isIndexWriteBlocked(destIndex); blocked {
					writeESError(w, http.StatusForbidden, "cluster_block_exception", reason)
					return
				}
				if wfasStatus, wfasResp := s.checkByQueryWaitForActiveShardsRound61(r, []string{destIndex}, start, rps, slicesCount); wfasStatus != 0 {
					writeJSONWithRequest(w, r, wfasStatus, wfasResp)
					return
				}
				destAlreadyExisted = true
			}
			for idxName, sDocs := range sampleDocsByIdx {
				if !destAlreadyExisted && idxName == destIndex && len(sDocs) == 0 {
					existingByIdx[idxName] = make(map[string]HitRow)
					continue
				}
				sch := s.ensureWritableIndexSchemaWithDocs(r.Context(), idxName, sDocs)
				if idxName == destIndex {
					destSchema = sch
				}
				schemasByIdx[idxName] = sch
				if ids := candIDsByIdx[idxName]; len(ids) > 0 {
					_ = s.coalescer.FlushTableIfAnyDocPending(r.Context(), sch.DorisTable, ids)
					existingDocs, _ := s.backend.GetDocsByIDs(s.pointLookupCtxR79(r.Context(), sch), sch.DorisDB, sch.DorisTable, ids)
					if existingDocs == nil {
						existingDocs = make(map[string]HitRow)
					}
					if prevWritten := writtenDocsByIdx[idxName]; prevWritten != nil {
						for wid, wdoc := range prevWritten {
							existingDocs[wid] = wdoc
						}
					}
					existingByIdx[idxName] = existingDocs
				} else {
					existingByIdx[idxName] = make(map[string]HitRow)
				}
			}
			pendingPhysDelByIdx := make(map[string]map[string]bool)
			postPruneByIdx := make(map[string]map[string]bool)
			pendingWriteLinesByIdx := make(map[string]map[string][]byte)
			pendingWriteOrderByIdx := make(map[string][]string)
			var idxFlushOrder []string
			seenIdxFlush := make(map[string]bool)
			noteIdxFlush := func(idxName string) {
				if !seenIdxFlush[idxName] {
					seenIdxFlush[idxName] = true
					idxFlushOrder = append(idxFlushOrder, idxName)
				}
			}
			isExternalDestVT := destVerType == "external" || destVerType == "external_gt" || destVerType == "external_gte"
			for _, pd := range prepared {
				if pd.srcIndex != "" && pd.srcID != "" && !selfMutatedIDsByIdx[pd.srcIndex][pd.srcID] {
					var pitConflict bool
					var pitReason string
					if pd.destIndex == pd.srcIndex && pd.id == pd.srcID {
						pitConflict, pitReason = s.checkByQueryPointInTimeConflictRound61(pd.srcIndex, pd.srcID, snapVersions)
					} else if startLiveMap := liveStartVersions[pd.srcIndex]; startLiveMap != nil {
						s.mu.RLock()
						curLiveVer := s.docVersions[pd.srcIndex][pd.srcID]
						s.mu.RUnlock()
						if curLiveVer != startLiveMap[pd.srcID] {
							pitConflict, pitReason = s.checkByQueryPointInTimeConflictRound61(pd.srcIndex, pd.srcID, liveStartVersions)
						}
					}
					if pitConflict {
						versionConflicts++
						if proceedOnConflict {
							continue
						}
						failures = append(failures, s.buildByQueryConflictFailureItemRound61(r, pd.destIndex, pd.id, pitReason))
						respMap := buildAndFinishReindexResp()
						s.writeByQueryConflictResponseRound61(w, r, respMap)
						return
					}
				}

				isCreate := pd.isCreate
				sch := schemasByIdx[pd.destIndex]
				existingDocs := existingByIdx[pd.destIndex]
				existing, exists := existingDocs[pd.id]
				if pd.isDelete {
					if s.isRoutingRequired(sch) && pd.routing == "" {
						writeESError(w, http.StatusBadRequest, "routing_missing_exception", fmt.Sprintf("routing is required for [%s]/[%s]/[%s]", pd.destIndex, "_doc", pd.id))
						return
					}
					if !exists {
						totalNoops++
						continue
					}
					if pd.routing != "" && !s.docMatchesRequestRouting(pd.destIndex, pd.id, pd.routing) {
						totalNoops++
						continue
					}
					if pd.aliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), pd.destIndex, pd.id, existing.Source, pd.aliasFilter) {
						versionConflicts++
						if proceedOnConflict {
							continue
						}
						reason := fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", pd.id)
						failures = append(failures, s.buildByQueryConflictFailureItemRound61(r, pd.destIndex, pd.id, reason))
						respMap := buildAndFinishReindexResp()
						s.writeByQueryConflictResponseRound61(w, r, respMap)
						return
					}
					delVer := existing.Version + 1
					if delVer <= 0 {
						delVer = 1
					}
					seqNo := s.allocIndexSeqNo(r.Context(), pd.destIndex)
					noteIdxFlush(pd.destIndex)
					if pendingPhysDelByIdx[pd.destIndex] == nil {
						pendingPhysDelByIdx[pd.destIndex] = make(map[string]bool)
					}
					pendingPhysDelByIdx[pd.destIndex][pd.id] = true
					if pendingWriteLinesByIdx[pd.destIndex] != nil {
						delete(pendingWriteLinesByIdx[pd.destIndex], pd.id)
					}
					delete(existingDocs, pd.id)
					if writtenDocsByIdx[pd.destIndex] != nil {
						delete(writtenDocsByIdx[pd.destIndex], pd.id)
					}
					if deletedVerByIdx[pd.destIndex] == nil {
						deletedVerByIdx[pd.destIndex] = make(map[string]int64)
					}
					if isExternalDestVT {
						deletedVerByIdx[pd.destIndex][pd.id] = delVer
					} else {
						delete(deletedVerByIdx[pd.destIndex], pd.id)
					}
					if selfMutatedIDsByIdx[pd.destIndex] == nil {
						selfMutatedIDsByIdx[pd.destIndex] = make(map[string]bool)
					}
					selfMutatedIDsByIdx[pd.destIndex][pd.id] = true
					s.setDocRouting(pd.destIndex, pd.id, "")
					s.recordDocDeleteMetaRound60(pd.destIndex, pd.id, delVer, seqNo, isExternalDestVT)
					totalDeleted++
					continue
				}
				useExternalVer := isExternalDestVT && pd.srcVer >= 0 && (pd.srcVer > 0 || pd.scriptVerSet)
				if exists {
					verConflict := false
					if useExternalVer {
						if destVerType == "external_gte" {
							verConflict = existing.Version > pd.srcVer
						} else {
							verConflict = existing.Version >= pd.srcVer
						}
					} else if pd.scriptVerSet && pd.srcVer > 0 {
						verConflict = existing.Version != pd.srcVer
					}
					aliasConflict := pd.aliasFilter != nil && !s.docMatchesAliasFilter(r.Context(), pd.destIndex, pd.id, existing.Source, pd.aliasFilter)
					conflict := isCreate || verConflict || aliasConflict
					if conflict {
						versionConflicts++
						if proceedOnConflict {
							continue
						}
						var conflictReason string
						switch {
						case isCreate:
							curV := existing.Version
							if curV <= 0 {
								curV = 1
							}
							conflictReason = fmt.Sprintf("[%s]: version conflict, document already exists (current version [%d])", pd.id, curV)
						case verConflict:
							conflictReason = fmt.Sprintf("[%s]: version conflict, current version [%d] is higher or equal to the one provided [%d]", pd.id, existing.Version, pd.srcVer)
						default:
							conflictReason = fmt.Sprintf("[%s]: version conflict, document belongs to another alias partition", pd.id)
						}
						failures = append(failures, s.buildByQueryConflictFailureItemRound61(r, pd.destIndex, pd.id, conflictReason))
						respMap := buildAndFinishReindexResp()
						s.writeByQueryConflictResponseRound61(w, r, respMap)
						return
					}
				} else if useExternalVer {
					var delVer int64
					var hasDelVer bool
					if delMap := deletedVerByIdx[pd.destIndex]; delMap != nil {
						delVer, hasDelVer = delMap[pd.id]
					}
					if !hasDelVer {
						delVer, hasDelVer = s.getDocExternalTombstone(pd.destIndex, pd.id)
					}
					if hasDelVer {
						extConflict := delVer >= pd.srcVer
						if destVerType == "external_gte" {
							extConflict = delVer > pd.srcVer
						}
						if extConflict {
							versionConflicts++
							if proceedOnConflict {
								continue
							}
							conflictReason := fmt.Sprintf("[%s]: version conflict, current version [%d] is higher or equal to the one provided [%d]", pd.id, delVer, pd.srcVer)
							failures = append(failures, s.buildByQueryConflictFailureItemRound61(r, pd.destIndex, pd.id, conflictReason))
							respMap := buildAndFinishReindexResp()
							s.writeByQueryConflictResponseRound61(w, r, respMap)
							return
						}
					}
				}
				if s.isRoutingRequired(sch) && pd.routing == "" {
					writeESError(w, http.StatusBadRequest, "routing_missing_exception", fmt.Sprintf("routing is required for [%s]/[%s]/[%s]", pd.destIndex, "_doc", pd.id))
					return
				}
				var nextVer int64
				if useExternalVer || (!exists && pd.scriptVerSet && pd.srcVer > 0) {
					nextVer = pd.srcVer
				} else if exists {
					nextVer = existing.Version + 1
					if nextVer <= 0 {
						nextVer = 1
					}
				} else {
					nextVer = 1
				}
				shredded, err := shredDocumentWithActiveSchemaAndRoutingR71(sch, pd.id, nextVer, false, pd.source, pd.routing)
				if err != nil {
					writeESError(w, http.StatusBadRequest, shredErrorType(err), err.Error())
					return
				}
				seqNo := s.allocIndexSeqNo(r.Context(), pd.destIndex)
				noteIdxFlush(pd.destIndex)
				if (exists && (nextVer < existing.Version || needsPhysicalDeleteBeforeOverwriteR70(sch))) || (!exists && s.wasDocDeletedRound60(pd.destIndex, pd.id)) {
					if exists && s.canUseWriteBeforePruneR81(sch) {
						if postPruneByIdx[pd.destIndex] == nil {
							postPruneByIdx[pd.destIndex] = make(map[string]bool)
						}
						postPruneByIdx[pd.destIndex][pd.id] = true
					} else {
						if pendingPhysDelByIdx[pd.destIndex] == nil {
							pendingPhysDelByIdx[pd.destIndex] = make(map[string]bool)
						}
						pendingPhysDelByIdx[pd.destIndex][pd.id] = true
					}
				}
				if pendingWriteLinesByIdx[pd.destIndex] == nil {
					pendingWriteLinesByIdx[pd.destIndex] = make(map[string][]byte)
				}
				if _, alreadyQueued := pendingWriteLinesByIdx[pd.destIndex][pd.id]; !alreadyQueued {
					pendingWriteOrderByIdx[pd.destIndex] = append(pendingWriteOrderByIdx[pd.destIndex], pd.id)
				}
				pendingWriteLinesByIdx[pd.destIndex][pd.id] = shredded
				existingDocs[pd.id] = HitRow{ID: pd.id, Version: nextVer, Source: pd.source}
				if writtenDocsByIdx[pd.destIndex] == nil {
					writtenDocsByIdx[pd.destIndex] = make(map[string]HitRow)
				}
				writtenDocsByIdx[pd.destIndex][pd.id] = HitRow{ID: pd.id, Version: nextVer, Source: pd.source}
				if deletedVerByIdx[pd.destIndex] != nil {
					delete(deletedVerByIdx[pd.destIndex], pd.id)
				}
				if selfMutatedIDsByIdx[pd.destIndex] == nil {
					selfMutatedIDsByIdx[pd.destIndex] = make(map[string]bool)
				}
				selfMutatedIDsByIdx[pd.destIndex][pd.id] = true
				s.setDocRouting(pd.destIndex, pd.id, pd.routing)
				s.recordDocWriteMetaRound60(pd.destIndex, pd.id, nextVer, seqNo)
				if exists {
					totalUpdated++
				} else {
					totalCreated++
				}
			}
			for _, idxName := range idxFlushOrder {
				sch := schemasByIdx[idxName]
				var usedPhys bool
				if delSet := pendingPhysDelByIdx[idxName]; len(delSet) > 0 {
					delIDs := make([]string, 0, len(delSet))
					for id := range delSet {
						delIDs = append(delIDs, id)
					}
					sort.Strings(delIDs)
					var err error
					usedPhys, err = s.physicalDeleteDocs(r.Context(), sch, delIDs)
					if err != nil {
						writeESError(w, http.StatusInternalServerError, "doris_query_exception", err.Error())
						return
					}
				}
				var buf bytes.Buffer
				if !usedPhys {
					for id := range pendingPhysDelByIdx[idxName] {
						if pendingWriteLinesByIdx[idxName] != nil {
							if _, overwritten := pendingWriteLinesByIdx[idxName][id]; overwritten {
								continue
							}
						}
						tombVer := int64(2)
						if delMap := deletedVerByIdx[idxName]; delMap != nil && delMap[id] > 0 {
							tombVer = delMap[id]
						}
						if tombLine, tErr := schema.ShredDocument(sch, id, tombVer, true, nil); tErr == nil {
							buf.Write(tombLine)
							buf.WriteByte('\n')
						}
					}
				}
				var (
					postPruneIDs   []string
					postPruneSet   map[string]bool
					postPruneTS    time.Time
					postPruneTSStr string
				)
				if pSet := postPruneByIdx[idxName]; len(pSet) > 0 {
					postPruneSet = pSet
					postPruneIDs = make([]string, 0, len(pSet))
					for id := range pSet {
						postPruneIDs = append(postPruneIDs, id)
					}
					sort.Strings(postPruneIDs)
					postPruneTS, postPruneTSStr = s.nextBackfillCutoffForIDsR84(r.Context(), sch, postPruneIDs)
				}
				var writtenIDs []string
				if writeMap := pendingWriteLinesByIdx[idxName]; len(writeMap) > 0 {
					writtenIDs = make([]string, 0, len(pendingWriteOrderByIdx[idxName]))
					for _, id := range pendingWriteOrderByIdx[idxName] {
						if line, okL := writeMap[id]; okL {
							if postPruneSet[id] && postPruneTSStr != "" {
								line = stampIndexedAtOnShreddedRowR79(line, postPruneTSStr)
							}
							writtenIDs = append(writtenIDs, id)
							buf.Write(line)
							buf.WriteByte('\n')
						}
					}
				}
				if buf.Len() > 0 {
					if err := s.streamLoadWithDocIDs(r.Context(), sch.DorisTable, buf.Bytes(), writtenIDs, true); err != nil {
						writeESError(w, http.StatusInternalServerError, "doris_stream_load_exception", err.Error())
						return
					}
					if len(postPruneIDs) > 0 {
						if err := s.pruneBackfilledRowsBeforeR79(r.Context(), sch, postPruneIDs, postPruneTS); err != nil {
							writeESError(w, http.StatusInternalServerError, "doris_delete_exception", err.Error())
							return
						}
					}
				}
			}
			if te := taskFromContextRound60(r.Context()); te != nil {
				te.mu.Lock()
				te.total = totalMatched
				te.created = totalCreated
				te.updated = totalUpdated
				te.deleted = totalDeleted
				te.versionConflicts = versionConflicts
				te.noops = totalNoops
				te.mu.Unlock()
			}
			if !useGlobalSort {
				nextSA := extractHitSortValues(hits[len(hits)-1], effSort, srcSchema)
				if len(nextSA) == 0 {
					nextSA = []any{hits[len(hits)-1].ID}
				}
				searchAfter = nextSA
			}
			if len(hits) < fetchSize || (maxDocs > 0 && totalMatched >= maxDocs) {
				break
			}
		}
	}
	if destSchema == nil && !destAlreadyExisted && totalMatched == 0 {
		_ = s.ensureWritableIndexSchema(r.Context(), destIndex)
	}

	respMap := buildAndFinishReindexResp()
	writeJSONWithRequest(w, r, http.StatusOK, respMap)
}

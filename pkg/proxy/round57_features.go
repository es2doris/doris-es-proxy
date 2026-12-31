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
	"fmt"
	"html"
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
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// ============================================================================
// Round 57 F5: Stateful Snapshot/Restore, _mount, Cache Clear, Repo _analyze & SLM
// ============================================================================

// applyJavaRegexSimpleReplacement applies simple Java regex replacement ($1 -> ${1}, \$ -> $$)
// used by snapshot restore rename_replacement.
func applyJavaRegexSimpleReplacement(re *regexp.Regexp, src, repl string) string {
	if re == nil {
		return src
	}
	res, err := applyIngestGsubReplacement(re, src, repl)
	if err != nil {
		return src
	}
	return res
}

// exportSnapshotIndexData exports schemas, shredded documents, custom settings, and aliases
// for the given snapshot indices in a backend-agnostic manner.
// Caller MUST NOT hold s.mu while calling this helper (it flushes & queries backend).
func (s *Server) exportSnapshotIndexData(ctx context.Context, indices []string) (
	savedSchemas map[string]*schema.IndexSchema,
	savedDocs map[string]any,
	savedSettings map[string]any,
	savedAliases map[string]any,
) {
	savedSchemas = make(map[string]*schema.IndexSchema, len(indices))
	savedDocs = make(map[string]any, len(indices))
	savedSettings = make(map[string]any, len(indices))
	savedAliases = make(map[string]any, len(indices))

	s.mu.RLock()
	type idxExportMeta struct {
		name    string
		sch     *schema.IndexSchema
		routing map[string]string
	}
	metas := make([]idxExportMeta, 0, len(indices))
	for _, idxName := range indices {
		sch := s.indices[idxName]
		if sch != nil {
			savedSchemas[idxName] = sch
			var rtCopy map[string]string
			if rm := s.docRouting[idxName]; len(rm) > 0 {
				rtCopy = make(map[string]string, len(rm))
				for k, v := range rm {
					rtCopy[k] = v
				}
			}
			metas = append(metas, idxExportMeta{name: idxName, sch: sch, routing: rtCopy})
		}
		if cs := s.indexCustomSettings[idxName]; len(cs) > 0 {
			savedSettings[idxName] = deepCloneDocMap(cs)
		}
		idxAliasMap := make(map[string]any)
		for aliasName, targets := range s.aliases {
			hasIdx := false
			for _, t := range targets {
				if t == idxName {
					hasIdx = true
					break
				}
			}
			if !hasIdx {
				continue
			}
			amObj := map[string]any{}
			if byIdx, okM := s.aliasMeta[aliasName]; okM {
				if meta, okIdx := byIdx[idxName]; okIdx {
					if meta.Filter != nil {
						if fb, err := json.Marshal(meta.Filter); err == nil {
							var fm map[string]any
							if json.Unmarshal(fb, &fm) == nil && fm != nil {
								amObj["filter"] = fm
							}
						}
					}
					if meta.IndexRouting != "" {
						amObj["index_routing"] = meta.IndexRouting
					}
					if meta.SearchRouting != "" {
						amObj["search_routing"] = meta.SearchRouting
					}
					if meta.Routing != "" {
						amObj["routing"] = meta.Routing
					}
					if meta.IsWriteIndex != nil {
						amObj["is_write_index"] = *meta.IsWriteIndex
					}
				}
			}
			idxAliasMap[aliasName] = amObj
		}
		if len(idxAliasMap) > 0 {
			savedAliases[idxName] = idxAliasMap
		}
	}
	opts := s.transpileOpts
	s.mu.RUnlock()

	const (
		maxSnapshotCaptureDocsR98  = 100000
		maxSnapshotCaptureBytesR98 = 64 * 1024 * 1024
	)
	opts.MaxResultWindow = 1_000_000
	var totalCapturedDocs int
	var totalCapturedBytes int64
	for _, m := range metas {
		if totalCapturedDocs >= maxSnapshotCaptureDocsR98 || totalCapturedBytes >= maxSnapshotCaptureBytesR98 {
			break
		}
		if s.coalescer != nil {
			_ = s.coalescer.FlushTable(ctx, m.sch.DorisTable)
		}
		if s.backend == nil {
			continue
		}
		tr := transpiler.NewTranspiler(m.sch, opts)
		batchSize := 1000
		var searchAfter []any
		var docList []any
		for totalCapturedDocs < maxSnapshotCaptureDocsR98 && totalCapturedBytes < maxSnapshotCaptureBytesR98 {
			plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
				Size:           &batchSize,
				TrackTotalHits: false,
				Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_id", Order: "asc"}}},
				SearchAfter:    searchAfter,
			})
			if err != nil {
				break
			}
			hits, err := s.backend.QueryHits(ctx, plan.HitsSQL)
			if err != nil || len(hits) == 0 {
				break
			}
			for _, h := range hits {
				if totalCapturedDocs >= maxSnapshotCaptureDocsR98 || totalCapturedBytes >= maxSnapshotCaptureBytesR98 {
					break
				}
				srcBytes := h.EffectiveSource()
				if len(srcBytes) == 0 {
					srcBytes = h.Source
				}
				totalCapturedBytes += int64(len(srcBytes))
				totalCapturedDocs++
				rec := map[string]any{
					"id":      h.ID,
					"version": h.Version,
					"source":  string(srcBytes),
				}
				if m.routing != nil {
					if rv := m.routing[h.ID]; rv != "" {
						rec["routing"] = rv
					}
				}
				docList = append(docList, rec)
			}
			searchAfter = []any{hits[len(hits)-1].ID}
			if len(hits) < batchSize {
				break
			}
		}
		savedDocs[m.name] = docList
	}
	return savedSchemas, savedDocs, savedSettings, savedAliases
}

// restoreSnapshotIndexArtifacts restores documents, custom settings, and aliases from rawSnap
// for srcIdx into targetIdx (restoredSchema). Caller MUST NOT hold s.mu.
func (s *Server) restoreSnapshotIndexArtifacts(
	ctx context.Context,
	rawSnap map[string]any,
	srcIdx, targetIdx string,
	restoredSchema *schema.IndexSchema,
	reqMap map[string]any,
	isMount bool,
) {
	if rawSnap == nil {
		return
	}
	// 1. Restore custom settings (respecting ignore_index_settings & index_settings overrides)
	ignoredSettings := make(map[string]bool)
	if rawIgnore, hasIgn := reqMap["ignore_index_settings"]; hasIgn && rawIgnore != nil {
		switch iv := rawIgnore.(type) {
		case []any:
			for _, it := range iv {
				k := strings.TrimPrefix(strings.TrimSpace(fmt.Sprintf("%v", it)), "index.")
				if k != "" {
					ignoredSettings[k] = true
				}
			}
		case string:
			for _, p := range strings.Split(iv, ",") {
				k := strings.TrimPrefix(strings.TrimSpace(p), "index.")
				if k != "" {
					ignoredSettings[k] = true
				}
			}
		}
	}

	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	if s.indexCustomSettings[targetIdx] == nil {
		s.indexCustomSettings[targetIdx] = make(map[string]any)
	}
	if allSavedSettings, okS := rawSnap["__settings"].(map[string]any); okS {
		if idxSaved, okI := allSavedSettings[srcIdx].(map[string]any); okI {
			for k, v := range idxSaved {
				cleanK := strings.TrimPrefix(k, "index.")
				if ignoredSettings[cleanK] || ignoredSettings[k] {
					continue
				}
				// Also check prefix wildcards in ignore_index_settings
				skipWildcard := false
				for pat := range ignoredSettings {
					if strings.ContainsAny(pat, "*?") && matchWildcardPattern(pat, cleanK) {
						skipWildcard = true
						break
					}
				}
				if skipWildcard {
					continue
				}
				s.indexCustomSettings[targetIdx][cleanK] = deepCloneIngestValue(v)
			}
		}
	}
	if isMount {
		s.indexCustomSettings[targetIdx]["store.type"] = "snapshot"
	}
	if idxOverrides, okO := reqMap["index_settings"].(map[string]any); okO {
		for k, v := range idxOverrides {
			if subMap, isMap := v.(map[string]any); isMap && k == "index" {
				for sk, sv := range subMap {
					cleanSK := strings.TrimPrefix(sk, "index.")
					s.indexCustomSettings[targetIdx][cleanSK] = deepCloneIngestValue(sv)
				}
			} else {
				cleanK := strings.TrimPrefix(k, "index.")
				s.indexCustomSettings[targetIdx][cleanK] = deepCloneIngestValue(v)
			}
		}
	}
	if !ignoredSettings["default_pipeline"] && !ignoredSettings["index.default_pipeline"] {
		var savedDP string
		switch dpMap := rawSnap["__default_pipelines"].(type) {
		case map[string]string:
			savedDP = dpMap[srcIdx]
		case map[string]any:
			savedDP, _ = dpMap[srcIdx].(string)
		}
		if savedDP != "" {
			if s.indexDefaultPipelines == nil {
				s.indexDefaultPipelines = make(map[string]string)
			}
			s.indexDefaultPipelines[targetIdx] = savedDP
		}
	}
	if !ignoredSettings["final_pipeline"] && !ignoredSettings["index.final_pipeline"] {
		var savedFP string
		switch fpMap := rawSnap["__final_pipelines"].(type) {
		case map[string]string:
			savedFP = fpMap[srcIdx]
		case map[string]any:
			savedFP, _ = fpMap[srcIdx].(string)
		}
		if savedFP != "" {
			if s.indexFinalPipelines == nil {
				s.indexFinalPipelines = make(map[string]string)
			}
			s.indexFinalPipelines[targetIdx] = savedFP
		}
	}
	if dpOver, okDP := s.indexCustomSettings[targetIdx]["default_pipeline"].(string); okDP {
		if s.indexDefaultPipelines == nil {
			s.indexDefaultPipelines = make(map[string]string)
		}
		if dpOver == "" || dpOver == "_none" {
			delete(s.indexDefaultPipelines, targetIdx)
		} else {
			s.indexDefaultPipelines[targetIdx] = dpOver
		}
	}
	if fpOver, okFP := s.indexCustomSettings[targetIdx]["final_pipeline"].(string); okFP {
		if s.indexFinalPipelines == nil {
			s.indexFinalPipelines = make(map[string]string)
		}
		if fpOver == "" || fpOver == "_none" {
			delete(s.indexFinalPipelines, targetIdx)
		} else {
			s.indexFinalPipelines[targetIdx] = fpOver
		}
	}
	s.setFreshIndexCreationDateLocked(targetIdx)

	// 2. Restore aliases when include_aliases != false (default true for _restore, default false for _mount unless include_aliases: true)
	aliasesToPersist := make(map[string][]string)
	includeAliases := !isMount
	if ia, hasIA := reqMap["include_aliases"].(bool); hasIA {
		includeAliases = ia
	}
	if includeAliases {
		if allSavedAliases, okA := rawSnap["__aliases"].(map[string]any); okA {
			if idxAliases, okIA := allSavedAliases[srcIdx].(map[string]any); okIA {
				if s.aliases == nil {
					s.aliases = make(map[string][]string)
				}
				if s.aliasMeta == nil {
					s.aliasMeta = make(map[string]map[string]AliasMetadata)
				}
				for aliasName, rawMeta := range idxAliases {
					alreadyLinked := false
					for _, existingTgt := range s.aliases[aliasName] {
						if existingTgt == targetIdx {
							alreadyLinked = true
							break
						}
					}
					if !alreadyLinked {
						s.aliases[aliasName] = append(s.aliases[aliasName], targetIdx)
					}
					if metaMap, okMM := rawMeta.(map[string]any); okMM && len(metaMap) > 0 {
						var am AliasMetadata
						if fm, okF := metaMap["filter"]; okF && fm != nil {
							var q esast.Query
							if fb, err := json.Marshal(fm); err == nil && json.Unmarshal(fb, &q) == nil {
								am.Filter = &q
							}
						}
						if v, okV := metaMap["index_routing"].(string); okV {
							am.IndexRouting = v
						}
						if v, okV := metaMap["search_routing"].(string); okV {
							am.SearchRouting = v
						}
						if v, okV := metaMap["routing"].(string); okV {
							am.Routing = v
						}
						if v, okV := metaMap["is_write_index"].(bool); okV {
							vb := v
							am.IsWriteIndex = &vb
						}
						if s.aliasMeta[aliasName] == nil {
							s.aliasMeta[aliasName] = make(map[string]AliasMetadata)
						}
						s.aliasMeta[aliasName][targetIdx] = am
					}
					aliasesToPersist[aliasName] = append([]string(nil), s.aliases[aliasName]...)
				}
			}
		}
	}
	if restoredSchema == nil {
		restoredSchema = s.indices[targetIdx]
	}
	prevRestoredSchema := restoredSchema
	modeUpgraded := false
	if restoredSchema != nil && len(s.indexCustomSettings[targetIdx]) > 0 {
		if mode, routingPath, startTime, endTime, tsErr := schema.ExtractTSDBSettings(s.indexCustomSettings[targetIdx]); tsErr == nil && mode == "time_series" && !strings.EqualFold(restoredSchema.IndexMode, "time_series") {
			cloned := restoredSchema.CloneIndexSchema()
			cloned.IndexMode = "time_series"
			cloned.RoutingPath = routingPath
			cloned.TimeSeriesStartTime = startTime
			cloned.TimeSeriesEndTime = endTime
			cloned.SyntheticSource = true
			schema.ApplyIndexModeDefaults(cloned)
			s.indices[targetIdx] = cloned
			restoredSchema = cloned
			modeUpgraded = true
		} else if strings.EqualFold(extractIndexModeSettingR62Search(s.indexCustomSettings[targetIdx]), "logsdb") && !strings.EqualFold(restoredSchema.IndexMode, "logsdb") {
			cloned := restoredSchema.CloneIndexSchema()
			cloned.IndexMode = "logsdb"
			schema.ApplyIndexModeDefaults(cloned)
			s.indices[targetIdx] = cloned
			restoredSchema = cloned
			modeUpgraded = true
		}
	}
	s.mu.Unlock()

	if modeUpgraded && prevRestoredSchema != nil && restoredSchema != nil {
		for _, stmt := range schema.GenerateAlterTableDDLWithOptions(prevRestoredSchema, restoredSchema, s.DorisDDLOptions()) {
			_ = s.backend.ExecDDL(ctx, stmt)
		}
	}
	if restoredSchema != nil {
		s.persistIndex(ctx, targetIdx, restoredSchema)
	}
	for aName, aTargets := range aliasesToPersist {
		s.persistAlias(ctx, aName, aTargets)
	}

	if restoredSchema == nil {
		return
	}

	// 3. Shred and insert snapshotted documents into targetIdx
	allSavedDocs, okD := rawSnap["__docs"].(map[string]any)
	if !okD {
		return
	}
	rawDocSlice, okS := allSavedDocs[srcIdx].([]any)
	if !okS || len(rawDocSlice) == 0 {
		return
	}

	var buf bytes.Buffer
	type docMetaTrack struct {
		id      string
		ver     int64
		routing string
	}
	var tracked []docMetaTrack
	for _, item := range rawDocSlice {
		rec, okR := item.(map[string]any)
		if !okR {
			continue
		}
		docID, _ := rec["id"].(string)
		if docID == "" {
			continue
		}
		ver, okV := toInt64(rec["version"])
		if !okV || ver <= 0 {
			ver = 1
		}
		srcStr, _ := rec["source"].(string)
		routing, _ := rec["routing"].(string)
		shredded, err := schema.ShredDocument(restoredSchema, docID, ver, false, []byte(srcStr))
		if err != nil {
			continue
		}
		buf.Write(shredded)
		buf.WriteByte('\n')
		tracked = append(tracked, docMetaTrack{id: docID, ver: ver, routing: routing})
	}
	if buf.Len() > 0 {
		_ = s.streamLoad(ctx, restoredSchema.DorisTable, buf.Bytes(), true)
		if s.coalescer != nil {
			_ = s.coalescer.FlushTable(ctx, restoredSchema.DorisTable)
		}
		s.mu.Lock()
		if s.docVersions == nil {
			s.docVersions = make(map[string]map[string]int64)
		}
		if s.docVersions[targetIdx] == nil {
			s.docVersions[targetIdx] = make(map[string]int64)
		}
		if s.docRouting == nil {
			s.docRouting = make(map[string]map[string]string)
		}
		for _, tr := range tracked {
			s.docVersions[targetIdx][tr.id] = tr.ver
			if tr.routing != "" {
				if s.docRouting[targetIdx] == nil {
					s.docRouting[targetIdx] = make(map[string]string)
				}
				s.docRouting[targetIdx][tr.id] = tr.routing
			}
		}
		s.mu.Unlock()
		if s.queryCache != nil {
			s.queryCache.InvalidateAll()
		}
	}
}

// handleSnapshotRepoAnalyzeRound57 implements `POST /_snapshot/{repository}/_analyze` (F5.2).
func (s *Server) handleSnapshotRepoAnalyzeRound57(w http.ResponseWriter, r *http.Request, repo string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.ContentLength != 0 {
		if _, ok := parseJSONBody(w, r); !ok {
			return
		}
	}
	blobCount := 10
	if rawBC := strings.TrimSpace(r.URL.Query().Get("blob_count")); rawBC != "" {
		n, err := strconv.Atoi(rawBC)
		if err != nil || n < 0 {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "invalid [blob_count] value ["+rawBC+"]")
			return
		}
		blobCount = n
	}
	// Parse optional parameters and validate readonly/timeout BEFORE returning synthetic analysis.
	concurrency := 5
	if rawC := strings.TrimSpace(r.URL.Query().Get("concurrency")); rawC != "" {
		if n, err := strconv.Atoi(rawC); err == nil && n > 0 {
			concurrency = n
		}
	}
	readNodeCount := blobCount
	if rawRNC := strings.TrimSpace(r.URL.Query().Get("read_node_count")); rawRNC != "" {
		if n, err := strconv.Atoi(rawRNC); err == nil && n >= 0 {
			readNodeCount = n
		}
	}
	earlyReadNodeCount := 1
	if rawERNC := strings.TrimSpace(r.URL.Query().Get("early_read_node_count")); rawERNC != "" {
		if n, err := strconv.Atoi(rawERNC); err == nil && n >= 0 {
			earlyReadNodeCount = n
		}
	} else if r.URL.Query().Get("read_node_count") == "" {
		earlyReadNodeCount = 2
	}
	rareProb := 0.02
	if rawRP := strings.TrimSpace(r.URL.Query().Get("rare_action_probability")); rawRP != "" {
		if f, err := strconv.ParseFloat(rawRP, 64); err == nil && f >= 0 {
			rareProb = f
		}
	}
	parseByteSize := func(raw string, def int64) (string, int64) {
		sVal := strings.TrimSpace(strings.ToLower(raw))
		if sVal == "" {
			return fmt.Sprintf("%db", def), def
		}
		mult := int64(1)
		numStr := sVal
		for _, u := range []struct {
			sfx string
			m   int64
		}{
			{"gb", 1024 * 1024 * 1024},
			{"mb", 1024 * 1024},
			{"kb", 1024},
			{"b", 1},
		} {
			if strings.HasSuffix(sVal, u.sfx) {
				numStr = strings.TrimSuffix(sVal, u.sfx)
				mult = u.m
				break
			}
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(numStr), 10, 64); err == nil && n >= 0 {
			return sVal, n * mult
		}
		return fmt.Sprintf("%db", def), def
	}
	maxBlobStr, maxBlobBytes := parseByteSize(r.URL.Query().Get("max_blob_size"), 4096)
	maxTotalStr, maxTotalBytes := parseByteSize(r.URL.Query().Get("max_total_data_size"), int64(blobCount)*maxBlobBytes)
	detailed := isTruthyBoolQueryParam(r, "detailed")
	human := true
	if r.URL.Query().Has("human") {
		human = isTruthyBoolQueryParam(r, "human")
	}
	timeoutStr := strings.TrimSpace(r.URL.Query().Get("timeout"))

	s.mu.RLock()
	repoObj, exists := s.snapshotRepos[repo]
	snapCount := 0
	if exists && s.snapshots != nil && s.snapshots[repo] != nil {
		snapCount = len(s.snapshots[repo])
	}
	isReadonly := false
	maxSnapBytesPerSec := int64(0)
	if repoObj != nil {
		if stMap, okS := repoObj["settings"].(map[string]any); okS && stMap != nil {
			switch ro := stMap["readonly"].(type) {
			case bool:
				isReadonly = ro
			case string:
				isReadonly = strings.EqualFold(strings.TrimSpace(ro), "true")
			}
			if rawBPS, okB := stMap["max_snapshot_bytes_per_sec"].(string); okB && strings.TrimSpace(rawBPS) != "" {
				_, maxSnapBytesPerSec = parseByteSize(rawBPS, 0)
			}
		}
	}
	s.mu.RUnlock()
	if !exists {
		writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
		return
	}
	if isReadonly {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("repository [%s] is read-only", repo))
		return
	}
	if timeoutStr != "" && maxSnapBytesPerSec > 0 && maxBlobBytes > 0 {
		if toMS, errTO := parseESDurationMillisRound59(timeoutStr); errTO == nil && toMS > 0 {
			estMS := (maxBlobBytes * 1000) / maxSnapBytesPerSec
			if estMS > toMS {
				reason := fmt.Sprintf("[%s] analysis failed: [%s] analysis timed out after [%s]", repo, repo, timeoutStr)
				writeESError(w, http.StatusInternalServerError, "repository_verification_exception", reason)
				return
			}
		}
	}
	if snapCount > blobCount {
		blobCount = snapCount
	}
	totalBytes := int64(blobCount) * 4096
	writeSummary := map[string]any{
		"count":                 blobCount,
		"total_size_bytes":      totalBytes,
		"total_throttled_nanos": int64(0),
		"total_elapsed_nanos":   int64(100000),
	}
	readSummary := map[string]any{
		"count":                 blobCount,
		"total_size_bytes":      totalBytes,
		"total_wait_nanos":      int64(0),
		"max_wait_nanos":        int64(0),
		"total_throttled_nanos": int64(0),
		"total_elapsed_nanos":   int64(80000),
	}
	if human {
		writeSummary["total_size"] = fmt.Sprintf("%db", totalBytes)
		writeSummary["total_throttled"] = "0s"
		writeSummary["total_elapsed"] = "100micros"
		readSummary["total_size"] = fmt.Sprintf("%db", totalBytes)
		readSummary["total_wait"] = "0s"
		readSummary["max_wait"] = "0s"
		readSummary["total_throttled"] = "0s"
		readSummary["total_elapsed"] = "80micros"
	}
	resp := map[string]any{
		"coordinating_node": map[string]any{
			"id":   "doris-fe-1",
			"name": "doris-fe-1",
		},
		"repository":                repo,
		"Repository":                repo,
		"blob_count":                blobCount,
		"concurrency":               concurrency,
		"read_node_count":           readNodeCount,
		"early_read_node_count":     earlyReadNodeCount,
		"rare_action_probability":   rareProb,
		"max_blob_size":             maxBlobStr,
		"max_blob_size_bytes":       maxBlobBytes,
		"max_total_data_size":       maxTotalStr,
		"max_total_data_size_bytes": maxTotalBytes,
		"seed":                      int64(123456789),
		"blob_path":                 "analyze-repository-0",
		"total_blob_size":           fmt.Sprintf("%db", totalBytes),
		"total_blob_size_in_bytes":  totalBytes,
		"listing_elapsed_nanos":     int64(100000),
		"delete_elapsed_nanos":      int64(200000),
		"total_elapsed":             "1ms",
		"total_elapsed_nanos":       int64(1000000),
		"issues_detected":           []any{},
		"summary": map[string]any{
			"write": writeSummary,
			"read":  readSummary,
		},
	}
	if human {
		resp["listing_elapsed"] = "100micros"
		resp["delete_elapsed"] = "200micros"
	}
	if detailed {
		details := make([]any, 0, blobCount)
		for i := 0; i < blobCount; i++ {
			details = append(details, map[string]any{
				"blob": map[string]any{
					"name": fmt.Sprintf("analyze-blob-%d", i),
					"size": int64(4096),
				},
				"writer_node": map[string]any{
					"id":   "doris-fe-1",
					"name": "doris-fe-1",
				},
				"write_elapsed_nanos":           int64(100000),
				"overwrite_elapsed_nanos":       int64(50000),
				"read_elapsed_nanos":            int64(80000),
				"first_byte_time_to_read_nanos": int64(20000),
				"list_before_delete_nanos":      int64(30000),
				"delete_elapsed_nanos":          int64(40000),
			})
		}
		resp["details"] = details
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleSLMExecutePolicyRound57 implements real SLM policy execution with repo check, index filtering,
// full snapshot doc/schema export, metadata stamping, and per-policy stats (F5.3).
func (s *Server) handleSLMExecutePolicyRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	policyID := strings.TrimSpace(r.PathValue("policy_id"))
	s.mu.Lock()
	entry, exists := s.slmPolicies[policyID]
	if !exists || entry == nil {
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "resource_not_found_exception",
			fmt.Sprintf("missing snapshot lifecycle policy [%s]", policyID))
		return
	}
	pol, _ := entry["policy"].(map[string]any)
	repo, _ := pol["repository"].(string)
	rawName, _ := pol["name"].(string)
	cleanBase := strings.ToLower(strings.NewReplacer("<", "", ">", "", "{", "", "}", "", "/", "-", ":", "-", " ", "-").Replace(rawName))
	if cleanBase == "" {
		cleanBase = strings.ToLower(policyID)
	}
	if s.slmStats == nil {
		s.slmStats = make(map[string]int64)
	}
	if s.slmPolicyStats == nil {
		s.slmPolicyStats = make(map[string]map[string]int64)
	}
	if s.slmPolicyStats[policyID] == nil {
		if len(s.slmPolicyStats) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", fmt.Sprintf("SLM policy stats store limit (%d) reached", maxAdminStoreEntriesR67))
			return
		}
		s.slmPolicyStats[policyID] = make(map[string]int64)
	}

	nowMs := time.Now().UTC().UnixMilli()
	nowISO := time.UnixMilli(nowMs).UTC().Format("2006-01-02T15:04:05.000Z")

	// Validate repository exists
	if _, repoExists := s.snapshotRepos[repo]; !repoExists {
		failSnapName := fmt.Sprintf("%s-failed-%d", cleanBase, nowMs)
		s.slmStats["total_snapshots_failed"]++
		s.slmPolicyStats[policyID]["snapshots_failed"]++
		entry["last_failure"] = map[string]any{
			"snapshot_name": failSnapName,
			"time":          nowMs,
			"time_string":   nowISO,
			"details":       fmt.Sprintf("repository_missing_exception: [%s] missing", repo),
		}
		s.mu.Unlock()
		writeESError(w, http.StatusNotFound, "repository_missing_exception", fmt.Sprintf("[%s] missing", repo))
		return
	}

	// Filter indices by policy.config.indices when present
	var indexPatterns []string
	includeGlobalState := true
	if cfgMap, okC := pol["config"].(map[string]any); okC && cfgMap != nil {
		if igs, okIGS := cfgMap["include_global_state"].(bool); okIGS {
			includeGlobalState = igs
		}
		switch iv := cfgMap["indices"].(type) {
		case string:
			for _, p := range strings.Split(iv, ",") {
				if p = strings.TrimSpace(p); p != "" {
					indexPatterns = append(indexPatterns, p)
				}
			}
		case []any:
			for _, item := range iv {
				if p := strings.TrimSpace(fmt.Sprintf("%v", item)); p != "" {
					indexPatterns = append(indexPatterns, p)
				}
			}
		}
	}

	var selectedIndices []string
	joinedPat := strings.Join(indexPatterns, ",")
	for idxName := range s.indices {
		if len(indexPatterns) == 0 || joinedPat == "*" || joinedPat == "_all" {
			selectedIndices = append(selectedIndices, idxName)
		} else if matchMultiWildcardWithExclusions(joinedPat, idxName) {
			selectedIndices = append(selectedIndices, idxName)
		}
	}
	sort.Strings(selectedIndices)

	s.mu.Unlock()
	if s.hasAuthConfiguredR68() && len(selectedIndices) > 0 {
		if _, okAuth := s.filterAuthorizedTargetsForRequestR68(w, r, strings.Join(selectedIndices, ","), selectedIndices, []string{"read", "manage"}); !okAuth {
			return
		}
		for _, idxName := range selectedIndices {
			if s.callerHasDLSOrFLSOnIndexR69(r, idxName) {
				writeESError(w, http.StatusForbidden, "security_exception",
					fmt.Sprintf("action [cluster:admin/slm/execute] is unauthorized on index [%s] with active document or field level security", idxName))
				return
			}
		}
	}
	if s.hasAuthConfiguredR68() && includeGlobalState && !s.callerHasClusterPrivilegeR78(r, []string{"manage", "all"}) {
		includeGlobalState = false
	}
	s.mu.Lock()
	if s.slmPolicyStats[policyID] == nil {
		s.slmPolicyStats[policyID] = make(map[string]int64)
	}
	s.slmStats["total_snapshots_taken"]++
	s.slmPolicyStats[policyID]["snapshots_taken"]++
	snapSeq := s.slmStats["total_snapshots_taken"]
	snapName := fmt.Sprintf("%s-%06d", cleanBase, snapSeq)
	s.mu.Unlock()

	savedSchemas, savedDocs, savedSettings, savedAliases := s.exportSnapshotIndexData(r.Context(), selectedIndices)

	s.mu.Lock()
	if s.snapshots == nil {
		s.snapshots = make(map[string]map[string]map[string]any)
	}
	if s.snapshots[repo] == nil {
		s.snapshots[repo] = make(map[string]map[string]any)
	}
	if _, exists := s.snapshots[repo][snapName]; !exists && len(s.snapshots[repo]) >= maxAdminStoreEntriesR67 {
		s.mu.Unlock()
		writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", fmt.Sprintf("snapshot store limit (%d) reached for repository [%s]", maxAdminStoreEntriesR67, repo))
		return
	}
	s.snapshots[repo][snapName] = map[string]any{
		"snapshot":             snapName,
		"uuid":                 snapName,
		"repository":           repo,
		"version_id":           8120099,
		"version":              "8.12.0",
		"indices":              selectedIndices,
		"data_streams":         []any{},
		"include_global_state": includeGlobalState,
		"metadata": map[string]any{
			"policy":   policyID,
			"taken_by": "slm",
		},
		"state":                "SUCCESS",
		"start_time":           nowISO,
		"start_time_in_millis": nowMs,
		"end_time":             nowISO,
		"end_time_in_millis":   nowMs,
		"duration_in_millis":   int64(1),
		"failures":             []any{},
		"shards":               map[string]any{"total": len(selectedIndices), "failed": 0, "successful": len(selectedIndices)},
		"__schemas":            savedSchemas,
		"__docs":               savedDocs,
		"__settings":           savedSettings,
		"__aliases":            savedAliases,
	}
	if curEntry := s.slmPolicies[policyID]; curEntry != nil {
		curEntry["last_success"] = map[string]any{
			"snapshot_name": snapName,
			"time":          nowMs,
			"time_string":   nowISO,
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"snapshot_name": snapName})
}

// handleSLMActionRound57 implements `_execute_retention` pruning & `stats` with `policy_stats` (F5.3).
func (s *Server) handleSLMActionRound57(w http.ResponseWriter, r *http.Request, action string) bool {
	switch action {
	case "_execute_retention":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
		nowMs := time.Now().UTC().UnixMilli()
		s.mu.Lock()
		if s.slmStats == nil {
			s.slmStats = make(map[string]int64)
		}
		if s.slmPolicyStats == nil {
			s.slmPolicyStats = make(map[string]map[string]int64)
		}
		s.slmStats["retention_runs"]++

		for policyID, entry := range s.slmPolicies {
			if entry == nil {
				continue
			}
			pol, _ := entry["policy"].(map[string]any)
			if pol == nil {
				continue
			}
			retMap, _ := pol["retention"].(map[string]any)
			if len(retMap) == 0 {
				continue
			}
			repo, _ := pol["repository"].(string)
			repoSnaps := s.snapshots[repo]
			if len(repoSnaps) == 0 {
				continue
			}

			var maxCount int64 = -1
			if mc, okMC := toInt64(retMap["max_count"]); okMC && mc >= 0 {
				maxCount = mc
			}
			var minCount int64 = 0
			if mnc, okMNC := toInt64(retMap["min_count"]); okMNC && mnc >= 0 {
				minCount = mnc
			}
			var expireAfterMs int64 = -1
			if eaStr, okEA := retMap["expire_after"].(string); okEA && strings.TrimSpace(eaStr) != "" {
				if durMs, valid := parsePositiveESDurationMillis(eaStr); valid {
					expireAfterMs = durMs
				} else if strings.TrimSpace(eaStr) == "0s" || strings.TrimSpace(eaStr) == "0ms" {
					expireAfterMs = 0
				}
			}

			type polSnap struct {
				name    string
				startMs int64
			}
			var candidates []polSnap
			for snapName, snapObj := range repoSnaps {
				if snapObj == nil {
					continue
				}
				meta, _ := snapObj["metadata"].(map[string]any)
				if meta == nil || fmt.Sprintf("%v", meta["policy"]) != policyID {
					continue
				}
				stMs, _ := toInt64(snapObj["start_time_in_millis"])
				candidates = append(candidates, polSnap{name: snapName, startMs: stMs})
			}
			// Sort oldest first (by startMs, then name)
			sort.Slice(candidates, func(i, j int) bool {
				if candidates[i].startMs != candidates[j].startMs {
					return candidates[i].startMs < candidates[j].startMs
				}
				return candidates[i].name < candidates[j].name
			})

			remaining := int64(len(candidates))
			if s.slmPolicyStats[policyID] == nil && len(s.slmPolicyStats) < maxAdminStoreEntriesR67 {
				s.slmPolicyStats[policyID] = make(map[string]int64)
			}
			for _, cand := range candidates {
				if remaining <= minCount {
					break
				}
				shouldDelete := false
				if maxCount >= 0 && remaining > maxCount {
					shouldDelete = true
				}
				if !shouldDelete && expireAfterMs >= 0 && (nowMs-cand.startMs) >= expireAfterMs {
					shouldDelete = true
				}
				if shouldDelete {
					delete(repoSnaps, cand.name)
					remaining--
					s.slmStats["total_snapshots_deleted"]++
					if ps := s.slmPolicyStats[policyID]; ps != nil {
						ps["snapshots_deleted"]++
					}
				}
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
		return true

	case "stats":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return true
		}
		s.mu.RLock()
		retRuns := s.slmStats["retention_runs"]
		snapsTaken := s.slmStats["total_snapshots_taken"]
		snapsFailed := s.slmStats["total_snapshots_failed"]
		snapsDeleted := s.slmStats["total_snapshots_deleted"]
		polIDs := make([]string, 0, len(s.slmPolicies))
		seenPol := make(map[string]bool)
		for pid := range s.slmPolicies {
			polIDs = append(polIDs, pid)
			seenPol[pid] = true
		}
		for pid := range s.slmPolicyStats {
			if !seenPol[pid] {
				polIDs = append(polIDs, pid)
			}
		}
		sort.Strings(polIDs)
		policyStats := make([]any, 0, len(polIDs))
		for _, pid := range polIDs {
			ps := s.slmPolicyStats[pid]
			policyStats = append(policyStats, map[string]any{
				"policy":                     pid,
				"snapshots_taken":            ps["snapshots_taken"],
				"snapshots_failed":           ps["snapshots_failed"],
				"snapshots_deleted":          ps["snapshots_deleted"],
				"snapshot_deletion_failures": ps["snapshot_deletion_failures"],
			})
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return true
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"retention_runs":                   retRuns,
			"retention_failed":                 int64(0),
			"retention_timed_out":              int64(0),
			"retention_deletion_time":          "0s",
			"retention_deletion_time_millis":   int64(0),
			"total_snapshots_taken":            snapsTaken,
			"total_snapshots_failed":           snapsFailed,
			"total_snapshots_deleted":          snapsDeleted,
			"total_snapshot_deletion_failures": int64(0),
			"policy_stats":                     policyStats,
		})
		return true
	}
	return false
}

// ============================================================================
// Round 57 F6: Synonyms Analyzer Integration & Inference Streaming / Tasks
// ============================================================================

// validateSynonymRuleString validates Solr/ES synonym rule syntax.
func validateSynonymRuleString(synStr string) error {
	trimmed := strings.TrimSpace(synStr)
	if trimmed == "" {
		return fmt.Errorf("[synonyms] field can't be empty")
	}
	if strings.Contains(trimmed, "=>") {
		parts := strings.Split(trimmed, "=>")
		if len(parts) != 2 {
			return fmt.Errorf("More than one explicit mapping specified in the same synonyms rule") //nolint:staticcheck // ES upstream error capitalization
		}
		lhsRaw := strings.Split(parts[0], ",")
		rhsRaw := strings.Split(parts[1], ",")
		lhsCount := 0
		for _, item := range lhsRaw {
			if strings.TrimSpace(item) == "" {
				return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
			}
			lhsCount++
		}
		rhsCount := 0
		for _, item := range rhsRaw {
			if strings.TrimSpace(item) == "" {
				return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
			}
			rhsCount++
		}
		if lhsCount == 0 || rhsCount == 0 {
			return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
		}
		return nil
	}
	terms := strings.Split(trimmed, ",")
	if len(terms) < 2 {
		return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
	}
	for _, item := range terms {
		if strings.TrimSpace(item) == "" {
			return fmt.Errorf("Incorrect syntax for [synonyms]") //nolint:staticcheck // ES upstream error capitalization
		}
	}
	return nil
}

// extractIndexAnalysisMaps extracts normalized filter and analyzer definition maps from index custom settings.
func extractIndexAnalysisMaps(custom map[string]any) (analyzers map[string]map[string]any, filters map[string]map[string]any) {
	analyzers = make(map[string]map[string]any)
	filters = make(map[string]map[string]any)
	if len(custom) == 0 {
		return analyzers, filters
	}

	// Support both nested {"analysis": {"analyzer": ..., "filter": ...}} and flat dotted keys
	// like "analysis.filter.my_syn.synonyms_set" or "index.analysis.analyzer.my_an.filter".
	if rawAnObj, ok := custom["analysis"].(map[string]any); ok {
		if anMap, okA := rawAnObj["analyzer"].(map[string]any); okA {
			for k, v := range anMap {
				if vm, okM := v.(map[string]any); okM {
					analyzers[k] = deepCloneDocMap(vm)
				}
			}
		}
		if flMap, okF := rawAnObj["filter"].(map[string]any); okF {
			for k, v := range flMap {
				if vm, okM := v.(map[string]any); okM {
					filters[k] = deepCloneDocMap(vm)
				}
			}
		}
	}
	if rawIdxObj, ok := custom["index"].(map[string]any); ok {
		if rawAnObj, ok2 := rawIdxObj["analysis"].(map[string]any); ok2 {
			if anMap, okA := rawAnObj["analyzer"].(map[string]any); okA {
				for k, v := range anMap {
					if vm, okM := v.(map[string]any); okM {
						analyzers[k] = deepCloneDocMap(vm)
					}
				}
			}
			if flMap, okF := rawAnObj["filter"].(map[string]any); okF {
				for k, v := range flMap {
					if vm, okM := v.(map[string]any); okM {
						filters[k] = deepCloneDocMap(vm)
					}
				}
			}
		}
	}

	for rawKey, val := range custom {
		clean := strings.TrimPrefix(rawKey, "index.")
		if strings.HasPrefix(clean, "analysis.analyzer.") {
			rest := strings.TrimPrefix(clean, "analysis.analyzer.")
			dot := strings.IndexByte(rest, '.')
			if dot > 0 {
				name, prop := rest[:dot], rest[dot+1:]
				if analyzers[name] == nil {
					analyzers[name] = make(map[string]any)
				}
				analyzers[name][prop] = val
			} else if vm, okM := val.(map[string]any); okM {
				analyzers[rest] = deepCloneDocMap(vm)
			}
		} else if strings.HasPrefix(clean, "analysis.filter.") {
			rest := strings.TrimPrefix(clean, "analysis.filter.")
			dot := strings.IndexByte(rest, '.')
			if dot > 0 {
				name, prop := rest[:dot], rest[dot+1:]
				if filters[name] == nil {
					filters[name] = make(map[string]any)
				}
				filters[name][prop] = val
			} else if vm, okM := val.(map[string]any); okM {
				filters[rest] = deepCloneDocMap(vm)
			}
		}
	}
	return analyzers, filters
}

func normalizeCustomSettingValue(v any) any {
	switch tv := v.(type) {
	case []string:
		return append([]string(nil), tv...)
	case []any:
		out := make([]string, 0, len(tv))
		for _, elem := range tv {
			out = append(out, fmt.Sprintf("%v", elem))
		}
		return out
	default:
		return fmt.Sprintf("%v", v)
	}
}

func extractStringSliceAny(v any) []string {
	switch tv := v.(type) {
	case string:
		trimmed := strings.TrimSpace(tv)
		if trimmed == "" {
			return nil
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			if inner == "" {
				return nil
			}
			if strings.Contains(inner, ",") {
				var out []string
				for _, p := range strings.Split(inner, ",") {
					if p = strings.Trim(strings.TrimSpace(p), `"'`); p != "" {
						out = append(out, p)
					}
				}
				return out
			}
			return strings.Fields(inner)
		}
		return []string{trimmed}
	case []string:
		return append([]string(nil), tv...)
	case []any:
		out := make([]string, 0, len(tv))
		for _, it := range tv {
			if s := strings.TrimSpace(fmt.Sprintf("%v", it)); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// findIndicesUsingSynonymSetLocked finds existing indices whose custom filters/analyzers reference setID.
// Caller MUST hold s.mu.RLock() or s.mu.Lock().
func (s *Server) findIndicesUsingSynonymSetLocked(setID string) []map[string]any {
	if setID == "" {
		return nil
	}
	var idxNames []string
	for idxName := range s.indices {
		idxNames = append(idxNames, idxName)
	}
	sort.Strings(idxNames)

	var details []map[string]any
	for _, idxName := range idxNames {
		analyzers, filters := extractIndexAnalysisMaps(s.indexCustomSettings[idxName])
		matchingFilters := make(map[string]bool)
		for fName, fDef := range filters {
			if fmt.Sprintf("%v", fDef["synonyms_set"]) == setID {
				matchingFilters[fName] = true
			}
		}
		if len(matchingFilters) == 0 {
			continue
		}
		var reloadedAnalyzers []string
		for aName, aDef := range analyzers {
			for _, fRef := range extractStringSliceAny(aDef["filter"]) {
				if matchingFilters[fRef] {
					reloadedAnalyzers = append(reloadedAnalyzers, aName)
					break
				}
			}
		}
		if len(reloadedAnalyzers) == 0 {
			for fName := range matchingFilters {
				reloadedAnalyzers = append(reloadedAnalyzers, fName)
			}
		}
		sort.Strings(reloadedAnalyzers)
		details = append(details, map[string]any{
			"index":              idxName,
			"reloaded_analyzers": reloadedAnalyzers,
			"reloaded_node_ids":  []string{"doris-fe-1"},
		})
	}
	return details
}

func (s *Server) resolveTextEmbeddingFromEndpointWithDimsLocked(modelID, modelText string, targetDims int) ([]float64, int, string, string) {
	modelID = strings.TrimSpace(modelID)
	if modelID == "" {
		return nil, http.StatusBadRequest, "illegal_argument_exception", "[query_vector_builder.text_embedding.model_id] is required"
	}
	if ep, exists := s.inferenceEndpoints[modelID]; exists && ep != nil {
		epTask, _ := ep["task_type"].(string)
		if epTask != "" && epTask != "text_embedding" {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Inference endpoint [%s] is for task [%s], expected [text_embedding]", modelID, epTask)
		}
		return computeEndpointTextEmbeddingR69(ep, modelText), 0, "", ""
	}
	var tm map[string]any
	if realModelID, okAlias := s.mlModelAliases[modelID]; okAlias && s.mlTrainedModels[realModelID] != nil {
		tm = s.mlTrainedModels[realModelID]
	} else if m := s.mlTrainedModels[modelID]; m != nil {
		tm = m
	}
	if tm != nil || strings.HasPrefix(modelID, ".") {
		if targetDims > 0 && targetDims != 4 {
			return computeEndpointTextEmbeddingR69(map[string]any{
				"service":       "trained_model",
				"task_settings": map[string]any{"dimensions": targetDims},
			}, modelText), 0, "", ""
		}
		return computeDeterministicEmbedding(modelText), 0, "", ""
	}
	return nil, http.StatusBadRequest, "illegal_argument_exception",
		fmt.Sprintf("Inference endpoint or trained model [%s] not found", modelID)
}

func (s *Server) resolveSparseEmbeddingFromEndpointLocked(infID, queryText string) (map[string]float64, int, string, string) {
	infID = strings.TrimSpace(infID)
	if infID == "" {
		return nil, http.StatusBadRequest, "illegal_argument_exception", "[sparse_vector.inference_id] is required"
	}
	if ep, exists := s.inferenceEndpoints[infID]; exists && ep != nil {
		epTask, _ := ep["task_type"].(string)
		if epTask != "" && epTask != "sparse_embedding" {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Inference endpoint [%s] is for task [%s], expected [sparse_embedding]", infID, epTask)
		}
		return computeEndpointSparseEmbeddingR69(ep, queryText, true), 0, "", ""
	}
	var tm map[string]any
	if realModelID, okAlias := s.mlModelAliases[infID]; okAlias && s.mlTrainedModels[realModelID] != nil {
		tm = s.mlTrainedModels[realModelID]
	} else if m := s.mlTrainedModels[infID]; m != nil {
		tm = m
	}
	if tm != nil {
		if res := computeTrainedModelSparseEmbeddingR71(tm, queryText); len(res) > 0 {
			return res, 0, "", ""
		}
		return computeDeterministicSparseEmbedding(queryText), 0, "", ""
	}
	if strings.HasPrefix(infID, ".") {
		return computeDeterministicSparseEmbedding(queryText), 0, "", ""
	}
	return nil, http.StatusBadRequest, "illegal_argument_exception",
		fmt.Sprintf("Inference endpoint [%s] not found", infID)
}

// preprocessSearchBodyRound57 pre-rewrites search JSON bodies when needed for:
// 1) knn query_vector_builder.text_embedding -> query_vector via _inference
// 2) sparse_vector inference_id + query -> query_vector via _inference
// Returns (possiblyUpdatedBodyBytes, true) on success, or writes an ES error and returns (nil, false).
func recordAnalyticsAggsMapR65(s *Server, aggs map[string]any) {
	if s == nil || len(aggs) == 0 {
		return
	}
	tr := getAnalyticsUsageTrackerR65(s)
	for _, rawSpec := range aggs {
		specMap, okM := rawSpec.(map[string]any)
		if !okM || specMap == nil {
			continue
		}
		for k, v := range specMap {
			switch k {
			case "boxplot", "top_metrics", "cumulative_cardinality", "t_test", "string_stats", "moving_percentiles", "normalize", "rate", "multi_terms":
				tr.record(k)
			case "aggs", "aggregations":
				if sub, okSub := v.(map[string]any); okSub {
					recordAnalyticsAggsMapR65(s, sub)
				}
			}
		}
	}
}

func (s *Server) preprocessSearchBodyRound57(w http.ResponseWriter, rawIndex string, bodyBytes []byte) ([]byte, bool) {
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		return bodyBytes, true
	}
	if bytes.Contains(bodyBytes, []byte(`"aggs"`)) || bytes.Contains(bodyBytes, []byte(`"aggregations"`)) {
		var bodyMap map[string]any
		if json.Unmarshal(bodyBytes, &bodyMap) == nil && bodyMap != nil {
			if am, ok := bodyMap["aggs"].(map[string]any); ok {
				recordAnalyticsAggsMapR65(s, am)
			}
			if am, ok := bodyMap["aggregations"].(map[string]any); ok {
				recordAnalyticsAggsMapR65(s, am)
			}
		}
	}
	needsInferenceRewrite := bytes.Contains(bodyBytes, []byte("query_vector_builder")) ||
		bytes.Contains(bodyBytes, []byte(`"neural"`)) ||
		((bytes.Contains(bodyBytes, []byte("sparse_vector")) ||
			bytes.Contains(bodyBytes, []byte("text_expansion")) ||
			bytes.Contains(bodyBytes, []byte("neural_sparse"))) &&
			(bytes.Contains(bodyBytes, []byte("inference_id")) ||
				bytes.Contains(bodyBytes, []byte("model_id")) ||
				bytes.Contains(bodyBytes, []byte("query_text"))))

	if !needsInferenceRewrite {
		return bodyBytes, true
	}

	var doc map[string]any
	if err := json.Unmarshal(bodyBytes, &doc); err != nil || doc == nil {
		return bodyBytes, true // let standard parser handle syntax errors
	}

	mutated := false
	var errCode int
	var errType, errMsg string

	var dimsByField map[string]int
	if bytes.Contains(bodyBytes, []byte("query_vector_builder")) || bytes.Contains(bodyBytes, []byte(`"neural"`)) {
		dimsByField = s.collectDenseVectorDimsByFieldR71(rawIndex)
	}

	s.mu.RLock()
	var walkValue func(v any) any
	rewriteKNNMap := func(km map[string]any) {
		qvb, hasQVB := km["query_vector_builder"].(map[string]any)
		if !hasQVB || qvb == nil {
			return
		}
		te, hasTE := qvb["text_embedding"].(map[string]any)
		if !hasTE || te == nil {
			errCode = http.StatusBadRequest
			errType = "parsing_exception"
			errMsg = "[query_vector_builder] requires [text_embedding] configuration"
			return
		}
		modelID, _ := te["model_id"].(string)
		modelText, _ := te["model_text"].(string)
		fieldName, _ := km["field"].(string)
		targetDims := dimsByField[strings.TrimSpace(fieldName)]
		vec, c, t, m := s.resolveTextEmbeddingFromEndpointWithDimsLocked(modelID, modelText, targetDims)
		if c != 0 {
			errCode, errType, errMsg = c, t, m
			return
		}
		vecAny := make([]any, len(vec))
		for i, fv := range vec {
			vecAny[i] = fv
		}
		km["query_vector"] = vecAny
		delete(km, "query_vector_builder")
		mutated = true
	}

	walkValue = func(v any) any {
		if errCode != 0 {
			return v
		}
		switch tv := v.(type) {
		case map[string]any:
			if knnRaw, hasK := tv["knn"]; hasK {
				switch kv := knnRaw.(type) {
				case map[string]any:
					if _, hasField := kv["field"]; hasField || kv["query_vector_builder"] != nil {
						rewriteKNNMap(kv)
					} else {
						for _, fieldSub := range kv {
							if fsm, okM := fieldSub.(map[string]any); okM {
								rewriteKNNMap(fsm)
							}
						}
					}
				case []any:
					for _, item := range kv {
						if km, okM := item.(map[string]any); okM {
							rewriteKNNMap(km)
						}
					}
				}
			}
			if neuRaw, hasN := tv["neural"]; hasN {
				if nm, okN := neuRaw.(map[string]any); okN && nm != nil {
					for fieldName, specRaw := range nm {
						spec, okS := specRaw.(map[string]any)
						if !okS || spec == nil {
							continue
						}
						if _, hasQV := spec["query_vector"]; hasQV {
							continue
						}
						if _, hasVec := spec["vector"]; hasVec {
							continue
						}
						modelID, _ := spec["model_id"].(string)
						qText, _ := spec["query_text"].(string)
						if modelID == "" && qText == "" {
							continue
						}
						targetDims := dimsByField[strings.TrimSpace(fieldName)]
						vec, c, t, m := s.resolveTextEmbeddingFromEndpointWithDimsLocked(modelID, qText, targetDims)
						if c != 0 {
							errCode, errType, errMsg = c, t, m
							return tv
						}
						vecAny := make([]any, len(vec))
						for i, fv := range vec {
							vecAny[i] = fv
						}
						spec["query_vector"] = vecAny
						delete(spec, "model_id")
						delete(spec, "query_text")
						mutated = true
					}
				}
			}
			for _, svKey := range []string{"sparse_vector", "text_expansion", "neural_sparse"} {
				if svMap, hasSV := tv[svKey].(map[string]any); hasSV && svMap != nil {
					targetMap := svMap
					if svKey == "text_expansion" || svKey == "neural_sparse" {
						if _, hasInf := targetMap["inference_id"]; !hasInf {
							if _, hasMod := targetMap["model_id"]; !hasMod && len(svMap) == 1 {
								for _, innerRaw := range svMap {
									if innerMap, okInner := innerRaw.(map[string]any); okInner && innerMap != nil {
										targetMap = innerMap
									}
								}
							}
						}
					}
					infID, _ := targetMap["inference_id"].(string)
					if infID == "" {
						infID, _ = targetMap["model_id"].(string)
					}
					if infID != "" && targetMap["query_vector"] == nil {
						qText, _ := targetMap["query"].(string)
						if qText == "" {
							qText, _ = targetMap["model_text"].(string)
						}
						if qText == "" {
							qText, _ = targetMap["query_text"].(string)
						}
						sVec, c, t, m := s.resolveSparseEmbeddingFromEndpointLocked(infID, qText)
						if c != 0 {
							errCode, errType, errMsg = c, t, m
							return tv
						}
						qvMap := make(map[string]any, len(sVec))
						for k, wVal := range sVec {
							qvMap[k] = wVal
						}
						targetMap["query_vector"] = qvMap
						delete(targetMap, "inference_id")
						delete(targetMap, "model_id")
						delete(targetMap, "query")
						delete(targetMap, "model_text")
						delete(targetMap, "query_text")
						mutated = true
					}
				}
			}

			for k, sub := range tv {
				tv[k] = walkValue(sub)
				if errCode != 0 {
					return tv
				}
			}
			return tv
		case []any:
			for i, item := range tv {
				tv[i] = walkValue(item)
				if errCode != 0 {
					return tv
				}
			}
			return tv
		}
		return v
	}

	walkValue(doc)
	s.mu.RUnlock()

	if errCode != 0 {
		writeESError(w, errCode, errType, errMsg)
		return nil, false
	}
	if !mutated {
		return bodyBytes, true
	}
	reEncoded, err := json.Marshal(doc)
	if err != nil {
		return bodyBytes, true
	}
	return reEncoded, true
}

// handleInferenceStreamOrPostRound57 handles SSE `_stream` endpoints and `chat_completion` (messages),
// `classification`, and `ner` task payloads on `/_inference/*` (F6.2).
func (s *Server) handleInferenceStreamOrPostRound57(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if r.Method != http.MethodPost {
		return false
	}
	isStream := (len(segs) == 3 && segs[2] == "_stream") || (len(segs) == 4 && segs[3] == "_stream")
	if isStream {
		var taskType, inferenceID string
		if len(segs) == 3 {
			inferenceID = strings.TrimSpace(segs[1])
		} else {
			taskType = strings.TrimSpace(segs[1])
			inferenceID = strings.TrimSpace(segs[2])
		}
		if inferenceID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: inference_id is missing;")
			return true
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return true
		}
		s.mu.RLock()
		ep, exists := s.inferenceEndpoints[inferenceID]
		var epTaskType string
		if exists && ep != nil {
			epTaskType, _ = ep["task_type"].(string)
		}
		s.mu.RUnlock()
		if !exists || ep == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Inference endpoint [%s] not found", inferenceID))
			return true
		}
		if taskType != "" && taskType != epTaskType {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Inference endpoint [%s] is for task [%s], not [%s]", inferenceID, epTaskType, taskType))
			return true
		}
		if epTaskType != "completion" && epTaskType != "chat_completion" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Streaming is only supported for [completion, chat_completion], got [%s]", epTaskType))
			return true
		}
		prompt := extractInferencePromptOrInput(body)
		if prompt == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input or messages is missing;")
			return true
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)

		tokens := strings.Fields("completed: " + prompt)
		for idx, tok := range tokens {
			delta := tok
			if idx < len(tokens)-1 {
				delta += " "
			}
			var chunk map[string]any
			if epTaskType == "chat_completion" {
				chunk = map[string]any{
					"inference_id": inferenceID,
					"task_type":    "chat_completion",
					"chat_completion": map[string]any{
						"choices": []any{
							map[string]any{
								"index": 0,
								"delta": map[string]any{
									"role":    "assistant",
									"content": delta,
								},
							},
						},
					},
				}
			} else {
				chunk = map[string]any{
					"inference_id": inferenceID,
					"task_type":    "completion",
					"completion": []any{
						map[string]any{"result": delta},
					},
				}
			}
			b, _ := json.Marshal(chunk)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", string(b))
		}
		_, _ = fmt.Fprintf(w, "data: [DONE]\n\n")
		if flusher, okF := w.(http.Flusher); okF {
			flusher.Flush()
		}
		return true
	}

	// Non-stream POST: intercept when endpoint is chat_completion (with messages), classification, or ner
	var taskType, inferenceID string
	if len(segs) == 2 {
		inferenceID = strings.TrimSpace(segs[1])
	} else if len(segs) == 3 {
		taskType = strings.TrimSpace(segs[1])
		inferenceID = strings.TrimSpace(segs[2])
	} else {
		return false
	}
	if inferenceID == "" {
		return false
	}
	s.mu.RLock()
	ep, exists := s.inferenceEndpoints[inferenceID]
	var epTaskType string
	if exists && ep != nil {
		epTaskType, _ = ep["task_type"].(string)
	}
	s.mu.RUnlock()
	if !exists || ep == nil {
		return false
	}
	if taskType != "" && taskType != "_inference" && taskType != epTaskType {
		return false // let existing handler emit task mismatch 400
	}
	if epTaskType != "chat_completion" && epTaskType != "classification" && epTaskType != "ner" {
		return false
	}

	body, ok := parseJSONBody(w, r)
	if !ok {
		return true
	}

	switch epTaskType {
	case "chat_completion":
		prompt := extractInferencePromptOrInput(body)
		if prompt == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input or messages is missing;")
			return true
		}
		reply := "completed: " + prompt
		writeJSON(w, http.StatusOK, map[string]any{
			"inference_id": inferenceID,
			"task_type":    "chat_completion",
			"completion": []any{
				map[string]any{"result": reply},
			},
			"chat_completion": map[string]any{
				"choices": []any{
					map[string]any{
						"index":         0,
						"finish_reason": "stop",
						"message": map[string]any{
							"role":    "assistant",
							"content": reply,
						},
					},
				},
			},
		})
		return true

	case "classification":
		inputs, okInp := extractInferenceInputStrings(body)
		if !okInp {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input is missing;")
			return true
		}
		results := make([]any, 0, len(inputs))
		for _, inp := range inputs {
			lower := strings.ToLower(inp)
			pred := "NEUTRAL"
			prob := 0.85
			alt := "POSITIVE"
			if strings.Contains(lower, "good") || strings.Contains(lower, "great") || strings.Contains(lower, "love") || strings.Contains(lower, "excellent") {
				pred = "POSITIVE"
				prob = 0.94
				alt = "NEGATIVE"
			} else if strings.Contains(lower, "bad") || strings.Contains(lower, "fail") || strings.Contains(lower, "error") || strings.Contains(lower, "hate") {
				pred = "NEGATIVE"
				prob = 0.92
				alt = "POSITIVE"
			}
			results = append(results, map[string]any{
				"predicted_value":        pred,
				"prediction_probability": prob,
				"top_classes": []any{
					map[string]any{"class_name": pred, "score": prob},
					map[string]any{"class_name": alt, "score": math.Round((1.0-prob)*100) / 100},
				},
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"inference_id":   inferenceID,
			"task_type":      "classification",
			"classification": results,
		})
		return true

	case "ner":
		inputs, okInp := extractInferenceInputStrings(body)
		if !okInp {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: input is missing;")
			return true
		}
		results := make([]any, 0, len(inputs))
		for _, inp := range inputs {
			entities := extractSimpleNEREntities(inp)
			results = append(results, map[string]any{
				"entities": entities,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"inference_id": inferenceID,
			"task_type":    "ner",
			"ner":          results,
			"entities":     results,
		})
		return true
	}
	return false
}

func extractInferencePromptOrInput(body map[string]any) string {
	if body == nil {
		return ""
	}
	if rawInput, has := body["input"]; has && rawInput != nil {
		switch iv := rawInput.(type) {
		case string:
			return strings.TrimSpace(iv)
		case []any:
			var parts []string
			for _, it := range iv {
				parts = append(parts, fmt.Sprintf("%v", it))
			}
			return strings.TrimSpace(strings.Join(parts, "\n"))
		default:
			return strings.TrimSpace(fmt.Sprintf("%v", iv))
		}
	}
	if msgs, okM := body["messages"].([]any); okM && len(msgs) > 0 {
		var parts []string
		for _, m := range msgs {
			if mm, okMap := m.(map[string]any); okMap {
				if cStr, okC := mm["content"].(string); okC && strings.TrimSpace(cStr) != "" {
					parts = append(parts, strings.TrimSpace(cStr))
				}
			}
		}
		if len(parts) > 0 {
			return parts[len(parts)-1]
		}
	}
	return ""
}

func extractInferenceInputStrings(body map[string]any) ([]string, bool) {
	if body == nil {
		return nil, false
	}
	rawInput, has := body["input"]
	if !has || rawInput == nil {
		return nil, false
	}
	switch iv := rawInput.(type) {
	case string:
		return []string{iv}, true
	case []any:
		if len(iv) == 0 {
			return nil, false
		}
		out := make([]string, 0, len(iv))
		for _, it := range iv {
			out = append(out, fmt.Sprintf("%v", it))
		}
		return out, true
	default:
		return []string{fmt.Sprintf("%v", iv)}, true
	}
}

func extractSimpleNEREntities(text string) []any {
	entities := make([]any, 0)
	idx := 0
	for idx < len(text) {
		rn, sz := utf8.DecodeRuneInString(text[idx:])
		if !unicode.IsLetter(rn) {
			idx += sz
			continue
		}
		start := idx
		for idx < len(text) {
			r2, s2 := utf8.DecodeRuneInString(text[idx:])
			if !unicode.IsLetter(r2) && r2 != '-' {
				break
			}
			idx += s2
		}
		word := text[start:idx]
		firstRune, _ := utf8.DecodeRuneInString(word)
		if unicode.IsUpper(firstRune) && len(word) > 1 {
			cls := "PER"
			switch strings.ToLower(word) {
			case "paris", "london", "tokyo", "berlin", "california", "france", "america", "seattle":
				cls = "LOC"
			case "google", "elastic", "apache", "microsoft", "openai", "inc", "corp":
				cls = "ORG"
			}
			entities = append(entities, map[string]any{
				"entity":            word,
				"class_name":        cls,
				"class_probability": 0.95,
				"start_pos":         start,
				"end_pos":           idx,
			})
		}
	}
	return entities
}

// ============================================================================
// Round 57 F7: Connectors Sync Job _claim & Search Application Dictionary
// ============================================================================

// handleConnectorSyncJobClaimRound57 implements `POST /_connector/_sync_job/_claim` (F7.1).
func (s *Server) handleConnectorSyncJobClaimRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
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
	connFilter, _ := body["connector_id"].(string)
	connFilter = strings.TrimSpace(connFilter)
	workerHost, _ := body["worker_hostname"].(string)
	if strings.TrimSpace(workerHost) == "" {
		workerHost = "doris-connector-worker-1"
	}
	allowedTypes := make(map[string]bool)
	for _, jt := range extractStringSliceAny(body["job_types"]) {
		allowedTypes[jt] = true
	}

	nowISO := nextEntsearchTimestampR68()
	targetJobID := ""
	pathParts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(pathParts) == 4 && pathParts[0] == "_connector" && pathParts[1] == "_sync_job" && pathParts[3] == "_claim" && pathParts[2] != "_claim" {
		targetJobID = strings.TrimSpace(pathParts[2])
	}
	if targetJobID != "" {
		rawHost, hasHost := body["worker_hostname"]
		hostStr, okHost := rawHost.(string)
		if !hasHost || rawHost == nil || !okHost || strings.TrimSpace(hostStr) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [worker_hostname] is required;")
			return
		}
		workerHost = strings.TrimSpace(hostStr)
	}
	s.mu.Lock()
	var pendingIDs []string
	if targetJobID != "" {
		job, exists := s.connectorSyncJobs[targetJobID]
		if !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Sync job [%s] not found", targetJobID))
			return
		}
		if job["status"] != "pending" {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Sync job [%s] cannot be claimed from status [%v]", targetJobID, job["status"]))
			return
		}
		job["status"] = "in_progress"
		job["worker_hostname"] = workerHost
		job["claimed_at"] = nowISO
		job["started_at"] = nowISO
		job["last_seen"] = nowISO
		if sc, hasSC := body["sync_cursor"]; hasSC {
			if connMap, okCM := job["connector"].(map[string]any); okCM && connMap != nil {
				connMap["sync_cursor"] = deepCloneIngestValue(sc)
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"result": "updated", "acknowledged": true})
		return
	}
	for id, job := range s.connectorSyncJobs {
		if job == nil || job["status"] != "pending" {
			continue
		}
		if connFilter != "" && fmt.Sprintf("%v", job["connector_id"]) != connFilter {
			continue
		}
		if len(allowedTypes) > 0 && !allowedTypes[fmt.Sprintf("%v", job["job_type"])] {
			continue
		}
		pendingIDs = append(pendingIDs, id)
	}
	sort.Slice(pendingIDs, func(i, j int) bool {
		ci := fmt.Sprintf("%v", s.connectorSyncJobs[pendingIDs[i]]["created_at"])
		cj := fmt.Sprintf("%v", s.connectorSyncJobs[pendingIDs[j]]["created_at"])
		if ci != cj {
			return ci < cj
		}
		return pendingIDs[i] < pendingIDs[j]
	})
	if len(pendingIDs) == 0 {
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	chosen := s.connectorSyncJobs[pendingIDs[0]]
	chosen["status"] = "in_progress"
	chosen["worker_hostname"] = workerHost
	chosen["claimed_at"] = nowISO
	chosen["started_at"] = nowISO
	chosen["last_seen"] = nowISO
	if sc, hasSC := body["sync_cursor"]; hasSC {
		if connMap, okCM := chosen["connector"].(map[string]any); okCM && connMap != nil {
			connMap["sync_cursor"] = deepCloneIngestValue(sc)
		}
	}
	claimedCopy := deepCloneDocMap(chosen)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, claimedCopy)
}

// validateSearchApplicationParams validates merged template parameters against template.dictionary JSON Schema (F7.2).
func validateSearchApplicationParams(tmplMap map[string]any, mergedParams map[string]any) error {
	if tmplMap == nil {
		return nil
	}
	dictMap, ok := tmplMap["dictionary"].(map[string]any)
	if !ok || len(dictMap) == 0 {
		return nil
	}
	// 1. Check required properties
	for _, reqField := range extractStringSliceAny(dictMap["required"]) {
		val, exists := mergedParams[reqField]
		if !exists || val == nil {
			return fmt.Errorf("missing required parameter [%s] according to template dictionary", reqField)
		}
	}
	// 2. Check properties.<k>.type and enum
	if props, okP := dictMap["properties"].(map[string]any); okP {
		for k, rawSchema := range props {
			val, exists := mergedParams[k]
			if !exists || val == nil {
				continue
			}
			propSchema, okPS := rawSchema.(map[string]any)
			if !okPS {
				continue
			}
			if expectedType, okT := propSchema["type"].(string); okT && expectedType != "" {
				if !matchesJSONSchemaType(val, expectedType) {
					return fmt.Errorf("parameter [%s] expected type [%s], got %T", k, expectedType, val)
				}
			}
			if enumSlice, okE := propSchema["enum"].([]any); okE && len(enumSlice) > 0 {
				matchedEnum := false
				for _, ev := range enumSlice {
					if fmt.Sprintf("%v", ev) == fmt.Sprintf("%v", val) && reflectSameJSONKind(ev, val) {
						matchedEnum = true
						break
					}
				}
				if !matchedEnum {
					return fmt.Errorf("parameter [%s] value [%v] is not one of allowed enum values", k, val)
				}
			}
		}
	}
	// 3. Check additionalProperties == false
	if addProps, hasAP := dictMap["additionalProperties"].(bool); hasAP && !addProps {
		props, _ := dictMap["properties"].(map[string]any)
		for k := range mergedParams {
			if props == nil || props[k] == nil {
				return fmt.Errorf("unknown parameter [%s] is not allowed by template dictionary (additionalProperties: false)", k)
			}
		}
	}
	return nil
}

func matchesJSONSchemaType(val any, expected string) bool {
	switch strings.ToLower(expected) {
	case "string":
		_, ok := val.(string)
		return ok
	case "boolean":
		_, ok := val.(bool)
		return ok
	case "number":
		switch val.(type) {
		case float64, float32, int, int64, int32, uint64, json.Number:
			return true
		}
		return false
	case "integer":
		switch tv := val.(type) {
		case int, int64, int32, uint64:
			return true
		case float64:
			return !math.IsNaN(tv) && !math.IsInf(tv, 0) && tv == math.Trunc(tv)
		case json.Number:
			_, err := tv.Int64()
			return err == nil
		}
		return false
	case "array":
		_, ok := val.([]any)
		return ok
	case "object":
		_, ok := val.(map[string]any)
		return ok
	}
	return true
}

func reflectSameJSONKind(a, b any) bool {
	_, aStr := a.(string)
	_, bStr := b.(string)
	if aStr != bStr {
		return false
	}
	_, aBool := a.(bool)
	_, bBool := b.(bool)
	return aBool == bBool
}

// ============================================================================
// Round 57 F8: Security API Key Update/Bulk-Update, _query DSL, _privileges,
// Cache-Clear Fixes, and OIDC / SAML / Delegate-PKI / SSL
// ============================================================================

func securityNodesCacheClearResponse() map[string]any {
	return map[string]any{
		"_nodes":       map[string]any{"total": 1, "successful": 1, "failed": 0},
		"cluster_name": "apache-doris-search-cluster",
		"nodes":        map[string]any{"doris-fe-1": map[string]any{"name": "doris-fe-1"}},
	}
}

// handleSecurityRound57 intercepts Round 57 `/_security/*` endpoints before Round 56 / Round 49 handlers.
func (s *Server) handleSecurityRound57(w http.ResponseWriter, r *http.Request, segs []string) bool {
	if len(segs) < 2 {
		return false
	}

	switch segs[1] {
	case "user":
		// GET /_security/user/_privileges (must run before target username lookup!)
		if len(segs) == 3 && segs[2] == "_privileges" {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return true
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return true
			}
			s.mu.RLock()
			if callerP == nil || s.principalIsSuperuserLockedR67(callerP) {
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{
					"cluster": []string{"all"},
					"global":  []any{},
					"indices": []any{
						map[string]any{
							"names":                    []string{"*"},
							"privileges":               []string{"all"},
							"allow_restricted_indices": false,
						},
					},
					"applications":   []any{},
					"run_as":         []string{"*"},
					"remote_indices": []any{},
					"remote_cluster": []any{},
				})
				return true
			}
			roleMaps, isSuper := s.collectEffectiveRoleMapsLockedR67(callerP)
			if isSuper {
				s.mu.RUnlock()
				writeJSON(w, http.StatusOK, map[string]any{
					"cluster": []string{"all"},
					"global":  []any{},
					"indices": []any{
						map[string]any{
							"names":                    []string{"*"},
							"privileges":               []string{"all"},
							"allow_restricted_indices": false,
						},
					},
					"applications":   []any{},
					"run_as":         []string{"*"},
					"remote_indices": []any{},
					"remote_cluster": []any{},
				})
				return true
			}
			clusterPrivs := []string{}
			clusterSeen := make(map[string]bool)
			globalPrivs := []any{}
			runAsList := []string{}
			runAsSeen := make(map[string]bool)
			indicesPrivs := []any{}
			idxByKey := make(map[string]int)
			appPrivs := []any{}
			remoteIndices := []any{}
			remoteCluster := []any{}
			for _, rm := range roleMaps {
				for _, cp := range extractRolesListFromAnyR67(rm["cluster"]) {
					if !clusterSeen[cp] {
						clusterSeen[cp] = true
						clusterPrivs = append(clusterPrivs, cp)
					}
				}
				if gm, okG := rm["global"].(map[string]any); okG && len(gm) > 0 {
					globalPrivs = append(globalPrivs, deepCloneDocMap(gm))
				} else if gArr, okGA := rm["global"].([]any); okGA {
					for _, gItem := range gArr {
						globalPrivs = append(globalPrivs, deepCloneIngestValue(gItem))
					}
				}
				for _, ra := range extractRolesListFromAnyR67(rm["run_as"]) {
					if !runAsSeen[ra] {
						runAsSeen[ra] = true
						runAsList = append(runAsList, ra)
					}
				}
				for _, em := range extractIndexEntriesSliceR68(rm) {
					names := extractRolesListFromAnyR67(em["names"])
					privs := extractRolesListFromAnyR67(em["privileges"])
					keyNames := append([]string(nil), names...)
					keyPrivs := append([]string(nil), privs...)
					sort.Strings(keyNames)
					sort.Strings(keyPrivs)
					mergeKey := strings.Join(keyNames, ",") + "|" + strings.Join(keyPrivs, ",")

					var fsSlice []any
					if fs, hasFS := em["field_security"]; hasFS && fs != nil {
						switch fv := fs.(type) {
						case []any:
							for _, it := range fv {
								fsSlice = append(fsSlice, deepCloneIngestValue(it))
							}
						default:
							fsSlice = append(fsSlice, deepCloneIngestValue(fv))
						}
					}
					var qSlice []any
					if qv, hasQ := em["query"]; hasQ && qv != nil {
						switch qt := qv.(type) {
						case []any:
							qSlice = append(qSlice, qt...)
						case []string:
							for _, it := range qt {
								qSlice = append(qSlice, it)
							}
						case string:
							qSlice = append(qSlice, qt)
						default:
							if qb, err := json.Marshal(qt); err == nil {
								qSlice = append(qSlice, string(qb))
							}
						}
					}

					if existingIdx, found := idxByKey[mergeKey]; found {
						prev := indicesPrivs[existingIdx].(map[string]any)
						if len(fsSlice) > 0 {
							prevFS, _ := prev["field_security"].([]any)
							prev["field_security"] = append(prevFS, fsSlice...)
						}
						if len(qSlice) > 0 {
							prevQ, _ := prev["query"].([]any)
							prev["query"] = append(prevQ, qSlice...)
						}
					} else {
						ne := map[string]any{
							"names":      names,
							"privileges": privs,
						}
						if len(fsSlice) > 0 {
							ne["field_security"] = fsSlice
						}
						if len(qSlice) > 0 {
							ne["query"] = qSlice
						}
						idxByKey[mergeKey] = len(indicesPrivs)
						indicesPrivs = append(indicesPrivs, ne)
					}
				}
				if appArr, okA := rm["applications"].([]any); okA {
					for _, ent := range appArr {
						em, okM := ent.(map[string]any)
						if !okM || em == nil {
							continue
						}
						appName, _ := em["application"].(string)
						privs := extractRolesListFromAnyR67(em["privileges"])
						res := extractRolesListFromAnyR67(em["resources"])
						sort.Strings(privs)
						sort.Strings(res)
						mergedApp := false
						for _, existingAny := range appPrivs {
							ex := existingAny.(map[string]any)
							if ex["application"] != appName {
								continue
							}
							exPrivs := extractRolesListFromAnyR67(ex["privileges"])
							exRes := extractRolesListFromAnyR67(ex["resources"])
							if strings.Join(exRes, ",") == strings.Join(res, ",") {
								seenP := make(map[string]bool)
								var unionP []string
								for _, p := range append(append([]string(nil), exPrivs...), privs...) {
									if !seenP[p] {
										seenP[p] = true
										unionP = append(unionP, p)
									}
								}
								sort.Strings(unionP)
								ex["privileges"] = unionP
								mergedApp = true
								break
							}
							if strings.Join(exPrivs, ",") == strings.Join(privs, ",") {
								seenR := make(map[string]bool)
								var unionR []string
								for _, rName := range append(append([]string(nil), exRes...), res...) {
									if !seenR[rName] {
										seenR[rName] = true
										unionR = append(unionR, rName)
									}
								}
								sort.Strings(unionR)
								ex["resources"] = unionR
								mergedApp = true
								break
							}
						}
						if !mergedApp {
							appPrivs = append(appPrivs, map[string]any{
								"application": appName,
								"privileges":  privs,
								"resources":   res,
							})
						}
					}
				}
				if rIdxArr, okRI := rm["remote_indices"].([]any); okRI {
					for _, ent := range rIdxArr {
						remoteIndices = append(remoteIndices, deepCloneIngestValue(ent))
					}
				}
				if rClArr, okRC := rm["remote_cluster"].([]any); okRC {
					for _, ent := range rClArr {
						remoteCluster = append(remoteCluster, deepCloneIngestValue(ent))
					}
				}
			}
			sort.Strings(clusterPrivs)
			sort.Strings(runAsList)
			s.mu.RUnlock()
			resp := map[string]any{
				"cluster":      clusterPrivs,
				"global":       globalPrivs,
				"indices":      indicesPrivs,
				"applications": appPrivs,
				"run_as":       runAsList,
			}
			if len(remoteIndices) > 0 {
				resp["remote_indices"] = remoteIndices
			}
			if len(remoteCluster) > 0 {
				resp["remote_cluster"] = remoteCluster
			}
			writeJSON(w, http.StatusOK, resp)
			return true
		}

	case "privilege":
		// POST /_security/privilege/{app}/_clear_cache (must run BEFORE privilege creation!)
		if len(segs) == 4 && segs[3] == "_clear_cache" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, securityNodesCacheClearResponse())
			return true
		}

	case "service":
		// POST /_security/service/{ns}/{svc}/credential/token/{name}/_clear_cache
		// or POST /_security/service/{ns}/{svc}/_clear_cache
		if (len(segs) == 8 && segs[4] == "credential" && segs[5] == "token" && segs[7] == "_clear_cache") ||
			(len(segs) == 5 && segs[4] == "_clear_cache") {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			s.bumpSecurityEpoch()
			writeJSON(w, http.StatusOK, securityNodesCacheClearResponse())
			return true
		}

	case "api_key":
		// POST /_security/api_key/_bulk_update
		if len(segs) == 3 && segs[2] == "_bulk_update" {
			if r.Method != http.MethodPost && r.Method != http.MethodPut {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return true
			}
			body, ok := parseJSONBody(w, r)
			if !ok {
				return true
			}
			rawIDs, hasIDs := body["ids"].([]any)
			if !hasIDs || len(rawIDs) == 0 {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [ids] must not be empty;")
				return true
			}
			hasRD := false
			var newRD any
			if rd, exists := body["role_descriptors"]; exists {
				hasRD = true
				newRD = rd
			}
			hasMeta := false
			var newMeta any
			if md, exists := body["metadata"]; exists {
				hasMeta = true
				newMeta = md
			}

			updatedIDs := make([]string, 0)
			noopIDs := make([]string, 0)
			errDetails := make([]any, 0)

			basicUserBulk := s.snapshotBasicAuthUserR87()
			s.mu.Lock()
			for _, rawID := range rawIDs {
				idStr := strings.TrimSpace(fmt.Sprintf("%v", rawID))
				if idStr == "" {
					continue
				}
				if !s.callerCanManageAllAPIKeysLockedR68(callerP) {
					kObj, exists := s.securityAPIKeys[idStr]
					if !exists || kObj == nil {
						errDetails = append(errDetails, map[string]any{
							"type":   "security_exception",
							"reason": fmt.Sprintf("action [cluster:admin/xpack/security/api_key/update] is unauthorized for user [%s]", callerP.username),
						})
						continue
					}
					kOwner, _ := kObj["username"].(string)
					if okAuth, authErrMsg := s.authorizeAPIKeyUpdateLockedR78(callerP, kOwner, hasRD, newRD); !okAuth {
						errDetails = append(errDetails, map[string]any{
							"type":   "security_exception",
							"reason": authErrMsg,
						})
						continue
					}
				}
				kObj, exists := s.securityAPIKeys[idStr]
				if !exists || kObj == nil {
					errDetails = append(errDetails, map[string]any{
						"type":   "resource_not_found_exception",
						"reason": fmt.Sprintf("api_key [%s] not found", idStr),
					})
					continue
				}
				if kt, _ := kObj["type"].(string); strings.EqualFold(kt, "cross_cluster") {
					errDetails = append(errDetails, map[string]any{
						"type":   "illegal_argument_exception",
						"reason": fmt.Sprintf("Cannot update cross-cluster API key [%s]", idStr),
					})
					continue
				}
				kOwner, _ := kObj["username"].(string)
				if okAuth, authErrMsg := s.authorizeAPIKeyUpdateLockedR78(callerP, kOwner, hasRD, newRD); !okAuth {
					errDetails = append(errDetails, map[string]any{
						"type":   "security_exception",
						"reason": authErrMsg,
					})
					continue
				}
				if inv, _ := kObj["invalidated"].(bool); inv {
					errDetails = append(errDetails, map[string]any{
						"type":   "illegal_argument_exception",
						"reason": fmt.Sprintf("Cannot update invalidated API key [%s]", idStr),
					})
					continue
				}
				_, nextSnap := s.computeAPIKeyOwnerLimitedByLockedR68(kOwner, basicUserBulk)
				prevSnap, _ := kObj["__owner_roles_snapshot"].(string)
				rolesChanged := prevSnap != "" && nextSnap != prevSnap
				if !hasRD && !hasMeta && !rolesChanged {
					noopIDs = append(noopIDs, idStr)
					continue
				}
				if hasRD {
					normRD := normalizeAPIKeyRoleDescriptorsR68(newRD)
					isRestrictedKeyCaller := callerP != nil && strings.EqualFold(callerP.authType, "api_key") && (len(callerP.roleDescriptors) > 0 || callerP.hasRoleDescriptors)
					isCrossOwner := callerP != nil && kOwner != callerP.username
					keepFlag := len(normRD) > 0
					if (isRestrictedKeyCaller || isCrossOwner) && len(normRD) > 0 {
						callerEffMaps, callerEffSuper := s.collectEffectiveRoleMapsLockedR67(callerP)
						if !callerEffSuper {
							normRD = s.intersectRoleDescriptorMapWithMapsLockedR85(normRD, callerEffMaps)
							keepFlag = true
						}
					}
					kObj["role_descriptors"] = normRD
					kObj["__has_role_descriptors"] = keepFlag
				}
				if hasMeta {
					kObj["metadata"] = deepCloneIngestValue(newMeta)
				}
				kObj["__owner_roles_snapshot"] = nextSnap
				updatedIDs = append(updatedIDs, idStr)
			}
			persistedKeys := make(map[string]map[string]any, len(updatedIDs))
			for _, idStr := range updatedIDs {
				if kObj := s.securityAPIKeys[idStr]; kObj != nil {
					persistedKeys[idStr] = deepCloneDocMap(kObj)
				}
			}
			s.mu.Unlock()
			for idStr, kObj := range persistedKeys {
				s.persistSecurityAPIKeyCatalogR71(r.Context(), idStr, kObj)
			}
			if len(updatedIDs) > 0 {
				s.bumpSecurityEpoch()
			}

			writeJSON(w, http.StatusOK, map[string]any{
				"updated":       updatedIDs,
				"noops":         noopIDs,
				"error_count":   len(errDetails),
				"error_details": errDetails,
				"errors":        len(errDetails) > 0,
			})
			return true
		}

		if len(segs) == 3 && segs[2] == "_query" {
			s.handleSecurityQueryDSL(w, r, "api_key")
			return true
		}

		// PUT/POST /_security/api_key/{id}
		if len(segs) == 3 && segs[2] != "_grant" && segs[2] != "grant" {
			if r.Method != http.MethodPut && r.Method != http.MethodPost {
				writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
				return true
			}
			callerP, configured, authSt, authReason := s.requestPrincipalAndConfiguredR67(r)
			if configured && callerP == nil {
				writeESError(w, authSt, "security_exception", authReason)
				return true
			}
			keyID := strings.TrimSpace(segs[2])
			var body map[string]any
			if r.ContentLength != 0 {
				var ok bool
				body, ok = parseJSONBody(w, r)
				if !ok {
					return true
				}
			}
			if body == nil {
				body = map[string]any{}
			}
			rawRD, hasRD := body["role_descriptors"]
			basicUserPut := s.snapshotBasicAuthUserR87()
			s.mu.Lock()
			if !s.callerCanManageAllAPIKeysLockedR68(callerP) {
				kObjPre, existsPre := s.securityAPIKeys[keyID]
				if !existsPre || kObjPre == nil {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:admin/xpack/security/api_key/update] is unauthorized for user [%s]", callerP.username))
					return true
				}
				kOwnerPre, _ := kObjPre["username"].(string)
				if okAuth, authErrMsg := s.authorizeAPIKeyUpdateLockedR78(callerP, kOwnerPre, hasRD, rawRD); !okAuth {
					s.mu.Unlock()
					writeESError(w, http.StatusForbidden, "security_exception", authErrMsg)
					return true
				}
			}
			kObj, exists := s.securityAPIKeys[keyID]
			if !exists || kObj == nil {
				s.mu.Unlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("api_key [%s] not found", keyID))
				return true
			}
			if kt, _ := kObj["type"].(string); strings.EqualFold(kt, "cross_cluster") {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot update cross-cluster API key [%s]", keyID))
				return true
			}
			kOwner, _ := kObj["username"].(string)
			if okAuth, authErrMsg := s.authorizeAPIKeyUpdateLockedR78(callerP, kOwner, hasRD, rawRD); !okAuth {
				s.mu.Unlock()
				writeESError(w, http.StatusForbidden, "security_exception", authErrMsg)
				return true
			}
			if inv, _ := kObj["invalidated"].(bool); inv {
				s.mu.Unlock()
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("Cannot update invalidated API key [%s]", keyID))
				return true
			}
			changed := false
			if hasRD {
				normRD := normalizeAPIKeyRoleDescriptorsR68(rawRD)
				isRestrictedKeyCaller := callerP != nil && strings.EqualFold(callerP.authType, "api_key") && (len(callerP.roleDescriptors) > 0 || callerP.hasRoleDescriptors)
				isCrossOwner := callerP != nil && kOwner != callerP.username
				keepFlag := len(normRD) > 0
				if (isRestrictedKeyCaller || isCrossOwner) && len(normRD) > 0 {
					callerEffMaps, callerEffSuper := s.collectEffectiveRoleMapsLockedR67(callerP)
					if !callerEffSuper {
						normRD = s.intersectRoleDescriptorMapWithMapsLockedR85(normRD, callerEffMaps)
						keepFlag = true
					}
				}
				kObj["role_descriptors"] = normRD
				kObj["__has_role_descriptors"] = keepFlag
				changed = true
			}
			if md, hasMeta := body["metadata"]; hasMeta {
				kObj["metadata"] = deepCloneIngestValue(md)
				changed = true
			}
			_, nextSnap := s.computeAPIKeyOwnerLimitedByLockedR68(kOwner, basicUserPut)
			prevSnap, _ := kObj["__owner_roles_snapshot"].(string)
			if prevSnap != "" && nextSnap != prevSnap {
				changed = true
			}
			kObj["__owner_roles_snapshot"] = nextSnap
			var persistedKey map[string]any
			if changed {
				persistedKey = deepCloneDocMap(kObj)
			}
			s.mu.Unlock()
			if persistedKey != nil {
				s.persistSecurityAPIKeyCatalogR71(r.Context(), keyID, persistedKey)
			}
			if changed {
				s.bumpSecurityEpoch()
			}
			writeJSON(w, http.StatusOK, map[string]any{"updated": changed})
			return true
		}

	case "_query":
		if len(segs) == 3 && (segs[2] == "api_key" || segs[2] == "user" || segs[2] == "role") {
			s.handleSecurityQueryDSL(w, r, segs[2])
			return true
		}

	case "oidc":
		s.handleSecurityOIDC(w, r, segs)
		return true

	case "saml":
		s.handleSecuritySAML(w, r, segs)
		return true

	case "delegate_pki":
		s.handleSecurityDelegatePKI(w, r, segs)
		return true

	case "ssl":
		if len(segs) == 3 && segs[2] == "certificates" {
			s.handleSSLCertificates(w, r)
			return true
		}
	}

	return false
}

// handleSecurityQueryDSL implements `POST/GET /_security/_query/{api_key,user,role}` with Query DSL, sort, from, size (F8.2).
func (s *Server) handleSecurityQueryDSL(w http.ResponseWriter, r *http.Request, entity string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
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

	var callerP *securityPrincipalR67
	if entity == "api_key" {
		var configured bool
		var authSt int
		var authReason string
		callerP, configured, authSt, authReason = s.requestPrincipalAndConfiguredR67(r)
		if configured && callerP == nil {
			writeESError(w, authSt, "security_exception", authReason)
			return
		}
	}

	from, size := parseFromSizePagination(r, 100)
	if body != nil {
		if fv, okF := toInt64(body["from"]); okF && fv >= 0 {
			from = int(fv)
		}
		if sv, okS := toInt64(body["size"]); okS && sv >= 0 {
			size = int(sv)
		}
	}
	withProfileUID := isTruthyBoolQueryParam(r, "with_profile_uid")
	if bwp, okB := body["with_profile_uid"].(bool); okB {
		withProfileUID = bwp
	}
	withLimitedBy := isTruthyBoolQueryParam(r, "with_limited_by")
	if blb, okLB := body["with_limited_by"].(bool); okLB {
		withLimitedBy = blb
	}

	var candidates []map[string]any
	var defaultSortKey, outKey string

	basicUserQ := s.snapshotBasicAuthUserR87()
	s.mu.RLock()
	switch entity {
	case "api_key":
		canManageAll := s.callerCanReadAllAPIKeysLockedR79(callerP)
		if withLimitedBy && callerP != nil && strings.EqualFold(callerP.authType, "api_key") && !canManageAll {
			s.mu.RUnlock()
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [cluster:admin/xpack/security/api_key/query] is unauthorized for api key [%s]", callerP.apiKeyID))
			return
		}
		defaultSortKey = "id"
		outKey = "api_keys"
		for _, kObj := range s.securityAPIKeys {
			if kObj == nil {
				continue
			}
			if !canManageAll && callerP != nil && kObj["username"] != callerP.username {
				continue
			}
			san := cloneSanitizedSecurityAPIKeyR66(kObj)
			if _, hasRD := san["role_descriptors"]; !hasRD || san["role_descriptors"] == nil {
				san["role_descriptors"] = map[string]any{}
			}
			delete(san, "__owner_roles_snapshot")
			if withLimitedBy && kObj["type"] != "cross_cluster" {
				kOwner, _ := kObj["username"].(string)
				limBy, _ := s.computeAPIKeyOwnerLimitedByLockedR68(kOwner, basicUserQ)
				san["limited_by"] = limBy
			}
			candidates = append(candidates, san)
		}
	case "user":
		defaultSortKey = "username"
		outKey = "users"
		userMap := make(map[string]map[string]any, len(s.securityUsers))
		for uName, uObj := range s.securityUsers {
			if uObj != nil {
				cp := cloneSanitizedSecurityUserR66(uObj)
				cp["username"] = uName
				userMap[uName] = cp
			}
		}
		for uName, cp := range userMap {
			if withProfileUID {
				cp["profile_uid"] = securityProfileUIDForUsernameR68(uName)
			}
			candidates = append(candidates, cp)
		}
	case "role":
		defaultSortKey = "name"
		outKey = "roles"
		roleMap := make(map[string]map[string]any, len(s.securityRoles))
		for rName, rObj := range s.securityRoles {
			if rObj != nil {
				cp := deepCloneDocMap(rObj)
				cp["name"] = rName
				roleMap[rName] = cp
			}
		}
		for _, cp := range roleMap {
			candidates = append(candidates, cp)
		}
	}
	s.mu.RUnlock()

	var queryDSL map[string]any
	if body != nil {
		if qm, okQ := body["query"].(map[string]any); okQ {
			queryDSL = qm
		} else if body["query"] != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", "[query] must be an object")
			return
		}
	}

	matched := make([]map[string]any, 0, len(candidates))
	for _, item := range candidates {
		okMatch, qErr := evalSecurityDocQueryDSL(item, queryDSL)
		if qErr != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", qErr.Error())
			return
		}
		if okMatch {
			matched = append(matched, item)
		}
	}

	sort.Slice(matched, func(i, j int) bool {
		return fmt.Sprintf("%v", matched[i][defaultSortKey]) < fmt.Sprintf("%v", matched[j][defaultSortKey])
	})
	sortSpecs := parseSecuritySortSpecs(body["sort"], defaultSortKey)
	compareSecuritySortVal := func(a, b any) int {
		if fA, errA := strconv.ParseFloat(fmt.Sprintf("%v", a), 64); errA == nil {
			if fB, errB := strconv.ParseFloat(fmt.Sprintf("%v", b), 64); errB == nil {
				if fA < fB {
					return -1
				}
				if fA > fB {
					return 1
				}
				return 0
			}
		}
		return compareESQLValues(a, b)
	}
	sort.SliceStable(matched, func(i, j int) bool {
		for _, sp := range sortSpecs {
			vi := lookupSecurityDocField(matched[i], sp.field)
			vj := lookupSecurityDocField(matched[j], sp.field)
			cmp := compareSecuritySortVal(vi, vj)
			if cmp == 0 {
				continue
			}
			if sp.desc {
				return cmp > 0
			}
			return cmp < 0
		}
		return false
	})

	startIdx := from
	if sa, okSA := body["search_after"].([]any); okSA && len(sa) > 0 {
		startIdx = len(matched)
		for idx, doc := range matched {
			after := false
			for si, sp := range sortSpecs {
				if si >= len(sa) {
					break
				}
				vi := lookupSecurityDocField(doc, sp.field)
				cmp := compareSecuritySortVal(vi, sa[si])
				if cmp == 0 {
					continue
				}
				if (!sp.desc && cmp > 0) || (sp.desc && cmp < 0) {
					after = true
				}
				break
			}
			if after {
				startIdx = idx
				break
			}
		}
	}

	total := len(matched)
	page := make([]any, 0)
	for i := startIdx; i < total && len(page) < size; i++ {
		page = append(page, matched[i])
	}

	respObj := map[string]any{
		"total": total,
		"count": len(page),
		outKey:  page,
	}
	var rawAggs map[string]any
	if body != nil {
		if am, ok := body["aggs"].(map[string]any); ok {
			rawAggs = am
		} else if am, ok := body["aggregations"].(map[string]any); ok {
			rawAggs = am
		}
	}
	if len(rawAggs) > 0 {
		aggsOut := evalSecurityQueryAggsR68(matched, rawAggs)
		if len(aggsOut) > 0 {
			respObj["aggregations"] = aggsOut
		}
	}
	writeJSON(w, http.StatusOK, respObj)
}

func evalSecurityQueryAggsR68(docs []map[string]any, rawAggs map[string]any) map[string]any {
	out := make(map[string]any)
	for aggName, specAny := range rawAggs {
		specMap, ok := specAny.(map[string]any)
		if !ok || specMap == nil {
			continue
		}
		if comp, okC := specMap["composite"].(map[string]any); okC {
			sources, _ := comp["sources"].([]any)
			type srcDef struct {
				keyName string
				field   string
			}
			var defs []srcDef
			for _, sItem := range sources {
				sm, okSM := sItem.(map[string]any)
				if !okSM {
					continue
				}
				for kn, kv := range sm {
					km, _ := kv.(map[string]any)
					if tm, okT := km["terms"].(map[string]any); okT {
						f, _ := tm["field"].(string)
						defs = append(defs, srcDef{keyName: kn, field: f})
					}
				}
			}
			type bucketRec struct {
				tupleKey string
				keyObj   map[string]any
				count    int
			}
			bMap := make(map[string]*bucketRec)
			for _, doc := range docs {
				keyObj := make(map[string]any, len(defs))
				keyParts := make([]string, len(defs))
				allPresent := true
				for i, d := range defs {
					v := lookupSecurityDocField(doc, d.field)
					if v == nil {
						allPresent = false
						break
					}
					keyObj[d.keyName] = v
					keyParts[i] = fmt.Sprintf("%v", v)
				}
				if !allPresent {
					continue
				}
				tk := strings.Join(keyParts, "\x00")
				if bMap[tk] == nil {
					bMap[tk] = &bucketRec{tupleKey: tk, keyObj: keyObj}
				}
				bMap[tk].count++
			}
			recs := make([]*bucketRec, 0, len(bMap))
			for _, br := range bMap {
				recs = append(recs, br)
			}
			sort.Slice(recs, func(i, j int) bool {
				return recs[i].tupleKey < recs[j].tupleKey
			})
			compSize := 10
			if sv, okS := toInt64(comp["size"]); okS && sv > 0 {
				compSize = int(sv)
			}
			if len(recs) > compSize {
				recs = recs[:compSize]
			}
			buckets := make([]any, 0, len(recs))
			for _, br := range recs {
				buckets = append(buckets, map[string]any{
					"key":       br.keyObj,
					"doc_count": br.count,
				})
			}
			compOut := map[string]any{"buckets": buckets}
			if len(recs) > 0 {
				compOut["after_key"] = recs[len(recs)-1].keyObj
			}
			out[aggName] = compOut
		}
	}
	return out
}

type securitySortSpec struct {
	field string
	desc  bool
}

func parseSecuritySortSpecs(raw any, defaultField string) []securitySortSpec {
	var specs []securitySortSpec
	parseOne := func(item any) {
		switch tv := item.(type) {
		case string:
			if strings.TrimSpace(tv) != "" {
				specs = append(specs, securitySortSpec{field: strings.TrimSpace(tv), desc: false})
			}
		case map[string]any:
			for k, v := range tv {
				desc := false
				switch ov := v.(type) {
				case string:
					desc = strings.EqualFold(strings.TrimSpace(ov), "desc")
				case map[string]any:
					if ord, ok := ov["order"].(string); ok {
						desc = strings.EqualFold(strings.TrimSpace(ord), "desc")
					}
				}
				specs = append(specs, securitySortSpec{field: k, desc: desc})
			}
		}
	}
	switch rv := raw.(type) {
	case []any:
		for _, it := range rv {
			parseOne(it)
		}
	case string, map[string]any:
		parseOne(rv)
	}
	if len(specs) == 0 && defaultField != "" {
		specs = append(specs, securitySortSpec{field: defaultField, desc: false})
	}
	return specs
}

func lookupSecurityDocField(doc map[string]any, field string) any {
	clean := strings.TrimSuffix(field, ".keyword")
	if v, ok := doc[clean]; ok {
		return v
	}
	parts := strings.Split(clean, ".")
	var cur any = doc
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok || m == nil {
			return nil
		}
		cur = m[p]
	}
	return cur
}

func extractSecurityFieldValues(doc map[string]any, field string) []any {
	val := lookupSecurityDocField(doc, field)
	if val == nil {
		return nil
	}
	switch tv := val.(type) {
	case []any:
		return tv
	case []string:
		out := make([]any, len(tv))
		for i, s := range tv {
			out[i] = s
		}
		return out
	default:
		return []any{val}
	}
}

func evalSecurityDocQueryDSL(doc map[string]any, q map[string]any) (bool, error) {
	if len(q) == 0 {
		return true, nil
	}
	for clause, rawSpec := range q {
		switch clause {
		case "match_all":
			continue
		case "match_none":
			return false, nil
		case "exists":
			em, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[exists] query malformed")
			}
			f, _ := em["field"].(string)
			vals := extractSecurityFieldValues(doc, f)
			if len(vals) == 0 {
				return false, nil
			}
		case "term":
			tm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[term] query malformed")
			}
			for field, target := range tm {
				expected := target
				caseInsensitive := false
				if sub, okM := target.(map[string]any); okM {
					expected = sub["value"]
					caseInsensitive, _ = sub["case_insensitive"].(bool)
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					if caseInsensitive {
						if strings.EqualFold(fmt.Sprintf("%v", dv), fmt.Sprintf("%v", expected)) {
							matched = true
							break
						}
					} else if fmt.Sprintf("%v", dv) == fmt.Sprintf("%v", expected) {
						matched = true
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "terms":
			tm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[terms] query malformed")
			}
			for field, rawList := range tm {
				if field == "boost" {
					continue
				}
				list, okL := rawList.([]any)
				if !okL {
					return false, fmt.Errorf("[terms] field [%s] requires an array", field)
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					for _, tv := range list {
						if fmt.Sprintf("%v", dv) == fmt.Sprintf("%v", tv) {
							matched = true
							break
						}
					}
					if matched {
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "prefix":
			pm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[prefix] query malformed")
			}
			for field, target := range pm {
				pfx := ""
				ci := false
				switch tv := target.(type) {
				case string:
					pfx = tv
				case map[string]any:
					pfx, _ = tv["value"].(string)
					ci, _ = tv["case_insensitive"].(bool)
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					ds := fmt.Sprintf("%v", dv)
					if ci {
						if strings.HasPrefix(strings.ToLower(ds), strings.ToLower(pfx)) {
							matched = true
							break
						}
					} else if strings.HasPrefix(ds, pfx) {
						matched = true
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "wildcard":
			wm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[wildcard] query malformed")
			}
			for field, target := range wm {
				pat := ""
				ci := false
				switch tv := target.(type) {
				case string:
					pat = tv
				case map[string]any:
					pat, _ = tv["value"].(string)
					if pat == "" {
						pat, _ = tv["wildcard"].(string)
					}
					ci, _ = tv["case_insensitive"].(bool)
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					ds := fmt.Sprintf("%v", dv)
					if ci {
						if matchWildcardPattern(strings.ToLower(pat), strings.ToLower(ds)) {
							matched = true
							break
						}
					} else if matchWildcardPattern(pat, ds) {
						matched = true
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "match":
			mm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[match] query malformed")
			}
			for field, target := range mm {
				qStr := ""
				switch tv := target.(type) {
				case string:
					qStr = tv
				case map[string]any:
					qStr = fmt.Sprintf("%v", tv["query"])
				default:
					qStr = fmt.Sprintf("%v", tv)
				}
				tokens := strings.Fields(strings.ToLower(qStr))
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					dl := strings.ToLower(fmt.Sprintf("%v", dv))
					for _, tk := range tokens {
						if strings.Contains(dl, tk) {
							matched = true
							break
						}
					}
					if matched {
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "range":
			rm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[range] query malformed")
			}
			for field, rawBounds := range rm {
				bm, okB := rawBounds.(map[string]any)
				if !okB {
					return false, fmt.Errorf("[range] bounds must be an object")
				}
				vals := extractSecurityFieldValues(doc, field)
				matched := false
				for _, dv := range vals {
					okVal := true
					if b, has := bm["gt"]; has && compareESQLValues(dv, b) <= 0 {
						okVal = false
					}
					if b, has := bm["gte"]; has && compareESQLValues(dv, b) < 0 {
						okVal = false
					}
					if b, has := bm["lt"]; has && compareESQLValues(dv, b) >= 0 {
						okVal = false
					}
					if b, has := bm["lte"]; has && compareESQLValues(dv, b) > 0 {
						okVal = false
					}
					if okVal {
						matched = true
						break
					}
				}
				if !matched {
					return false, nil
				}
			}
		case "bool":
			bm, ok := rawSpec.(map[string]any)
			if !ok {
				return false, fmt.Errorf("[bool] query malformed")
			}
			extractClauseList := func(v any) ([]map[string]any, error) {
				if v == nil {
					return nil, nil
				}
				switch tv := v.(type) {
				case map[string]any:
					return []map[string]any{tv}, nil
				case []any:
					out := make([]map[string]any, 0, len(tv))
					for _, it := range tv {
						m, okM := it.(map[string]any)
						if !okM {
							return nil, fmt.Errorf("bool sub-clause must be an object")
						}
						out = append(out, m)
					}
					return out, nil
				default:
					return nil, fmt.Errorf("bool clause must be an object or array")
				}
			}
			for _, reqKey := range []string{"must", "filter"} {
				list, err := extractClauseList(bm[reqKey])
				if err != nil {
					return false, err
				}
				for _, subQ := range list {
					okSub, err := evalSecurityDocQueryDSL(doc, subQ)
					if err != nil || !okSub {
						return false, err
					}
				}
			}
			mustNotList, err := extractClauseList(bm["must_not"])
			if err != nil {
				return false, err
			}
			for _, subQ := range mustNotList {
				okSub, err := evalSecurityDocQueryDSL(doc, subQ)
				if err != nil {
					return false, err
				}
				if okSub {
					return false, nil
				}
			}
			shouldList, err := extractClauseList(bm["should"])
			if err != nil {
				return false, err
			}
			if len(shouldList) > 0 {
				minShould := 1
				if bm["must"] != nil || bm["filter"] != nil {
					minShould = 0
				}
				if msm, okMSM := toInt64(bm["minimum_should_match"]); okMSM {
					minShould = int(msm)
				}
				matchedShould := 0
				for _, subQ := range shouldList {
					okSub, err := evalSecurityDocQueryDSL(doc, subQ)
					if err != nil {
						return false, err
					}
					if okSub {
						matchedShould++
					}
				}
				if matchedShould < minShould {
					return false, nil
				}
			}
		default:
			return false, fmt.Errorf("unknown query [%s]", clause)
		}
	}
	return true, nil
}

func (s *Server) handleSecurityOIDC(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) != 3 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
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
	realm, _ := body["realm"].(string)
	if strings.TrimSpace(realm) == "" {
		realm = "oidc1"
	}

	switch segs[2] {
	case "prepare":
		state := "oidc_state_" + randomCryptoTokenB64R67(24)
		nonce := "oidc_nonce_" + randomCryptoTokenB64R67(24)
		if st, okS := body["state"].(string); okS && strings.TrimSpace(st) != "" {
			state = strings.TrimSpace(st)
		}
		if nc, okN := body["nonce"].(string); okN && strings.TrimSpace(nc) != "" {
			nonce = strings.TrimSpace(nc)
		}
		s.mu.Lock()
		if s.securitySessions == nil {
			s.securitySessions = make(map[string]map[string]any)
		}
		if _, existed := s.securitySessions[state]; !existed {
			evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
		}
		s.securitySessions[state] = map[string]any{
			"type":       "oidc",
			"state":      state,
			"nonce":      nonce,
			"realm":      realm,
			"created_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect": fmt.Sprintf("https://oidc.example.com/authorize?response_type=code&state=%s&nonce=%s", state, nonce),
			"state":    state,
			"nonce":    nonce,
			"realm":    realm,
		})

	case "authenticate":
		redirectURI, _ := body["redirect_uri"].(string)
		code, _ := body["code"].(string)
		if strings.TrimSpace(redirectURI) == "" && strings.TrimSpace(code) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [redirect_uri] is required;")
			return
		}
		state, _ := body["state"].(string)
		tok := "oidc_" + randomCryptoTokenB64R67(32)
		ref := "oidcref_" + randomCryptoTokenB64R67(32)
		tokHash := sha256HexStrR67(tok)
		s.mu.Lock()
		if s.securitySessions == nil {
			s.securitySessions = make(map[string]map[string]any)
		}
		evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
		s.securitySessions["oidc:"+tokHash] = map[string]any{
			"type":       "oidc_token",
			"token_hash": tokHash,
			"state":      state,
			"realm":      realm,
			"username":   "elastic",
			"created_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		s.mu.Unlock()
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  tok,
			"type":          "Bearer",
			"expires_in":    1200,
			"refresh_token": ref,
			"username":      "elastic",
		})

	case "logout":
		tok, _ := body["token"].(string)
		if strings.TrimSpace(tok) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [token] is required;")
			return
		}
		trimmedTok := strings.TrimSpace(tok)
		tokHash := sha256HexStrR67(trimmedTok)
		s.mu.Lock()
		delete(s.securitySessions, "oidc:"+tokHash)
		delete(s.securitySessions, trimmedTok)
		s.mu.Unlock()
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect": "https://oidc.example.com/end_session",
		})

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func (s *Server) handleSecuritySAML(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 3 || len(segs) > 4 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	action := segs[2]
	if action == "metadata" {
		if r.Method != http.MethodPost && r.Method != http.MethodGet {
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
		realmName := ""
		if len(segs) == 4 {
			realmName = strings.TrimSpace(segs[3])
		}
		if realmName == "" {
			realmName, _ = body["realm_name"].(string)
		}
		if realmName == "" {
			realmName = strings.TrimSpace(r.URL.Query().Get("realm_name"))
		}
		if strings.TrimSpace(realmName) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [realm_name] is required;")
			return
		}
		xmlStr := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://doris-es-proxy/%s"/>`, html.EscapeString(realmName))
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"metadata": xmlStr})
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=UTF-8")
		w.WriteHeader(http.StatusOK)
		// #nosec G705 -- SAML EntityDescriptor XML response with html.EscapeString-escaped entityID and application/xml Content-Type
		_, _ = w.Write([]byte(xmlStr))
		return
	}

	if len(segs) != 3 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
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
	realm, _ := body["realm"].(string)
	if strings.TrimSpace(realm) == "" {
		realm = "saml1"
	}

	switch action {
	case "prepare":
		reqID := "saml_req_" + randomCryptoTokenB64R67(24)
		s.mu.Lock()
		if s.securitySessions == nil {
			s.securitySessions = make(map[string]map[string]any)
		}
		evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
		s.securitySessions[reqID] = map[string]any{
			"type":       "saml",
			"id":         reqID,
			"realm":      realm,
			"created_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect": fmt.Sprintf("https://idp.example.com/sso/saml?SAMLRequest=%s", reqID),
			"id":       reqID,
			"realm":    realm,
		})

	case "authenticate":
		content, _ := body["content"].(string)
		if strings.TrimSpace(content) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [content] is required;")
			return
		}
		tok := "saml_" + randomCryptoTokenB64R67(32)
		ref := "samlref_" + randomCryptoTokenB64R67(32)
		tokHash := sha256HexStrR67(tok)
		s.mu.Lock()
		if s.securitySessions == nil {
			s.securitySessions = make(map[string]map[string]any)
		}
		evictFIFOEntriesLockedR67(s.securitySessions, maxAdminStoreEntriesR67)
		s.securitySessions["saml:"+tokHash] = map[string]any{
			"type":       "saml_token",
			"token_hash": tokHash,
			"realm":      realm,
			"username":   "elastic",
			"created_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		s.mu.Unlock()
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  tok,
			"type":          "Bearer",
			"expires_in":    1200,
			"refresh_token": ref,
			"username":      "elastic",
			"roles":         []string{"superuser"},
			"realm":         realm,
		})

	case "logout":
		tok, _ := body["token"].(string)
		if strings.TrimSpace(tok) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [token] is required;")
			return
		}
		trimmedTok := strings.TrimSpace(tok)
		tokHash := sha256HexStrR67(trimmedTok)
		s.mu.Lock()
		delete(s.securitySessions, "saml:"+tokHash)
		delete(s.securitySessions, trimmedTok)
		s.mu.Unlock()
		s.bumpSecurityEpoch()
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect": "https://idp.example.com/sso/slo",
		})

	case "invalidate":
		content, _ := body["content"].(string)
		qs, _ := body["query_string"].(string)
		if strings.TrimSpace(content) == "" && strings.TrimSpace(qs) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: either [content] or [query_string] must be specified;")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"redirect":    "https://idp.example.com/sso/slo_response",
			"invalidated": 1,
			"realm":       realm,
		})

	case "complete_logout":
		ensureESCompatHeaders(w, r)
		w.WriteHeader(http.StatusOK)

	default:
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
	}
}

func (s *Server) handleSecurityDelegatePKI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) != 2 {
		writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	subjectDN, _ := body["subject_dn"].(string)
	hasChain := body["x509_certificate_chain"] != nil
	if strings.TrimSpace(subjectDN) == "" && !hasChain {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: [subject_dn] or [x509_certificate_chain] is required;")
		return
	}
	username := "pki-user"
	for _, part := range strings.Split(subjectDN, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToUpper(part), "CN=") {
			if cn := strings.TrimSpace(part[3:]); cn != "" {
				username = cn
			}
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": fmt.Sprintf("doris-pki-token-%d", time.Now().UTC().UnixNano()),
		"type":         "Bearer",
		"expires_in":   1200,
		"username":     username,
	})
}

// ============================================================================
// Round 57 F9: Fleet Secrets, /_capabilities, /_ingest/_simulate,
// /_scripts/{_context,_languages}, Rethrottle, Freeze/Unfreeze, Synced Flush & Migration
// ============================================================================

// handleFleetSecretsRound57 implements `POST /_fleet/secret[s]`, `GET /_fleet/secret[s]/{id}`, `DELETE /_fleet/secret[s]/{id}` (F9.1).
func (s *Server) handleFleetSecretsRound57(w http.ResponseWriter, r *http.Request, segs []string) {
	// segs: ["_fleet", "secret"|"secrets"] or ["_fleet", "secret"|"secrets", "{id}"]
	if len(segs) == 2 {
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBody(w, r)
		if !ok {
			return
		}
		valStr, hasVal := body["value"].(string)
		if !hasVal || valStr == "" {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception", "secret [value] is required")
			return
		}
		nowISO := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
		s.mu.Lock()
		if s.fleetSecrets == nil {
			s.fleetSecrets = make(map[string]map[string]any)
		}
		secID := ""
		if reqID, okID := body["id"].(string); okID && strings.TrimSpace(reqID) != "" {
			secID = strings.TrimSpace(reqID)
		} else {
			secID = "fleet-secret-" + randomCryptoTokenB64R67(12)
		}
		for s.fleetSecrets[secID] != nil {
			secID = "fleet-secret-" + randomCryptoTokenB64R67(12)
		}
		if len(s.fleetSecrets) >= maxAdminStoreEntriesR67 {
			s.mu.Unlock()
			writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "fleet secret store limit reached")
			return
		}
		entry := map[string]any{
			"id":         secID,
			"created_at": nowISO,
			"__value":    valStr,
		}
		if ns, okNS := body["namespace"].(string); okNS && ns != "" {
			entry["namespace"] = ns
		}
		s.fleetSecrets[secID] = entry
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"id":         secID,
			"created_at": nowISO,
		})
		return
	}

	if len(segs) == 3 {
		secID := strings.TrimSpace(segs[2])
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			entry, exists := s.fleetSecrets[secID]
			var cp map[string]any
			if exists && entry != nil {
				cp = deepCloneDocMap(entry)
				if valStr, okV := cp["__value"].(string); okV {
					cp["value"] = valStr
				}
				delete(cp, "__value")
			}
			s.mu.RUnlock()
			if cp == nil {
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("fleet secret [%s] not found", secID))
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSON(w, http.StatusOK, cp)

		case http.MethodDelete:
			s.mu.Lock()
			_, exists := s.fleetSecrets[secID]
			delete(s.fleetSecrets, secID)
			s.mu.Unlock()
			if !exists {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("fleet secret [%s] not found", secID))
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "acknowledged": true})

		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
		return
	}

	writeESError(w, http.StatusNotFound, "invalid_index_name_exception", "unknown endpoint: "+r.URL.Path)
}

// handleSimulateIndexIngestRound57 implements `POST /_ingest/_simulate` and `POST /{index}/_ingest/_simulate` (`simulate.ingest`) (F9.3).
func (s *Server) handleSimulateIndexIngestRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	topIndexName := strings.TrimSpace(r.PathValue("index"))
	if topIndexName == "" {
		if bIdx, okIdx := body["index"].(string); okIdx {
			topIndexName = strings.TrimSpace(bIdx)
		}
	}
	rawDocs, okDocs := body["docs"].([]any)
	if !okDocs || len(rawDocs) == 0 {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: docs is missing;")
		return
	}
	if topIndexName == "" {
		for _, rawDocItem := range rawDocs {
			dm, okM := rawDocItem.(map[string]any)
			if !okM || dm == nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", "each entry in [docs] must be an object")
				return
			}
			dIdx, _ := dm["_index"].(string)
			if strings.TrimSpace(dIdx) == "" {
				writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: index is missing;")
				return
			}
		}
	}

	verbose := isTruthyBoolQueryParam(r, "verbose")
	reqPipeline := strings.TrimSpace(r.URL.Query().Get("pipeline"))
	if reqPipeline == "" {
		if bp, okBP := body["pipeline"].(string); okBP {
			reqPipeline = strings.TrimSpace(bp)
		}
	}

	// Validate optional pipeline_substitutions upfront
	substPipes := make(map[string]map[string]any)
	if rawSubs, okSub := body["pipeline_substitutions"].(map[string]any); okSub {
		for pName, pRaw := range rawSubs {
			pm, okM := pRaw.(map[string]any)
			if !okM || pm == nil {
				writeESError(w, http.StatusBadRequest, "parse_exception", fmt.Sprintf("pipeline_substitution [%s] must be an object", pName))
				return
			}
			if vErr := validateIngestPipelineSpecWithIDRound60(pName, pm); vErr != nil {
				writeESError(w, http.StatusInternalServerError, ingestSpecValidationErrorType(vErr), vErr.Error())
				return
			}
			substPipes[pName] = pm
		}
	}

	_ = s.syncCatalogFromBackend(r.Context())

	resolveIndexIngestConfig := func(targetIdx string) (*esast.MappingSpec, string, string) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var bm *esast.MappingSpec
		var defPipe, finPipe string
		if idxSchema := s.indices[targetIdx]; idxSchema != nil {
			bm = idxSchema.CloneIndexSchema().RawMapping
			defPipe = s.indexDefaultPipelines[targetIdx]
			finPipe = s.indexFinalPipelines[targetIdx]
		} else {
			tplMap, tplDef, hasDef, tplFin, hasFin, _ := s.matchingTemplateConfigLocked(targetIdx)
			bm = tplMap
			if hasDef {
				defPipe = tplDef
			}
			if hasFin {
				finPipe = tplFin
			}
		}
		return bm, defPipe, finPipe
	}

	lookupPipe := func(pipeID string) (map[string]any, bool) {
		if sub, ok := substPipes[pipeID]; ok {
			return sub, true
		}
		s.mu.RLock()
		p, ok := s.pipelines[pipeID]
		if ok && p != nil {
			p = deepCloneDocMap(p)
		}
		s.mu.RUnlock()
		return p, ok
	}

	mappingAdditions := make(map[string]any)
	simResults := make([]any, 0, len(rawDocs))

	for idx, rawDocItem := range rawDocs {
		docMap, okM := rawDocItem.(map[string]any)
		if !okM || docMap == nil {
			writeESError(w, http.StatusBadRequest, "parse_exception", "each entry in [docs] must be an object")
			return
		}
		docID := fmt.Sprintf("auto-sim-%d", idx+1)
		docIndex := topIndexName
		docRouting := ""
		docPipeOverride := reqPipeline
		var sourceMap map[string]any

		if srcSub, hasSrc := docMap["_source"].(map[string]any); hasSrc {
			sourceMap = deepCloneDocMap(srcSub)
			if idStr, okI := docMap["_id"].(string); okI && idStr != "" {
				docID = idStr
			}
			if idxStr, okIx := docMap["_index"].(string); okIx && idxStr != "" {
				docIndex = idxStr
			}
			if rtStr, okRt := docMap["_routing"].(string); okRt {
				docRouting = rtStr
			}
			if dpStr, okDP := docMap["_pipeline"].(string); okDP && dpStr != "" {
				docPipeOverride = dpStr
			}
		} else {
			if idStr, okI := docMap["_id"].(string); okI && idStr != "" {
				docID = idStr
			}
			if idxStr, okIx := docMap["_index"].(string); okIx && idxStr != "" {
				docIndex = idxStr
			}
			sourceMap = deepCloneDocMap(docMap)
			delete(sourceMap, "_index")
			delete(sourceMap, "_id")
		}

		if s.hasAuthConfiguredR68() && docIndex != "" && !s.checkItemRBACR68(r, docIndex, []string{"write", "index", "manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:data/write/index] is unauthorized for index [%s]", docIndex))
			return
		}
		baseMapping, defaultPipe, finalPipe := resolveIndexIngestConfig(docIndex)
		compiledSchema := schema.CompileIndexSchema(s.dorisDB, docIndex, baseMapping)
		existingDeclaredProps := make(map[string]esast.FieldProperty)
		if baseMapping != nil && baseMapping.Properties != nil {
			for k, v := range baseMapping.Properties {
				existingDeclaredProps[k] = v
			}
		}

		curBytes, _ := json.Marshal(sourceMap)
		executedPipelines := make([]string, 0)
		var allProcResults []map[string]any
		var ingestMeta map[string]any
		if cp := securityPrincipalFromRequestR67(r); cp != nil {
			ingestMeta = map[string]any{"_security_principal": cp}
		}
		var docErr error
		dropped := false

		effPipe := defaultPipe
		if docPipeOverride == "_none" {
			effPipe = ""
		} else if docPipeOverride != "" {
			effPipe = docPipeOverride
		}

		savedAtt, savedUA, hookErr := s.collectPipelineHooksForWriteRound63(docIndex, effPipe, defaultPipe, curBytes)
		if hookErr != nil {
			docErr = hookErr
		}

		if docErr == nil && effPipe != "" && effPipe != "_none" {
			curPipe := effPipe
			seenReroutes := map[string]bool{curPipe: true}
			for curPipe != "" && curPipe != "_none" && docErr == nil && !dropped {
				pipeSpec, exists := lookupPipe(curPipe)
				if !exists {
					docErr = fmt.Errorf("pipeline with id [%s] does not exist", curPipe)
					break
				}
				prevDocIdx := docIndex
				executedPipelines = append(executedPipelines, curPipe)
				out, outIdx, outID, _, outRt, isDrop, trace, nextMeta, pErr := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
					s, pipeSpec, curPipe, docIndex, docID, docRouting, curBytes, verbose, ingestMeta,
				)
				if pErr != nil {
					docErr = pErr
					break
				}
				curBytes = out
				if outID != "" {
					docID = outID
				}
				docRouting = outRt
				dropped = isDrop
				ingestMeta = nextMeta
				allProcResults = append(allProcResults, trace...)
				curPipe = ""
				if outIdx != "" && outIdx != prevDocIdx {
					if s.hasAuthConfiguredR68() && !s.checkItemRBACR68(r, outIdx, []string{"write", "index", "manage"}) {
						docErr = fmt.Errorf("security_exception: action [indices:data/write/index] is unauthorized for rerouted index [%s]", outIdx)
						break
					}
					docIndex = outIdx
					var nextDefPipe string
					baseMapping, nextDefPipe, finalPipe = resolveIndexIngestConfig(docIndex)
					compiledSchema = schema.CompileIndexSchema(s.dorisDB, docIndex, baseMapping)
					if nextDefPipe != "" && nextDefPipe != "_none" && !seenReroutes[nextDefPipe] {
						seenReroutes[nextDefPipe] = true
						curPipe = nextDefPipe
					}
				}
			}
		}

		if docErr == nil && !dropped && finalPipe != "" && finalPipe != "_none" {
			pipeSpec, exists := lookupPipe(finalPipe)
			if !exists {
				docErr = fmt.Errorf("pipeline with id [%s] does not exist", finalPipe)
			} else {
				executedPipelines = append(executedPipelines, finalPipe)
				out, outIdx, outID, _, outRt, isDrop, trace, _, pErr := applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
					s, pipeSpec, finalPipe, docIndex, docID, docRouting, curBytes, verbose, ingestMeta,
				)
				if pErr != nil {
					docErr = pErr
				} else {
					curBytes = out
					if outIdx != "" {
						docIndex = outIdx
					}
					if outID != "" {
						docID = outID
					}
					docRouting = outRt
					dropped = isDrop
					allProcResults = append(allProcResults, trace...)
				}
			}
		}

		if docErr == nil && !dropped && (len(savedAtt) > 0 || len(savedUA) > 0) {
			curBytes = s.applyPostIngestEnrichmentsRound63(curBytes, savedAtt, savedUA)
		}

		if docErr == nil && !dropped && compiledSchema != nil {
			if _, sErr := schema.ShredDocument(compiledSchema, docID, 1, false, curBytes); sErr != nil {
				docErr = sErr
			}
		}

		if docErr != nil {
			errType := ingestSpecValidationErrorType(docErr)
			errObj := map[string]any{
				"root_cause": []map[string]any{{"type": errType, "reason": docErr.Error()}},
				"type":       errType,
				"reason":     docErr.Error(),
			}
			simResults = append(simResults, map[string]any{
				"pipelines": executedPipelines,
				"doc": map[string]any{
					"_index": docIndex,
					"_id":    docID,
					"error":  errObj,
				},
				"error": errObj,
			})
			continue
		}
		if dropped {
			simResults = append(simResults, map[string]any{
				"pipelines": executedPipelines,
				"doc":       nil,
			})
			continue
		}

		var finalSource map[string]any
		dec := json.NewDecoder(bytes.NewReader(curBytes))
		dec.UseNumber()
		_ = dec.Decode(&finalSource)
		if finalSource == nil {
			finalSource = map[string]any{}
		}

		// Accumulate dynamic mapping additions for fields not in existingDeclaredProps
		inferSimulateMappingAdditions(finalSource, existingDeclaredProps, mappingAdditions)

		docOut := map[string]any{
			"_index":             docIndex,
			"_id":                docID,
			"_version":           "-3",
			"_source":            finalSource,
			"executed_pipelines": executedPipelines,
		}
		if docRouting != "" {
			docOut["_routing"] = docRouting
		}
		entry := map[string]any{
			"pipelines": executedPipelines,
			"doc":       docOut,
		}
		if verbose {
			entry["processor_results"] = allProcResults
		}
		simResults = append(simResults, entry)
	}

	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"docs":                simResults,
		"pipeline_simulation": simResults,
		"mapping_addition": map[string]any{
			"properties": mappingAdditions,
		},
	})
}

func inferSimulateMappingAdditions(doc map[string]any, declared map[string]esast.FieldProperty, additions map[string]any) {
	for k, v := range doc {
		if v == nil {
			continue
		}
		if existingFP, isDeclared := declared[k]; isDeclared {
			if subMap, okM := v.(map[string]any); okM && (existingFP.Type == "" || existingFP.Type == "object" || existingFP.Type == "nested") {
				subAdd, _ := additions[k].(map[string]any)
				var subProps map[string]any
				if subAdd != nil {
					subProps, _ = subAdd["properties"].(map[string]any)
				}
				if subProps == nil {
					subProps = make(map[string]any)
				}
				inferSimulateMappingAdditions(subMap, existingFP.Properties, subProps)
				if len(subProps) > 0 {
					additions[k] = map[string]any{"properties": subProps}
				}
			}
			continue
		}
		if additions[k] != nil {
			continue
		}
		additions[k] = inferDynamicESFieldMapping(v)
	}
}

func inferDynamicESFieldMapping(v any) map[string]any {
	switch tv := v.(type) {
	case bool:
		return map[string]any{"type": "boolean"}
	case int, int64, int32, uint64:
		return map[string]any{"type": "long"}
	case float64:
		if !math.IsNaN(tv) && !math.IsInf(tv, 0) && tv == math.Trunc(tv) {
			return map[string]any{"type": "long"}
		}
		return map[string]any{"type": "float"}
	case string:
		if _, err := time.Parse(time.RFC3339, tv); err == nil {
			return map[string]any{"type": "date"}
		}
		return map[string]any{
			"type": "text",
			"fields": map[string]any{
				"keyword": map[string]any{
					"type":         "keyword",
					"ignore_above": 256,
				},
			},
		}
	case []any:
		for _, elem := range tv {
			if elem != nil {
				return inferDynamicESFieldMapping(elem)
			}
		}
		return map[string]any{"type": "keyword"}
	case map[string]any:
		subProps := make(map[string]any)
		inferSimulateMappingAdditions(tv, nil, subProps)
		return map[string]any{"properties": subProps}
	default:
		return map[string]any{"type": "keyword"}
	}
}

// handleScriptsContextRound57 implements `GET /_scripts/_context` (F9.4).
func (s *Server) handleScriptsContextRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	makeCtx := func(name, retType string) map[string]any {
		return map[string]any{
			"name": name,
			"methods": []any{
				map[string]any{
					"name":        "execute",
					"return_type": retType,
					"params":      []any{},
				},
			},
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"contexts": []any{
			makeCtx("score", "double"),
			makeCtx("filter", "boolean"),
			makeCtx("update", "void"),
			makeCtx("ingest", "void"),
			makeCtx("field", "void"),
			makeCtx("boolean_field", "void"),
			makeCtx("double_field", "void"),
			makeCtx("long_field", "void"),
			makeCtx("keyword_field", "void"),
			makeCtx("date_field", "void"),
			makeCtx("ip_field", "void"),
			makeCtx("geo_point_field", "void"),
			makeCtx("string_field", "String"),
			makeCtx("number_sort", "double"),
			makeCtx("string_sort", "String"),
			makeCtx("bucket_aggregation", "Object"),
			makeCtx("aggs_combine", "Object"),
			makeCtx("painless_test", "String"),
			makeCtx("template", "BytesReference"),
		},
	})
}

// handleScriptsLanguagesRound57 implements `GET /_scripts/_languages` (F9.4).
func (s *Server) handleScriptsLanguagesRound57(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"types_allowed": []string{"inline", "stored"},
		"language_contexts": []any{
			map[string]any{
				"language": "painless",
				"contexts": []string{"score", "filter", "update", "ingest", "field", "boolean_field", "double_field", "long_field", "string_field", "number_sort", "string_sort", "bucket_aggregation", "aggs_combine"},
			},
			map[string]any{
				"language": "expression",
				"contexts": []string{"score", "filter", "number_sort", "bucket_aggregation"},
			},
			map[string]any{
				"language": "mustache",
				"contexts": []string{"template"},
			},
		},
	})
}

// handleFlushSyncedRound57 implements `POST/GET /_flush/synced` and `/{index}/_flush/synced` (F9.5).
func (s *Server) handleFlushSyncedRound57(w http.ResponseWriter, r *http.Request, rawIndex string) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	var targets []string
	var okAuth bool
	if rawIndex != "" && rawIndex != "*" && rawIndex != "_all" {
		rawTargets := s.resolveTargetIndices(rawIndex)
		if len(rawTargets) > 0 {
			_, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, rawTargets, []string{"manage", "write", "index"})
			if !okAuth {
				return
			}
		} else if !s.checkItemRBACR68(r, rawIndex, []string{"manage", "write", "index"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [indices:admin/flush/synced] is unauthorized for [%s]", rawIndex))
			return
		}
		if !s.ensureNoExplicitClosedTargetRound59(w, r, rawIndex) {
			return
		}
		var ok bool
		targets, ok = s.resolveMaintenanceTargetIndices(w, rawIndex)
		if !ok {
			return
		}
		targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"manage", "write", "index"})
		if !okAuth {
			return
		}
	} else {
		s.mu.RLock()
		for idx := range s.indices {
			targets = append(targets, idx)
		}
		s.mu.RUnlock()
		sort.Strings(targets)
		targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, "_all", targets, []string{"manage", "write", "index"})
		if !okAuth {
			return
		}
	}
	if !s.isES8Mode(r) {
		if existing := w.Header()["Warning"]; len(existing) > 0 {
			filtered := existing[:0]
			for _, ew := range existing {
				if !strings.Contains(ew, "Synced flush is deprecated") {
					filtered = append(filtered, ew)
				}
			}
			if len(filtered) == 0 {
				w.Header().Del("Warning")
			} else {
				w.Header()["Warning"] = filtered
			}
		}
		if s.hasExplicitTargetESVersion() {
			emitESDeprecationWarningRound61(w, s, r,
				"Synced flush is deprecated and will be removed in 8.0. Use flush at _/flush or /{index}/_flush instead.")
		}
	}
	if s.coalescer != nil {
		s.mu.RLock()
		tables := make([]string, 0, len(targets))
		for _, idx := range targets {
			if sch := s.indices[idx]; sch != nil {
				tables = append(tables, sch.DorisTable)
			}
		}
		s.mu.RUnlock()
		for _, tbl := range tables {
			_ = s.coalescer.FlushTable(r.Context(), tbl)
		}
	}
	resp := map[string]any{
		"_shards": map[string]any{
			"total":      len(targets),
			"successful": len(targets),
			"failed":     0,
		},
	}
	for _, idx := range targets {
		resp[idx] = map[string]any{
			"total":      1,
			"successful": 1,
			"failed":     0,
			"failures":   []any{},
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleFreezeIndexRound57 implements `POST /{index}/_freeze` and `POST /{index}/_unfreeze` (F9.5).
func (s *Server) handleFreezeIndexRound57(w http.ResponseWriter, r *http.Request, rawIndex string, freeze bool) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	targets, ok := s.resolveMaintenanceTargetIndices(w, rawIndex)
	if !ok {
		return
	}
	if len(targets) > 0 {
		var okAuth bool
		targets, okAuth = s.filterAuthorizedTargetsForRequestR68(w, r, rawIndex, targets, []string{"manage"})
		if !okAuth {
			return
		}
	}
	if freeze {
		hasCompat7 := false
		for _, hdrName := range []string{"Accept", "Content-Type"} {
			if strings.Contains(strings.ToLower(r.Header.Get(hdrName)), "compatible-with=7") {
				hasCompat7 = true
				break
			}
		}
		if hasCompat7 {
			writeESError(w, http.StatusGone, "gone_exception",
				"It is no longer possible to freeze indices, but existing frozen indices can still be unfrozen")
			return
		}
		if s.hasExplicitTargetESVersion() && !strings.HasPrefix(strings.TrimSpace(s.getTargetESVersion()), "7.") {
			writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("no handler found for uri [%s] and method [POST]", r.URL.Path))
			return
		}
	}
	s.mu.Lock()
	if s.indexCustomSettings == nil {
		s.indexCustomSettings = make(map[string]map[string]any)
	}
	for _, idx := range targets {
		if s.indexCustomSettings[idx] == nil {
			s.indexCustomSettings[idx] = make(map[string]any)
		}
		if freeze {
			s.indexCustomSettings[idx]["frozen"] = "true"
		} else {
			delete(s.indexCustomSettings[idx], "frozen")
		}
	}
	s.mu.Unlock()
	s.persistIndexBatchRound59(r.Context(), targets)
	writeJSON(w, http.StatusOK, map[string]any{
		"acknowledged":        true,
		"shards_acknowledged": true,
	})
}

// handleTaskRethrottleRound57 delegates to handleTaskRethrottleRound60.
func (s *Server) handleTaskRethrottleRound57(w http.ResponseWriter, r *http.Request, rawIndex, taskID string) {
	s.handleTaskRethrottleRound60(w, r, rawIndex, taskID)
}

// handleMigrationSystemFeaturesRound57 implements `GET/POST /_migration/system_features` (F9.5).
func (s *Server) handleMigrationSystemFeaturesRound57(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		s.mu.RLock()
		kibanaState := "NO_MIGRATION_NEEDED"
		securityState := "NO_MIGRATION_NEEDED"
		if len(s.migrationSystemFeatures) > 0 {
			if migrated, hasKib := s.migrationSystemFeatures["kibana"]; hasKib && !migrated {
				kibanaState = "MIGRATION_NEEDED"
			}
			if migrated, hasSec := s.migrationSystemFeatures["security"]; hasSec && !migrated {
				securityState = "MIGRATION_NEEDED"
			}
		}
		s.mu.RUnlock()
		overallMigrationStatus := "NO_MIGRATION_NEEDED"
		if kibanaState == "MIGRATION_NEEDED" || securityState == "MIGRATION_NEEDED" {
			overallMigrationStatus = "MIGRATION_NEEDED"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"migration_status": overallMigrationStatus,
			"features": []any{
				map[string]any{
					"feature_name":          "kibana",
					"minimum_index_version": "8.0.0",
					"migration_status":      kibanaState,
					"indices":               []any{},
				},
				map[string]any{
					"feature_name":          "security",
					"minimum_index_version": "8.0.0",
					"migration_status":      securityState,
					"indices":               []any{},
				},
			},
		})
	case http.MethodPost:
		var body map[string]any
		if r.ContentLength != 0 {
			var ok bool
			body, ok = parseJSONBody(w, r)
			if !ok {
				return
			}
		}
		s.mu.Lock()
		if s.migrationSystemFeatures == nil {
			s.migrationSystemFeatures = make(map[string]bool)
		}
		s.migrationSystemFeatures["kibana"] = true
		s.migrationSystemFeatures["security"] = true
		if fn, okF := body["feature_name"].(string); okF && fn != "" {
			if _, exists := s.migrationSystemFeatures[fn]; !exists && len(s.migrationSystemFeatures) >= maxAdminStoreEntriesR67 {
				s.mu.Unlock()
				writeESError(w, http.StatusTooManyRequests, "es_rejected_execution_exception", "migration system features store limit reached")
				return
			}
			s.migrationSystemFeatures[fn] = true
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"acknowledged": true,
			"accepted":     true,
			"features": []any{
				map[string]any{"feature_name": "kibana"},
				map[string]any{"feature_name": "security"},
			},
		})
	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) authorizeAPIKeyUpdateLockedR78(callerP *securityPrincipalR67, kOwner string, hasRD bool, newRD any) (bool, string) {
	canManageAll := s.callerCanManageAllAPIKeysLockedR68(callerP)
	if callerP != nil && !canManageAll && kOwner != callerP.username {
		return false, fmt.Sprintf("action [cluster:admin/xpack/security/api_key/update] is unauthorized for user [%s]", callerP.username)
	}
	if !hasRD {
		return true, ""
	}
	normRD := normalizeAPIKeyRoleDescriptorsR68(newRD)
	isRestrictedKeyCaller := callerP != nil && strings.EqualFold(callerP.authType, "api_key") && (len(callerP.roleDescriptors) > 0 || callerP.hasRoleDescriptors)
	isCrossOwner := callerP != nil && kOwner != callerP.username
	// Passing empty/null role_descriptors clears key restrictions and restores owner privileges.
	if len(normRD) == 0 {
		if isRestrictedKeyCaller {
			return false, fmt.Sprintf("action [cluster:admin/xpack/security/api_key/update] is unauthorized for api key [%s]: restricted api_key cannot clear role_descriptors", callerP.apiKeyID)
		}
		if isCrossOwner && !s.principalIsSuperuserLockedR67(callerP) {
			return false, fmt.Sprintf("action [cluster:admin/xpack/security/api_key/update] is unauthorized for user [%s]: cannot clear role_descriptors on another user's api key", callerP.username)
		}
		return true, ""
	}
	if isRestrictedKeyCaller || isCrossOwner {
		callerEffMaps, callerEffSuper := s.collectEffectiveRoleMapsLockedR67(callerP)
		if !callerEffSuper && s.roleDescriptorsExceedRoleMapsLockedR69(normRD, callerEffMaps) {
			return false, fmt.Sprintf("action [cluster:admin/xpack/security/api_key/update] is unauthorized for user [%s]: requested role_descriptors exceed caller privileges", callerP.username)
		}
		return true, ""
	}
	return true, ""
}

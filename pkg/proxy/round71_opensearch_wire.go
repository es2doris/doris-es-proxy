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
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

func (s *Server) handleSearchPipelineR71(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) > 3 {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown search pipeline path")
		return
	}
	rawID := ""
	if len(segs) == 3 {
		rawID = strings.TrimSpace(segs[2])
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if rawID == "" || rawID == "*" || rawID == "_all" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		body, ok := parseJSONBodyUseNumberR80(w, r)
		if !ok {
			return
		}
		if body == nil {
			body = map[string]any{}
		}
		plObj := deepCloneDocMap(body)
		s.mu.Lock()
		if s.searchPipelines == nil {
			s.searchPipelines = make(map[string]map[string]any)
		}
		if _, existed := s.searchPipelines[rawID]; !existed && len(s.searchPipelines) >= maxAdminStoreEntriesR67 {
			evictFIFOEntriesLockedR67(s.searchPipelines, maxAdminStoreEntriesR67)
		}
		plPersistCopy := deepCloneDocMap(plObj)
		s.searchPipelines[rawID] = plObj
		s.mu.Unlock()
		s.persistSearchPipelineCatalogR72(r.Context(), rawID, plPersistCopy)
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})

	case http.MethodGet, http.MethodHead:
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.RLock()
		if rawID != "" && rawID != "*" && rawID != "_all" && !strings.ContainsAny(rawID, "*?,") {
			pl, exists := s.searchPipelines[rawID]
			if !exists || pl == nil {
				s.mu.RUnlock()
				if r.Method == http.MethodHead {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("search pipeline [%s] not found", rawID))
				return
			}
			out := map[string]any{rawID: deepCloneDocMap(pl)}
			s.mu.RUnlock()
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, out)
			return
		}

		var names []string
		for k := range s.searchPipelines {
			if rawID == "" || rawID == "*" || rawID == "_all" || matchMultiWildcardWithExclusions(rawID, k) {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		out := make(map[string]any, len(names))
		for _, k := range names {
			out[k] = deepCloneDocMap(s.searchPipelines[k])
		}
		s.mu.RUnlock()
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, out)

	case http.MethodDelete:
		if rawID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "Validation Failed: 1: id is missing;")
			return
		}
		s.mu.Lock()
		var deletedKeys []string
		if rawID == "*" || rawID == "_all" || strings.ContainsAny(rawID, "*?,") {
			for k := range s.searchPipelines {
				if rawID == "*" || rawID == "_all" || matchMultiWildcardWithExclusions(rawID, k) {
					delete(s.searchPipelines, k)
					deletedKeys = append(deletedKeys, k)
				}
			}
		} else if _, exists := s.searchPipelines[rawID]; exists {
			delete(s.searchPipelines, rawID)
			deletedKeys = append(deletedKeys, rawID)
		}
		s.mu.Unlock()
		if len(deletedKeys) == 0 {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("search pipeline [%s] not found", rawID))
			return
		}
		for _, k := range deletedKeys {
			s.deleteSearchPipelineCatalogR72(r.Context(), k)
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"acknowledged": true})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) getSearchPipelineCopyR71(id string) map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.searchPipelines == nil {
		return nil
	}
	pl, ok := s.searchPipelines[id]
	if !ok || pl == nil {
		return nil
	}
	return deepCloneDocMap(pl)
}

func (s *Server) resolveEffectiveSearchPipelineIDR73(r *http.Request, targets []string) (pipelineID string, explicitNone bool) {
	if s == nil {
		return "", false
	}
	if r != nil {
		if ctxID, ok := r.Context().Value(searchPipelineCtxKeyR72{}).(string); ok {
			ctxID = strings.TrimSpace(ctxID)
			if ctxID == "_none" {
				return "", true
			}
			if ctxID != "" {
				return ctxID, false
			}
		}
		if r.URL != nil && r.URL.Query().Has("search_pipeline") {
			qID := strings.TrimSpace(r.URL.Query().Get("search_pipeline"))
			if qID == "" || qID == "_none" {
				return "", true
			}
			return qID, false
		}
	}
	if len(targets) > 0 {
		s.mu.RLock()
		shortFlat := s.buildIndexSettingsMapLocked(targets[0])
		if dp, ok := shortFlat["search.default_pipeline"].(string); ok && strings.TrimSpace(dp) != "" {
			dp = strings.TrimSpace(dp)
			s.mu.RUnlock()
			if dp == "_none" {
				return "", true
			}
			return dp, false
		}
		if dp, ok := shortFlat["index.search.default_pipeline"].(string); ok && strings.TrimSpace(dp) != "" {
			dp = strings.TrimSpace(dp)
			s.mu.RUnlock()
			if dp == "_none" {
				return "", true
			}
			return dp, false
		}
		s.mu.RUnlock()
	}
	return "", false
}

func (s *Server) interceptSearchWithPipelineR71(w http.ResponseWriter, r *http.Request, spID string, bodyBytes []byte) bool {
	pl := s.getSearchPipelineCopyR71(spID)
	if pl == nil {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("search pipeline [%s] not found", spID))
		return true
	}

	reqBody := applySearchPipelineRequestProcessorsR71(pl, bodyBytes)
	rSub := r.Clone(context.WithValue(r.Context(), searchPipelineCtxKeyR72{}, spID))
	if rSub.URL != nil {
		uCopy := *rSub.URL
		q := uCopy.Query()
		q.Del("search_pipeline")
		uCopy.RawQuery = q.Encode()
		rSub.URL = &uCopy
	}
	rSub.Body = io.NopCloser(bytes.NewReader(reqBody))
	rSub.ContentLength = int64(len(reqBody))

	rec := newBufferedResponseWriter()
	s.handleSearch(rec, rSub)

	copyRecorderHeadersSetR63(w, rec.Header())
	respBytes := rec.Body.Bytes()
	if rec.Code == http.StatusOK {
		if rawProcs, hasProcs := pl["response_processors"].([]any); hasProcs && len(rawProcs) > 0 {
			if respMap, okResp := decodeJSONMapWithNumbersR78(respBytes); okResp {
				filteredProcs := rawProcs
				if requestBodyHasHybridQueryR78(reqBody) {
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
					applySearchPipelineResponseProcessorsWithBodyR75(filteredProcs, reqBody, respMap)
					writeJSONWithRequest(w, rSub, http.StatusOK, respMap)
					return true
				}
			}
		}
	}
	w.WriteHeader(rec.Code)
	// #nosec G705 -- internal handler JSON response proxied verbatim with nosniff
	_, _ = w.Write(respBytes)
	return true
}

func decodeJSONMapWithNumbersR78(raw []byte) (map[string]any, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, false
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func jsonQueryNodeHasHybridR78(node any, depth int) bool {
	if depth > 64 || node == nil {
		return false
	}
	switch v := node.(type) {
	case map[string]any:
		if _, hasHybrid := v["hybrid"]; hasHybrid {
			return true
		}
		for _, subKey := range []string{"bool", "must", "filter", "should", "must_not", "constant_score", "function_score", "boosting", "positive", "negative", "dis_max", "queries", "query"} {
			if child, ok := v[subKey]; ok && jsonQueryNodeHasHybridR78(child, depth+1) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if jsonQueryNodeHasHybridR78(item, depth+1) {
				return true
			}
		}
	}
	return false
}

func requestBodyHasHybridQueryR78(body []byte) bool {
	if !bytes.Contains(body, []byte(`"hybrid"`)) {
		return false
	}
	m, ok := decodeJSONMapWithNumbersR78(body)
	if !ok {
		return false
	}
	q, hasQ := m["query"]
	if !hasQ || q == nil {
		return false
	}
	return jsonQueryNodeHasHybridR78(q, 0)
}

func unwrapSearchProcessorConfigR71(raw any, expectedKey string) (map[string]any, bool) {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return nil, false
	}
	if sub, exists := m[expectedKey].(map[string]any); exists && sub != nil {
		return sub, true
	}
	return nil, false
}

func applySearchPipelineRequestProcessorsR71(pl map[string]any, bodyBytes []byte) []byte {
	procs, ok := pl["request_processors"].([]any)
	if !ok || len(procs) == 0 {
		return bodyBytes
	}
	bodyMap := make(map[string]any)
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		decoded, okDec := decodeJSONMapWithNumbersR78(bodyBytes)
		if !okDec {
			return bodyBytes
		}
		bodyMap = decoded
	}
	for _, rawProc := range procs {
		if nqCfg, ok := unwrapSearchProcessorConfigR71(rawProc, "neural_query_enricher"); ok {
			enrichNeuralQueriesWithDefaultModelsR75(bodyMap, nqCfg)
		}
		if fqCfg, ok := unwrapSearchProcessorConfigR71(rawProc, "filter_query"); ok {
			filterClause := fqCfg["query"]
			if filterClause == nil {
				filterClause = deepCloneDocMap(fqCfg)
			}
			existing := bodyMap["query"]
			if existing == nil {
				bodyMap["query"] = map[string]any{
					"bool": map[string]any{
						"filter": filterClause,
					},
				}
			} else {
				bodyMap["query"] = map[string]any{
					"bool": map[string]any{
						"must":   existing,
						"filter": filterClause,
					},
				}
			}
		}
		if rnCfg, ok := unwrapSearchProcessorConfigR71(rawProc, "rename_field"); ok {
			oldF, _ := rnCfg["field"].(string)
			newF, _ := rnCfg["target_field"].(string)
			if oldF != "" && newF != "" && oldF != newF {
				renameSearchRequestFieldR71(bodyMap, oldF, newF)
			}
		}
	}
	rewritten, err := json.Marshal(bodyMap)
	if err != nil {
		return bodyBytes
	}
	return rewritten
}

func renameSearchRequestFieldR71(m map[string]any, oldF, newF string) {
	if m == nil {
		return
	}
	if q, ok := m["query"].(map[string]any); ok {
		renameQueryMapFieldR71(q, oldF, newF)
	}
	renameSlice := func(arr []any) {
		for i, v := range arr {
			if s, okS := v.(string); okS && s == oldF {
				arr[i] = newF
			}
		}
	}
	switch src := m["_source"].(type) {
	case []any:
		renameSlice(src)
	case map[string]any:
		if inc, ok := src["includes"].([]any); ok {
			renameSlice(inc)
		}
		if exc, ok := src["excludes"].([]any); ok {
			renameSlice(exc)
		}
	}
}

func renameQueryMapFieldR71(node any, oldF, newF string) {
	renameQueryMapFieldDepthR74(node, oldF, newF, 0)
}

func renameQueryMapFieldDepthR74(node any, oldF, newF string, depth int) {
	if depth > maxExprDepthR74 {
		return
	}
	switch t := node.(type) {
	case map[string]any:
		if val, exists := t[oldF]; exists {
			if _, conflict := t[newF]; !conflict {
				t[newF] = val
				delete(t, oldF)
			}
		}
		if fStr, ok := t["field"].(string); ok && fStr == oldF {
			t["field"] = newF
		}
		if fArr, ok := t["fields"].([]any); ok {
			for i, fv := range fArr {
				if fs, okS := fv.(string); okS {
					if fs == oldF {
						fArr[i] = newF
					} else if strings.HasPrefix(fs, oldF+"^") {
						fArr[i] = newF + fs[len(oldF):]
					}
				}
			}
		}
		for _, child := range t {
			renameQueryMapFieldDepthR74(child, oldF, newF, depth+1)
		}
	case []any:
		for _, child := range t {
			renameQueryMapFieldDepthR74(child, oldF, newF, depth+1)
		}
	}
}

func applySearchPipelineResponseProcessorsWithBodyR75(procs []any, reqBody []byte, respMap map[string]any) {
	hitsWrapper, _ := respMap["hits"].(map[string]any)
	if hitsWrapper == nil {
		return
	}
	var hitsList []any
	switch ht := hitsWrapper["hits"].(type) {
	case []any:
		hitsList = ht
	case []map[string]any:
		hitsList = make([]any, len(ht))
		for i, hm := range ht {
			hitsList[i] = hm
		}
		hitsWrapper["hits"] = hitsList
	}
	reqMap, _ := decodeJSONMapWithNumbersR78(reqBody)
	for _, rawProc := range procs {
		if rnCfg, ok := unwrapSearchProcessorConfigR71(rawProc, "rename_field"); ok {
			oldF, _ := rnCfg["field"].(string)
			newF, _ := rnCfg["target_field"].(string)
			if oldF != "" && newF != "" && oldF != newF {
				for _, rawHit := range hitsList {
					hit, _ := rawHit.(map[string]any)
					if hit == nil {
						continue
					}
					if src, okS := hit["_source"].(map[string]any); okS {
						if val, exists := src[oldF]; exists {
							src[newF] = val
							delete(src, oldF)
						}
					}
					if flds, okF := hit["fields"].(map[string]any); okF {
						if val, exists := flds[oldF]; exists {
							flds[newF] = val
							delete(flds, oldF)
						}
					}
				}
			}
		}
		if _, ok := unwrapSearchProcessorConfigR71(rawProc, "normalization-processor"); ok {
			normalizeSearchHitScoresR71(hitsWrapper, hitsList)
		}
		if rrCfg, ok := unwrapSearchProcessorConfigR71(rawProc, "rerank"); ok {
			hitsList = rerankSearchHitScoresR75(rrCfg, reqMap, hitsWrapper, hitsList)
		}
		if trCfg, ok := unwrapSearchProcessorConfigR71(rawProc, "truncate_hits"); ok {
			hitsList = truncateSearchHitsR75(trCfg, hitsWrapper, hitsList)
		}
	}
}

func enrichNeuralQueriesWithDefaultModelsR75(bodyMap, nqCfg map[string]any) {
	if len(bodyMap) == 0 || len(nqCfg) == 0 {
		return
	}
	defaultModelID, _ := nqCfg["default_model_id"].(string)
	defaultModelID = strings.TrimSpace(defaultModelID)
	fieldDefaultsRaw, _ := nqCfg["neural_field_default_id"].(map[string]any)
	var walk func(node any, depth int)
	walk = func(node any, depth int) {
		if depth > maxExprDepthR74 {
			return
		}
		switch t := node.(type) {
		case map[string]any:
			for _, qKey := range []string{"neural", "neural_sparse"} {
				if nMap, okN := t[qKey].(map[string]any); okN && nMap != nil {
					for fieldName, specRaw := range nMap {
						spec, okS := specRaw.(map[string]any)
						if !okS || spec == nil {
							continue
						}
						if existingMID, _ := spec["model_id"].(string); strings.TrimSpace(existingMID) != "" {
							continue
						}
						targetMID := ""
						if fieldDefaultsRaw != nil {
							if fm, okF := fieldDefaultsRaw[fieldName].(string); okF && strings.TrimSpace(fm) != "" {
								targetMID = strings.TrimSpace(fm)
							}
						}
						if targetMID == "" {
							targetMID = defaultModelID
						}
						if targetMID != "" {
							spec["model_id"] = targetMID
						}
					}
				}
			}
			for _, child := range t {
				walk(child, depth+1)
			}
		case []any:
			for _, child := range t {
				walk(child, depth+1)
			}
		}
	}
	if q, okQ := bodyMap["query"]; okQ {
		walk(q, 0)
	}
	if ret, okR := bodyMap["retriever"]; okR {
		walk(ret, 0)
	}
	if subs, okS := bodyMap["sub_searches"]; okS {
		walk(subs, 0)
	}
}

func truncateSearchHitsR75(cfg, hitsWrapper map[string]any, hitsList []any) []any {
	targetSize := 10
	hasSize := false
	var rawSize int64
	if ts, okT := toInt64(cfg["target_size"]); okT {
		rawSize = ts
		hasSize = true
	} else if sz, okS := toInt64(cfg["size"]); okS {
		rawSize = sz
		hasSize = true
	}
	if hasSize {
		if rawSize < 0 {
			targetSize = 0
		} else if rawSize > int64(len(hitsList)) {
			targetSize = len(hitsList)
		} else {
			targetSize = int(rawSize)
		}
	}
	if len(hitsList) > targetSize {
		hitsList = hitsList[:targetSize]
		if hitsWrapper != nil {
			hitsWrapper["hits"] = hitsList
		}
	}
	if hitsWrapper != nil {
		if len(hitsList) == 0 {
			hitsWrapper["max_score"] = nil
		} else {
			var maxSc *float64
			for _, rawHit := range hitsList {
				if hm, _ := rawHit.(map[string]any); hm != nil {
					if sc, okSc := extractNumericScoreR72(hm["_score"]); okSc {
						if maxSc == nil || sc > *maxSc {
							v := sc
							maxSc = &v
						}
					}
				}
			}
			if maxSc != nil {
				hitsWrapper["max_score"] = *maxSc
			} else {
				hitsWrapper["max_score"] = nil
			}
		}
	}
	return hitsList
}

func rerankSearchHitScoresR75(cfg, reqMap, hitsWrapper map[string]any, hitsList []any) []any {
	if len(hitsList) == 0 {
		return hitsList
	}
	if byFieldCfg, okBF := cfg["by_field"].(map[string]any); okBF && byFieldCfg != nil {
		if targetField, _ := byFieldCfg["target_field"].(string); strings.TrimSpace(targetField) != "" {
			tf := strings.TrimSpace(targetField)
			type bfItem struct {
				hit   map[string]any
				score float64
				idx   int
			}
			items := make([]bfItem, 0, len(hitsList))
			for i, rawHit := range hitsList {
				hm, _ := rawHit.(map[string]any)
				if hm == nil {
					continue
				}
				sc := 0.0
				if src, okS := hm["_source"].(map[string]any); okS && src != nil {
					if v := getNestedOrArrayDocValRound63(src, tf); v != nil {
						if fv, okF := toFloat64(v); okF && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
							sc = fv
						}
					}
				}
				hm["_score"] = sc
				items = append(items, bfItem{hit: hm, score: sc, idx: i})
			}
			sort.SliceStable(items, func(i, j int) bool {
				if items[i].score != items[j].score {
					return items[i].score > items[j].score
				}
				return items[i].idx < items[j].idx
			})
			out := make([]any, len(items))
			for i, it := range items {
				out[i] = it.hit
			}
			if hitsWrapper != nil {
				hitsWrapper["hits"] = out
				if len(items) > 0 {
					hitsWrapper["max_score"] = items[0].score
				} else {
					hitsWrapper["max_score"] = nil
				}
			}
			return out
		}
	}

	queryText, _ := cfg["query_text"].(string)
	if strings.TrimSpace(queryText) == "" && reqMap != nil {
		if ext, okE := reqMap["ext"].(map[string]any); okE {
			if rr, okR := ext["rerank"].(map[string]any); okR {
				if qc, okQ := rr["query_context"].(map[string]any); okQ {
					queryText, _ = qc["query_text"].(string)
				}
			}
		}
	}
	if strings.TrimSpace(queryText) == "" && reqMap != nil {
		queryText = extractSearchQueryTextR75(reqMap["query"], 0)
	}
	var docFields []string
	if ctxCfg, okC := cfg["context"].(map[string]any); okC && ctxCfg != nil {
		if rawDF, okDF := ctxCfg["document_fields"].([]any); okDF {
			for _, f := range rawDF {
				if fs, okS := f.(string); okS && strings.TrimSpace(fs) != "" {
					docFields = append(docFields, strings.TrimSpace(fs))
				}
			}
		}
	}
	qLower := strings.ToLower(strings.TrimSpace(queryText))
	qTokens := strings.Fields(qLower)

	type rrItem struct {
		hit   map[string]any
		score float64
		idx   int
	}
	items := make([]rrItem, 0, len(hitsList))
	for i, rawHit := range hitsList {
		hm, _ := rawHit.(map[string]any)
		if hm == nil {
			continue
		}
		origScore, _ := extractNumericScoreR72(hm["_score"])
		var docTextBuilder strings.Builder
		if src, okS := hm["_source"].(map[string]any); okS && src != nil {
			if len(docFields) > 0 {
				for _, df := range docFields {
					if val := getNestedOrArrayDocValRound63(src, df); val != nil {
						_, _ = fmt.Fprintf(&docTextBuilder, " %v", val)
					}
				}
			} else {
				keys := make([]string, 0, len(src))
				for k := range src {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					_, _ = fmt.Fprintf(&docTextBuilder, " %v", src[k])
				}
			}
		}
		docLower := strings.ToLower(docTextBuilder.String())
		newScore := origScore
		if len(qTokens) > 0 {
			matches := 0
			for _, tok := range qTokens {
				if strings.Contains(docLower, tok) {
					matches++
				}
			}
			overlap := float64(matches) / float64(len(qTokens))
			phraseBonus := 0.0
			if qLower != "" && strings.Contains(docLower, qLower) {
				phraseBonus = 0.5
			}
			newScore = overlap + phraseBonus + 0.01*origScore
		}
		hm["_score"] = newScore
		items = append(items, rrItem{hit: hm, score: newScore, idx: i})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score > items[j].score
		}
		return items[i].idx < items[j].idx
	})
	out := make([]any, len(items))
	for i, it := range items {
		out[i] = it.hit
	}
	if hitsWrapper != nil {
		hitsWrapper["hits"] = out
		if len(items) > 0 {
			hitsWrapper["max_score"] = items[0].score
		} else {
			hitsWrapper["max_score"] = nil
		}
	}
	return out
}

func extractSearchQueryTextR75(node any, depth int) string {
	if depth > maxExprDepthR74 || node == nil {
		return ""
	}
	m, ok := node.(map[string]any)
	if !ok {
		if arr, okA := node.([]any); okA {
			for _, el := range arr {
				if s := extractSearchQueryTextR75(el, depth+1); s != "" {
					return s
				}
			}
		}
		return ""
	}
	for _, k := range []string{"query", "query_text", "inference_text", "model_text"} {
		if s, okS := m[k].(string); okS && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	for _, child := range m {
		if s := extractSearchQueryTextR75(child, depth+1); s != "" {
			return s
		}
	}
	return ""
}

func normalizeSearchHitScoresR71(hitsWrapper map[string]any, hitsList []any) {
	if len(hitsList) == 0 {
		return
	}
	minScore := math.Inf(1)
	maxScore := math.Inf(-1)
	scores := make([]float64, len(hitsList))
	hasScore := make([]bool, len(hitsList))
	for i, rawHit := range hitsList {
		hit, _ := rawHit.(map[string]any)
		if hit == nil {
			continue
		}
		sc, ok := hit["_score"].(float64)
		if !ok {
			if n, okN := hit["_score"].(json.Number); okN {
				if v, err := n.Float64(); err == nil {
					sc = v
					ok = true
				}
			} else if i, okI := hit["_score"].(int); okI {
				sc = float64(i)
				ok = true
			}
		}
		if ok && !math.IsNaN(sc) && !math.IsInf(sc, 0) {
			scores[i] = sc
			hasScore[i] = true
			if sc < minScore {
				minScore = sc
			}
			if sc > maxScore {
				maxScore = sc
			}
		}
	}
	if math.IsInf(maxScore, -1) {
		return
	}
	topNorm := 0.0
	for i, rawHit := range hitsList {
		if !hasScore[i] {
			continue
		}
		hit, _ := rawHit.(map[string]any)
		norm := 1.0
		if maxScore > minScore {
			norm = (scores[i] - minScore) / (maxScore - minScore)
		}
		hit["_score"] = norm
		if norm > topNorm {
			topNorm = norm
		}
	}
	if hitsWrapper != nil && hitsWrapper["max_score"] != nil {
		hitsWrapper["max_score"] = topNorm
	}
}

func (s *Server) handleOpenSearchPluginsR71(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 2 {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown plugins endpoint")
		return
	}
	switch segs[1] {
	case "_sql":
		s.handleOpenSearchSQLR71(w, r, segs)
	case "_ism":
		s.handleOpenSearchISMR71(w, r, segs)
	case "_security":
		s.handleOpenSearchSecurityPluginR72(w, r, segs)
	case "_ppl":
		s.handleOpenSearchPPLPluginR72(w, r, segs)
	case "_asynchronous_search":
		s.handleOpenSearchAsyncPluginR72(w, r, segs)
	case "_ml":
		s.handleOpenSearchMLPluginR80(w, r, segs)
	default:
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown plugins endpoint ["+segs[1]+"]")
	}
}

func unmarshalJSONUseNumberR80(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func parseJSONBodyUseNumberR80(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	bodyBytes, ok := readRequestBody(w, r)
	if !ok {
		return nil, false
	}
	body := make(map[string]any)
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := unmarshalJSONUseNumberR80(bodyBytes, &body); err != nil {
			writeESError(w, http.StatusBadRequest, "parsing_exception", "failed to parse request body: "+err.Error())
			return nil, false
		}
	}
	return body, true
}

func (s *Server) handleOpenSearchMLPluginR80(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) >= 3 && segs[2] == "_predict" {
		if len(segs) != 5 {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown _plugins/_ml/_predict endpoint")
			return
		}
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		modelID := strings.TrimSpace(segs[4])
		s.mu.RLock()
		var modelState string
		exists := false
		if modelObj := s.osMLModels[modelID]; modelObj != nil {
			exists = true
			modelState, _ = modelObj["model_state"].(string)
		}
		s.mu.RUnlock()
		if !exists {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "model ["+modelID+"] not found")
			return
		}
		if modelState != "DEPLOYED" {
			writeESError(w, http.StatusBadRequest, "illegal_state_exception", "model ["+modelID+"] is not deployed")
			return
		}
		body, ok := parseJSONBodyUseNumberR80(w, r)
		if !ok {
			return
		}
		const maxOpenSearchMLPredictDocsR81 = 1024
		var inputs []string
		if rawDocs, okD := body["text_docs"].([]any); okD {
			if len(rawDocs) > maxOpenSearchMLPredictDocsR81 {
				writeESError(w, http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("text_docs length [%d] exceeds max allowed [%d]", len(rawDocs), maxOpenSearchMLPredictDocsR81))
				return
			}
			for _, d := range rawDocs {
				if ds, okS := d.(string); okS {
					inputs = append(inputs, ds)
				}
			}
		}
		if len(inputs) == 0 {
			inputs = []string{""}
		}
		results := make([]map[string]any, 0, len(inputs))
		for _, text := range inputs {
			vec := computeDeterministicEmbedding(text)
			results = append(results, map[string]any{
				"output": []map[string]any{{
					"name":      "sentence_embedding",
					"data_type": "FLOAT32",
					"shape":     []int{len(vec)},
					"data":      vec,
				}},
			})
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"inference_results": results,
		})
		return
	}
	if len(segs) < 4 || segs[2] != "models" {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown _plugins/_ml endpoint")
		return
	}
	switch {
	case len(segs) == 4 && segs[3] == "_register":
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		body, ok := parseJSONBodyUseNumberR80(w, r)
		if !ok {
			return
		}
		name, _ := body["name"].(string)
		if strings.TrimSpace(name) == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "model name is required")
			return
		}
		explicitID, _ := body["model_id"].(string)
		explicitID = strings.TrimSpace(explicitID)
		rec := deepCloneDocMap(body)
		if _, hasState := rec["model_state"]; !hasState {
			rec["model_state"] = "REGISTERED"
		}
		if deployNow, okDep := body["deploy"].(bool); okDep && deployNow {
			rec["model_state"] = "DEPLOYED"
		}
		s.mu.Lock()
		if s.osMLModels == nil {
			s.osMLModels = make(map[string]map[string]any)
		}
		modelID := explicitID
		if modelID == "" {
			s.scrollSeq++
			modelID = fmt.Sprintf("ml-model-%d", s.scrollSeq)
		}
		rec["model_id"] = modelID
		if _, exists := s.osMLModels[modelID]; !exists && len(s.osMLModels) >= maxAdminStoreEntriesR67 {
			evictFIFOEntriesLockedR67(s.osMLModels, maxAdminStoreEntriesR67)
		}
		s.osMLModels[modelID] = rec
		s.mu.Unlock()
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"task_id":  "task-" + modelID,
			"status":   "CREATED",
			"model_id": modelID,
		})
	case len(segs) == 4 && segs[3] == "_search":
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		s.mu.RLock()
		ids := make([]string, 0, len(s.osMLModels))
		for id := range s.osMLModels {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		hits := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			hits = append(hits, map[string]any{
				"_index":  ".plugins-ml-model",
				"_id":     id,
				"_score":  1.0,
				"_source": deepCloneDocMap(s.osMLModels[id]),
			})
		}
		s.mu.RUnlock()
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"took":      1,
			"timed_out": false,
			"hits": map[string]any{
				"total": map[string]any{"value": len(hits), "relation": "eq"},
				"hits":  hits,
			},
		})
	case len(segs) == 4:
		modelID := strings.TrimSpace(segs[3])
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			s.mu.RLock()
			var recCopy map[string]any
			if rec := s.osMLModels[modelID]; rec != nil {
				recCopy = deepCloneDocMap(rec)
			}
			s.mu.RUnlock()
			if recCopy == nil {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "model ["+modelID+"] not found")
				return
			}
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, recCopy)
		case http.MethodDelete:
			s.mu.Lock()
			rec, ok := s.osMLModels[modelID]
			if ok {
				delete(s.osMLModels, modelID)
			}
			s.mu.Unlock()
			if !ok || rec == nil {
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "model ["+modelID+"] not found")
				return
			}
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
				"_id":    modelID,
				"result": "deleted",
			})
		default:
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		}
	case len(segs) == 5 && (segs[4] == "_deploy" || segs[4] == "_undeploy"):
		if r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		modelID := strings.TrimSpace(segs[3])
		targetState := "DEPLOYED"
		if segs[4] == "_undeploy" {
			targetState = "UNDEPLOYED"
		}
		s.mu.Lock()
		rec := s.osMLModels[modelID]
		if rec != nil {
			updated := deepCloneDocMap(rec)
			updated["model_state"] = targetState
			s.osMLModels[modelID] = updated
		}
		s.mu.Unlock()
		if rec == nil {
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "model ["+modelID+"] not found")
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"task_id":  "task-" + modelID,
			"status":   "COMPLETED",
			"model_id": modelID,
			"state":    targetState,
		})
	default:
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown _plugins/_ml/models endpoint")
	}
}

func (s *Server) handleOpenSearchSQLR71(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) == 3 && (segs[2] == "_explain" || segs[2] == "explain") {
		s.handleSQLTranslateRound57(w, r)
		return
	}
	if len(segs) == 3 && segs[2] == "close" {
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		if r.ContentLength == 0 {
			writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"succeeded": true})
			return
		}
		s.handleSQLAPI(w, r, []string{"_sql", "close"})
		return
	}
	if len(segs) != 2 {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown _plugins/_sql endpoint")
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBodyUseNumberR80(w, r)
	if !ok {
		return
	}
	isColumnar, _ := body["columnar"].(bool)
	var sqlBody map[string]any
	if isColumnar {
		sqlBody = make(map[string]any, len(body))
		for k, v := range body {
			if k != "columnar" {
				sqlBody[k] = v
			}
		}
	} else {
		sqlBody = body
	}
	rec := newBufferedResponseWriter()
	if cursorStr, _ := body["cursor"].(string); strings.TrimSpace(cursorStr) != "" {
		s.handleSQLCursorFetchR75(rec, r, cursorStr, true)
	} else {
		s.handleSQLQueryRound57(rec, r, sqlBody)
	}
	copyRecorderHeadersSetR63(w, rec.Header())
	if rec.Code >= 400 {
		w.WriteHeader(rec.Code)
		// #nosec G705 -- SQL error JSON response proxied verbatim with nosniff
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	var esSQL map[string]any
	if err := unmarshalJSONUseNumberR80(rec.Body.Bytes(), &esSQL); err != nil || esSQL == nil {
		w.WriteHeader(rec.Code)
		// #nosec G705 -- SQL JSON response proxied verbatim with nosniff
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	cols, _ := esSQL["columns"].([]any)
	if cols == nil {
		cols = []any{}
	}
	rows, _ := esSQL["rows"].([]any)
	if rows == nil {
		rows = []any{}
	}
	origRowCount := len(rows)
	if isColumnar {
		colRows := make([]any, len(cols))
		for ci := range cols {
			colSlice := make([]any, origRowCount)
			for ri, rAny := range rows {
				if rArr, ok := rAny.([]any); ok && ci < len(rArr) {
					colSlice[ri] = rArr[ci]
				}
			}
			colRows[ci] = colSlice
		}
		rows = colRows
	}
	osResp := map[string]any{
		"schema":   cols,
		"datarows": rows,
		"total":    origRowCount,
		"size":     origRowCount,
		"status":   200,
	}
	if nextCur, _ := esSQL["cursor"].(string); strings.TrimSpace(nextCur) != "" {
		osResp["cursor"] = strings.TrimSpace(nextCur)
	}
	writeJSONWithRequest(w, r, http.StatusOK, osResp)
}

func (s *Server) handleOpenSearchISMR71(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 3 {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown _plugins/_ism endpoint")
		return
	}
	switch segs[2] {
	case "policies":
		s.handleISMPoliciesR71(w, r, segs)
	case "add":
		s.handleISMAddRemoveR71(w, r, segs, true)
	case "remove":
		s.handleISMAddRemoveR71(w, r, segs, false)
	case "explain":
		s.handleISMExplainR71(w, r, segs)
	case "change_policy":
		s.handleOpenSearchISMActionR72(w, r, segs, "change_policy")
	case "retry":
		s.handleOpenSearchISMActionR72(w, r, segs, "retry")
	default:
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown _plugins/_ism action ["+segs[2]+"]")
	}
}

func (s *Server) handleISMPoliciesR71(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) > 4 {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown ISM policies path")
		return
	}
	id := ""
	if len(segs) == 4 {
		id = strings.TrimSpace(segs[3])
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "policy id is required")
			return
		}
		body, ok := parseJSONBodyUseNumberR80(w, r)
		if !ok {
			return
		}
		policyObj := deepCloneDocMap(body)
		if wrapped, okW := policyObj["policy"].(map[string]any); okW && wrapped != nil {
			policyObj = deepCloneDocMap(wrapped)
		}
		policyObj["policy_id"] = id

		ifSeqStr := strings.TrimSpace(r.URL.Query().Get("if_seq_no"))
		ifTermStr := strings.TrimSpace(r.URL.Query().Get("if_primary_term"))

		s.mu.Lock()
		if s.ismPolicies == nil {
			s.ismPolicies = make(map[string]map[string]any)
		}
		existing, exists := s.ismPolicies[id]
		var curSeq int64 = -1
		var curTerm int64 = 1
		var curVer int64
		if exists && existing != nil {
			if sn, okS := toInt64(existing["_seq_no"]); okS {
				curSeq = sn
			}
			if pt, okT := toInt64(existing["_primary_term"]); okT {
				curTerm = pt
			}
			if v, okV := toInt64(existing["_version"]); okV {
				curVer = v
			}
		}
		if ifSeqStr != "" || ifTermStr != "" {
			if !exists {
				s.mu.Unlock()
				writeESError(w, http.StatusConflict, "version_conflict_engine_exception",
					fmt.Sprintf("version conflict, policy [%s] does not exist", id))
				return
			}
			if ifSeqStr != "" {
				wantSeq, err := strconv.ParseInt(ifSeqStr, 10, 64)
				if err != nil || wantSeq != curSeq {
					s.mu.Unlock()
					writeESError(w, http.StatusConflict, "version_conflict_engine_exception",
						fmt.Sprintf("[%s]: version conflict, required seqNo [%d], primary term [%d]. current document has seqNo [%d] and primary term [%d]",
							id, wantSeq, curTerm, curSeq, curTerm))
					return
				}
			}
			if ifTermStr != "" {
				wantTerm, err := strconv.ParseInt(ifTermStr, 10, 64)
				if err != nil || wantTerm != curTerm {
					s.mu.Unlock()
					writeESError(w, http.StatusConflict, "version_conflict_engine_exception",
						fmt.Sprintf("[%s]: version conflict, current primary term [%d] differs from [%d]", id, curTerm, wantTerm))
					return
				}
			}
		}
		nextSeq := curSeq + 1
		if !exists {
			nextSeq = 0
		}
		nextVer := curVer + 1
		recObj := map[string]any{
			"_id":           id,
			"_version":      nextVer,
			"_seq_no":       nextSeq,
			"_primary_term": int64(1),
			"policy":        policyObj,
		}
		if !exists && len(s.ismPolicies) >= maxAdminStoreEntriesR67 {
			evictFIFOEntriesLockedR67(s.ismPolicies, maxAdminStoreEntriesR67)
		}
		recPersist := deepCloneDocMap(recObj)
		s.ismPolicies[id] = deepCloneDocMap(recObj)
		s.mu.Unlock()
		s.persistISMPolicyCatalogR72(r.Context(), id, recPersist)
		status := http.StatusOK
		if !exists {
			status = http.StatusCreated
		}
		writeJSONWithRequest(w, r, status, recObj)

	case http.MethodGet:
		_ = s.syncCatalogFromBackend(r.Context())
		s.mu.RLock()
		if id != "" {
			recObj, exists := s.ismPolicies[id]
			if !exists || recObj == nil {
				s.mu.RUnlock()
				writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Policy not found")
				return
			}
			out := deepCloneDocMap(recObj)
			s.mu.RUnlock()
			writeJSONWithRequest(w, r, http.StatusOK, out)
			return
		}
		keys := make([]string, 0, len(s.ismPolicies))
		for k := range s.ismPolicies {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		list := make([]any, 0, len(keys))
		for _, k := range keys {
			list = append(list, deepCloneDocMap(s.ismPolicies[k]))
		}
		s.mu.RUnlock()
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"policies":       list,
			"total_policies": len(list),
		})

	case http.MethodDelete:
		if id == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "policy id is required")
			return
		}
		s.mu.Lock()
		recObj, exists := s.ismPolicies[id]
		if !exists || recObj == nil {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", "Policy not found")
			return
		}
		curSeq, _ := toInt64(recObj["_seq_no"])
		curVer, _ := toInt64(recObj["_version"])
		delete(s.ismPolicies, id)
		s.mu.Unlock()
		s.deleteISMPolicyCatalogR72(r.Context(), id)
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"_id":           id,
			"_version":      curVer + 1,
			"_seq_no":       curSeq + 1,
			"_primary_term": int64(1),
			"result":        "deleted",
		})

	default:
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
	}
}

func (s *Server) handleISMAddRemoveR71(w http.ResponseWriter, r *http.Request, segs []string, isAdd bool) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if len(segs) != 4 || strings.TrimSpace(segs[3]) == "" {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "index target is required")
		return
	}
	target := strings.TrimSpace(segs[3])
	var policyID string
	if isAdd {
		body, ok := parseJSONBodyUseNumberR80(w, r)
		if !ok {
			return
		}
		policyID, _ = body["policy_id"].(string)
		policyID = strings.TrimSpace(policyID)
		if policyID == "" {
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "policy_id is required")
			return
		}
	}
	_ = s.syncCatalogFromBackend(r.Context())
	if s.hasAuthConfiguredR68() && target != "*" && target != "_all" && !strings.ContainsAny(target, "*?") {
		if !s.checkItemRBACR68(r, target, []string{"manage"}) {
			writeESError(w, http.StatusForbidden, "security_exception",
				fmt.Sprintf("action [cluster:admin/opendistro/ism/policy/add] is unauthorized for index [%s]", target))
			return
		}
	}
	s.mu.RLock()
	var targets []string
	for idxName := range s.indices {
		if target == "*" || target == "_all" || matchMultiWildcardWithExclusions(target, idxName) {
			targets = append(targets, idxName)
		}
	}
	sort.Strings(targets)
	s.mu.RUnlock()
	if s.hasAuthConfiguredR68() && len(targets) > 0 {
		authTargets, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, target, targets, []string{"manage"})
		if rbacSt != 0 {
			writeESError(w, rbacSt, rbacET, rbacER)
			return
		}
		targets = authTargets
	}
	s.mu.Lock()
	if isAdd {
		if _, exists := s.ismPolicies[policyID]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Policy [%s] not found", policyID))
			return
		}
	}
	if s.ismManagedIndices == nil {
		s.ismManagedIndices = make(map[string]map[string]any)
	}
	updated := 0
	var persisted map[string]map[string]any
	var removed []string
	for _, idxName := range targets {
		if isAdd {
			if _, existed := s.ismManagedIndices[idxName]; !existed && len(s.ismManagedIndices) >= maxAdminStoreEntriesR67 {
				evictFIFOEntriesLockedR67(s.ismManagedIndices, maxAdminStoreEntriesR67)
			}
			rec := map[string]any{
				"index":     idxName,
				"policy_id": policyID,
				"enabled":   true,
				"state":     map[string]any{"name": "default"},
			}
			s.ismManagedIndices[idxName] = rec
			if persisted == nil {
				persisted = make(map[string]map[string]any)
			}
			persisted[idxName] = deepCloneDocMap(rec)
			updated++
		} else if _, had := s.ismManagedIndices[idxName]; had {
			delete(s.ismManagedIndices, idxName)
			removed = append(removed, idxName)
			updated++
		}
	}
	s.mu.Unlock()
	for idxName, rec := range persisted {
		s.persistISMManagedIndexCatalogR72(r.Context(), idxName, rec)
	}
	for _, idxName := range removed {
		s.deleteISMManagedIndexCatalogR72(r.Context(), idxName)
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"updated_indices": updated,
		"failures":        false,
		"failed_indices":  []any{},
	})
}

func (s *Server) handleISMExplainR71(w http.ResponseWriter, r *http.Request, segs []string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	target := "*"
	if len(segs) >= 4 && strings.TrimSpace(segs[3]) != "" {
		target = strings.TrimSpace(segs[3])
	}
	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.RLock()
	var targets []string
	for idxName := range s.indices {
		if target == "*" || target == "_all" || matchMultiWildcardWithExclusions(target, idxName) {
			if s.checkItemRBACLockedR70(r, idxName, []string{"view_index_metadata", "read", "manage"}) {
				targets = append(targets, idxName)
			}
		}
	}
	sort.Strings(targets)
	if len(targets) == 0 && !strings.ContainsAny(target, "*?,") && target != "*" && target != "_all" {
		_, exists := s.indices[target]
		allowed := s.checkItemRBACLockedR70(r, target, []string{"view_index_metadata", "read", "manage"})
		s.mu.RUnlock()
		if exists || !allowed {
			writeESError(w, http.StatusForbidden, "security_exception", fmt.Sprintf("action [cluster:admin/opendistro/ism/explain] is unauthorized for index [%s]", target))
			return
		}
		writeESError(w, http.StatusNotFound, "index_not_found_exception", fmt.Sprintf("no such index [%s]", target))
		return
	}
	out := make(map[string]any, len(targets)+1)
	managedCount := 0
	for _, idxName := range targets {
		if info, managed := s.ismManagedIndices[idxName]; managed && info != nil {
			pid, _ := info["policy_id"].(string)
			entry := deepCloneDocMap(info)
			entry["index.plugins.index_state_management.policy_id"] = pid
			out[idxName] = entry
			managedCount++
		} else {
			out[idxName] = map[string]any{
				"index.plugins.index_state_management.policy_id": nil,
				"index":     idxName,
				"policy_id": nil,
				"enabled":   false,
			}
		}
	}
	s.mu.RUnlock()
	out["total_managed_indices"] = managedCount
	writeJSONWithRequest(w, r, http.StatusOK, out)
}

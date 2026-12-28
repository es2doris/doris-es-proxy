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
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

type searchPipelineCtxKeyR72 struct{}

type hybridNormProcessorCfgR72 struct {
	normTechnique string
	combTechnique string
	weights       []float64
	rankConstant  int
}

func extractNumericScoreR72(v any) (float64, bool) {
	switch tv := v.(type) {
	case float64:
		if !math.IsNaN(tv) && !math.IsInf(tv, 0) {
			return tv, true
		}
	case float32:
		fv := float64(tv)
		if !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return fv, true
		}
	case int:
		return float64(tv), true
	case int64:
		return float64(tv), true
	case json.Number:
		if fv, err := tv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return fv, true
		}
	}
	return 0, false
}

func normalizeSubScoresR72(raw []float64, technique string) []float64 {
	n := len(raw)
	out := make([]float64, n)
	if n == 0 {
		return out
	}
	switch strings.ToLower(strings.TrimSpace(technique)) {
	case "none":
		copy(out, raw)
		return out
	case "l2", "l2_norm":
		var sumSq float64
		for _, s := range raw {
			sumSq += s * s
		}
		denom := math.Sqrt(sumSq)
		if denom <= 0 {
			return out
		}
		for i, s := range raw {
			out[i] = s / denom
		}
		return out
	default: // "min_max" / "minmax"
		minV := raw[0]
		maxV := raw[0]
		for _, s := range raw[1:] {
			if s < minV {
				minV = s
			}
			if s > maxV {
				maxV = s
			}
		}
		if maxV <= minV {
			if maxV <= 0 {
				return out
			}
			for i := range out {
				out[i] = 1.0
			}
			return out
		}
		span := maxV - minV
		for i, s := range raw {
			out[i] = (s - minV) / span
		}
		return out
	}
}

func combineHybridDocScoresWithPresenceR73(scores []float64, present []bool, weights []float64, technique string, rankConstant int, ranks []int) float64 {
	if len(scores) == 0 {
		return 0
	}
	rawWeights := make([]float64, len(scores))
	var wSum float64
	for i := range scores {
		w := 1.0
		if i < len(weights) && weights[i] >= 0 {
			w = weights[i]
		}
		rawWeights[i] = w
		wSum += w
	}
	if wSum <= 0 {
		return 0
	}
	effWeights := make([]float64, len(scores))
	for i := range rawWeights {
		effWeights[i] = rawWeights[i] / wSum
	}

	switch strings.ToLower(strings.TrimSpace(technique)) {
	case "rrf":
		rc := rankConstant
		if rc <= 0 {
			rc = 60
		}
		var total float64
		for i := range scores {
			if i >= len(present) || !present[i] {
				continue
			}
			rk := 1
			if i < len(ranks) && ranks[i] > 0 {
				rk = ranks[i]
			}
			total += rawWeights[i] / float64(rc+rk)
		}
		return total
	case "harmonic_mean":
		const eps = 1e-9
		var denom float64
		var matchedWeightSum float64
		for i, s := range scores {
			if i < len(present) && !present[i] {
				continue
			}
			v := s
			if v <= 0 {
				v = eps
			}
			matchedWeightSum += rawWeights[i]
			denom += rawWeights[i] / v
		}
		if matchedWeightSum <= 0 || denom <= 0 {
			return 0
		}
		return matchedWeightSum / denom
	case "geometric_mean":
		const eps = 1e-9
		var logSum float64
		var matchedWeightSum float64
		for i, s := range scores {
			if i < len(present) && !present[i] {
				continue
			}
			v := s
			if v <= 0 {
				v = eps
			}
			matchedWeightSum += rawWeights[i]
			logSum += rawWeights[i] * math.Log(v)
		}
		if matchedWeightSum <= 0 {
			return 0
		}
		return math.Exp(logSum / matchedWeightSum)
	default: // "arithmetic_mean"
		var total float64
		for i, s := range scores {
			total += effWeights[i] * s
		}
		return total
	}
}

func (s *Server) resolveHybridNormConfigR72(ctx context.Context, httpReq *http.Request, targets []string) (hybridNormProcessorCfgR72, error) {
	cfg := hybridNormProcessorCfgR72{
		normTechnique: "min_max",
		combTechnique: "arithmetic_mean",
		rankConstant:  60,
	}
	pipelineID, explicitNone := s.resolveEffectiveSearchPipelineIDR73(httpReq, targets)
	if explicitNone || pipelineID == "" {
		return cfg, nil
	}
	_ = s.syncCatalogFromBackend(ctx)
	pl := s.getSearchPipelineCopyR71(pipelineID)
	if pl == nil {
		return cfg, fmt.Errorf("search pipeline [%s] not found", pipelineID)
	}
	var allProcs []any
	if prp, ok := pl["phase_results_processors"].([]any); ok {
		allProcs = append(allProcs, prp...)
	}
	if rp, ok := pl["response_processors"].([]any); ok {
		allProcs = append(allProcs, rp...)
	}
	parseCombParams := func(combMap map[string]any) {
		if tech, okT := combMap["technique"].(string); okT && strings.TrimSpace(tech) != "" {
			cfg.combTechnique = strings.ToLower(strings.TrimSpace(tech))
		}
		extractWeightsAndRC := func(m map[string]any) {
			if len(cfg.weights) == 0 {
				if rawW, okW := m["weights"].([]any); okW {
					weights := make([]float64, 0, len(rawW))
					for _, wv := range rawW {
						if fv, okF := extractNumericScoreR72(wv); okF {
							weights = append(weights, fv)
						}
					}
					cfg.weights = weights
				}
			}
			if rcF, okRC := extractNumericScoreR72(m["rank_constant"]); okRC && rcF >= 1 {
				cfg.rankConstant = int(rcF)
			}
		}
		if paramsMap, okP := combMap["parameters"].(map[string]any); okP && paramsMap != nil {
			extractWeightsAndRC(paramsMap)
		}
		extractWeightsAndRC(combMap)
	}
	for _, rawProc := range allProcs {
		if srCfg, okSR := unwrapSearchProcessorConfigR71(rawProc, "score-ranker-processor"); okSR {
			cfg.normTechnique = "none"
			cfg.combTechnique = "rrf"
			if combMap, okC := srCfg["combination"].(map[string]any); okC {
				parseCombParams(combMap)
			}
			break
		}
		npCfg, ok := unwrapSearchProcessorConfigR71(rawProc, "normalization-processor")
		if !ok {
			continue
		}
		if normMap, okN := npCfg["normalization"].(map[string]any); okN {
			if tech, okT := normMap["technique"].(string); okT && strings.TrimSpace(tech) != "" {
				cfg.normTechnique = strings.ToLower(strings.TrimSpace(tech))
			}
		}
		if combMap, okC := npCfg["combination"].(map[string]any); okC {
			parseCombParams(combMap)
		}
		break
	}
	return cfg, nil
}

func compareRuleSortAfterR84(sortVals, sa []any, sorts esast.SortSlice) int {
	for i := 0; i < len(sa) && i < len(sortVals); i++ {
		desc := false
		if i < len(sorts) {
			ord := strings.ToLower(strings.TrimSpace(sorts[i].Entry.Order))
			if ord == "desc" {
				desc = true
			} else if ord == "" && sorts[i].Entry.Field == "_score" {
				desc = true
			}
		}
		lv, rv := sortVals[i], sa[i]
		if lv == nil && rv == nil {
			continue
		}
		missingFirst := i < len(sorts) && strings.EqualFold(strings.TrimSpace(sorts[i].Entry.Missing), "_first")
		if lv == nil {
			if missingFirst {
				return -1
			}
			return 1
		}
		if rv == nil {
			if missingFirst {
				return 1
			}
			return -1
		}
		var cmp int
		if ls, okLS := lv.(string); okLS {
			if rs, okRS := rv.(string); okRS {
				if li, errL := strconv.ParseInt(ls, 10, 64); errL == nil {
					if ri, errR := strconv.ParseInt(rs, 10, 64); errR == nil {
						switch {
						case li < ri:
							cmp = -1
						case li > ri:
							cmp = 1
						}
					}
				}
			}
		}
		if cmp == 0 {
			if ls, okLS := lv.(string); okLS {
				if ri, okRI := rv.(int64); okRI {
					if li, errL := strconv.ParseInt(ls, 10, 64); errL == nil {
						switch {
						case li < ri:
							cmp = -1
						case li > ri:
							cmp = 1
						}
					}
				}
			} else if li, okLI := lv.(int64); okLI {
				if rs, okRS := rv.(string); okRS {
					if ri, errR := strconv.ParseInt(rs, 10, 64); errR == nil {
						switch {
						case li < ri:
							cmp = -1
						case li > ri:
							cmp = 1
						}
					}
				}
			}
		}
		if cmp == 0 {
			cmp = compareESQLValues(lv, rv)
		}
		if cmp != 0 {
			if desc {
				return -cmp
			}
			return cmp
		}
	}
	return 0
}

func extractSearchResponseHitsR72(resp map[string]any) []map[string]any {
	hitsObj, _ := resp["hits"].(map[string]any)
	if hitsObj == nil {
		return nil
	}
	if hs, okS := hitsObj["hits"].([]map[string]any); okS {
		return hs
	}
	if ha, okA := hitsObj["hits"].([]any); okA {
		out := make([]map[string]any, 0, len(ha))
		for _, el := range ha {
			if m, okM := el.(map[string]any); okM && m != nil {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func (s *Server) executeHybridQuerySearchR72(
	ctx context.Context,
	httpReq *http.Request,
	rawIndexPattern string,
	targets []string,
	req *esast.SearchRequest,
	start time.Time,
) (map[string]any, int, string, string) {
	hyb := req.Query.Hybrid
	if err := validateHybridQueryDepthAndFanoutR73(req.Query); err != nil {
		return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
	}
	if len(hyb.Queries) == 0 {
		return nil, http.StatusBadRequest, "parsing_exception", "[hybrid] query requires at least one sub-query"
	}
	if hyb.PaginationDepth != nil && *hyb.PaginationDepth <= 0 {
		return nil, http.StatusBadRequest, "illegal_argument_exception", "[hybrid] query [pagination_depth] must be > 0"
	}
	normCfg, plErr := s.resolveHybridNormConfigR72(ctx, httpReq, targets)
	if plErr != nil {
		return nil, http.StatusNotFound, "resource_not_found_exception", plErr.Error()
	}

	size := 10
	if req.Size != nil {
		size = *req.Size
	}
	from := 0
	if req.From != nil && *req.From > 0 {
		from = *req.From
	}
	if hyb.PaginationDepth != nil && from+size > *hyb.PaginationDepth {
		return nil, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("[hybrid] query [pagination_depth=%d] must be >= from + size (%d)", *hyb.PaginationDepth, from+size)
	}
	windowSize := 100
	if from+size > windowSize {
		windowSize = from + size
	}
	if hyb.PaginationDepth != nil {
		windowSize = *hyb.PaginationDepth
	}
	if windowSize > 10000 {
		windowSize = 10000
	}

	type docEntry struct {
		key            string
		hitMap         map[string]any
		subScores      []float64
		subPresent     []bool
		subRanks       []int
		combinedScore  float64
		firstSeenOrder int
	}
	docMap := make(map[string]*docEntry)
	var ordered []*docEntry
	allMatchedByIndex := make(map[string][]string)
	seenIdxDoc := make(map[string]bool)
	zero := 0
	numSubs := len(hyb.Queries)

	for subIdx, subQ := range hyb.Queries {
		effectiveQ := subQ
		if hyb.Filter != nil {
			if subQ.KNN != nil {
				knnCopy := *subQ.KNN
				knnCopy.Filter = append(append(esast.QuerySlice(nil), subQ.KNN.Filter...), *hyb.Filter)
				effectiveQ = esast.Query{
					Name: subQ.Name,
					KNN:  &knnCopy,
				}
			} else {
				effectiveQ = esast.Query{
					Bool: &esast.BoolQuery{
						Must:   esast.QuerySlice{subQ},
						Filter: esast.QuerySlice{*hyb.Filter},
					},
				}
			}
		}
		subReq := *req
		subReq.Query = &effectiveQ
		subReq.Retriever = nil
		subReq.Rank = nil
		subReq.SubSearches = nil
		subReq.Aggs = nil
		subReq.Aggregations = nil
		subReq.MinScore = nil
		subReq.PostFilter = nil
		subReq.Sort = nil
		subReq.SearchAfter = nil
		subReq.Collapse = nil
		subReq.Highlight = nil
		subReq.Rescore = nil
		subReq.Suggest = nil
		subReq.Profile = false
		subReq.Source = nil
		subReq.From = &zero
		subReq.Size = &windowSize

		subCtx := withSubSearchMetaR73(ctx)
		subResp, st, eType, eReason := s.executeSearchRequest(subCtx, rawIndexPattern, &subReq)
		if st != http.StatusOK {
			return subResp, st, eType, eReason
		}
		parsedHits := extractSearchResponseHitsR72(subResp)
		rawScores := make([]float64, len(parsedHits))
		for i, hm := range parsedHits {
			if sc, okS := extractNumericScoreR72(hm["_score"]); okS {
				rawScores[i] = sc
			}
		}
		normScores := normalizeSubScoresR72(rawScores, normCfg.normTechnique)
		for i, hm := range parsedHits {
			if hm == nil {
				continue
			}
			idxName, _ := hm["_index"].(string)
			docID, _ := hm["_id"].(string)
			key := idxName + "\x00" + docID
			if docID != "" && !seenIdxDoc[key] {
				seenIdxDoc[key] = true
				allMatchedByIndex[idxName] = append(allMatchedByIndex[idxName], docID)
			}
			ent, ok := docMap[key]
			if !ok {
				ent = &docEntry{
					key:            key,
					hitMap:         hm,
					subScores:      make([]float64, numSubs),
					subPresent:     make([]bool, numSubs),
					subRanks:       make([]int, numSubs),
					firstSeenOrder: len(ordered),
				}
				docMap[key] = ent
				ordered = append(ordered, ent)
			}
			wasPresent := ent.subPresent[subIdx]
			ent.subPresent[subIdx] = true
			if ent.subRanks[subIdx] == 0 || i+1 < ent.subRanks[subIdx] {
				ent.subRanks[subIdx] = i + 1
			}
			if !wasPresent || normScores[i] > ent.subScores[subIdx] {
				ent.subScores[subIdx] = normScores[i]
			}
		}
	}

	boostMult := 1.0
	if hyb.Boost != nil {
		boostMult = *hyb.Boost
	}
	for _, ent := range ordered {
		ent.combinedScore = combineHybridDocScoresWithPresenceR73(ent.subScores, ent.subPresent, normCfg.weights, normCfg.combTechnique, normCfg.rankConstant, ent.subRanks) * boostMult
	}
	if req.MinScore != nil {
		filtered := ordered[:0]
		for _, ent := range ordered {
			if ent.combinedScore >= *req.MinScore {
				filtered = append(filtered, ent)
			}
		}
		ordered = filtered
		allMatchedByIndex = make(map[string][]string)
		seenFilteredKey := make(map[string]bool, len(ordered))
		for _, ent := range ordered {
			idxName, _ := ent.hitMap["_index"].(string)
			docID, _ := ent.hitMap["_id"].(string)
			key := idxName + "\x00" + docID
			if docID != "" && !seenFilteredKey[key] {
				seenFilteredKey[key] = true
				allMatchedByIndex[idxName] = append(allMatchedByIndex[idxName], docID)
			}
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].combinedScore != ordered[j].combinedScore {
			return ordered[i].combinedScore > ordered[j].combinedScore
		}
		return ordered[i].firstSeenOrder < ordered[j].firstSeenOrder
	})

	orderedHits := make([]map[string]any, 0, len(ordered))
	for _, ent := range ordered {
		ent.hitMap["_score"] = ent.combinedScore
		orderedHits = append(orderedHits, ent.hitMap)
	}
	outHits, totalAfterPost, maxScore := s.applyFusedPostProcessingR77(ctx, targets, req, orderedHits, from, size)
	subHighlightQueries := append([]esast.Query(nil), hyb.Queries...)
	if hyb.Filter != nil {
		subHighlightQueries = append(subHighlightQueries, *hyb.Filter)
	}
	s.applyFusedHighlightOnHitsR75(ctx, req, subHighlightQueries, outHits)
	s.applyFusedSourceFilterR80(ctx, outHits, req.Source)

	aggsOut, aggResp, aggSt, aggEType, aggEReason := s.executeMergedAggsForMatchedByIndexR75(ctx, rawIndexPattern, targets, req, allMatchedByIndex)
	if aggSt != http.StatusOK {
		return aggResp, aggSt, aggEType, aggEReason
	}
	return s.buildCombinedSearchEnvelopeR72(targets, req, outHits, totalAfterPost, maxScore, aggsOut, start), http.StatusOK, "", ""
}

func (s *Server) executeLinearRetrieverSearchR72(
	ctx context.Context,
	httpReq *http.Request,
	rawIndexPattern string,
	targets []string,
	req *esast.SearchRequest,
	start time.Time,
) (map[string]any, int, string, string) {
	lin := req.Retriever.Linear
	if err := validateRetrieverDepthAndFanoutR71(req.Retriever, 1); err != nil {
		return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
	}
	size := 10
	if req.Size != nil {
		size = *req.Size
	}
	from := 0
	if req.From != nil && *req.From > 0 {
		from = *req.From
	}
	minWindow := from + size
	windowSize := 100
	if minWindow > windowSize {
		windowSize = minWindow
	}
	if lin.RankWindowSize != nil {
		if *lin.RankWindowSize <= 0 {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("[linear] retriever [rank_window_size] must be > 0, got [%d]", *lin.RankWindowSize)
		}
		if *lin.RankWindowSize > 10000 {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				"[linear] retriever requires [rank_window_size] to be <= 10000"
		}
		windowSize = *lin.RankWindowSize
	}
	if windowSize < minWindow {
		return nil, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("[linear] retriever requires [rank_window_size: %d] >= [from + size: %d]", windowSize, minWindow)
	}
	for _, sub := range lin.Retrievers {
		if sub.Weight != nil && (*sub.Weight < 0 || math.IsNaN(*sub.Weight) || math.IsInf(*sub.Weight, 0)) {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("[linear] retriever [weight] must be a non-negative finite number, got [%v]", *sub.Weight)
		}
		switch strings.ToLower(strings.TrimSpace(sub.Normalizer)) {
		case "", "none", "minmax", "min_max", "l2", "l2_norm":
		default:
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("[linear] retriever unknown [normalizer]: [%s]", sub.Normalizer)
		}
	}

	type docEntry struct {
		hitMap         map[string]any
		score          float64
		firstSeenOrder int
		subContribs    map[int]float64
	}
	docMap := make(map[string]*docEntry)
	var ordered []*docEntry
	allMatchedByIndex := make(map[string][]string)
	seenIdxDoc := make(map[string]bool)
	var subHighlightQueries []esast.Query
	zero := 0

	subFetchSize := windowSize
	if len(req.EffectiveAggs()) > 0 || req.ShouldTrackTotalHits() {
		subFetchSize = max(windowSize, 10000)
	}
	for subIdx, sub := range lin.Retrievers {
		subRet := cloneRetrieverWithFilterR70(sub.Retriever, lin.Filter)
		collectHighlightQueriesFromRetrieverR75(subRet, &subHighlightQueries)
		subReq := req.CloneWithRetriever(subRet)
		subReq.Aggs = nil
		subReq.Aggregations = nil
		subReq.MinScore = nil
		subReq.PostFilter = nil
		subReq.Sort = nil
		subReq.SearchAfter = nil
		subReq.Collapse = nil
		subReq.Highlight = nil
		subReq.Rescore = nil
		subReq.Suggest = nil
		subReq.Profile = false
		subReq.Source = nil
		perSubSize := subFetchSize
		if minW := minExplicitRRFRankWindowR70(subRet); minW > 0 && perSubSize > minW {
			perSubSize = minW
		}
		subReq.From = &zero
		subReq.Size = &perSubSize

		subCtx := withSubSearchMetaR73(ctx)
		subResp, st, eType, eReason := s.executeSearchRequest(subCtx, rawIndexPattern, subReq)
		if st != http.StatusOK {
			return subResp, st, eType, eReason
		}
		parsedHits := extractSearchResponseHitsR72(subResp)
		for _, hm := range parsedHits {
			if hm == nil {
				continue
			}
			idxName, _ := hm["_index"].(string)
			docID, _ := hm["_id"].(string)
			key := idxName + "\x00" + docID
			if docID != "" && !seenIdxDoc[key] {
				seenIdxDoc[key] = true
				allMatchedByIndex[idxName] = append(allMatchedByIndex[idxName], docID)
			}
		}
		if len(parsedHits) > windowSize {
			parsedHits = parsedHits[:windowSize]
		}
		rawScores := make([]float64, len(parsedHits))
		for i, hm := range parsedHits {
			if sc, okS := extractNumericScoreR72(hm["_score"]); okS {
				rawScores[i] = sc
			}
		}
		normMode := strings.ToLower(strings.TrimSpace(sub.Normalizer))
		if normMode == "" {
			normMode = "none"
		}
		normScores := normalizeSubScoresR72(rawScores, normMode)
		weight := 1.0
		if sub.Weight != nil {
			weight = *sub.Weight
		}

		for i, hm := range parsedHits {
			if hm == nil {
				continue
			}
			idxName, _ := hm["_index"].(string)
			docID, _ := hm["_id"].(string)
			key := idxName + "\x00" + docID
			ent, ok := docMap[key]
			if !ok {
				ent = &docEntry{
					hitMap:         hm,
					firstSeenOrder: len(ordered),
					subContribs:    make(map[int]float64),
				}
				docMap[key] = ent
				ordered = append(ordered, ent)
			}
			contrib := normScores[i] * weight
			ent.score += contrib
			ent.subContribs[subIdx] = contrib
		}
	}

	if req.MinScore != nil && !req.MinScoreLoweredFromRetriever {
		// Top-level min_score applies to matched docs before aggregations; linear.min_score remains isolated.
		filteredMatched := make(map[string][]string, len(allMatchedByIndex))
		for _, ent := range ordered {
			if ent.score < *req.MinScore || ent.hitMap == nil {
				continue
			}
			idxName, _ := ent.hitMap["_index"].(string)
			docID, _ := ent.hitMap["_id"].(string)
			if docID != "" {
				filteredMatched[idxName] = append(filteredMatched[idxName], docID)
			}
		}
		allMatchedByIndex = filteredMatched
	}

	effMinScore := req.MinScore
	if lin.MinScore != nil && (effMinScore == nil || *lin.MinScore > *effMinScore) {
		effMinScore = lin.MinScore
	}
	if effMinScore != nil {
		filtered := ordered[:0]
		for _, ent := range ordered {
			if ent.score >= *effMinScore {
				filtered = append(filtered, ent)
			}
		}
		ordered = filtered
	}

	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].score != ordered[j].score {
			return ordered[i].score > ordered[j].score
		}
		return ordered[i].firstSeenOrder < ordered[j].firstSeenOrder
	})
	if len(ordered) > windowSize {
		ordered = ordered[:windowSize]
	}

	orderedHits := make([]map[string]any, 0, len(ordered))
	for _, ent := range ordered {
		hm := ent.hitMap
		hm["_score"] = ent.score
		if req.Explain {
			details := make([]map[string]any, 0, len(lin.Retrievers))
			for m := range lin.Retrievers {
				c := ent.subContribs[m]
				details = append(details, map[string]any{
					"value":       c,
					"description": fmt.Sprintf("linear contribution [%.6f] from sub-retriever [%d]", c, m),
				})
			}
			hm["_explanation"] = map[string]any{
				"value":       ent.score,
				"description": "linear retriever combined score",
				"details":     details,
			}
		}
		orderedHits = append(orderedHits, hm)
	}
	outHits, totalAfterPost, maxScore := s.applyFusedPostProcessingR77(ctx, targets, req, orderedHits, from, size)
	if req.ShouldTrackTotalHits() && lin.MinScore == nil && req.MinScore == nil && req.PostFilter == nil && req.Collapse == nil && len(req.SearchAfter) == 0 && int64(len(seenIdxDoc)) > totalAfterPost {
		totalAfterPost = int64(len(seenIdxDoc))
	}
	effFromRank := from
	if len(req.SearchAfter) > 0 {
		effFromRank = 0
	}
	for i, hm := range outHits {
		hm["_rank"] = effFromRank + i + 1
	}
	s.applyFusedHighlightOnHitsR75(ctx, req, subHighlightQueries, outHits)
	s.applyFusedSourceFilterR80(ctx, outHits, req.Source)

	// Isolate linear.min_score from aggregations: aggs run over all docs matched before min_score.
	aggsOut, aggResp, aggSt, aggEType, aggEReason := s.executeMergedAggsForMatchedByIndexR75(ctx, rawIndexPattern, targets, req, allMatchedByIndex)
	if aggSt != http.StatusOK {
		return aggResp, aggSt, aggEType, aggEReason
	}
	_ = httpReq
	return s.buildCombinedSearchEnvelopeR72(targets, req, outHits, totalAfterPost, maxScore, aggsOut, start), http.StatusOK, "", ""
}

func collectHighlightQueriesFromRetrieverR75(ret *esast.RetrieverSpec, out *[]esast.Query) {
	if ret == nil {
		return
	}
	if ret.Standard != nil && ret.Standard.Query != nil {
		*out = append(*out, *ret.Standard.Query)
	}
	if ret.Rule != nil {
		collectHighlightQueriesFromRetrieverR75(ret.Rule.Retriever, out)
	}
	if ret.TextSimilarityReranker != nil {
		collectHighlightQueriesFromRetrieverR75(ret.TextSimilarityReranker.Retriever, out)
	}
	if ret.RRF != nil {
		for i := range ret.RRF.Retrievers {
			collectHighlightQueriesFromRetrieverR75(&ret.RRF.Retrievers[i], out)
		}
	}
	if ret.Linear != nil {
		for i := range ret.Linear.Retrievers {
			collectHighlightQueriesFromRetrieverR75(ret.Linear.Retrievers[i].Retriever, out)
		}
	}
}

func (s *Server) applyFusedCollapseOnHitsR75(ctx context.Context, targets []string, req *esast.SearchRequest, orderedHits []map[string]any) []map[string]any {
	if req == nil || req.Collapse == nil || req.Collapse.Field == "" || len(orderedHits) == 0 {
		return orderedHits
	}
	schemaCache := make(map[string]*schema.IndexSchema, len(targets))
	getSchema := func(idxName string) *schema.IndexSchema {
		if sc, ok := schemaCache[idxName]; ok {
			return sc
		}
		sc := s.getOrCompileReadOnlySchema(ctx, idxName)
		schemaCache[idxName] = sc
		return sc
	}
	var primarySchema *schema.IndexSchema
	if len(targets) > 0 {
		primarySchema = getSchema(targets[0])
	}
	collapseSort := []esast.SortSpec{{Entry: esast.SortEntry{Field: req.Collapse.Field}}}
	seenCollapse := make(map[string]struct{}, len(orderedHits))
	byGroupRows := make(map[string][]HitRow, len(orderedHits))
	deduped := make([]map[string]any, 0, len(orderedHits))
	collectInnerHits := len(req.Collapse.InnerHits) > 0
	var collapseForIH esast.CollapseSpec
	if collectInnerHits {
		collapseForIH = *req.Collapse
		if req.TrackScores != nil && *req.TrackScores {
			copiedIH := append(collapseForIH.InnerHits[:0:0], collapseForIH.InnerHits...)
			for i := range copiedIH {
				if copiedIH[i].TrackScores == nil {
					copiedIH[i].TrackScores = req.TrackScores
				}
			}
			collapseForIH.InnerHits = copiedIH
		}
	}
	for _, hm := range orderedHits {
		if hm == nil {
			continue
		}
		idxName, _ := hm["_index"].(string)
		docID, _ := hm["_id"].(string)
		srcBytes, _ := json.Marshal(hm["_source"])
		hitSchema := getSchema(idxName)
		if hitSchema == nil {
			hitSchema = primarySchema
		}
		scVal, _ := extractNumericScoreR72(hm["_score"])
		hr := HitRow{Index: idxName, ID: docID, Score: scVal, Source: srcBytes, Schema: hitSchema}
		vals := extractHitSortValues(hr, collapseSort, hitSchema)
		if len(vals) > 0 && vals[0] != nil {
			ck := normalizeCollapseGroupKey(vals[0], req.Collapse.Field, primarySchema, hitSchema)
			if collectInnerHits {
				byGroupRows[ck] = append(byGroupRows[ck], hr)
			}
			if _, exists := seenCollapse[ck]; exists {
				continue
			}
			seenCollapse[ck] = struct{}{}
			fm, _ := hm["fields"].(map[string][]any)
			if fm == nil {
				if fmAny, okF := hm["fields"].(map[string]any); okF && fmAny != nil {
					if _, exists := fmAny[req.Collapse.Field]; !exists {
						fmAny[req.Collapse.Field] = []any{vals[0]}
					}
				} else {
					hm["fields"] = map[string]any{req.Collapse.Field: []any{vals[0]}}
				}
			} else if _, exists := fm[req.Collapse.Field]; !exists {
				fm[req.Collapse.Field] = []any{vals[0]}
			}
		}
		deduped = append(deduped, hm)
	}
	if collectInnerHits {
		for _, hm := range deduped {
			idxName, _ := hm["_index"].(string)
			docID, _ := hm["_id"].(string)
			srcBytes, _ := json.Marshal(hm["_source"])
			hitSchema := getSchema(idxName)
			if hitSchema == nil {
				hitSchema = primarySchema
			}
			scVal, _ := extractNumericScoreR72(hm["_score"])
			hr := HitRow{Index: idxName, ID: docID, Score: scVal, Source: srcBytes, Schema: hitSchema}
			vals := extractHitSortValues(hr, collapseSort, hitSchema)
			var groupCands []HitRow
			if len(vals) > 0 && vals[0] != nil {
				ck := normalizeCollapseGroupKey(vals[0], req.Collapse.Field, primarySchema, hitSchema)
				groupCands = byGroupRows[ck]
			}
			if len(groupCands) > 0 {
				ihMap, _ := hm["inner_hits"].(map[string]any)
				if ihMap == nil {
					ihMap = make(map[string]any, len(collapseForIH.InnerHits))
				}
				for k, v := range expandCollapseInnerHitsAndSecondLevelR61Search(hr, groupCands, &collapseForIH, hitSchema, s) {
					ihMap[k] = v
				}
				hm["inner_hits"] = ihMap
			}
		}
	}
	return deduped
}

func (s *Server) applyFusedSourceFilterR80(ctx context.Context, outHits []map[string]any, origSource *esast.SourceFilter) {
	if origSource == nil || len(outHits) == 0 {
		return
	}
	hideSource := origSource.Disabled
	reFilterSource := !hideSource && (len(origSource.Includes) > 0 || len(origSource.Excludes) > 0)
	if !hideSource && !reFilterSource {
		return
	}
	schemaCache := make(map[string]*schema.IndexSchema)
	for _, hm := range outHits {
		if hm == nil {
			continue
		}
		if hideSource {
			delete(hm, "_source")
			continue
		}
		var rawSrcBytes json.RawMessage
		switch sVal := hm["_source"].(type) {
		case json.RawMessage:
			rawSrcBytes = sVal
		case []byte:
			rawSrcBytes = json.RawMessage(sVal)
		case string:
			rawSrcBytes = json.RawMessage(sVal)
		default:
			rawSrcBytes, _ = json.Marshal(sVal)
		}
		if len(rawSrcBytes) == 0 {
			continue
		}
		var sc *schema.IndexSchema
		if idxName, _ := hm["_index"].(string); idxName != "" {
			var cached bool
			sc, cached = schemaCache[idxName]
			if !cached {
				sc = s.getOrCompileReadOnlySchema(ctx, idxName)
				schemaCache[idxName] = sc
			}
		}
		if filteredSrc, okF := filterDocumentSourceRound59(rawSrcBytes, sc, origSource); okF {
			hm["_source"] = filteredSrc
		} else {
			delete(hm, "_source")
		}
	}
}

func (s *Server) applyFusedHighlightOnHitsR75(ctx context.Context, req *esast.SearchRequest, fallbackQueries []esast.Query, outHits []map[string]any) {
	if req == nil || req.Highlight == nil || len(req.Highlight.Fields) == 0 || len(outHits) == 0 {
		return
	}
	hlReq := *req
	if len(fallbackQueries) > 0 {
		hlReq.Query = &esast.Query{Bool: &esast.BoolQuery{Should: esast.QuerySlice(fallbackQueries)}}
	}
	schemaCache := make(map[string]*schema.IndexSchema)
	for _, hm := range outHits {
		if hm == nil {
			continue
		}
		idxName, _ := hm["_index"].(string)
		hitSchema, okS := schemaCache[idxName]
		if !okS {
			hitSchema = s.getOrCompileReadOnlySchema(ctx, idxName)
			schemaCache[idxName] = hitSchema
		}
		srcBytes, _ := json.Marshal(hm["_source"])
		if hl := buildHighlightMapWithSchemaAndServerWave3R63(s, idxName, srcBytes, &hlReq, hitSchema); len(hl) > 0 {
			hm["highlight"] = hl
		}
	}
}

func (s *Server) executeMergedAggsForMatchedByIndexR75(
	ctx context.Context,
	rawIndexPattern string,
	targets []string,
	req *esast.SearchRequest,
	matchedByIndex map[string][]string,
) (map[string]any, map[string]any, int, string, string) {
	if len(req.EffectiveAggs()) == 0 {
		return nil, nil, http.StatusOK, "", ""
	}
	zero := 0
	aggReq := *req
	aggReq.Retriever = nil
	aggReq.Rank = nil
	aggReq.SubSearches = nil
	aggReq.KNN = nil
	aggReq.MinScore = nil
	aggReq.Explain = false
	aggReq.Profile = false
	aggReq.From = &zero
	aggReq.Size = &zero
	if len(matchedByIndex) == 0 {
		aggReq.Query = &esast.Query{MatchNone: map[string]any{}}
	} else if len(matchedByIndex) == 1 && len(targets) <= 1 {
		for _, ids := range matchedByIndex {
			aggReq.Query = &esast.Query{Ids: &esast.IdsQuery{Values: ids}}
		}
	} else {
		idxNames := make([]string, 0, len(matchedByIndex))
		for idxName, ids := range matchedByIndex {
			if len(ids) > 0 {
				idxNames = append(idxNames, idxName)
			}
		}
		sort.Strings(idxNames)
		if len(idxNames) == 0 {
			aggReq.Query = &esast.Query{MatchNone: map[string]any{}}
		} else {
			shouldClauses := make(esast.QuerySlice, 0, len(idxNames))
			for _, idxName := range idxNames {
				shouldClauses = append(shouldClauses, esast.Query{
					Bool: &esast.BoolQuery{
						Filter: esast.QuerySlice{
							{Term: map[string]esast.TermEntry{"_index": {Value: idxName}}},
							{Ids: &esast.IdsQuery{Values: matchedByIndex[idxName]}},
						},
					},
				})
			}
			aggReq.Query = &esast.Query{
				Bool: &esast.BoolQuery{
					Should:             shouldClauses,
					MinimumShouldMatch: "1",
				},
			}
		}
	}
	aggResp, st, eType, eReason := s.executeSearchRequest(withSubSearchMetaR73(ctx), rawIndexPattern, &aggReq)
	if st != http.StatusOK {
		return nil, aggResp, st, eType, eReason
	}
	aggsOut, _ := aggResp["aggregations"].(map[string]any)
	return aggsOut, nil, http.StatusOK, "", ""
}

func (s *Server) buildCombinedSearchEnvelopeR72(
	targets []string,
	req *esast.SearchRequest,
	outHits []map[string]any,
	totalMatched int64,
	maxScore any,
	aggsOut map[string]any,
	start time.Time,
) map[string]any {
	totalTargetShards := 0
	for _, tName := range targets {
		nShards, _, _ := s.getIndexShardAndReplicaCounts(tName)
		totalTargetShards += nShards
	}
	if totalTargetShards <= 0 {
		totalTargetShards = 1
	}
	tookMs := time.Since(start).Milliseconds()
	if tookMs <= 0 {
		tookMs = 1
	}
	var hitsTotalAny any = map[string]any{
		"value":    totalMatched,
		"relation": "eq",
	}
	if req.TrackTotalHits != nil {
		switch tth := req.TrackTotalHits.(type) {
		case bool:
			if !tth {
				hitsTotalAny = nil
			}
		case int:
			if tth <= 0 {
				hitsTotalAny = nil
			} else if totalMatched > int64(tth) {
				hitsTotalAny = map[string]any{"value": int64(tth), "relation": "gte"}
			}
		case int64:
			if tth <= 0 {
				hitsTotalAny = nil
			} else if totalMatched > tth {
				hitsTotalAny = map[string]any{"value": tth, "relation": "gte"}
			}
		case float64:
			capVal := int64(tth)
			if capVal <= 0 {
				hitsTotalAny = nil
			} else if totalMatched > capVal {
				hitsTotalAny = map[string]any{"value": capVal, "relation": "gte"}
			}
		case json.Number:
			if capVal, errN := tth.Int64(); errN == nil {
				if capVal <= 0 {
					hitsTotalAny = nil
				} else if totalMatched > capVal {
					hitsTotalAny = map[string]any{"value": capVal, "relation": "gte"}
				}
			}
		}
	}
	hitsEnv := map[string]any{
		"max_score": maxScore,
		"hits":      outHits,
	}
	if hitsTotalAny != nil {
		hitsEnv["total"] = hitsTotalAny
	}
	resp := map[string]any{
		"took":      tookMs,
		"timed_out": false,
		"_shards": map[string]any{
			"total":      totalTargetShards,
			"successful": totalTargetShards,
			"skipped":    0,
			"failed":     0,
		},
		"hits": hitsEnv,
	}
	if len(aggsOut) > 0 {
		resp["aggregations"] = aggsOut
	}
	return resp
}

func (s *Server) handleOpenSearchPITR72(w http.ResponseWriter, r *http.Request, segs []string) {
	// GET /_search/point_in_time/_all
	if r.Method == http.MethodGet && len(segs) == 3 && segs[0] == "_search" && segs[1] == "point_in_time" && segs[2] == "_all" {
		caller, callerIsAdmin := s.requestPrincipalIdentityR67(r)
		now := time.Now()
		s.mu.RLock()
		var out []map[string]any
		ids := make([]string, 0, len(s.pits))
		for id := range s.pits {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			entry := s.pits[id]
			if entry == nil || now.After(entry.ExpiresAt) {
				continue
			}
			if entry.OwnerPrincipal != "" && !callerIsAdmin && caller != entry.OwnerPrincipal {
				continue
			}
			out = append(out, map[string]any{
				"pit_id":          entry.ID,
				"creation_time":   now.UnixMilli(),
				"expiration_time": entry.ExpiresAt.UnixMilli(),
				"keep_alive":      entry.ExpiresAt.Sub(now).Round(time.Millisecond).String(),
			})
		}
		s.mu.RUnlock()
		if out == nil {
			out = []map[string]any{}
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{"pits": out})
		return
	}

	rSub := r.Clone(r.Context())
	if len(segs) == 3 && segs[0] == "_search" && segs[1] == "point_in_time" && segs[2] == "_all" {
		rSub.SetPathValue("pit_all", "true")
	} else if len(segs) == 3 && segs[1] == "_search" && segs[2] == "point_in_time" {
		rSub.SetPathValue("index", segs[0])
	}

	if qPIT := strings.TrimSpace(r.URL.Query().Get("pit_id")); qPIT != "" && rSub.URL != nil {
		q := rSub.URL.Query()
		if q.Get("id") == "" {
			q.Set("id", qPIT)
			rSub.URL.RawQuery = q.Encode()
		}
	}

	rawBody, ok := readRequestBody(w, r)
	if !ok {
		return
	}
	var rewritten []byte
	rewritten = rawBody
	if len(bytes.TrimSpace(rawBody)) > 0 {
		var bodyMap map[string]any
		if unmarshalJSONUseNumberR80(rawBody, &bodyMap) == nil && bodyMap != nil {
			if pid, hasPID := bodyMap["pit_id"]; hasPID {
				if _, hasID := bodyMap["id"]; !hasID {
					bodyMap["id"] = pid
					delete(bodyMap, "pit_id")
					if mb, err := json.Marshal(bodyMap); err == nil {
						rewritten = mb
					}
				}
			}
		}
	}
	rSub.Body = io.NopCloser(bytes.NewReader(rewritten))
	rSub.ContentLength = int64(len(rewritten))

	rec := newBufferedResponseWriter()
	s.handlePITRound58(rec, rSub)
	copyRecorderHeadersSetR63(w, rec.Header())
	if rec.Code >= 400 {
		w.WriteHeader(rec.Code)
		// #nosec G705 -- internal PIT JSON error proxied verbatim
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	var respMap map[string]any
	if unmarshalJSONUseNumberR80(rec.Body.Bytes(), &respMap) == nil && respMap != nil {
		if idStr, okID := respMap["id"].(string); okID && idStr != "" {
			respMap["pit_id"] = idStr
			delete(respMap, "id")
			s.mu.RLock()
			if entry := s.pits[idStr]; entry != nil {
				respMap["creation_time"] = time.Now().UnixMilli()
				respMap["expiration_time"] = entry.ExpiresAt.UnixMilli()
			}
			s.mu.RUnlock()
			writeJSONWithRequest(w, r, rec.Code, respMap)
			return
		}
	}
	w.WriteHeader(rec.Code)
	// #nosec G705 -- internal PIT JSON response proxied verbatim
	_, _ = w.Write(rec.Body.Bytes())
}

func (s *Server) handleOpenSearchSecurityPluginR72(w http.ResponseWriter, r *http.Request, segs []string) {
	isAuthInfo := len(segs) == 3 && segs[2] == "authinfo"
	isAccount := (len(segs) == 3 && segs[2] == "account") || (len(segs) == 4 && segs[2] == "api" && segs[3] == "account")
	if isAuthInfo || isAccount {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		rec := newBufferedResponseWriter()
		authReq := r
		if r.Method == http.MethodPost {
			cloned := r.Clone(r.Context())
			cloned.Method = http.MethodGet
			authReq = cloned
		}
		s.handleSecurityAuthenticate(rec, authReq)
		copyRecorderHeadersSetR63(w, rec.Header())
		if rec.Code >= 400 {
			w.WriteHeader(rec.Code)
			// #nosec G705 -- security error JSON proxied verbatim
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		var authResp map[string]any
		if unmarshalJSONUseNumberR80(rec.Body.Bytes(), &authResp) == nil && authResp != nil {
			roles, _ := authResp["roles"].([]any)
			if roles == nil {
				roles = []any{}
			}
			payload := map[string]any{
				"user":                   authResp["username"],
				"user_name":              authResp["username"],
				"backend_roles":          roles,
				"roles":                  roles,
				"custom_attribute_names": []any{},
				"tenants":                map[string]any{"global_tenant": true},
			}
			if isAccount {
				payload["user_requested_tenant"] = ""
			}
			writeJSONWithRequest(w, r, http.StatusOK, payload)
			return
		}
		w.WriteHeader(rec.Code)
		// #nosec G705 -- security JSON proxied verbatim
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	if len(segs) == 3 && segs[2] == "dashboardsinfo" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		userName, _ := s.requestPrincipalIdentityR67(r)
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"user_name":                        userName,
			"not_fail_on_forbidden_enabled":    true,
			"opensearch_dashboards_mt_enabled": true,
			"multitenancy_enabled":             true,
			"private_tenant_enabled":           true,
			"default_tenant":                   "",
		})
		return
	}
	if len(segs) == 3 && segs[2] == "tenantinfo" {
		if r.Method != http.MethodGet {
			writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
			return
		}
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"global_tenant": map[string]any{
				"description": "Global tenant",
				"reserved":    true,
				"static":      true,
			},
		})
		return
	}
	writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown _plugins/_security endpoint")
}

func splitPPLSearchSourcePrefixR73(rest string) (string, string, bool) {
	trimmed := strings.TrimSpace(rest)
	low := strings.ToLower(trimmed)
	if !strings.HasPrefix(low, "source") {
		return "", "", false
	}
	i := len("source")
	for i < len(trimmed) && (trimmed[i] == ' ' || trimmed[i] == '\t') {
		i++
	}
	if i >= len(trimmed) || trimmed[i] != '=' {
		return "", "", false
	}
	i++
	for i < len(trimmed) && (trimmed[i] == ' ' || trimmed[i] == '\t') {
		i++
	}
	if i >= len(trimmed) {
		return "", "", false
	}
	var srcIdx string
	var endIdx int
	if trimmed[i] == '`' || trimmed[i] == '"' || trimmed[i] == '\'' {
		q := trimmed[i]
		j := i + 1
		for j < len(trimmed) && trimmed[j] != q {
			j++
		}
		if j < len(trimmed) {
			srcIdx = trimmed[i+1 : j]
			endIdx = j + 1
		} else {
			srcIdx = strings.Trim(trimmed[i:], "`\"'")
			endIdx = len(trimmed)
		}
	} else {
		j := i
		for j < len(trimmed) && trimmed[j] != ' ' && trimmed[j] != '\t' {
			j++
		}
		srcIdx = trimmed[i:j]
		endIdx = j
	}
	return strings.TrimSpace(srcIdx), strings.TrimSpace(trimmed[endIdx:]), true
}

func rewritePPLWhereR73(cond string) string {
	cond = rewritePPLNullChecksR75(cond)
	var b strings.Builder
	b.Grow(len(cond) + 8)
	n := len(cond)
	for i := 0; i < n; {
		ch := cond[i]
		if ch == '"' || ch == '\'' || ch == '`' {
			q := ch
			b.WriteByte(ch)
			i++
			for i < n {
				c := cond[i]
				b.WriteByte(c)
				i++
				if c == '\\' && i < n {
					b.WriteByte(cond[i])
					i++
					continue
				}
				if c == q {
					break
				}
			}
			continue
		}
		if ch == '<' && i+1 < n && cond[i+1] == '>' {
			b.WriteString("!=")
			i += 2
			continue
		}
		if ch == '=' && i+1 < n && cond[i+1] == '~' {
			b.WriteString(" RLIKE ")
			i += 2
			continue
		}
		if ch == '!' && i+1 < n && cond[i+1] == '~' {
			b.WriteString(" NOT RLIKE ")
			i += 2
			continue
		}
		if ch == '=' {
			if i+1 < n && cond[i+1] == '=' {
				b.WriteString("==")
				i += 2
				continue
			}
			prevOp := i > 0 && (cond[i-1] == '!' || cond[i-1] == '<' || cond[i-1] == '>')
			if prevOp {
				b.WriteByte('=')
				i++
				continue
			}
			b.WriteString("==")
			i++
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return b.String()
}

func translateOpenSearchPPLToESQLWithOffsetR88(ppl string) (string, int, error) {
	raw := strings.TrimSpace(ppl)
	if raw == "" {
		return "", 0, fmt.Errorf("empty PPL query")
	}
	stages := splitESQLStages(raw)
	if len(stages) == 0 {
		return "", 0, fmt.Errorf("empty PPL query")
	}
	if len(stages) > maxPPLStagesR74 {
		return "", 0, fmt.Errorf("PPL query exceeds maximum pipeline stages (%d)", maxPPLStagesR74)
	}
	var outStages []string
	for idx, st := range stages {
		st = strings.TrimSpace(st)
		if st == "" {
			continue
		}
		upper := asciiUpperSQLR89(st)
		switch {
		case idx == 0 && (strings.HasPrefix(upper, "SEARCH ") || strings.HasPrefix(upper, "SOURCE ") || strings.HasPrefix(upper, "SOURCE=")):
			rest := st
			if strings.HasPrefix(upper, "SEARCH ") {
				rest = strings.TrimSpace(rest[7:])
			}
			srcIdx, extraPred, okSrc := splitPPLSearchSourcePrefixR73(rest)
			if !okSrc || srcIdx == "" {
				return "", 0, fmt.Errorf("PPL search command requires source=<index>")
			}
			if srcErr := validatePPLSourceTargetR74(srcIdx); srcErr != nil {
				return "", 0, srcErr
			}
			outStages = append(outStages, "FROM "+srcIdx)
			if extraPred != "" {
				outStages = append(outStages, "WHERE "+rewritePPLWhereR73(extraPred))
			}
		case strings.HasPrefix(upper, "WHERE ") && len(st) > 6:
			outStages = append(outStages, "WHERE "+rewritePPLWhereR73(strings.TrimSpace(st[6:])))
		case strings.HasPrefix(upper, "FIELDS ") && len(st) > 7:
			fList := strings.TrimSpace(st[7:])
			if strings.HasPrefix(fList, "-") {
				outStages = append(outStages, "DROP "+strings.TrimSpace(fList[1:]))
			} else {
				fList = strings.TrimPrefix(fList, "+")
				outStages = append(outStages, "KEEP "+strings.TrimSpace(fList))
			}
		case strings.HasPrefix(upper, "SORT ") && len(st) > 5:
			items := splitESQLTopLevel(strings.TrimSpace(st[5:]), ',')
			var esqlSorts []string
			for _, it := range items {
				it = strings.TrimSpace(it)
				if strings.HasPrefix(it, "-") {
					esqlSorts = append(esqlSorts, strings.TrimSpace(it[1:])+" DESC")
				} else if strings.HasPrefix(it, "+") {
					esqlSorts = append(esqlSorts, strings.TrimSpace(it[1:])+" ASC")
				} else if it != "" {
					esqlSorts = append(esqlSorts, it)
				}
			}
			outStages = append(outStages, "SORT "+strings.Join(esqlSorts, ", "))
		case upper == "HEAD" || (strings.HasPrefix(upper, "HEAD ") && len(st) > 5):
			limitVal := int64(10)
			offsetVal := int64(0)
			hasOffset := false
			if len(st) > 5 {
				rest := strings.TrimSpace(st[5:])
				fields := strings.Fields(rest)
				if len(fields) == 1 {
					n, err := strconv.ParseInt(fields[0], 10, 64)
					if err != nil || n < 0 {
						return "", 0, fmt.Errorf("invalid PPL head limit [%s]", st)
					}
					limitVal = n
				} else if len(fields) == 3 && strings.EqualFold(fields[1], "FROM") {
					n, errN := strconv.ParseInt(fields[0], 10, 64)
					off, errO := strconv.ParseInt(fields[2], 10, 64)
					if errN != nil || n < 0 || errO != nil || off < 0 {
						return "", 0, fmt.Errorf("invalid PPL head clause [%s]", st)
					}
					limitVal = n
					offsetVal = off
					hasOffset = true
				} else {
					return "", 0, fmt.Errorf("invalid PPL head limit [%s]", st)
				}
			}
			if hasOffset && offsetVal > 0 {
				outStages = append(outStages, fmt.Sprintf("LIMIT %d OFFSET %d", limitVal, offsetVal))
			} else {
				outStages = append(outStages, fmt.Sprintf("LIMIT %d", limitVal))
			}
		case strings.HasPrefix(upper, "STATS "):
			outStages = append(outStages, translatePPLStatsStageR74(st[6:]))
		case strings.HasPrefix(upper, "TOP "):
			topStages, err := translatePPLTopRareStageR74(st[4:], true)
			if err != nil {
				return "", 0, err
			}
			outStages = append(outStages, topStages...)
		case strings.HasPrefix(upper, "RARE "):
			rareStages, err := translatePPLTopRareStageR74(st[5:], false)
			if err != nil {
				return "", 0, err
			}
			outStages = append(outStages, rareStages...)
		case strings.HasPrefix(upper, "EVAL "), strings.HasPrefix(upper, "RENAME "), strings.HasPrefix(upper, "DEDUP "), strings.HasPrefix(upper, "GROK "):
			outStages = append(outStages, st)
		case strings.HasPrefix(upper, "DESCRIBE "):
			srcIdx := strings.TrimSpace(st[len("DESCRIBE "):])
			if eqIdx := strings.IndexByte(srcIdx, '='); eqIdx > 0 && strings.EqualFold(strings.TrimSpace(srcIdx[:eqIdx]), "source") {
				srcIdx = strings.TrimSpace(srcIdx[eqIdx+1:])
			}
			srcIdx = unquoteESQLIdent(srcIdx)
			if srcIdx == "" {
				return "", 0, fmt.Errorf("PPL describe requires index or source=<index>")
			}
			if srcErr := validatePPLSourceTargetR74(srcIdx); srcErr != nil {
				return "", 0, srcErr
			}
			outStages = append(outStages, "DESCRIBE "+srcIdx)
		case strings.HasPrefix(upper, "PARSE "):
			rest := strings.TrimSpace(st[len("PARSE "):])
			outStages = append(outStages, "GROK "+rest)
		case strings.HasPrefix(upper, "FILLNULL "):
			evalStage, err := translatePPLFillNullStageR75(st[len("FILLNULL "):])
			if err != nil {
				return "", 0, err
			}
			if evalStage != "" {
				outStages = append(outStages, evalStage)
			}
		default:
			cmdTok := strings.Fields(st)[0]
			return "", 0, fmt.Errorf("unsupported PPL command [%s]", cmdTok)
		}
	}
	if len(outStages) == 0 {
		return "", 0, fmt.Errorf("empty PPL query")
	}
	return strings.Join(outStages, " | "), 0, nil
}

func (s *Server) handleOpenSearchPPLPluginR72(w http.ResponseWriter, r *http.Request, segs []string) {
	isExplain := len(segs) == 3 && (segs[2] == "_explain" || segs[2] == "explain")
	if len(segs) != 2 && !isExplain {
		writeESError(w, http.StatusNotFound, "resource_not_found_exception", "unknown _plugins/_ppl endpoint")
		return
	}
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	body, ok := parseJSONBodyUseNumberR80(w, r)
	if !ok {
		return
	}
	pplQuery, _ := body["query"].(string)
	esqlQuery, perGroupMeta, err := translateOpenSearchPPLToESQLWithMetaR94(pplQuery)
	if err != nil {
		writeESError(w, http.StatusBadRequest, "illegal_argument_exception", err.Error())
		return
	}
	if isExplain {
		writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
			"translated_esql": esqlQuery,
			"explain":         esqlQuery,
		})
		return
	}
	rec := newBufferedResponseWriter()
	s.executeESQLQueryEngine(rec, r, map[string]any{"query": esqlQuery}, esqlQuery)
	copyRecorderHeadersSetR63(w, rec.Header())
	if rec.Code >= 400 {
		w.WriteHeader(rec.Code)
		// #nosec G705 -- PPL error JSON proxied verbatim
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	var esqlResp map[string]any
	if err := unmarshalJSONUseNumberR80(rec.Body.Bytes(), &esqlResp); err != nil || esqlResp == nil {
		w.WriteHeader(rec.Code)
		// #nosec G705 -- PPL JSON proxied verbatim
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	cols, _ := esqlResp["columns"].([]any)
	if cols == nil {
		cols = []any{}
	}
	vals, _ := esqlResp["values"].([]any)
	if vals == nil {
		vals = []any{}
	}
	if perGroupMeta.limit > 0 && len(perGroupMeta.byCols) > 0 && len(vals) > 0 {
		colIdx := make(map[string]int, len(cols))
		for i, c := range cols {
			if cm, ok := c.(map[string]any); ok {
				if nm, okN := cm["name"].(string); okN {
					colIdx[nm] = i
				}
			}
		}
		var idxs []int
		allFound := true
		for _, bc := range perGroupMeta.byCols {
			idx, ok := colIdx[bc]
			if !ok {
				idx, ok = colIdx[unquoteESQLIdent(bc)]
			}
			if !ok {
				allFound = false
				break
			}
			idxs = append(idxs, idx)
		}
		if allFound && len(idxs) > 0 {
			groupCounts := make(map[string]int)
			sliced := make([]any, 0, len(vals))
			for _, rowAny := range vals {
				row, ok := rowAny.([]any)
				if !ok {
					continue
				}
				var kb strings.Builder
				for j, idx := range idxs {
					if j > 0 {
						kb.WriteByte(0)
					}
					if idx < len(row) {
						kb.WriteString(canonicalGroupKeyR84(row[idx]))
					}
				}
				gk := kb.String()
				if groupCounts[gk] >= perGroupMeta.limit {
					continue
				}
				groupCounts[gk]++
				sliced = append(sliced, rowAny)
			}
			vals = sliced
		}
	}
	if len(perGroupMeta.postHeads) > 0 {
		for _, hop := range perGroupMeta.postHeads {
			off := int(hop.offset)
			if off >= len(vals) {
				vals = []any{}
				break
			}
			if off > 0 {
				vals = vals[off:]
			}
			if int64(len(vals)) > hop.limit {
				vals = vals[:hop.limit]
			}
		}
	} else if perGroupMeta.hasPostHead {
		off := int(perGroupMeta.postHeadOffset)
		if off >= len(vals) {
			vals = []any{}
		} else {
			if off > 0 {
				vals = vals[off:]
			}
			if int64(len(vals)) > perGroupMeta.postHeadLimit {
				vals = vals[:perGroupMeta.postHeadLimit]
			}
		}
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"schema":   cols,
		"datarows": vals,
		"total":    len(vals),
		"size":     len(vals),
		"status":   200,
	})
}

func (s *Server) handleOpenSearchAsyncPluginR72(w http.ResponseWriter, r *http.Request, segs []string) {
	// OpenSearch `/_plugins/_asynchronous_search[/stats/{id}|/{id}]`
	if len(segs) >= 3 && segs[2] == "stats" {
		mapped := append([]string{"_async_search", "status"}, segs[3:]...)
		s.handleAsyncSearch(w, r, mapped)
		return
	}
	mapped := append([]string{"_async_search"}, segs[2:]...)
	if idx := strings.TrimSpace(r.URL.Query().Get("index")); idx != "" && r.Method == http.MethodPost && len(mapped) == 1 {
		r2 := r.Clone(r.Context())
		r2.SetPathValue("index", idx)
		s.handleAsyncSearch(w, r2, []string{idx, "_async_search"})
		return
	}
	s.handleAsyncSearch(w, r, mapped)
}

func (s *Server) handleOpenSearchISMActionR72(w http.ResponseWriter, r *http.Request, segs []string, action string) {
	if r.Method != http.MethodPost {
		writeESError(w, http.StatusMethodNotAllowed, "illegal_argument_exception", "unsupported method ["+r.Method+"]")
		return
	}
	if len(segs) < 4 {
		writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "index target is required")
		return
	}
	target := strings.TrimSpace(segs[3])
	if target == "" || strings.ContainsAny(target, "\\/\x00") {
		writeESError(w, http.StatusBadRequest, "invalid_index_name_exception", "invalid index target")
		return
	}
	if s.hasAuthConfiguredR68() && target != "_all" && target != "*" {
		for _, tok := range strings.Split(target, ",") {
			tok = strings.TrimSpace(tok)
			if tok != "" && !strings.HasPrefix(tok, "-") && !strings.ContainsAny(tok, "*?") {
				if !s.checkItemRBACR68(r, s.resolveIndexName(tok), []string{"manage"}) {
					caller, _ := s.requestPrincipalIdentityR67(r)
					writeESError(w, http.StatusForbidden, "security_exception",
						fmt.Sprintf("action [indices:admin/ism/%s] is unauthorized for user [%s] on indices [%s]", action, caller, tok))
					return
				}
			}
		}
	}
	var body map[string]any
	if r.ContentLength != 0 {
		var ok bool
		body, ok = parseJSONBodyUseNumberR80(w, r)
		if !ok {
			return
		}
	}
	_ = s.syncCatalogFromBackend(r.Context())
	s.mu.Lock()
	var policyID string
	var desiredState string
	if action == "change_policy" {
		if body != nil {
			policyID, _ = body["policy_id"].(string)
			desiredState, _ = body["state"].(string)
		}
		policyID = strings.TrimSpace(policyID)
		if policyID == "" {
			s.mu.Unlock()
			writeESError(w, http.StatusBadRequest, "action_request_validation_exception", "policy_id is required")
			return
		}
		if _, exists := s.ismPolicies[policyID]; !exists {
			s.mu.Unlock()
			writeESError(w, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Policy [%s] not found", policyID))
			return
		}
	} else if body != nil {
		desiredState, _ = body["state"].(string)
	}
	if s.ismManagedIndices == nil {
		s.ismManagedIndices = make(map[string]map[string]any)
	}
	var targets []string
	for idxName := range s.indices {
		if target == "*" || target == "_all" || matchMultiWildcardWithExclusions(target, idxName) {
			targets = append(targets, idxName)
		}
	}
	sort.Strings(targets)
	s.mu.Unlock()
	if len(targets) > 0 {
		authTargets, rbacSt, rbacET, rbacER := s.filterAuthorizedTargetsStatusR68(r, target, targets, []string{"manage"})
		if rbacSt != 0 {
			writeESError(w, rbacSt, rbacET, rbacER)
			return
		}
		targets = authTargets
	}
	s.mu.Lock()
	updated := 0
	var persisted map[string]map[string]any
	for _, idxName := range targets {
		existing := s.ismManagedIndices[idxName]
		if action == "change_policy" {
			stateName := strings.TrimSpace(desiredState)
			if stateName == "" {
				stateName = "default"
			}
			if existing == nil && len(s.ismManagedIndices) >= maxAdminStoreEntriesR67 {
				evictFIFOEntriesLockedR67(s.ismManagedIndices, maxAdminStoreEntriesR67)
			}
			rec := map[string]any{
				"index":     idxName,
				"policy_id": policyID,
				"enabled":   true,
				"state":     map[string]any{"name": stateName},
			}
			s.ismManagedIndices[idxName] = rec
			if persisted == nil {
				persisted = make(map[string]map[string]any)
			}
			persisted[idxName] = deepCloneDocMap(rec)
			updated++
		} else if action == "retry" && existing != nil {
			rec := deepCloneDocMap(existing)
			delete(rec, "info")
			rec["retry_info"] = map[string]any{"failed": false, "consumed_retries": 0}
			if strings.TrimSpace(desiredState) != "" {
				rec["state"] = map[string]any{"name": strings.TrimSpace(desiredState)}
			}
			s.ismManagedIndices[idxName] = rec
			if persisted == nil {
				persisted = make(map[string]map[string]any)
			}
			persisted[idxName] = deepCloneDocMap(rec)
			updated++
		}
	}
	s.mu.Unlock()
	for idxName, rec := range persisted {
		s.persistISMManagedIndexCatalogR72(r.Context(), idxName, rec)
	}
	writeJSONWithRequest(w, r, http.StatusOK, map[string]any{
		"updated_indices": updated,
		"failures":        false,
		"failed_indices":  []any{},
	})
}

func pruneExpiredAsyncSearchesLockedR72(store map[string]map[string]any, nowMS int64) {
	for id, entry := range store {
		if entry == nil {
			delete(store, id)
			continue
		}
		if expMS, ok := asyncSearchExpirationMillisR72(entry); ok && nowMS >= expMS {
			delete(store, id)
		}
	}
}

func asyncSearchExpirationMillisR72(entry map[string]any) (int64, bool) {
	if entry == nil {
		return 0, false
	}
	switch v := entry["expiration_time_in_millis"].(type) {
	case int64:
		return v, true
	case int:
		return int64(v), true
	case float64:
		return int64(v), true
	case json.Number:
		if iv, err := v.Int64(); err == nil {
			return iv, true
		}
	}
	return 0, false
}

func extractHybridFromQueryR73(q *esast.Query) (*esast.HybridQuerySpec, *esast.Query, bool) {
	if q == nil {
		return nil, nil, false
	}
	if q.Hybrid != nil {
		return q.Hybrid, nil, true
	}
	if q.Bool != nil {
		var hyb *esast.HybridQuerySpec
		var hybFilter *esast.Query
		var otherClauses []esast.Query
		scan := func(slice esast.QuerySlice) {
			for _, sub := range slice {
				if hyb == nil {
					if h, f, ok := extractHybridFromQueryR73(&sub); ok {
						hyb = h
						hybFilter = f
						continue
					}
				}
				otherClauses = append(otherClauses, sub)
			}
		}
		scan(q.Bool.Must)
		scan(q.Bool.Filter)
		if hyb != nil {
			var parts []esast.Query
			if hybFilter != nil {
				parts = append(parts, *hybFilter)
			}
			parts = append(parts, otherClauses...)
			var combinedFilter *esast.Query
			if len(parts) == 1 && len(q.Bool.MustNot) == 0 && len(q.Bool.Should) == 0 {
				cp := parts[0]
				combinedFilter = &cp
			} else if len(parts) > 0 || len(q.Bool.MustNot) > 0 || len(q.Bool.Should) > 0 {
				combinedFilter = &esast.Query{
					Bool: &esast.BoolQuery{
						Filter:             esast.QuerySlice(parts),
						Should:             q.Bool.Should,
						MinimumShouldMatch: q.Bool.MinimumShouldMatch,
						MustNot:            q.Bool.MustNot,
					},
				}
			}
			return hyb, combinedFilter, true
		}
	}
	return nil, nil, false
}

func decodeBufferedESErrorToMSearchItemR74(bw *bufferedResponseWriter) map[string]any {
	status := bw.Code
	if status == 0 {
		status = http.StatusBadRequest
	}
	var errDoc map[string]any
	if unmarshalJSONUseNumberR80(bw.Body.Bytes(), &errDoc) == nil && errDoc != nil {
		if _, hasSt := errDoc["status"]; !hasSt {
			errDoc["status"] = status
		}
		return errDoc
	}
	return map[string]any{
		"status": status,
		"error": map[string]any{
			"type":   "parsing_exception",
			"reason": strings.TrimSpace(bw.Body.String()),
		},
	}
}

func (s *Server) executeRuleRetrieverSearchR74(
	ctx context.Context,
	httpReq *http.Request,
	rawIndexPattern string,
	targets []string,
	req *esast.SearchRequest,
	start time.Time,
) (map[string]any, int, string, string) {
	ruleRet := req.Retriever.Rule
	if ruleRet.Retriever == nil {
		return nil, http.StatusBadRequest, "parsing_exception", "[rule] retriever requires an inner [retriever]"
	}
	if err := validateRetrieverDepthAndFanoutR71(req.Retriever, 1); err != nil {
		return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
	}
	rulesetIDs := make([]string, 0, len(ruleRet.RulesetIDs)+1)
	for _, rid := range ruleRet.RulesetIDs {
		if tr := strings.TrimSpace(rid); tr != "" {
			rulesetIDs = append(rulesetIDs, tr)
		}
	}
	if tr := strings.TrimSpace(ruleRet.RulesetID); tr != "" {
		rulesetIDs = append(rulesetIDs, tr)
	}
	pinnedIDs, excludedIDs := s.collectMatchedQueryRuleIDsR74(rulesetIDs, ruleRet.MatchCriteria)
	excludedSet := make(map[string]bool, len(excludedIDs))
	for _, id := range excludedIDs {
		excludedSet[id] = true
	}

	size := 10
	if req.Size != nil {
		size = *req.Size
	}
	from := 0
	if req.From != nil && *req.From > 0 {
		from = *req.From
	}
	innerSize := from + size + len(excludedIDs) + len(pinnedIDs)
	if innerSize < 100 {
		innerSize = 100
	}
	if minW := minExplicitRRFRankWindowR70(ruleRet.Retriever); minW > 0 && innerSize > minW {
		innerSize = minW
	}
	if innerSize > 10000 {
		innerSize = 10000
	}
	zero := 0
	subReq := req.CloneWithRetriever(ruleRet.Retriever)
	subReq.From = &zero
	subReq.Size = &innerSize
	subReq.SearchAfter = nil

	innerResp, st, eType, eReason := s.executeSearchRequest(withSubSearchMetaR73(ctx), rawIndexPattern, subReq)
	if st != http.StatusOK || innerResp == nil {
		return innerResp, st, eType, eReason
	}
	innerHits := extractSearchResponseHitsR72(innerResp)

	hitKey := func(hm map[string]any) string {
		idx, _ := hm["_index"].(string)
		id, _ := hm["_id"].(string)
		return idx + "\x00" + id
	}
	pinnedSet := make(map[string]bool, len(pinnedIDs))
	for _, pid := range pinnedIDs {
		pinnedSet[pid] = true
	}
	pinnedByID := make(map[string]map[string]any, len(pinnedIDs))
	organicHits := make([]map[string]any, 0, len(innerHits))
	excludedFound := 0
	for _, hm := range innerHits {
		if hm == nil {
			continue
		}
		id, _ := hm["_id"].(string)
		hk := hitKey(hm)
		if excludedSet[id] {
			excludedFound++
			continue
		}
		if pinnedSet[id] {
			if _, seen := pinnedByID[hk]; !seen {
				pinnedByID[hk] = hm
			}
			continue
		}
		organicHits = append(organicHits, hm)
	}

	var missingPinned []string
	for _, pid := range pinnedIDs {
		foundAny := false
		for k := range pinnedByID {
			if strings.HasSuffix(k, "\x00"+pid) {
				foundAny = true
				break
			}
		}
		if !foundAny {
			missingPinned = append(missingPinned, pid)
		}
	}
	addedMissingPinnedR87 := 0
	if len(missingPinned) > 0 {
		pinSize := len(missingPinned)
		if len(targets) > 1 {
			pinSize = len(missingPinned) * len(targets)
		}
		if from+size > pinSize {
			pinSize = from + size
		}
		if pinSize > 10000 {
			pinSize = 10000
		}
		pinReq := esast.SearchRequest{
			From: &zero,
			Size: &pinSize,
			Query: &esast.Query{
				Ids: &esast.IdsQuery{Values: missingPinned},
			},
			Sort:            req.Sort,
			Source:          req.Source,
			Fields:          req.Fields,
			DocvalueFields:  req.DocvalueFields,
			ScriptFields:    req.ScriptFields,
			Highlight:       req.Highlight,
			RuntimeMappings: req.RuntimeMappings,
			StoredFields:    req.StoredFields,
		}
		if pinResp, pinSt, _, _ := s.executeSearchRequest(withSubSearchMetaR73(ctx), rawIndexPattern, &pinReq); pinSt == http.StatusOK && pinResp != nil {
			for _, hm := range extractSearchResponseHitsR72(pinResp) {
				if hm != nil {
					if id, _ := hm["_id"].(string); id != "" && !excludedSet[id] {
						hk := hitKey(hm)
						if _, existed := pinnedByID[hk]; !existed {
							addedMissingPinnedR87++
						}
						pinnedByID[hk] = hm
					}
				}
			}
		}
	}

	sortedPinKeys := make([]string, 0, len(pinnedByID))
	for k := range pinnedByID {
		sortedPinKeys = append(sortedPinKeys, k)
	}
	sort.Strings(sortedPinKeys)
	addedPinKeys := make(map[string]bool, len(sortedPinKeys))
	combined := make([]map[string]any, 0, len(pinnedIDs)+len(organicHits))
	for _, pid := range pinnedIDs {
		suffix := "\x00" + pid
		for _, k := range sortedPinKeys {
			if addedPinKeys[k] {
				continue
			}
			if strings.HasSuffix(k, suffix) {
				if hm := pinnedByID[k]; hm != nil {
					addedPinKeys[k] = true
					combined = append(combined, hm)
				}
			}
		}
	}
	combined = append(combined, organicHits...)

	var totalCount int64
	if hitsObj, ok := innerResp["hits"].(map[string]any); ok && hitsObj != nil {
		if totObj, okT := hitsObj["total"].(map[string]any); okT && totObj != nil {
			if tv, okN := extractNumericScoreR72(totObj["value"]); okN {
				totalCount = int64(tv)
			}
		}
	}
	totalCount = totalCount - int64(excludedFound) + int64(addedMissingPinnedR87)
	if totalCount < int64(len(combined)) {
		totalCount = int64(len(combined))
	}

	var maxScore any
	var maxScoreVal float64
	hasMaxScore := false
	for _, hm := range combined {
		if sv, okN := extractNumericScoreR72(hm["_score"]); okN {
			if !hasMaxScore || sv > maxScoreVal {
				maxScoreVal = sv
				hasMaxScore = true
			}
		}
	}
	if hasMaxScore {
		maxScore = maxScoreVal
	}

	paged := make([]map[string]any, 0)
	if len(req.SearchAfter) > 0 && len(req.Sort) > 0 {
		// Filter out hits up to and including search_after cursor.
		filtered := make([]map[string]any, 0, len(combined))
		for _, hm := range combined {
			if sortVals, okSV := hm["sort"].([]any); okSV && len(sortVals) >= len(req.SearchAfter) {
				if compareRuleSortAfterR84(sortVals, req.SearchAfter, req.Sort) > 0 {
					filtered = append(filtered, hm)
				}
			}
		}
		combined = filtered
		from = 0
	}
	if from < len(combined) && size > 0 {
		end := from + size
		if end > len(combined) {
			end = len(combined)
		}
		paged = append(paged, combined[from:end]...)
	}
	aggsOut, _ := innerResp["aggregations"].(map[string]any)
	_ = httpReq
	env := s.buildCombinedSearchEnvelopeR72(targets, req, paged, totalCount, maxScore, aggsOut, start)
	if req.Profile {
		if prof, ok := innerResp["profile"]; ok && prof != nil {
			env["profile"] = prof
		}
	}
	return env, http.StatusOK, "", ""
}

var (
	reESQLDCSyntaxR85 = regexp.MustCompile(`(?i)\bdc\s*\(`)
	reESQLASAliasR85  = regexp.MustCompile(`(?i)\s+AS\s+([A-Za-z_][A-Za-z0-9_]*|"[^"]+"|` + "`[^`]+`" + `)\s*$`)
)

func translatePPLStatsStageR74(rest string) string {
	aggPart, byPart := splitESQLStatsByClause(strings.TrimSpace(rest))
	if aggPart == "" {
		return "STATS " + strings.TrimSpace(rest)
	}
	items := splitESQLTopLevel(aggPart, ',')
	outItems := make([]string, 0, len(items))
	reDC := reESQLDCSyntaxR85
	reAS := reESQLASAliasR85
	for _, it := range items {
		t := strings.TrimSpace(it)
		if t == "" {
			continue
		}
		t = reDC.ReplaceAllString(t, "COUNT_DISTINCT(")
		if loc := reAS.FindStringSubmatchIndex(t); loc != nil {
			exprPart := strings.TrimSpace(t[:loc[0]])
			aliasPart := strings.TrimSpace(t[loc[2]:loc[3]])
			t = aliasPart + " = " + exprPart
		}
		outItems = append(outItems, t)
	}
	out := "STATS " + strings.Join(outItems, ", ")
	if strings.TrimSpace(byPart) != "" {
		byItems := splitESQLTopLevel(strings.TrimSpace(byPart), ',')
		outBy := make([]string, 0, len(byItems))
		for _, bi := range byItems {
			bt := strings.TrimSpace(bi)
			if bt == "" {
				continue
			}
			alias := ""
			if loc := reAS.FindStringSubmatchIndex(bt); loc != nil {
				alias = strings.TrimSpace(bt[loc[2]:loc[3]])
				bt = strings.TrimSpace(bt[:loc[0]])
			}
			bt = translatePPLSpanExprR75(bt)
			if alias != "" {
				bt = alias + " = " + bt
			}
			outBy = append(outBy, bt)
		}
		if len(outBy) > 0 {
			out += " BY " + strings.Join(outBy, ", ")
		}
	}
	return out
}

func translatePPLSpanExprR75(expr string) string {
	trimmed := strings.TrimSpace(expr)
	if len(trimmed) < 6 || !strings.EqualFold(trimmed[:5], "span(") || !strings.HasSuffix(trimmed, ")") {
		return trimmed
	}
	inner := strings.TrimSpace(trimmed[5 : len(trimmed)-1])
	args := splitESQLTopLevel(inner, ',')
	if len(args) != 2 {
		return trimmed
	}
	field := strings.TrimSpace(args[0])
	interval := strings.TrimSpace(args[1])
	if field == "" || interval == "" {
		return trimmed
	}
	// Quote time duration spans like 1h, 5m, 1d so ES|QL BUCKET() parses them cleanly.
	if len(interval) >= 2 && interval[0] >= '0' && interval[0] <= '9' {
		last := interval[len(interval)-1]
		if (last >= 'a' && last <= 'z') || (last >= 'A' && last <= 'Z') {
			interval = `"` + interval + `"`
		}
	}
	return fmt.Sprintf("BUCKET(%s, %s)", field, interval)
}

func rewritePPLNullChecksR75(cond string) string {
	var b strings.Builder
	b.Grow(len(cond) + 16)
	n := len(cond)
	for i := 0; i < n; {
		ch := cond[i]
		if ch == '"' || ch == '\'' || ch == '`' {
			q := ch
			b.WriteByte(ch)
			i++
			for i < n {
				c := cond[i]
				b.WriteByte(c)
				i++
				if c == '\\' && i < n {
					b.WriteByte(cond[i])
					i++
					continue
				}
				if c == q {
					break
				}
			}
			continue
		}
		var fnLen int
		var suffix string
		prevOK := i == 0 || (!isIdentByteR63Mem(cond[i-1]))
		if prevOK && i+10 <= n && strings.EqualFold(cond[i:i+9], "isnotnull") {
			fnLen = 9
			suffix = " IS NOT NULL"
		} else if prevOK && i+7 <= n && strings.EqualFold(cond[i:i+6], "isnull") {
			fnLen = 6
			suffix = " IS NULL"
		}
		if fnLen > 0 {
			j := i + fnLen
			for j < n && (cond[j] == ' ' || cond[j] == '\t') {
				j++
			}
			if j < n && cond[j] == '(' {
				depth := 0
				inQ := byte(0)
				k := j
				for k < n {
					c := cond[k]
					if inQ != 0 {
						if c == '\\' && k+1 < n {
							k += 2
							continue
						}
						if c == inQ {
							inQ = 0
						}
						k++
						continue
					}
					if c == '"' || c == '\'' || c == '`' {
						inQ = c
						k++
						continue
					}
					if c == '(' {
						depth++
					} else if c == ')' {
						depth--
						if depth == 0 {
							break
						}
					}
					k++
				}
				if depth == 0 && k < n {
					inner := strings.TrimSpace(cond[j+1 : k])
					b.WriteString("(")
					b.WriteString(rewritePPLNullChecksR75(inner))
					b.WriteString(suffix)
					b.WriteString(")")
					i = k + 1
					continue
				}
			}
		}
		b.WriteByte(ch)
		i++
	}
	return b.String()
}

func translatePPLFillNullStageR75(rest string) (string, error) {
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" {
		return "", fmt.Errorf("PPL fillnull requires arguments")
	}
	upper := asciiUpperSQLR89(trimmed)
	formatFillLit := func(v string) string {
		tv := strings.TrimSpace(v)
		if tv == "" {
			return `""`
		}
		if len(tv) >= 2 && ((strings.HasPrefix(tv, `"`) && strings.HasSuffix(tv, `"`)) ||
			(strings.HasPrefix(tv, `'`) && strings.HasSuffix(tv, `'`))) {
			return tv
		}
		if strings.EqualFold(tv, "true") || strings.EqualFold(tv, "false") || strings.EqualFold(tv, "null") {
			return tv
		}
		if fv, err := strconv.ParseFloat(tv, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return tv
		}
		return `"` + strings.ReplaceAll(tv, `"`, `\"`) + `"`
	}
	// Form 1: fillnull using f1 = v1, f2 = v2
	if strings.HasPrefix(upper, "USING ") {
		assigns := splitESQLTopLevel(strings.TrimSpace(trimmed[6:]), ',')
		var evals []string
		for _, a := range assigns {
			lhs, rhs, okEq := splitESQLAssignment(strings.TrimSpace(a))
			if !okEq || lhs == "" {
				return "", fmt.Errorf("PPL fillnull using requires <field> = <value>")
			}
			evals = append(evals, fmt.Sprintf("%s = COALESCE(%s, %s)", lhs, lhs, formatFillLit(rhs)))
		}
		if len(evals) == 0 {
			return "", fmt.Errorf("PPL fillnull using requires at least one assignment")
		}
		return "EVAL " + strings.Join(evals, ", "), nil
	}
	// Form 2: fillnull with <val> in <f1>, <f2>
	if strings.HasPrefix(upper, "WITH ") {
		afterWith := strings.TrimSpace(trimmed[5:])
		toks, err := parseESQLStageTokens(afterWith)
		if err != nil || len(toks) < 3 {
			return "", fmt.Errorf("PPL fillnull with requires <value> in <fields>")
		}
		inIdx := -1
		for i, tok := range toks {
			if i > 0 && strings.EqualFold(tok, "IN") {
				inIdx = i
				break
			}
		}
		if inIdx <= 0 || inIdx >= len(toks)-1 {
			return "", fmt.Errorf("PPL fillnull with requires IN <fields>")
		}
		valRaw := strings.Join(toks[:inIdx], " ")
		if inIdx == 2 && (toks[0] == "-" || toks[0] == "+") {
			valRaw = toks[0] + toks[1]
		}
		valLit := formatFillLit(valRaw)
		fieldsRaw := strings.Join(toks[inIdx+1:], " ")
		var evals []string
		for _, seg := range splitESQLTopLevel(fieldsRaw, ',') {
			for _, f := range strings.Fields(strings.TrimSpace(seg)) {
				clean := strings.Trim(strings.TrimSpace(f), ",")
				if clean != "" {
					evals = append(evals, fmt.Sprintf("%s = COALESCE(%s, %s)", clean, clean, valLit))
				}
			}
		}
		if len(evals) == 0 {
			return "", fmt.Errorf("PPL fillnull with requires at least one field")
		}
		return "EVAL " + strings.Join(evals, ", "), nil
	}
	// Form 3: fillnull value=<val> <f1> [<f2> ...] (allow spaces around '=')
	if strings.HasPrefix(upper, "VALUE") {
		restVal := strings.TrimSpace(trimmed[len("value"):])
		if strings.HasPrefix(restVal, "=") {
			afterEq := strings.TrimSpace(restVal[1:])
			toks, err := parseESQLStageTokens(afterEq)
			if err != nil || len(toks) < 2 {
				return "", fmt.Errorf("PPL fillnull value=<val> requires at least one field")
			}
			valPart := toks[0]
			fieldToks := toks[1:]
			if (toks[0] == "-" || toks[0] == "+") && len(toks) >= 3 {
				valPart = toks[0] + toks[1]
				fieldToks = toks[2:]
			}
			valLit := formatFillLit(valPart)
			var evals []string
			for _, seg := range fieldToks {
				for _, f := range splitESQLTopLevel(seg, ',') {
					clean := strings.Trim(strings.TrimSpace(f), ",")
					if clean != "" {
						evals = append(evals, fmt.Sprintf("%s = COALESCE(%s, %s)", clean, clean, valLit))
					}
				}
			}
			if len(evals) == 0 {
				return "", fmt.Errorf("PPL fillnull value=<val> requires at least one field")
			}
			return "EVAL " + strings.Join(evals, ", "), nil
		}
	}
	return "", fmt.Errorf("unsupported PPL fillnull syntax [%s]", trimmed)
}

type pplHeadOp struct {
	limit  int64
	offset int64
}

type pplPerGroupLimitR94 struct {
	limit          int
	byCols         []string
	hasPostHead    bool
	postHeadLimit  int64
	postHeadOffset int64
	postHeads      []pplHeadOp
}

func translateOpenSearchPPLToESQLWithMetaR94(ppl string) (string, pplPerGroupLimitR94, error) {
	esqlQuery, _, err := translateOpenSearchPPLToESQLWithOffsetR88(ppl)
	if err != nil {
		return "", pplPerGroupLimitR94{}, err
	}
	// Detect grouped `top/rare [N] <fields> by <group_fields>` and any trailing `head` stage(s).
	// translatePPLTopRareStageR74 omits global LIMIT when len(byCols) > 0; move any subsequent
	// HEAD limit/offset ops into meta so per-group slicing runs strictly before ordered post-group HEADs.
	stages := splitESQLTopLevel(strings.TrimSpace(ppl), '|')
	var meta pplPerGroupLimitR94
	topGroupIdx := -1
	postHeadIdx := -1
	for i, rawSt := range stages {
		st := strings.TrimSpace(rawSt)
		upper := asciiUpperSQLR89(st)
		if strings.HasPrefix(upper, "TOP ") || strings.HasPrefix(upper, "RARE ") {
			isTop := strings.HasPrefix(upper, "TOP ")
			rest := strings.TrimSpace(st[4:])
			if !isTop {
				rest = strings.TrimSpace(st[5:])
			}
			_, byCols, lim, errTR := parsePPLTopRareFieldsR94(rest)
			if errTR == nil && len(byCols) > 0 && lim > 0 {
				meta = pplPerGroupLimitR94{limit: lim, byCols: byCols}
				topGroupIdx = i
				postHeadIdx = -1
			}
		} else if topGroupIdx >= 0 && (upper == "HEAD" || strings.HasPrefix(upper, "HEAD ")) {
			lim := int64(10)
			off := int64(0)
			if len(st) > 5 {
				fields := strings.Fields(strings.TrimSpace(st[5:]))
				if len(fields) == 1 {
					if n, errN := strconv.ParseInt(fields[0], 10, 64); errN == nil && n >= 0 {
						lim = n
					}
				} else if len(fields) == 3 && strings.EqualFold(fields[1], "FROM") {
					if n, errN := strconv.ParseInt(fields[0], 10, 64); errN == nil && n >= 0 {
						if o, errO := strconv.ParseInt(fields[2], 10, 64); errO == nil && o >= 0 {
							lim = n
							off = o
						}
					}
				}
			}
			meta.hasPostHead = true
			meta.postHeadLimit = lim
			meta.postHeadOffset = off
			meta.postHeads = append(meta.postHeads, pplHeadOp{limit: lim, offset: off})
			postHeadIdx = i
		}
	}
	if len(meta.postHeads) > 0 && postHeadIdx > topGroupIdx {
		outStages := splitESQLTopLevel(esqlQuery, '|')
		removed := 0
		for i := len(outStages) - 1; i >= 0 && removed < len(meta.postHeads); i-- {
			if strings.HasPrefix(asciiUpperSQLR89(strings.TrimSpace(outStages[i])), "LIMIT ") {
				outStages = append(outStages[:i], outStages[i+1:]...)
				removed++
			}
		}
		esqlQuery = strings.Join(outStages, " | ")
	}
	return esqlQuery, meta, nil
}

func parsePPLTopRareFieldsR94(rest string) (targetFields, byCols []string, limitN int, err error) {
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" {
		return nil, nil, 0, fmt.Errorf("PPL top/rare command requires at least one field")
	}
	limitN = 10
	toks := strings.Fields(trimmed)
	if n, errA := strconv.Atoi(toks[0]); errA == nil {
		if n <= 0 {
			return nil, nil, 0, fmt.Errorf("invalid PPL top/rare limit [%d]", n)
		}
		limitN = n
		trimmed = strings.TrimSpace(trimmed[len(toks[0]):])
	}
	if trimmed == "" {
		return nil, nil, 0, fmt.Errorf("PPL top/rare command requires at least one field")
	}
	fieldPart, byPart := splitESQLStatsByClause(trimmed)
	addParts := func(s string, dst *[]string) {
		for _, seg := range splitESQLTopLevel(s, ',') {
			for _, f := range strings.Fields(strings.TrimSpace(seg)) {
				if clean := strings.TrimSpace(strings.Trim(f, ",")); clean != "" {
					*dst = append(*dst, clean)
				}
			}
		}
	}
	addParts(fieldPart, &targetFields)
	if strings.TrimSpace(byPart) != "" {
		addParts(byPart, &byCols)
		for i, bc := range byCols {
			byCols[i] = unquoteESQLIdent(bc)
		}
	}
	if len(targetFields) == 0 && len(byCols) == 0 {
		return nil, nil, 0, fmt.Errorf("PPL top/rare command requires at least one field")
	}
	return targetFields, byCols, limitN, nil
}

func translatePPLTopRareStageR74(rest string, isTop bool) ([]string, error) {
	targetFields, byCols, limitN, err := parsePPLTopRareFieldsR94(rest)
	if err != nil {
		return nil, err
	}
	byFields := make([]string, 0, len(targetFields)+len(byCols))
	byFields = append(byFields, targetFields...)
	byFields = append(byFields, byCols...)
	dir := "DESC"
	if !isTop {
		dir = "ASC"
	}
	if len(byCols) > 0 {
		return []string{
			"STATS count = COUNT(*) BY " + strings.Join(byFields, ", "),
			"SORT " + strings.Join(byCols, ", ") + ", count " + dir,
		}, nil
	}
	return []string{
		"STATS count = COUNT(*) BY " + strings.Join(byFields, ", "),
		"SORT count " + dir,
		fmt.Sprintf("LIMIT %d", limitN),
	}, nil
}

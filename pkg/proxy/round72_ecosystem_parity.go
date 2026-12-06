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
	case "l2":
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

func combineHybridDocScoresR72(scores []float64, weights []float64, technique string) float64 {
	present := make([]bool, len(scores))
	for i := range scores {
		present[i] = true
	}
	return combineHybridDocScoresWithPresenceR73(scores, present, weights, technique, 60, nil)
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
	if hyb.PaginationDepth != nil && *hyb.PaginationDepth > windowSize {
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
	allMatchedIDs := make([]string, 0)
	seenIDSet := make(map[string]bool)
	zero := 0
	numSubs := len(hyb.Queries)

	for subIdx, subQ := range hyb.Queries {
		effectiveQ := subQ
		if hyb.Filter != nil {
			effectiveQ = esast.Query{
				Bool: &esast.BoolQuery{
					Must:   esast.QuerySlice{subQ},
					Filter: esast.QuerySlice{*hyb.Filter},
				},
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
			if !seenIDSet[docID] && docID != "" {
				seenIDSet[docID] = true
				allMatchedIDs = append(allMatchedIDs, docID)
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
			ent.subPresent[subIdx] = true
			if ent.subRanks[subIdx] == 0 || i+1 < ent.subRanks[subIdx] {
				ent.subRanks[subIdx] = i + 1
			}
			if normScores[i] > ent.subScores[subIdx] {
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
		allMatchedIDs = make([]string, 0, len(ordered))
		seenFilteredID := make(map[string]bool, len(ordered))
		for _, ent := range ordered {
			if id, _ := ent.hitMap["_id"].(string); id != "" && !seenFilteredID[id] {
				seenFilteredID[id] = true
				allMatchedIDs = append(allMatchedIDs, id)
			}
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].combinedScore != ordered[j].combinedScore {
			return ordered[i].combinedScore > ordered[j].combinedScore
		}
		return ordered[i].firstSeenOrder < ordered[j].firstSeenOrder
	})

	var maxScore any
	if len(ordered) > 0 {
		maxScore = ordered[0].combinedScore
	}
	var paged []*docEntry
	if from < len(ordered) && size > 0 {
		end := from + size
		if end > len(ordered) {
			end = len(ordered)
		}
		paged = ordered[from:end]
	}
	outHits := make([]map[string]any, 0, len(paged))
	for _, ent := range paged {
		ent.hitMap["_score"] = ent.combinedScore
		outHits = append(outHits, ent.hitMap)
	}

	aggsOut, aggResp, aggSt, aggEType, aggEReason := s.executeMergedAggsForMatchedIDsR72(ctx, rawIndexPattern, req, allMatchedIDs)
	if aggSt != http.StatusOK {
		return aggResp, aggSt, aggEType, aggEReason
	}
	return s.buildCombinedSearchEnvelopeR72(targets, req, outHits, int64(len(ordered)), maxScore, aggsOut, start), http.StatusOK, "", ""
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
	windowSize := 100
	if size > windowSize {
		windowSize = size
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
	if windowSize < size {
		return nil, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("[linear] retriever requires [rank_window_size: %d] >= [size: %d]", windowSize, size)
	}

	type docEntry struct {
		hitMap         map[string]any
		score          float64
		firstSeenOrder int
		subContribs    map[int]float64
	}
	docMap := make(map[string]*docEntry)
	var ordered []*docEntry
	allMatchedIDs := make([]string, 0)
	seenIDs := make(map[string]bool)
	zero := 0

	for subIdx, sub := range lin.Retrievers {
		subRet := cloneRetrieverWithFilterR70(sub.Retriever, lin.Filter)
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
		subReq.From = &zero
		subReq.Size = &windowSize

		subCtx := withSubSearchMetaR73(ctx)
		subResp, st, eType, eReason := s.executeSearchRequest(subCtx, rawIndexPattern, subReq)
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
			if docID != "" && !seenIDs[docID] {
				seenIDs[docID] = true
				allMatchedIDs = append(allMatchedIDs, docID)
			}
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

	var maxScore any
	if len(ordered) > 0 {
		maxScore = ordered[0].score
	}
	var paged []*docEntry
	if from < len(ordered) && size > 0 {
		end := from + size
		if end > len(ordered) {
			end = len(ordered)
		}
		paged = ordered[from:end]
	}
	outHits := make([]map[string]any, 0, len(paged))
	for i, ent := range paged {
		hm := ent.hitMap
		hm["_score"] = ent.score
		hm["_rank"] = from + i + 1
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
		outHits = append(outHits, hm)
	}

	aggsOut, aggResp, aggSt, aggEType, aggEReason := s.executeMergedAggsForMatchedIDsR72(ctx, rawIndexPattern, req, allMatchedIDs)
	if aggSt != http.StatusOK {
		return aggResp, aggSt, aggEType, aggEReason
	}
	_ = httpReq
	return s.buildCombinedSearchEnvelopeR72(targets, req, outHits, int64(len(ordered)), maxScore, aggsOut, start), http.StatusOK, "", ""
}

func (s *Server) executeMergedAggsForMatchedIDsR72(ctx context.Context, rawIndexPattern string, req *esast.SearchRequest, allIDs []string) (map[string]any, map[string]any, int, string, string) {
	if len(req.EffectiveAggs()) == 0 {
		return nil, nil, http.StatusOK, "", ""
	}
	zero := 0
	aggReq := *req
	aggReq.Retriever = nil
	aggReq.Rank = nil
	aggReq.SubSearches = nil
	aggReq.KNN = nil
	aggReq.Explain = false
	aggReq.Profile = false
	aggReq.From = &zero
	aggReq.Size = &zero
	if len(allIDs) == 0 {
		aggReq.Query = &esast.Query{MatchNone: map[string]any{}}
	} else {
		aggReq.Query = &esast.Query{Ids: &esast.IdsQuery{Values: allIDs}}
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
		if b, okB := req.TrackTotalHits.(bool); okB && !b {
			hitsTotalAny = nil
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
		if json.Unmarshal(rawBody, &bodyMap) == nil && bodyMap != nil {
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
	if json.Unmarshal(rec.Body.Bytes(), &respMap) == nil && respMap != nil {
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
		if json.Unmarshal(rec.Body.Bytes(), &authResp) == nil && authResp != nil {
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

func translateOpenSearchPPLToESQLR72(ppl string) (string, error) {
	raw := strings.TrimSpace(ppl)
	if raw == "" {
		return "", fmt.Errorf("empty PPL query")
	}
	stages := splitESQLStages(raw)
	if len(stages) == 0 {
		return "", fmt.Errorf("empty PPL query")
	}
	if len(stages) > maxPPLStagesR74 {
		return "", fmt.Errorf("PPL query exceeds maximum pipeline stages (%d)", maxPPLStagesR74)
	}
	var outStages []string
	for idx, st := range stages {
		st = strings.TrimSpace(st)
		if st == "" {
			continue
		}
		upper := strings.ToUpper(st)
		switch {
		case idx == 0 && (strings.HasPrefix(upper, "SEARCH ") || strings.HasPrefix(upper, "SOURCE ") || strings.HasPrefix(upper, "SOURCE=")):
			rest := st
			if strings.HasPrefix(upper, "SEARCH ") {
				rest = strings.TrimSpace(rest[7:])
			}
			srcIdx, extraPred, okSrc := splitPPLSearchSourcePrefixR73(rest)
			if !okSrc || srcIdx == "" {
				return "", fmt.Errorf("PPL search command requires source=<index>")
			}
			if srcErr := validatePPLSourceTargetR74(srcIdx); srcErr != nil {
				return "", srcErr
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
			limitVal := 10
			if len(st) > 5 {
				n, err := strconv.Atoi(strings.TrimSpace(st[5:]))
				if err != nil || n < 0 {
					return "", fmt.Errorf("invalid PPL head limit [%s]", st)
				}
				limitVal = n
			}
			outStages = append(outStages, fmt.Sprintf("LIMIT %d", limitVal))
		case strings.HasPrefix(upper, "STATS "):
			outStages = append(outStages, translatePPLStatsStageR74(st[6:]))
		case strings.HasPrefix(upper, "TOP "):
			topStages, err := translatePPLTopRareStageR74(st[4:], true)
			if err != nil {
				return "", err
			}
			outStages = append(outStages, topStages...)
		case strings.HasPrefix(upper, "RARE "):
			rareStages, err := translatePPLTopRareStageR74(st[5:], false)
			if err != nil {
				return "", err
			}
			outStages = append(outStages, rareStages...)
		case strings.HasPrefix(upper, "EVAL "), strings.HasPrefix(upper, "RENAME "), strings.HasPrefix(upper, "DEDUP "):
			outStages = append(outStages, st)
		default:
			cmdTok := st
			if fields := strings.Fields(st); len(fields) > 0 {
				cmdTok = fields[0]
			}
			return "", fmt.Errorf("unsupported PPL command [%s]", cmdTok)
		}
	}
	return strings.Join(outStages, " | "), nil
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
	body, ok := parseJSONBody(w, r)
	if !ok {
		return
	}
	pplQuery, _ := body["query"].(string)
	esqlQuery, err := translateOpenSearchPPLToESQLR72(pplQuery)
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
	if err := json.Unmarshal(rec.Body.Bytes(), &esqlResp); err != nil || esqlResp == nil {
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
	var body map[string]any
	if r.ContentLength != 0 {
		var ok bool
		body, ok = parseJSONBody(w, r)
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
	if json.Unmarshal(bw.Body.Bytes(), &errDoc) == nil && errDoc != nil {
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

	innerResp, st, eType, eReason := s.executeSearchRequest(withSubSearchMetaR73(ctx), rawIndexPattern, subReq)
	if st != http.StatusOK || innerResp == nil {
		return innerResp, st, eType, eReason
	}
	innerHits := extractSearchResponseHitsR72(innerResp)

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
		if excludedSet[id] {
			excludedFound++
			continue
		}
		if pinnedSet[id] {
			if _, seen := pinnedByID[id]; !seen {
				pinnedByID[id] = hm
			}
			continue
		}
		organicHits = append(organicHits, hm)
	}

	var missingPinned []string
	for _, pid := range pinnedIDs {
		if _, found := pinnedByID[pid]; !found {
			missingPinned = append(missingPinned, pid)
		}
	}
	if len(missingPinned) > 0 {
		pinReq := esast.SearchRequest{
			From: &zero,
			Size: func() *int { n := len(missingPinned); return &n }(),
			Query: &esast.Query{
				Ids: &esast.IdsQuery{Values: missingPinned},
			},
			Source: req.Source,
		}
		if pinResp, pinSt, _, _ := s.executeSearchRequest(withSubSearchMetaR73(ctx), rawIndexPattern, &pinReq); pinSt == http.StatusOK && pinResp != nil {
			for _, hm := range extractSearchResponseHitsR72(pinResp) {
				if hm != nil {
					if id, _ := hm["_id"].(string); id != "" && !excludedSet[id] {
						pinnedByID[id] = hm
					}
				}
			}
		}
	}

	combined := make([]map[string]any, 0, len(pinnedIDs)+len(organicHits))
	addedPinned := 0
	for _, pid := range pinnedIDs {
		if hm, ok := pinnedByID[pid]; ok && hm != nil {
			combined = append(combined, hm)
			addedPinned++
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
	totalCount = totalCount - int64(excludedFound)
	if totalCount < int64(len(combined)) {
		totalCount = int64(len(combined))
	}
	if addedPinned > 0 && len(missingPinned) > 0 && totalCount == int64(len(combined)-len(pinnedByID)) {
		totalCount = int64(len(combined))
	}

	var paged []map[string]any
	if from < len(combined) && size > 0 {
		end := from + size
		if end > len(combined) {
			end = len(combined)
		}
		paged = combined[from:end]
	}
	var maxScore any
	if len(combined) > 0 {
		maxScore = combined[0]["_score"]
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

func translatePPLStatsStageR74(rest string) string {
	aggPart, byPart := splitESQLStatsByClause(strings.TrimSpace(rest))
	if aggPart == "" {
		return "STATS " + strings.TrimSpace(rest)
	}
	items := splitESQLTopLevel(aggPart, ',')
	outItems := make([]string, 0, len(items))
	reDC := regexp.MustCompile(`(?i)\bdc\s*\(`)
	reAS := regexp.MustCompile(`(?i)\s+AS\s+([A-Za-z_][A-Za-z0-9_]*|"[^"]+"|` + "`[^`]+`" + `)\s*$`)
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
		out += " BY " + strings.TrimSpace(byPart)
	}
	return out
}

func translatePPLTopRareStageR74(rest string, isTop bool) ([]string, error) {
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" {
		return nil, fmt.Errorf("PPL top/rare command requires at least one field")
	}
	limitN := 10
	toks := strings.Fields(trimmed)
	if len(toks) > 0 {
		if n, err := strconv.Atoi(toks[0]); err == nil && n > 0 {
			limitN = n
			trimmed = strings.TrimSpace(trimmed[len(toks[0]):])
		}
	}
	if trimmed == "" {
		return nil, fmt.Errorf("PPL top/rare command requires at least one field")
	}
	fieldPart, byPart := splitESQLStatsByClause(trimmed)
	var byFields []string
	addParts := func(s string) {
		for _, seg := range splitESQLTopLevel(s, ',') {
			for _, f := range strings.Fields(strings.TrimSpace(seg)) {
				if clean := strings.TrimSpace(strings.Trim(f, ",")); clean != "" {
					byFields = append(byFields, clean)
				}
			}
		}
	}
	addParts(fieldPart)
	if strings.TrimSpace(byPart) != "" {
		addParts(byPart)
	}
	if len(byFields) == 0 {
		return nil, fmt.Errorf("PPL top/rare command requires at least one field")
	}
	dir := "DESC"
	if !isTop {
		dir = "ASC"
	}
	return []string{
		"STATS count = COUNT(*) BY " + strings.Join(byFields, ", "),
		"SORT count " + dir,
		fmt.Sprintf("LIMIT %d", limitN),
	}, nil
}

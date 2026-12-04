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
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func hitsToRuntimeMatchedDocs(hits []HitRow, idxSchema *schema.IndexSchema) []runtimeMatchedDoc {
	var fallbackTargets []string
	if idxSchema != nil && idxSchema.IndexName != "" {
		fallbackTargets = []string{idxSchema.IndexName}
	}
	flsRules, flsTargets := resolveFLSRulesForHitsR70(nil, nil, hits, fallbackTargets)
	out := make([]runtimeMatchedDoc, 0, len(hits))
	for _, h := range hits {
		var doc map[string]any
		src := h.EffectiveSource()
		if len(src) > 0 {
			dec := json.NewDecoder(bytes.NewReader(src))
			dec.UseNumber()
			_ = dec.Decode(&doc)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
		for rk, rv := range h.RuntimeFields {
			if _, exists := doc[rk]; !exists {
				doc[rk] = rv
			}
		}
		if len(flsRules) > 0 {
			doc = redactDocMapForFLSR70(doc, h.Index, flsTargets, flsRules)
		}
		doc["__meta_id"] = h.ID
		if h.Index != "" {
			doc["__meta_index"] = h.Index
		}
		if h.Version > 0 {
			doc["__meta_version"] = h.Version
		} else {
			doc["__meta_version"] = int64(1)
		}
		out = append(out, runtimeMatchedDoc{
			hit:        h,
			doc:        doc,
			rootDoc:    doc,
			rootSchema: idxSchema,
		})
	}
	return out
}

func applyRuntimeScriptAggsOnlyWithGlobal(matchedQueryHits []HitRow, globalHits []HitRow, aggRows []AggRow, idxTotal int64, req *esast.SearchRequest, idxSchema *schema.IndexSchema) []AggRow {
	foundTotalMeta := false
	foundQueryMeta := false
	prePostQueryTotal := int64(len(matchedQueryHits))
	if prePostQueryTotal < idxTotal {
		prePostQueryTotal = idxTotal
	}
	for i := range aggRows {
		switch aggRows[i].AggName {
		case "__meta_total":
			aggRows[i].DocCount = idxTotal
			aggRows[i].Value = float64(idxTotal)
			foundTotalMeta = true
		case "__meta_query_total":
			if req != nil && req.PostFilter != nil {
				aggRows[i].DocCount = prePostQueryTotal
				aggRows[i].Value = float64(prePostQueryTotal)
				foundQueryMeta = true
			}
		}
	}
	if !foundTotalMeta {
		aggRows = append(aggRows, AggRow{
			AggName:   "__meta_total",
			BucketKey: "_count",
			DocCount:  idxTotal,
			Value:     float64(idxTotal),
		})
	}
	if req != nil && req.PostFilter != nil && !foundQueryMeta {
		aggRows = append(aggRows, AggRow{
			AggName:   "__meta_query_total",
			BucketKey: "_count",
			DocCount:  prePostQueryTotal,
			Value:     float64(prePostQueryTotal),
		})
	}
	effAggs := req.EffectiveAggs()
	hasRuntimeMappings := req != nil && len(effectiveRuntimeMappings(idxSchema, req.RuntimeMappings)) > 0
	if req != nil && req.AliasFilter != nil {
		afQ := esast.Query(*req.AliasFilter)
		if queryHasRuntimeScript(&afQ) || hasRuntimeMappings {
			for aggName, spec := range effAggs {
				if spec.Global != nil {
					for i := range aggRows {
						if aggRows[i].AggName == aggName && aggRows[i].BucketKey == "_global" {
							aggRows[i].DocCount = int64(len(globalHits))
							aggRows[i].Value = float64(len(globalHits))
						}
					}
				}
			}
		}
	}
	if !aggsHaveRuntimeEvalR65(effAggs) && !aggsHaveTSDBCounterRateR66([]*schema.IndexSchema{idxSchema}, effAggs) && !schemasHaveDocCountOrDownsampleR66([]*schema.IndexSchema{idxSchema}) && !hasRuntimeMappings {
		return aggRows
	}
	matchedDocs := hitsToRuntimeMatchedDocs(matchedQueryHits, idxSchema)
	var globalDocs []runtimeMatchedDoc
	if len(globalHits) > 0 {
		globalDocs = hitsToRuntimeMatchedDocs(globalHits, idxSchema)
	}
	if hasRuntimeMappings && len(effAggs) > 0 {
		var metaRows []AggRow
		for _, r := range aggRows {
			if strings.HasPrefix(r.AggName, "__meta_") {
				metaRows = append(metaRows, r)
			}
		}
		aggRows = metaRows
		for aggName, spec := range effAggs {
			single := map[string]esast.AggSpec{aggName: spec}
			if spec.Global != nil {
				gDocs := globalDocs
				if len(gDocs) == 0 {
					gDocs = matchedDocs
				}
				emitRuntimeAllSubAggRowsWithGlobal("", "", single, gDocs, gDocs, &aggRows, idxSchema)
			} else {
				gDocs := globalDocs
				if len(gDocs) == 0 {
					gDocs = matchedDocs
				}
				emitRuntimeAllSubAggRowsWithGlobal("", "", single, matchedDocs, gDocs, &aggRows, idxSchema)
			}
		}
		return aggRows
	}
	return applyRuntimeScriptAggsForMap("", "", effAggs, matchedDocs, globalDocs, aggRows, idxSchema)
}

func applyRuntimeSearchScripts(hits []HitRow, aggRows []AggRow, idxTotal int64, req *esast.SearchRequest, idxSchema *schema.IndexSchema, isMultiIndex bool) ([]HitRow, []AggRow, int64) {
	outHits, outAggs, outTotal, _ := applyRuntimeSearchScriptsWithMatched(hits, aggRows, idxTotal, req, idxSchema, isMultiIndex)
	return outHits, outAggs, outTotal
}

func applyRuntimeSearchScriptsWithMatched(hits []HitRow, aggRows []AggRow, idxTotal int64, req *esast.SearchRequest, idxSchema *schema.IndexSchema, isMultiIndex bool) ([]HitRow, []AggRow, int64, []HitRow) {
	outHits, outAggs, outTotal, matchedHits, _ := applyRuntimeSearchScriptsWithMatchedAndGlobal(hits, nil, aggRows, idxTotal, req, idxSchema, isMultiIndex)
	return outHits, outAggs, outTotal, matchedHits
}

func applyRuntimeSearchScriptsWithMatchedAndGlobal(hits []HitRow, globalHits []HitRow, aggRows []AggRow, idxTotal int64, req *esast.SearchRequest, idxSchema *schema.IndexSchema, isMultiIndex bool) ([]HitRow, []AggRow, int64, []HitRow, []HitRow) {
	if req == nil {
		return hits, aggRows, idxTotal, hits, hits
	}
	hasRuntimeMappings := len(effectiveRuntimeMappings(idxSchema, req.RuntimeMappings)) > 0
	hasQueryScript := queryHasRuntimeScript(req.Query)
	hasNestedScoring := queryHasNestedScoring(req.Query)
	var aliasFilterQ *esast.Query
	if req.AliasFilter != nil {
		q := esast.Query(*req.AliasFilter)
		aliasFilterQ = &q
	}
	hasAliasScript := queryHasRuntimeScript(aliasFilterQ)
	hasQuerySpatial := queryNeedsRuntimeSpatialEvalR64(req.Query, idxSchema) || queryNeedsRuntimeSpatialEvalR64(aliasFilterQ, idxSchema)
	hasPostSpatial := queryNeedsRuntimeSpatialEvalR64(req.PostFilter, idxSchema)
	hasNestedMinScore := queryHasMinScore(req.Query) && (req.Query == nil || req.Query.FunctionScore == nil || queryHasMinScore(req.Query.FunctionScore.Query))
	hasMinScore := req.MinScore != nil || queryHasMinScore(req.Query) || queryHasMinScore(aliasFilterQ)
	hasPostScript := queryHasRuntimeScript(req.PostFilter)
	filteredQueryHits := make([]HitRow, 0, len(hits))
	postFilteredHits := make([]HitRow, 0, len(hits))

	for _, h := range hits {
		var doc map[string]any
		src := h.EffectiveSource()
		if len(src) > 0 {
			dec := json.NewDecoder(bytes.NewReader(src))
			dec.UseNumber()
			_ = dec.Decode(&doc)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
		doc["__meta_id"] = h.ID
		if h.Index != "" {
			doc["__meta_index"] = h.Index
		}
		if h.Version > 0 {
			doc["__meta_version"] = h.Version
		} else {
			doc["__meta_version"] = int64(1)
		}
		hitSchema := idxSchema
		if h.Schema != nil {
			hitSchema = h.Schema
		}
		if hasRuntimeMappings || hasQuerySpatial {
			if aliasFilterQ != nil && !evalBranchMatchesDoc(hitSchema, doc, aliasFilterQ) {
				continue
			}
			if req.Query != nil && !evalBranchMatchesDoc(hitSchema, doc, req.Query) {
				continue
			}
		} else {
			if (hasAliasScript || queryHasMinScore(aliasFilterQ)) && !evalQueryScriptFilterOnDocWithSchema(hitSchema, doc, aliasFilterQ) {
				continue
			}
			baseScore := h.Score
			if req.Query != nil && ((req.Query.ScriptScore != nil && req.Query.ScriptScore.Query == nil) || (req.Query.FunctionScore != nil && req.Query.FunctionScore.Query == nil)) {
				baseScore = 1.0
			}
			if (hasQueryScript || hasNestedMinScore) && !evalQueryScriptFilterOnDocWithScore(hitSchema, doc, req.Query, baseScore) {
				continue
			}
		}
		baseScore := h.Score
		if req.Query != nil && ((req.Query.ScriptScore != nil && req.Query.ScriptScore.Query == nil) || (req.Query.FunctionScore != nil && req.Query.FunctionScore.Query == nil)) {
			baseScore = 1.0
		}
		if hasRuntimeMappings || hasQuerySpatial {
			if hasQueryScript || hasNestedScoring {
				h.Score = evalQueryScriptScoreOnDocWithSchema(hitSchema, doc, req.Query, baseScore)
			} else if req.Query != nil {
				h.Score = scoreNonScriptClauseOnDoc(hitSchema, doc, req.Query)
			}
		} else if hasQueryScript || hasNestedScoring || hasNestedMinScore {
			h.Score = evalQueryScriptScoreOnDocWithSchema(hitSchema, doc, req.Query, baseScore)
		}
		if req.IndicesBoost != nil {
			if ib, ok := req.IndicesBoost["__current_index__"]; ok {
				h.Score *= ib
			} else if ib, ok := req.IndicesBoost[h.Index]; ok {
				h.Score *= ib
			}
		}
		if req.MinScore != nil && h.Score < *req.MinScore {
			continue
		}
		if req.Query != nil && req.Query.FunctionScore != nil && req.Query.FunctionScore.MinScore != nil && h.Score < *req.Query.FunctionScore.MinScore {
			continue
		}
		if req.Query != nil && req.Query.ScriptScore != nil && req.Query.ScriptScore.MinScore != nil && h.Score < *req.Query.ScriptScore.MinScore {
			continue
		}
		if req.Slice != nil && !docMatchesSlice(h.ID, req.Slice.Field, h.EffectiveSource(), req.Slice.ID, req.Slice.Max) {
			continue
		}
		filteredQueryHits = append(filteredQueryHits, h)
		if req.PostFilter != nil {
			if hasPostScript || hasRuntimeMappings || hasPostSpatial {
				if !evalBranchMatchesDoc(idxSchema, doc, req.PostFilter) {
					continue
				}
			} else if !docMatchesNonScriptClause(idxSchema, doc, req.PostFilter) {
				continue
			}
		}
		postFilteredHits = append(postFilteredHits, h)
	}

	var filteredGlobalHits []HitRow
	if len(globalHits) > 0 {
		for _, gh := range globalHits {
			if hasAliasScript || ((hasRuntimeMappings || hasQuerySpatial) && aliasFilterQ != nil) || queryHasMinScore(aliasFilterQ) {
				var gdoc map[string]any
				src := gh.EffectiveSource()
				if len(src) > 0 {
					dec := json.NewDecoder(bytes.NewReader(src))
					dec.UseNumber()
					_ = dec.Decode(&gdoc)
				}
				if gdoc == nil {
					gdoc = make(map[string]any)
				}
				gdoc["__meta_id"] = gh.ID
				if hasRuntimeMappings || hasQuerySpatial {
					if !evalBranchMatchesDoc(idxSchema, gdoc, aliasFilterQ) {
						continue
					}
				} else if !evalQueryScriptFilterOnDocWithSchema(idxSchema, gdoc, aliasFilterQ) {
					continue
				}
			}
			filteredGlobalHits = append(filteredGlobalHits, gh)
		}
	}

	if hasQueryScript || hasAliasScript || hasMinScore || hasRuntimeMappings || hasQuerySpatial || req.Slice != nil {
		idxTotal = int64(len(filteredQueryHits))
	}
	prePostQueryTotal := idxTotal
	if len(filteredQueryHits) > 0 && int64(len(filteredQueryHits)) > prePostQueryTotal {
		prePostQueryTotal = int64(len(filteredQueryHits))
	}
	aggRows = applyRuntimeScriptAggsOnlyWithGlobal(filteredQueryHits, filteredGlobalHits, aggRows, idxTotal, req, idxSchema)
	if req.PostFilter != nil {
		idxTotal = int64(len(postFilteredHits))
		foundTotalMeta := false
		foundQueryMeta := false
		for i := range aggRows {
			switch aggRows[i].AggName {
			case "__meta_total":
				aggRows[i].DocCount = idxTotal
				aggRows[i].Value = float64(idxTotal)
				foundTotalMeta = true
			case "__meta_query_total":
				aggRows[i].DocCount = prePostQueryTotal
				aggRows[i].Value = float64(prePostQueryTotal)
				foundQueryMeta = true
			}
		}
		if !foundTotalMeta {
			aggRows = append(aggRows, AggRow{
				AggName:   "__meta_total",
				BucketKey: "_count",
				DocCount:  idxTotal,
				Value:     float64(idxTotal),
			})
		}
		if !foundQueryMeta {
			aggRows = append(aggRows, AggRow{
				AggName:   "__meta_query_total",
				BucketKey: "_count",
				DocCount:  prePostQueryTotal,
				Value:     float64(prePostQueryTotal),
			})
		}
	}

	effSorts := transpiler.EffectiveSortsForRequest(req)
	outHits := postFilteredHits
	if len(outHits) > 1 && (sortsHaveScript(effSorts) || hasQueryScript || hasNestedScoring || hasRuntimeMappings || hasMinScore) {
		sort.SliceStable(outHits, func(i, j int) bool {
			if len(effSorts) > 0 {
				if cmp := compareHitRowsBySort(outHits[i], outHits[j], effSorts, idxSchema); cmp != 0 {
					return cmp < 0
				}
			}
			if outHits[i].Score != outHits[j].Score {
				return outHits[i].Score > outHits[j].Score
			}
			return outHits[i].ID < outHits[j].ID
		})
	}
	if !isMultiIndex && len(req.Rescore) == 0 && req.Collapse != nil && req.Collapse.Field != "" && len(outHits) > 0 {
		seenCollapse := make(map[string]struct{}, len(outHits))
		deduped := make([]HitRow, 0, len(outHits))
		collapseSort := []esast.SortSpec{{Entry: esast.SortEntry{Field: req.Collapse.Field}}}
		for _, h := range outHits {
			vals := extractHitSortValues(h, collapseSort, idxSchema)
			if len(vals) > 0 && vals[0] != nil {
				ck := normalizeCollapseGroupKey(vals[0], req.Collapse.Field, idxSchema, idxSchema)
				if _, exists := seenCollapse[ck]; exists {
					continue
				}
				seenCollapse[ck] = struct{}{}
			}
			if len(req.SearchAfter) > 0 && !hitIsAfterSearchAfter(h, effSorts, req.SearchAfter, idxSchema) {
				continue
			}
			deduped = append(deduped, h)
		}
		outHits = deduped
	} else if !isMultiIndex && len(req.Rescore) == 0 && len(req.SearchAfter) > 0 {
		afterFiltered := make([]HitRow, 0, len(outHits))
		for _, h := range outHits {
			if hitIsAfterSearchAfter(h, effSorts, req.SearchAfter, idxSchema) {
				afterFiltered = append(afterFiltered, h)
			}
		}
		outHits = afterFiltered
	}
	if !isMultiIndex {
		if req.TerminateAfter != nil && *req.TerminateAfter > 0 && len(outHits) > *req.TerminateAfter {
			outHits = outHits[:*req.TerminateAfter]
		}
		if len(req.Rescore) == 0 {
			from := 0
			if req.From != nil && *req.From > 0 && len(req.SearchAfter) == 0 {
				from = *req.From
			}
			size := 10
			if req.Size != nil {
				size = *req.Size
			}
			if from >= len(outHits) {
				outHits = nil
			} else {
				end := from + size
				if end > len(outHits) {
					end = len(outHits)
				}
				outHits = outHits[from:end]
			}
		}
	}
	for i := range outHits {
		outHits[i].TotalHits = idxTotal
	}
	return outHits, aggRows, idxTotal, filteredQueryHits, postFilteredHits
}

func maxRescoreWindow(req *esast.SearchRequest, defaultWin int) int {
	if req == nil || len(req.Rescore) == 0 {
		return 0
	}
	if defaultWin < 10 {
		defaultWin = 10
	}
	maxW := defaultWin
	for _, rs := range req.Rescore {
		if (rs.Query == nil || rs.Query.RescoreQuery == nil) && rs.LearningToRank == nil {
			continue
		}
		if rs.WindowSize != nil && *rs.WindowSize > maxW {
			maxW = *rs.WindowSize
		}
	}
	return maxW
}

func (s *Server) applyRescoreToHits(
	req *esast.SearchRequest,
	hits []HitRow,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	defaultWin int,
) []HitRow {
	if req == nil || len(req.Rescore) == 0 || len(hits) == 0 {
		return hits
	}
	if defaultWin < 10 {
		defaultWin = 10
	}
	effSorts := transpiler.EffectiveSortsForRequest(req)
	for i := range hits {
		hits[i].PreRescoreScore = hits[i].Score
		hits[i].HasPreRescoreScore = true
		hits[i].RescoreWindowFlags = make([]bool, len(req.Rescore))
	}
	for rIdx, rs := range req.Rescore {
		if (rs.Query == nil || rs.Query.RescoreQuery == nil) && rs.LearningToRank == nil {
			continue
		}
		win := defaultWin
		if rs.WindowSize != nil && *rs.WindowSize > 0 {
			win = *rs.WindowSize
		}
		if win > len(hits) {
			win = len(hits)
		}
		if rs.LearningToRank != nil {
			for i := 0; i < win; i++ {
				hits[i].RescoreWindowFlags[rIdx] = true
			}
			s.applyLTRRescoreWindowR71(rs, hits, win, schemasByIndex, primarySchema)
			windowSlice := hits[:win]
			sort.SliceStable(windowSlice, func(i, j int) bool {
				if windowSlice[i].Score != windowSlice[j].Score {
					return windowSlice[i].Score > windowSlice[j].Score
				}
				return windowSlice[i].ID < windowSlice[j].ID
			})
			continue
		}
		qWeight := 1.0
		if rs.Query.QueryWeight != nil {
			qWeight = *rs.Query.QueryWeight
		}
		rWeight := 1.0
		if rs.Query.RescoreQueryWeight != nil {
			rWeight = *rs.Query.RescoreQueryWeight
		}
		mode := strings.ToLower(strings.TrimSpace(rs.Query.ScoreMode))
		for i := 0; i < win; i++ {
			hits[i].RescoreWindowFlags[rIdx] = true
			hSchema := schemasByIndex[hits[i].Index]
			if hSchema == nil {
				hSchema = primarySchema
			}
			rScore, matched := s.evalHitRescoreQuery(hits[i], rs.Query.RescoreQuery, hSchema)
			weightedOrig := hits[i].Score * qWeight
			if !matched {
				hits[i].Score = weightedOrig
				continue
			}
			weightedRescore := rScore * rWeight
			switch mode {
			case "multiply":
				hits[i].Score = weightedOrig * weightedRescore
			case "avg":
				hits[i].Score = (weightedOrig + weightedRescore) / 2.0
			case "max":
				hits[i].Score = math.Max(weightedOrig, weightedRescore)
			case "min":
				hits[i].Score = math.Min(weightedOrig, weightedRescore)
			default: // "", "total"
				hits[i].Score = weightedOrig + weightedRescore
			}
		}
		for i := win; i < len(hits); i++ {
			hits[i].Score *= qWeight
		}
		windowSlice := hits[:win]
		sort.SliceStable(windowSlice, func(i, j int) bool {
			if len(effSorts) > 0 {
				sI := schemasByIndex[windowSlice[i].Index]
				if sI == nil {
					sI = primarySchema
				}
				sJ := schemasByIndex[windowSlice[j].Index]
				if sJ == nil {
					sJ = primarySchema
				}
				if cmp := compareHitRowsBySortWithSchemas(windowSlice[i], windowSlice[j], effSorts, sI, sJ); cmp != 0 {
					return cmp < 0
				}
			}
			if windowSlice[i].Score != windowSlice[j].Score {
				return windowSlice[i].Score > windowSlice[j].Score
			}
			return windowSlice[i].ID < windowSlice[j].ID
		})
	}
	return hits
}

func (s *Server) evalHitRescoreQuery(h HitRow, rq *esast.Query, hSchema *schema.IndexSchema) (float64, bool) {
	if rq == nil {
		return 0, false
	}
	var doc map[string]any
	src := h.EffectiveSource()
	if len(src) > 0 {
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	doc["__meta_id"] = h.ID
	hSchema = resolveRuntimeEvalSchema(hSchema, doc, rq, src)
	shredBytes, err := schema.ShredDocument(hSchema, h.ID, 1, false, src)
	if err != nil {
		return 0, false
	}
	var row map[string]any
	rDec := json.NewDecoder(bytes.NewReader(shredBytes))
	rDec.UseNumber()
	if err := rDec.Decode(&row); err != nil {
		return 0, false
	}
	row["_doc"] = doc
	tr := transpiler.NewTranspiler(hSchema, s.effectiveTranspileOptsR61CRUD(nil))
	cq := tr.CompileQuery(rq, true, nil)
	if cq.WhereSQL != "" && cq.WhereSQL != "TRUE" && !evalWhereExpr(row, cq.WhereSQL) {
		return 0, false
	}
	if queryHasRuntimeScript(rq) && !evalQueryScriptFilterOnDocWithSchema(hSchema, doc, rq) {
		return 0, false
	}
	rScore := 1.0
	if cq.ScoreSQL != "" {
		rScore = evalNumericExpr(row, cq.ScoreSQL)
		if rScore == 0 && cq.ScoreSQL == "1.0" {
			rScore = 1.0
		}
	}
	if queryHasRuntimeScript(rq) || queryHasNestedScoring(rq) || (rq.FunctionScore != nil && rq.FunctionScore.Query == nil) {
		baseScore := rScore
		if rq.ScriptScore != nil && rq.ScriptScore.Query == nil {
			baseScore = h.Score
		} else if rq.FunctionScore != nil {
			if rq.FunctionScore.Query == nil {
				baseScore = h.Score
			} else {
				subCQ := tr.CompileQuery(rq.FunctionScore.Query, true, nil)
				if subCQ.ScoreSQL != "" {
					baseScore = evalNumericExpr(row, subCQ.ScoreSQL)
				} else {
					baseScore = 1.0
				}
			}
		}
		rScore = evalQueryScriptScoreOnDocWithSchema(hSchema, doc, rq, baseScore)
	}
	if rq.FunctionScore != nil && rq.FunctionScore.MinScore != nil && rScore < *rq.FunctionScore.MinScore {
		return 0, false
	}
	if rq.ScriptScore != nil && rq.ScriptScore.MinScore != nil && rScore < *rq.ScriptScore.MinScore {
		return 0, false
	}
	return rScore, true
}

func evalHitScriptFields(h HitRow, scriptFields map[string]any, idxSchema *schema.IndexSchema) map[string][]any {
	if len(scriptFields) == 0 {
		return nil
	}
	var doc map[string]any
	src := h.EffectiveSource()
	if len(src) > 0 {
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	var fallbackTargets []string
	if idxSchema != nil && idxSchema.IndexName != "" {
		fallbackTargets = []string{idxSchema.IndexName}
	}
	if flsRules, flsTargets := resolveFLSRulesForHitsR70(nil, nil, []HitRow{h}, fallbackTargets); len(flsRules) > 0 {
		doc = redactDocMapForFLSR70(doc, h.Index, flsTargets, flsRules)
	}
	if h.ID != "" {
		doc["__meta_id"] = h.ID
	}
	if h.Index != "" {
		doc["__meta_index"] = h.Index
	}
	if h.Version > 0 {
		doc["__meta_version"] = h.Version
	} else {
		doc["__meta_version"] = int64(1)
	}
	if h.Schema != nil {
		idxSchema = h.Schema
	}
	out := make(map[string][]any, len(scriptFields))
	for fieldName, sfSpec := range scriptFields {
		srcStr, params := extractScriptSourceAndParams(sfSpec)
		if srcStr == "" {
			continue
		}
		docForField := doc
		if len(scriptFields) > 1 {
			docForField = deepCloneDocMap(doc)
			if docForField == nil {
				docForField = make(map[string]any)
			}
		}
		evalDoc := PrepareDocForRuntimeScriptRound61(idxSchema, docForField, resolveRuntimeScriptES8ModeR61Search(idxSchema, docForField))
		cp := make(map[string]any, len(params)+1)
		for k, v := range params {
			cp[k] = v
		}
		cp["_score"] = h.Score
		val, err := painless.Eval(evalDoc, srcStr, cp)
		if err != nil || val == nil {
			continue
		}
		if arr, ok := val.([]any); ok {
			out[fieldName] = arr
		} else {
			out[fieldName] = []any{val}
		}
	}
	return out
}

func roundHistFloatKeyR65(k float64) float64 {
	ak := math.Abs(k)
	switch {
	case ak < 1e3:
		return math.Round(k*1e12) / 1e12
	case ak < 1e9:
		return math.Round(k*1e6) / 1e6
	default:
		return math.Round(k)
	}
}

func isExactLargeHistIntR65(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, ".eE") {
		return false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return false
	}
	return math.Abs(f) >= 9007199254740992
}

func formatHistogramBucketKeyAnyR65(rawKey string, fallbackFloat float64, hist *esast.HistogramAggSpec, idxSchema *schema.IndexSchema) any {
	trim := strings.TrimSpace(rawKey)
	isUnsignedLong := false
	if hist != nil && idxSchema != nil && hist.Field != "" {
		if b := idxSchema.ResolveField(hist.Field); b.ESType == "unsigned_long" {
			isUnsignedLong = true
		}
	}
	if !strings.ContainsAny(trim, ".eE") && (isUnsignedLong || isExactLargeHistIntR65(trim)) {
		if u, err := strconv.ParseUint(trim, 10, 64); err == nil {
			if u > 9007199254740992 || (isUnsignedLong && hist != nil && hist.Interval >= 9007199254740992) {
				return u
			}
		} else if i, errI := strconv.ParseInt(trim, 10, 64); errI == nil && (i > 9007199254740992 || i < -9007199254740992) {
			return i
		}
	}
	return fallbackFloat
}

func collectIdsQueriesWithInnerHitsIncludingEmptyR66(q *esast.Query, out *[]*esast.IdsQuery) {
	if q == nil {
		return
	}
	if q.Ids != nil && (q.Ids.InnerHitsSpec != nil || len(q.Ids.ResolvedInnerHits) > 0) {
		*out = append(*out, q.Ids)
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.Bool.Must[i], out)
		}
		for i := range q.Bool.Should {
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.Bool.Should[i], out)
		}
		for i := range q.Bool.Filter {
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.Bool.Filter[i], out)
		}
	}
	if q.ConstantScore != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.ConstantScore.Filter, out)
	}
	if q.Boosting != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.Boosting.Positive, out)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			collectIdsQueriesWithInnerHitsIncludingEmptyR66(&q.DisMax.Queries[i], out)
		}
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(q.FunctionScore.Query, out)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(q.ScriptScore.Query, out)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(q.Wrapper.Decoded, out)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		collectIdsQueriesWithInnerHitsIncludingEmptyR66(q.Pinned.Organic, out)
	}
}

func evalMovingPercentilesFallbackR65(buckets []map[string]any, subName string, mp *esast.MovingPercentilesAggSpec) {
	evalMovingPercentilesFallbackWithTargetR65(buckets, subName, mp, nil)
}

func evalMovingPercentilesFallbackWithTargetR65(buckets []map[string]any, subName string, mp *esast.MovingPercentilesAggSpec, targetPct *esast.PercentilesAggSpec) {
	if mp == nil || len(buckets) == 0 {
		return
	}
	pathStr := mp.EffectivePath()
	baseAgg := firstBucketsPathSeg(pathStr)
	win := mp.EffectiveWindow()
	shift := mp.EffectiveShift()
	pcts := mp.EffectivePercents()
	targetHasExplicitPercents := len(pcts) > 0
	if !targetHasExplicitPercents && targetPct != nil && len(targetPct.Percents) > 0 {
		pcts = targetPct.EffectivePercents()
		targetHasExplicitPercents = true
	}
	insertZeros := strings.EqualFold(mp.GapPolicy, "insert_zeros")

	targetSawUnkeyed := false
	readTargetValues := func(rawTarget map[string]any) (map[string]float64, []float64) {
		if rawTarget == nil {
			return nil, nil
		}
		valsByKey := make(map[string]float64)
		var discovered []float64
		switch tv := rawTarget["values"].(type) {
		case map[string]any:
			for k, rawV := range tv {
				if rawV == nil {
					continue
				}
				if fv, okF := toFloat64(rawV); okF {
					valsByKey[k] = fv
					if pkF, okP := parseFiniteFloat(k); okP {
						valsByKey[formatPercentileKeyStringR61Search(pkF)] = fv
						discovered = append(discovered, pkF)
					}
				}
			}
		case []map[string]any:
			targetSawUnkeyed = true
			for _, item := range tv {
				kf, okK := toFloat64(item["key"])
				if !okK {
					continue
				}
				discovered = append(discovered, kf)
				if item["value"] != nil {
					if fv, okF := toFloat64(item["value"]); okF {
						valsByKey[formatPercentileKeyStringR61Search(kf)] = fv
					}
				}
			}
		case []any:
			targetSawUnkeyed = true
			for _, rawItem := range tv {
				item, okM := rawItem.(map[string]any)
				if !okM {
					continue
				}
				kf, okK := toFloat64(item["key"])
				if !okK {
					continue
				}
				discovered = append(discovered, kf)
				if item["value"] != nil {
					if fv, okF := toFloat64(item["value"]); okF {
						valsByKey[formatPercentileKeyStringR61Search(kf)] = fv
					}
				}
			}
		}
		if len(discovered) > 1 {
			sort.Float64s(discovered)
		}
		return valsByKey, discovered
	}

	if !targetHasExplicitPercents {
		for _, b := range buckets {
			if rawTarget, okT := b[baseAgg].(map[string]any); okT && rawTarget != nil {
				if _, disc := readTargetValues(rawTarget); len(disc) > 0 {
					pcts = disc
					break
				}
			}
		}
		if len(pcts) == 0 {
			pcts = mp.EffectivePercents()
		}
	}

	type pctSample struct {
		valid bool
		vals  map[string]float64
	}
	var history []pctSample
	for _, b := range buckets {
		rawTarget, okTarget := b[baseAgg].(map[string]any)
		var valuesMap map[string]float64
		if okTarget && rawTarget != nil {
			valuesMap, _ = readTargetValues(rawTarget)
		}
		sampleVals := make(map[string]float64, len(pcts))
		hasValid := false
		for _, p := range pcts {
			pk := formatPercentileKeyStringR61Search(p)
			if v, okV := valuesMap[pk]; okV {
				sampleVals[pk] = v
				hasValid = true
				continue
			}
			if insertZeros {
				sampleVals[pk] = 0
				hasValid = true
			}
		}
		if !hasValid && !insertZeros {
			continue
		}
		history = append(history, pctSample{valid: true, vals: sampleVals})
		endIdx := len(history) - 2 + shift
		if endIdx >= len(history) {
			endIdx = len(history) - 1
		}
		if endIdx < 0 {
			continue
		}
		start := 0
		if endIdx+1 > win {
			start = endIdx + 1 - win
		}
		keyed := true
		if mp.Keyed != nil {
			keyed = *mp.Keyed
		} else if targetPct != nil && targetPct.Keyed != nil {
			keyed = *targetPct.Keyed
		} else if targetSawUnkeyed {
			keyed = false
		}
		if !keyed {
			arr := make([]map[string]any, 0, len(pcts))
			for _, p := range pcts {
				pk := formatPercentileKeyStringR61Search(p)
				var sum float64
				var cnt int
				for idx := start; idx <= endIdx; idx++ {
					if v, ok := history[idx].vals[pk]; ok {
						sum += v
						cnt++
					}
				}
				var valAny any
				if cnt > 0 {
					valAny = sum / float64(cnt)
				}
				entry := map[string]any{"key": p, "value": valAny}
				if mp.Format != "" && valAny != nil {
					if fv, okF := toFloat64(valAny); okF {
						entry["value_as_string"] = formatNumericWithDecimalPatternR61Search(fv, mp.Format)
					}
				}
				arr = append(arr, entry)
			}
			b[subName] = map[string]any{"values": arr}
			continue
		}
		outValues := make(map[string]any, len(pcts))
		for _, p := range pcts {
			pk := formatPercentileKeyStringR61Search(p)
			var sum float64
			var cnt int
			for idx := start; idx <= endIdx; idx++ {
				if v, ok := history[idx].vals[pk]; ok {
					sum += v
					cnt++
				}
			}
			if cnt > 0 {
				outValues[pk] = sum / float64(cnt)
			} else {
				outValues[pk] = nil
			}
		}
		if mp.Format != "" {
			strMap := make(map[string]any, len(outValues))
			for k, v := range outValues {
				if fv, okF := toFloat64(v); okF {
					strMap[k] = formatNumericWithDecimalPatternR61Search(fv, mp.Format)
				} else {
					strMap[k] = nil
				}
			}
			b[subName] = map[string]any{"values": outValues, "values_as_string": strMap}
		} else {
			b[subName] = map[string]any{"values": outValues}
		}
	}
}

func aggsHaveTopMetricsR65(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.TopMetrics != nil {
			return true
		}
		if len(spec.SubAggs()) > 0 && aggsHaveTopMetricsR65(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func aggsHaveCumulativeCardinalityR65(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.IsCumulativeCardinality() {
			return true
		}
		if len(spec.SubAggs()) > 0 && aggsHaveCumulativeCardinalityR65(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func canonicalCumCardKeyR65(v any) string {
	switch tv := v.(type) {
	case string:
		return "s:" + tv
	case bool:
		if tv {
			return "b:1"
		}
		return "b:0"
	case json.Number:
		if f, err := tv.Float64(); err == nil {
			return fmt.Sprintf("n:%.15g", f)
		}
		return "s:" + tv.String()
	default:
		if f, ok := toFloat64(v); ok {
			return fmt.Sprintf("n:%.15g", f)
		}
		return "s:" + fmt.Sprintf("%v", v)
	}
}

func applyTrueCumulativeCardinalityWithHitsR65(
	aggs map[string]esast.AggSpec,
	aggsOut map[string]any,
	hits []HitRow,
	primarySchema *schema.IndexSchema,
) {
	if len(aggs) == 0 || len(aggsOut) == 0 || !aggsHaveCumulativeCardinalityR65(aggs) {
		return
	}
	runtimeDocs := make([]runtimeMatchedDoc, 0, len(hits))
	for _, h := range hits {
		var doc map[string]any
		src := h.EffectiveSource()
		if len(src) > 0 {
			dec := json.NewDecoder(bytes.NewReader(src))
			dec.UseNumber()
			_ = dec.Decode(&doc)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
		doc["__meta_id"] = h.ID
		if h.Index != "" {
			doc["__meta_index"] = h.Index
		} else if primarySchema != nil && primarySchema.IndexName != "" {
			doc["__meta_index"] = primarySchema.IndexName
		}
		if h.Version > 0 {
			doc["__meta_version"] = h.Version
		} else {
			doc["__meta_version"] = int64(1)
		}
		effSchema := primarySchema
		if h.Schema != nil {
			effSchema = h.Schema
		}
		runtimeDocs = append(runtimeDocs, runtimeMatchedDoc{
			hit:        h,
			doc:        doc,
			rootDoc:    doc,
			rootSchema: effSchema,
		})
	}

	nowUTC := time.Now().UTC()
	var walk func(curAggs map[string]esast.AggSpec, curOut map[string]any, curDocs []runtimeMatchedDoc)
	walk = func(curAggs map[string]esast.AggSpec, curOut map[string]any, curDocs []runtimeMatchedDoc) {
		for aggName, spec := range curAggs {
			subAggs := spec.SubAggs()
			if len(subAggs) == 0 || !aggsHaveCumulativeCardinalityR65(subAggs) {
				continue
			}
			aggMap, ok := curOut[aggName].(map[string]any)
			if !ok || aggMap == nil {
				continue
			}
			rawBuckets, hasBuckets := aggMap["buckets"]
			if !hasBuckets {
				walk(subAggs, aggMap, curDocs)
				continue
			}
			var orderedBuckets []map[string]any
			switch bv := rawBuckets.(type) {
			case []map[string]any:
				orderedBuckets = bv
			case []any:
				for _, item := range bv {
					if m, okM := item.(map[string]any); okM {
						orderedBuckets = append(orderedBuckets, m)
					}
				}
			case map[string]any:
				keys := make([]string, 0, len(bv))
				for k := range bv {
					keys = append(keys, k)
				}
				sort.Slice(keys, func(i, j int) bool {
					fi, okI := parseFiniteFloat(keys[i])
					fj, okJ := parseFiniteFloat(keys[j])
					if okI && okJ {
						return fi < fj
					}
					if bi, okMI := bv[keys[i]].(map[string]any); okMI {
						if bj, okMJ := bv[keys[j]].(map[string]any); okMJ {
							ki, okKI := toFloat64(bi["key"])
							kj, okKJ := toFloat64(bj["key"])
							if okKI && okKJ {
								return ki < kj
							}
						}
					}
					return keys[i] < keys[j]
				})
				for _, k := range keys {
					if m, okM := bv[k].(map[string]any); okM {
						orderedBuckets = append(orderedBuckets, m)
					}
				}
			}
			if len(orderedBuckets) == 0 {
				continue
			}

			bucketDocsList := make([][]runtimeMatchedDoc, len(orderedBuckets))
			for i, b := range orderedBuckets {
				if spec.AutoDateHistogram != nil {
					adh := spec.AutoDateHistogram
					curMs, okCur := toFloat64(b["key"])
					if okCur {
						nextMs := math.Inf(1)
						if i+1 < len(orderedBuckets) {
							if nm, okN := toFloat64(orderedBuckets[i+1]["key"]); okN {
								nextMs = nm
							}
						} else if i > 0 {
							if pm, okP := toFloat64(orderedBuckets[i-1]["key"]); okP && curMs > pm {
								nextMs = curMs + (curMs - pm)
							}
						}
						var matched []runtimeMatchedDoc
						for _, md := range curDocs {
							tsList := extractDocDateMillisForBucket(primarySchema, md, adh.Field, adh.Missing, adh.Script, nowUTC)
							for _, ts := range tsList {
								if float64(ts) >= curMs && float64(ts) < nextMs {
									matched = append(matched, md)
									break
								}
							}
						}
						bucketDocsList[i] = matched
					}
				} else {
					var bKeyStr string
					if spec.DateHistogram != nil {
						if ms, okMS := toFloat64(b["key"]); okMS {
							bKeyStr = strconv.FormatInt(int64(ms), 10)
						}
					} else if rawK, okK := b["key"]; okK && rawK != nil {
						bKeyStr = fmt.Sprintf("%v", rawK)
					} else if rawKS, okKS := b["key_as_string"]; okKS && rawKS != nil {
						bKeyStr = fmt.Sprintf("%v", rawKS)
					}
					if bKeyStr != "" {
						bucketDocsList[i] = partitionDocsByParentBucket(primarySchema, curDocs, spec, bKeyStr)
					}
				}
			}

			subNames := make([]string, 0, len(subAggs))
			for sn := range subAggs {
				subNames = append(subNames, sn)
			}
			sort.Strings(subNames)
			for _, subName := range subNames {
				subSpec := subAggs[subName]
				if !subSpec.IsCumulativeCardinality() {
					continue
				}
				cumSpec := subSpec.EffectiveCumulativeCardinality()
				targetSeg := firstBucketsPathSeg(cumSpec.EffectivePath())
				targetAggSpec, existsTarget := subAggs[targetSeg]
				if !existsTarget || targetAggSpec.Cardinality == nil {
					continue
				}
				cardSpec := targetAggSpec.Cardinality
				seen := make(map[string]struct{})
				hasAny := false
				insertZeros := strings.EqualFold(cumSpec.GapPolicy, "insert_zeros")
				keepValues := strings.EqualFold(cumSpec.GapPolicy, "keep_values")
				for i, b := range orderedBuckets {
					dc, _ := toFloat64(b["doc_count"])
					bDocs := bucketDocsList[i]
					added := false
					for _, md := range bDocs {
						vals := extractDocRawValuesForMetric(md, &esast.MetricAggSpec{
							Field:   cardSpec.Field,
							Missing: cardSpec.Missing,
							Script:  cardSpec.Script,
						})
						for _, v := range vals {
							seen[canonicalCumCardKeyR65(v)] = struct{}{}
							added = true
						}
					}
					if int64(dc) == 0 && !added {
						if insertZeros {
							b[subName] = makePipelineMetricObj(float64(len(seen)), cumSpec.Format)
						} else if keepValues && hasAny {
							b[subName] = makePipelineMetricObj(float64(len(seen)), cumSpec.Format)
						} else {
							delete(b, subName)
						}
						continue
					}
					hasAny = true
					b[subName] = makePipelineMetricObj(float64(len(seen)), cumSpec.Format)
				}
			}
			for i, b := range orderedBuckets {
				walk(subAggs, b, bucketDocsList[i])
			}
		}
	}
	walk(aggs, aggsOut, runtimeDocs)
}

func aggsHaveChildrenOrParentR65(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.Children != nil || spec.Parent != nil {
			return true
		}
		if sub := spec.SubAggs(); len(sub) > 0 && aggsHaveChildrenOrParentR65(sub) {
			return true
		}
	}
	return false
}

func isNumericESTypeR65(esType string) bool {
	switch esType {
	case "byte", "short", "integer", "long", "unsigned_long", "float", "double", "half_float", "scaled_float":
		return true
	default:
		return false
	}
}

func isFloatESTypeR65(esType string) bool {
	switch esType {
	case "float", "double", "half_float", "scaled_float":
		return true
	default:
		return false
	}
}

func resolveMultiTermsFieldTypeR65(ts esast.MultiTermTermSpec, idxSchema *schema.IndexSchema, schemasByIndex map[string]*schema.IndexSchema) string {
	if vt := strings.ToLower(strings.TrimSpace(ts.ValueType)); vt != "" {
		return vt
	}
	seen := make(map[string]bool)
	addSchema := func(sc *schema.IndexSchema) {
		if sc == nil || ts.Field == "" {
			return
		}
		b := sc.ResolveField(ts.Field)
		if b.ESType != "" {
			seen[b.ESType] = true
		} else {
			switch b.DorisType {
			case schema.DorisLargeInt:
				seen["unsigned_long"] = true
			case schema.DorisBigInt, schema.DorisInt:
				seen["long"] = true
			case schema.DorisDouble:
				seen["double"] = true
			case schema.DorisBoolean:
				seen["boolean"] = true
			}
		}
	}
	addSchema(idxSchema)
	for _, sc := range schemasByIndex {
		addSchema(sc)
	}
	if len(seen) == 0 {
		return ""
	}
	if len(seen) == 1 {
		for k := range seen {
			return k
		}
	}
	hasNumeric := false
	hasFloat := false
	hasUnsigned := false
	hasSigned := false
	hasIP := false
	hasDate := false
	for k := range seen {
		if isNumericESTypeR65(k) {
			hasNumeric = true
			if isFloatESTypeR65(k) {
				hasFloat = true
			} else if k == "unsigned_long" {
				hasUnsigned = true
			} else {
				hasSigned = true
			}
		} else if k == "ip" {
			hasIP = true
		} else if k == "date" || k == "date_nanos" {
			hasDate = true
		}
	}
	if hasFloat || (hasUnsigned && hasSigned) {
		return "double"
	}
	if hasNumeric {
		if hasUnsigned && !hasSigned {
			return "unsigned_long"
		}
		return "long"
	}
	if hasIP {
		return "ip"
	}
	if hasDate {
		return "date"
	}
	for k := range seen {
		return k
	}
	return ""
}

func computeMultiTermsUnifiedTypesR65(mt *esast.MultiTermsAggSpec, schemasByIndex map[string]*schema.IndexSchema) (map[string]string, bool) {
	if mt == nil || len(mt.Terms) == 0 || len(schemasByIndex) <= 1 {
		return nil, false
	}
	unified := make(map[string]string, len(mt.Terms))
	hasConflict := false
	for _, ts := range mt.Terms {
		perIndex := make(map[string]bool)
		for _, sc := range schemasByIndex {
			if sc == nil {
				continue
			}
			b := sc.ResolveField(ts.Field)
			if b.ESType != "" {
				perIndex[b.ESType] = true
			}
		}
		if len(perIndex) > 1 {
			ut := resolveMultiTermsFieldTypeR65(ts, nil, schemasByIndex)
			if ut != "" {
				unified[ts.Field] = ut
				hasConflict = true
			}
		}
	}
	if !hasConflict {
		return nil, false
	}
	return unified, true
}

func recomputeMultiIndexMultiTermsR65(
	aggs map[string]esast.AggSpec,
	fetchedHits []HitRow,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
	aggRows []AggRow,
) []AggRow {
	if len(aggs) == 0 || len(schemasByIndex) <= 1 || len(fetchedHits) == 0 {
		return aggRows
	}
	byIndex := make(map[string][]HitRow)
	var idxOrder []string
	for _, h := range fetchedHits {
		idx := h.Index
		if _, ok := byIndex[idx]; !ok {
			idxOrder = append(idxOrder, idx)
		}
		byIndex[idx] = append(byIndex[idx], h)
	}
	for aggName, spec := range aggs {
		if spec.MultiTerms == nil {
			continue
		}
		unifiedTypes, hasConflict := computeMultiTermsUnifiedTypesR65(spec.MultiTerms, schemasByIndex)
		if !hasConflict {
			continue
		}
		filtered := make([]AggRow, 0, len(aggRows))
		for _, r := range aggRows {
			if r.AggName == aggName || strings.HasPrefix(r.AggName, aggName+".") {
				continue
			}
			filtered = append(filtered, r)
		}
		var shardRows []AggRow
		for _, idxName := range idxOrder {
			sc := schemasByIndex[idxName]
			if sc == nil {
				sc = primarySchema
			}
			docs := hitsToRuntimeMatchedDocs(byIndex[idxName], sc)
			emitRuntimeMultiTermsAggRowsWithOptionsR65(aggName, "", spec, docs, docs, &shardRows, sc, unifiedTypes)
		}
		merged := mergeMultiIndexAggRows(shardRows, 0, 0, map[string]esast.AggSpec{aggName: spec})
		for _, r := range merged {
			if r.AggName == "__meta_total" || r.AggName == "__meta_query_total" {
				continue
			}
			filtered = append(filtered, r)
		}
		aggRows = filtered
	}
	return aggRows
}

func runtimeJoinFieldHasChildR65(fb schema.FieldBinding, childType string) bool {
	if len(fb.Relations) == 0 {
		return true
	}
	for _, v := range fb.Relations {
		switch cv := v.(type) {
		case string:
			if cv == childType {
				return true
			}
		case []string:
			for _, s := range cv {
				if s == childType {
					return true
				}
			}
		case []any:
			for _, elem := range cv {
				if s, ok := elem.(string); ok && s == childType {
					return true
				}
			}
		}
	}
	return false
}

func runtimeJoinParentRolesR65(fb schema.FieldBinding, childType string) map[string]bool {
	roles := make(map[string]bool)
	for pName, v := range fb.Relations {
		switch cv := v.(type) {
		case string:
			if cv == childType {
				roles[pName] = true
			}
		case []string:
			for _, s := range cv {
				if s == childType {
					roles[pName] = true
					break
				}
			}
		case []any:
			for _, elem := range cv {
				if s, ok := elem.(string); ok && s == childType {
					roles[pName] = true
					break
				}
			}
		}
	}
	return roles
}

func extractRuntimeJoinNameParentR65(doc map[string]any, jf string) (string, string) {
	if doc == nil || jf == "" {
		return "", ""
	}
	vals := collectNestedOrArrayValsRound63(doc, strings.Split(jf, "."))
	for _, v := range vals {
		switch tv := v.(type) {
		case string:
			if tv != "" {
				return tv, ""
			}
		case map[string]any:
			name, _ := tv["name"].(string)
			parent := ""
			if pv, ok := tv["parent"]; ok && pv != nil {
				parent = fmt.Sprintf("%v", pv)
			}
			return name, parent
		}
	}
	return "", ""
}

func runtimeChildrenMatchedDocsR65(idxSchema *schema.IndexSchema, parentDocs, corpus []runtimeMatchedDoc, childType string) []runtimeMatchedDoc {
	if idxSchema == nil || childType == "" || len(parentDocs) == 0 || len(corpus) == 0 {
		return nil
	}
	var joinFields []string
	for fname, fb := range idxSchema.Fields {
		if fb.ESType == "join" && runtimeJoinFieldHasChildR65(fb, childType) {
			joinFields = append(joinFields, fname)
		}
	}
	if len(joinFields) == 0 {
		return nil
	}
	sort.Strings(joinFields)
	var out []runtimeMatchedDoc
	seen := make(map[string]bool)
	for _, jf := range joinFields {
		fb := idxSchema.Fields[jf]
		parentRoles := runtimeJoinParentRolesR65(fb, childType)
		parentIDs := make(map[string]bool, len(parentDocs))
		for _, pd := range parentDocs {
			id := pd.hit.ID
			if id == "" {
				id, _ = pd.doc["__meta_id"].(string)
			}
			if id == "" {
				continue
			}
			if len(parentRoles) > 0 {
				pName, _ := extractRuntimeJoinNameParentR65(pd.doc, jf)
				if !parentRoles[pName] {
					continue
				}
			}
			parentIDs[id] = true
		}
		if len(parentIDs) == 0 {
			continue
		}
		for _, cd := range corpus {
			cName, cParent := extractRuntimeJoinNameParentR65(cd.doc, jf)
			if cName == childType && cParent != "" && parentIDs[cParent] {
				key := cd.hit.Index + "\x00" + cd.hit.ID
				if cd.hit.ID == "" || !seen[key] {
					if cd.hit.ID != "" {
						seen[key] = true
					}
					out = append(out, cd)
				}
			}
		}
	}
	return out
}

func runtimeParentMatchedDocsR65(idxSchema *schema.IndexSchema, childDocs, corpus []runtimeMatchedDoc, childType string) []runtimeMatchedDoc {
	if idxSchema == nil || childType == "" || len(childDocs) == 0 || len(corpus) == 0 {
		return nil
	}
	var joinFields []string
	for fname, fb := range idxSchema.Fields {
		if fb.ESType == "join" && runtimeJoinFieldHasChildR65(fb, childType) {
			joinFields = append(joinFields, fname)
		}
	}
	if len(joinFields) == 0 {
		return nil
	}
	sort.Strings(joinFields)
	var out []runtimeMatchedDoc
	seen := make(map[string]bool)
	for _, jf := range joinFields {
		fb := idxSchema.Fields[jf]
		parentRoles := runtimeJoinParentRolesR65(fb, childType)
		parentIDs := make(map[string]bool)
		for _, cd := range childDocs {
			cName, cParent := extractRuntimeJoinNameParentR65(cd.doc, jf)
			if cName == childType && cParent != "" {
				parentIDs[cParent] = true
			}
		}
		if len(parentIDs) == 0 {
			continue
		}
		for _, pd := range corpus {
			id := pd.hit.ID
			if id == "" {
				id, _ = pd.doc["__meta_id"].(string)
			}
			if id == "" || !parentIDs[id] {
				continue
			}
			if len(parentRoles) > 0 {
				pName, _ := extractRuntimeJoinNameParentR65(pd.doc, jf)
				if !parentRoles[pName] {
					continue
				}
			}
			key := pd.hit.Index + "\x00" + id
			if !seen[key] {
				seen[key] = true
				out = append(out, pd)
			}
		}
	}
	return out
}

func parseExactNumberForMultiTermsR65(v any) (isNum bool, isU64 bool, u64 uint64, isI64 bool, i64 int64, f64 float64) {
	switch tv := v.(type) {
	case int:
		return true, false, 0, true, int64(tv), float64(tv)
	case int64:
		return true, false, 0, true, tv, float64(tv)
	case uint64:
		return true, true, tv, false, 0, float64(tv)
	case float64:
		return true, false, 0, false, 0, tv
	case float32:
		return true, false, 0, false, 0, float64(tv)
	case json.Number:
		s := tv.String()
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return true, false, 0, true, iv, float64(iv)
		}
		if uv, err := strconv.ParseUint(s, 10, 64); err == nil {
			return true, true, uv, false, 0, float64(uv)
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			return true, false, 0, false, 0, fv
		}
	}
	return false, false, 0, false, 0, 0
}

func compareMultiTermsTupleElemR65(a, b any, fieldType string) int {
	if fieldType == "ip" {
		sa := strings.TrimSpace(fmt.Sprintf("%v", a))
		sb := strings.TrimSpace(fmt.Sprintf("%v", b))
		if ipa, errA := netip.ParseAddr(sa); errA == nil {
			if ipb, errB := netip.ParseAddr(sb); errB == nil {
				return ipa.Compare(ipb)
			}
		}
	}
	numA, uA, uvA, iA, ivA, fvA := parseExactNumberForMultiTermsR65(a)
	numB, uB, uvB, iB, ivB, fvB := parseExactNumberForMultiTermsR65(b)
	if numA && numB {
		if uA && uB {
			if uvA < uvB {
				return -1
			}
			if uvA > uvB {
				return 1
			}
			return 0
		}
		if iA && iB {
			if ivA < ivB {
				return -1
			}
			if ivA > ivB {
				return 1
			}
			return 0
		}
		if (uA && iB) || (iA && uB) {
			if uA && iB {
				if ivB < 0 || uvA > uint64(ivB) {
					return 1
				}
				if uvA < uint64(ivB) {
					return -1
				}
				return 0
			}
			if ivA < 0 || uint64(ivA) < uvB {
				return -1
			}
			if uint64(ivA) > uvB {
				return 1
			}
			return 0
		}
		if fvA < fvB {
			return -1
		}
		if fvA > fvB {
			return 1
		}
		return 0
	}
	return compareAny(a, b)
}

func compareMultiTermsTuplesWithTypesR65(ki, kj []any, si, sj string, termTypes []string) int {
	n := len(ki)
	if len(kj) < n {
		n = len(kj)
	}
	for idx := 0; idx < n; idx++ {
		ft := ""
		if idx < len(termTypes) {
			ft = termTypes[idx]
		}
		if c := compareMultiTermsTupleElemR65(ki[idx], kj[idx], ft); c != 0 {
			return c
		}
	}
	if len(ki) != len(kj) {
		if len(ki) < len(kj) {
			return -1
		}
		return 1
	}
	return strings.Compare(si, sj)
}

func sortMultiTermsBucketsR65(buckets []map[string]any, order any) []map[string]any {
	return sortMultiTermsBucketsWithSchemaR65(buckets, order, nil, nil, nil)
}

func sortMultiTermsBucketsWithSchemaR65(
	buckets []map[string]any,
	order any,
	mt *esast.MultiTermsAggSpec,
	idxSchema *schema.IndexSchema,
	schemasByIndex map[string]*schema.IndexSchema,
) []map[string]any {
	type mtSortSpec struct {
		target string
		desc   bool
	}
	var specs []mtSortSpec
	parseMap := func(m map[string]any) {
		for _, k := range sortedOrderMapKeys(m) {
			if dir := extractCompositeSourceOrder(m[k]); dir != "" {
				specs = append(specs, mtSortSpec{
					target: strings.TrimSpace(k),
					desc:   strings.EqualFold(strings.TrimSpace(dir), "desc"),
				})
			}
		}
	}
	switch ov := order.(type) {
	case map[string]any:
		parseMap(ov)
	case []map[string]any:
		for _, m := range ov {
			parseMap(m)
		}
	case []any:
		for _, item := range ov {
			if m, ok := item.(map[string]any); ok {
				parseMap(m)
			}
		}
	}
	if len(specs) == 0 || len(buckets) <= 1 {
		return buckets
	}
	var termTypes []string
	if mt != nil && len(mt.Terms) > 0 {
		termTypes = make([]string, len(mt.Terms))
		for i, ts := range mt.Terms {
			termTypes[i] = resolveMultiTermsFieldTypeR65(ts, idxSchema, schemasByIndex)
		}
	}
	cmpKeyTuples := func(bi, bj map[string]any) int {
		ki, _ := bi["key"].([]any)
		kj, _ := bj["key"].([]any)
		si, _ := bi["key_as_string"].(string)
		sj, _ := bj["key_as_string"].(string)
		return compareMultiTermsTuplesWithTypesR65(ki, kj, si, sj, termTypes)
	}
	sort.SliceStable(buckets, func(i, j int) bool {
		for _, sp := range specs {
			switch sp.target {
			case "_key", "_term", "key":
				if c := cmpKeyTuples(buckets[i], buckets[j]); c != 0 {
					if sp.desc {
						return c > 0
					}
					return c < 0
				}
			case "_count", "doc_count":
				vi, okI := toFloat64(buckets[i]["doc_count"])
				vj, okJ := toFloat64(buckets[j]["doc_count"])
				if okI != okJ {
					return okI
				}
				if vi != vj {
					if sp.desc {
						return vi > vj
					}
					return vi < vj
				}
			default:
				vi, okI := extractBucketMetricByPath(buckets[i], sp.target)
				vj, okJ := extractBucketMetricByPath(buckets[j], sp.target)
				if !okI && !okJ {
					continue
				}
				if !okI {
					return false
				}
				if !okJ {
					return true
				}
				if vi != vj {
					if sp.desc {
						return vi > vj
					}
					return vi < vj
				}
			}
		}
		return cmpKeyTuples(buckets[i], buckets[j]) < 0
	})
	return buckets
}

func parseAnyDateValueMillisR65(v any, fmtHint string) (int64, bool) {
	switch tv := v.(type) {
	case int64:
		return tv, true
	case uint64:
		if tv <= math.MaxInt64 {
			return int64(tv), true // #nosec G115 -- bounds-checked against math.MaxInt64
		}
		return 0, false
	case int:
		return int64(tv), true
	case float64:
		if !math.IsNaN(tv) && !math.IsInf(tv, 0) {
			return int64(tv), true
		}
	case json.Number:
		if iv, err := tv.Int64(); err == nil {
			return iv, true
		}
		if fv, err := tv.Float64(); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			return int64(fv), true
		}
	case string:
		trim := strings.TrimSpace(tv)
		if trim == "" {
			return 0, false
		}
		nowUTC := time.Now().UTC()
		if fmtHint != "" {
			if ms, ok := schema.ParseESDateWithFormatToEpochMillis(trim, fmtHint, nowUTC); ok {
				return ms, true
			}
		}
		if ms, ok := schema.ParseESDateToEpochMillis(trim, nowUTC); ok {
			return ms, true
		}
	}
	return 0, false
}

func resolveTermsOrderTargetSubAggWithNameR65(subAggs map[string]esast.AggSpec, rawField string) (aggName string, subSpec esast.AggSpec, prop string, isTopMetrics bool, ok bool) {
	segs := normalizeBucketsPath(rawField)
	if len(segs) == 0 || len(subAggs) == 0 {
		return "", esast.AggSpec{}, "", false, false
	}
	currMap := subAggs
	for i := 0; i < len(segs); i++ {
		if len(currMap) == 0 {
			return "", esast.AggSpec{}, "", false, false
		}
		seg := segs[i]
		targetSpec, exists := currMap[seg]
		if !exists {
			if greedyKey, greedySpec, newIdx, okG := resolveGreedyAggInMapR63(currMap, segs, i); okG {
				seg = greedyKey
				targetSpec = greedySpec
				i = newIdx
				exists = true
			}
		}
		if !exists {
			return "", esast.AggSpec{}, "", false, false
		}
		if targetSpec.TopMetrics != nil {
			remProp := strings.Join(segs[i+1:], ".")
			remProp = strings.TrimPrefix(remProp, "metrics.")
			return seg, targetSpec, remProp, true, true
		}
		isSingleWrapper := targetSpec.Filter != nil || targetSpec.Global != nil || targetSpec.Nested != nil ||
			targetSpec.ReverseNested != nil || targetSpec.EffectiveSampler() != nil || targetSpec.RandomSampler != nil ||
			targetSpec.Children != nil || targetSpec.Parent != nil || targetSpec.Missing != nil
		if isSingleWrapper {
			currMap = targetSpec.SubAggs()
			continue
		}
		if isKeyedBucketAggSpec(targetSpec) {
			if i+1 < len(segs) {
				if _, isDirectSub := targetSpec.SubAggs()[segs[i+1]]; !isDirectSub {
					i++
				}
			}
			currMap = targetSpec.SubAggs()
			continue
		}
		return seg, targetSpec, strings.Join(segs[i+1:], "."), false, true
	}
	return "", esast.AggSpec{}, "", false, false
}

func resolveTermsOrderTargetSubAggR65(subAggs map[string]esast.AggSpec, rawField string) (subSpec esast.AggSpec, prop string, isTopMetrics bool, ok bool) {
	_, subSpec, prop, isTopMetrics, ok = resolveTermsOrderTargetSubAggWithNameR65(subAggs, rawField)
	return subSpec, prop, isTopMetrics, ok
}

func topMetricsHasMetricFieldR65(tm *esast.TopMetricsAggSpec, metricProp string) bool {
	if tm == nil {
		return false
	}
	prop := strings.TrimPrefix(strings.TrimSpace(metricProp), "metrics.")
	if prop == "" {
		return false
	}
	for _, mf := range tm.EffectiveMetricFields() {
		if mf == prop {
			return true
		}
	}
	return false
}

func extractBucketAnyValueBySegsR65(b map[string]any, segs []string) (any, bool) {
	if b == nil || len(segs) == 0 {
		return nil, false
	}
	matchedIdx := -1
	var matchedVal any
	for end := len(segs); end >= 1; end-- {
		cand := strings.Join(segs[:end], ".")
		if v, exists := b[cand]; exists {
			matchedIdx = end
			matchedVal = v
			break
		}
	}
	if matchedIdx >= 1 {
		rem := segs[matchedIdx:]
		if subMap, ok := matchedVal.(map[string]any); ok {
			if rawTop, hasTop := subMap["top"]; hasTop {
				var firstTop map[string]any
				switch ts := rawTop.(type) {
				case []map[string]any:
					if len(ts) > 0 {
						firstTop = ts[0]
					}
				case []any:
					if len(ts) > 0 {
						firstTop, _ = ts[0].(map[string]any)
					}
				}
				if firstTop == nil {
					return nil, false
				}
				metricsMap, _ := firstTop["metrics"].(map[string]any)
				if metricsMap == nil || len(rem) == 0 {
					return nil, false
				}
				remProp := strings.TrimPrefix(strings.Join(rem, "."), "metrics.")
				if mv, okMV := metricsMap[remProp]; okMV && mv != nil {
					return mv, true
				}
				if mv, okMV := lookupRawPathValueRound61(metricsMap, strings.Split(remProp, ".")); okMV && mv != nil {
					return mv, true
				}
				return nil, false
			}
			if rawB, hasB := subMap["buckets"]; hasB && len(rem) >= 2 {
				if bm, okBM := rawB.(map[string]any); okBM {
					if keyB, okKB := bm[rem[0]].(map[string]any); okKB {
						if av, okAV := extractBucketAnyValueBySegsR65(keyB, rem[1:]); okAV {
							return av, true
						}
					}
				}
			}
			if len(rem) > 0 {
				if av, okAV := extractBucketAnyValueBySegsR65(subMap, rem); okAV {
					return av, true
				}
			}
		}
	}
	if fv, okF := extractBucketMetricBySegs(b, segs); okF {
		return fv, true
	}
	return nil, false
}

func compareTermsAnyOrderValR65(a, b any) int {
	if fa, okA := toFloat64(a); okA {
		if fb, okB := toFloat64(b); okB {
			if fa < fb {
				return -1
			}
			if fa > fb {
				return 1
			}
			return 0
		}
	}
	sa := fmt.Sprint(a)
	sb := fmt.Sprint(b)
	return strings.Compare(sa, sb)
}

func extractTopMetricsNumericMetricR65(subMap map[string]any, tail []string) (float64, bool) {
	if subMap == nil || len(tail) == 0 {
		return 0, false
	}
	rawTop, hasTop := subMap["top"]
	if !hasTop {
		return 0, false
	}
	var firstTop map[string]any
	switch ts := rawTop.(type) {
	case []map[string]any:
		if len(ts) > 0 {
			firstTop = ts[0]
		}
	case []any:
		if len(ts) > 0 {
			firstTop, _ = ts[0].(map[string]any)
		}
	}
	if firstTop == nil {
		return 0, false
	}
	metricsMap, _ := firstTop["metrics"].(map[string]any)
	if metricsMap == nil {
		return 0, false
	}
	remProp := strings.TrimPrefix(strings.Join(tail, "."), "metrics.")
	if mv, okMV := metricsMap[remProp]; okMV && mv != nil {
		return toFloat64(mv)
	}
	if mv, okMV := lookupRawPathValueRound61(metricsMap, strings.Split(remProp, ".")); okMV && mv != nil {
		return toFloat64(mv)
	}
	return 0, false
}

func validateTermsOrderPathsR65(s *Server, aggs map[string]esast.AggSpec) (string, string, bool) {
	if len(aggs) == 0 {
		return "", "", false
	}
	rewriteToFilter := true
	if s != nil {
		s.mu.RLock()
		if v, exists := s.clusterTransientSettings["search.aggs.rewrite_to_filter_by_filter"]; exists && v != nil {
			if b, okB := v.(bool); okB {
				rewriteToFilter = b
			} else if sv, okS := v.(string); okS {
				rewriteToFilter = !strings.EqualFold(strings.TrimSpace(sv), "false")
			}
		} else if v, exists := s.clusterPersistentSettings["search.aggs.rewrite_to_filter_by_filter"]; exists && v != nil {
			if b, okB := v.(bool); okB {
				rewriteToFilter = b
			} else if sv, okS := v.(string); okS {
				rewriteToFilter = !strings.EqualFold(strings.TrimSpace(sv), "false")
			}
		}
		s.mu.RUnlock()
	}

	var walk func(m map[string]esast.AggSpec) (string, string, bool)
	walk = func(m map[string]esast.AggSpec) (string, string, bool) {
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			spec := m[name]
			if spec.Terms != nil && spec.Terms.Order != nil && len(spec.SubAggs()) > 0 {
				checkKey := func(orderKey string) (string, string, bool) {
					trimKey := strings.TrimSpace(orderKey)
					if trimKey == "" || trimKey == "_count" || trimKey == "_key" || trimKey == "_term" {
						return "", "", false
					}
					tmName, tmSpec, prop, isTM, ok := resolveTermsOrderTargetSubAggWithNameR65(spec.SubAggs(), trimKey)
					if ok && isTM && !topMetricsHasMetricFieldR65(tmSpec.TopMetrics, prop) {
						if !rewriteToFilter {
							return "action_request_validation_exception",
								fmt.Sprintf("Invalid aggregation order path [%s]. Unknown metric name [%s] on multi-value metrics aggregation [%s]", trimKey, prop, tmName),
								true
						}
						return "illegal_argument_exception",
							fmt.Sprintf("Invalid aggregation order path [%s]. unknown metric [%s]", trimKey, prop),
							true
					}
					return "", "", false
				}
				switch ov := spec.Terms.Order.(type) {
				case map[string]any:
					for _, k := range sortedOrderMapKeys(ov) {
						if et, er, has := checkKey(k); has {
							return et, er, true
						}
					}
				case []map[string]any:
					for _, om := range ov {
						for _, k := range sortedOrderMapKeys(om) {
							if et, er, has := checkKey(k); has {
								return et, er, true
							}
						}
					}
				case []any:
					for _, item := range ov {
						if om, okM := item.(map[string]any); okM {
							for _, k := range sortedOrderMapKeys(om) {
								if et, er, has := checkKey(k); has {
									return et, er, true
								}
							}
						}
					}
				}
			}
			if sub := spec.SubAggs(); len(sub) > 0 {
				if et, er, has := walk(sub); has {
					return et, er, true
				}
			}
		}
		return "", "", false
	}
	return walk(aggs)
}

func unboundNullParamInBucketScriptR65(src string, p map[string]any) bool {
	if src == "" {
		return false
	}
	isIdentStart := func(ch byte) bool {
		return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
	}
	isIdentChar := func(ch byte) bool {
		return isIdentStart(ch) || (ch >= '0' && ch <= '9')
	}
	isNullComparisonAround := func(startIdx, endIdx int) bool {
		right := strings.TrimSpace(src[endIdx:])
		if strings.HasPrefix(right, "== null") || strings.HasPrefix(right, "!= null") ||
			strings.HasPrefix(right, "==null") || strings.HasPrefix(right, "!=null") {
			return true
		}
		left := strings.TrimSpace(src[:startIdx])
		if strings.HasSuffix(left, "null ==") || strings.HasSuffix(left, "null !=") ||
			strings.HasSuffix(left, "null==") || strings.HasSuffix(left, "null!=") {
			return true
		}
		return false
	}
	for i := 0; i < len(src); i++ {
		if strings.HasPrefix(src[i:], "params.") {
			if i > 0 && isIdentChar(src[i-1]) {
				continue
			}
			j := i + len("params.")
			kStart := j
			for j < len(src) && isIdentChar(src[j]) {
				j++
			}
			if j > kStart {
				key := src[kStart:j]
				if key != "_source" {
					val, exists := p[key]
					if !exists || val == nil {
						if !isNullComparisonAround(i, j) {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

func validateTopHitsAndPipelineScriptErrorsR65(
	aggs map[string]esast.AggSpec,
	allAggRows []AggRow,
	aggsOut map[string]any,
	docLookup func(string) *HitRow,
) error {
	if len(aggs) == 0 || len(aggsOut) == 0 {
		return nil
	}
	rowsByAgg := make(map[string][]AggRow)
	for _, r := range allAggRows {
		rowsByAgg[r.AggName] = append(rowsByAgg[r.AggName], r)
	}
	aggHasBucketRows := func(fullPath string) bool {
		for _, r := range rowsByAgg[fullPath] {
			if !strings.HasPrefix(r.BucketKey, "__agg_") {
				return true
			}
		}
		return false
	}
	decodeSourceMap := func(raw any) map[string]any {
		switch sv := raw.(type) {
		case map[string]any:
			return sv
		case json.RawMessage:
			var m map[string]any
			dec := json.NewDecoder(bytes.NewReader(sv))
			dec.UseNumber()
			_ = dec.Decode(&m)
			return m
		case []byte:
			var m map[string]any
			dec := json.NewDecoder(bytes.NewReader(sv))
			dec.UseNumber()
			_ = dec.Decode(&m)
			return m
		}
		return nil
	}
	checkHitHasSourcePath := func(hitMap map[string]any, thName, bpVal string) error {
		segs := normalizeBucketsPath(bpVal)
		if len(segs) < 2 || segs[0] != thName {
			return nil
		}
		tail := segs[1:]
		var fieldSegs []string
		var rawField string
		if len(tail) == 1 && strings.HasPrefix(tail[0], "_source.") {
			rawField = strings.TrimPrefix(tail[0], "_source.")
			fieldSegs = strings.Split(rawField, ".")
		} else if len(tail) >= 2 && tail[0] == "_source" {
			rawField = strings.Join(tail[1:], ".")
			fieldSegs = tail[1:]
		} else {
			return nil
		}
		srcMap := decodeSourceMap(hitMap["_source"])
		if srcMap == nil {
			return fmt.Errorf("illegal_argument_exception: path not supported for [%s]: [_source.%s].", thName, rawField) //nolint:staticcheck // Exact Elasticsearch error message
		}
		val, found := lookupRawPathValueRound61(srcMap, fieldSegs)
		if !found || val == nil {
			return fmt.Errorf("illegal_argument_exception: path not supported for [%s]: [_source.%s].", thName, rawField) //nolint:staticcheck // Exact Elasticsearch error message
		}
		return nil
	}
	validateTopHitsBucket := func(b map[string]any, subAggs map[string]esast.AggSpec, bucketsPath map[string]string) error {
		for _, bpVal := range bucketsPath {
			segs := normalizeBucketsPath(bpVal)
			if len(segs) < 2 {
				continue
			}
			thName := segs[0]
			thSpec, okTH := subAggs[thName]
			if !okTH || thSpec.TopHits == nil {
				continue
			}
			thObj, okObj := b[thName].(map[string]any)
			if !okObj {
				continue
			}
			hitsEnv, _ := thObj["hits"].(map[string]any)
			if hitsEnv == nil {
				continue
			}
			var firstHit map[string]any
			switch hs := hitsEnv["hits"].(type) {
			case []map[string]any:
				if len(hs) > 0 {
					firstHit = hs[0]
				}
			case []any:
				if len(hs) > 0 {
					firstHit, _ = hs[0].(map[string]any)
				}
			}
			if firstHit == nil {
				continue
			}
			if err := checkHitHasSourcePath(firstHit, thName, bpVal); err != nil {
				return err
			}
		}
		return nil
	}
	validatePrunedTopHitsFromRows := func(fullParentPath string, subAggs map[string]esast.AggSpec, bucketsPath map[string]string) error {
		for _, bpVal := range bucketsPath {
			segs := normalizeBucketsPath(bpVal)
			if len(segs) < 2 {
				continue
			}
			thName := segs[0]
			thSpec, okTH := subAggs[thName]
			if !okTH || thSpec.TopHits == nil {
				continue
			}
			thRows := rowsByAgg[fullParentPath+"."+thName]
			if len(thRows) == 0 {
				continue
			}
			grouped := make(map[string][]AggRow)
			for _, r := range thRows {
				if strings.HasPrefix(r.BucketKey, "__agg_") {
					continue
				}
				pKey := ""
				cp := r
				if sep := strings.LastIndex(r.BucketKey, "\x1f"); sep >= 0 {
					pKey = r.BucketKey[:sep]
					cp.BucketKey = r.BucketKey[sep+1:]
				}
				grouped[pKey] = append(grouped[pKey], cp)
			}
			for _, grpRows := range grouped {
				thList := buildTopHitsList("", grpRows, thSpec.TopHits, docLookup)
				if len(thList) == 0 {
					continue
				}
				if err := checkHitHasSourcePath(thList[0], thName, bpVal); err != nil {
					return err
				}
			}
		}
		return nil
	}
	validateScriptSpecOnBuckets := func(fullParentPath string, buckets []map[string]any, subAggs map[string]esast.AggSpec, spec esast.AggSpec) error {
		var pSpec *esast.BucketSelectorAggSpec
		isSelector := false
		if spec.BucketScript != nil {
			pSpec = spec.BucketScript
		} else if spec.BucketSelector != nil {
			pSpec = spec.BucketSelector
			isSelector = true
		} else {
			return nil
		}
		if err := validatePrunedTopHitsFromRows(fullParentPath, subAggs, pSpec.BucketsPath); err != nil {
			return err
		}
		src, scriptParams := extractScriptSourceAndParams(pSpec.Script)
		if src == "" {
			return nil
		}
		insertZeros := strings.EqualFold(pSpec.GapPolicy, "insert_zeros")
		keepValues := strings.EqualFold(pSpec.GapPolicy, "keep_values")
		if len(buckets) == 0 {
			if isSelector && aggHasBucketRows(fullParentPath) {
				dummyParams := make(map[string]any, len(pSpec.BucketsPath)+len(scriptParams))
				for k, v := range scriptParams {
					bindNestedPainlessParam(dummyParams, k, v)
				}
				for k := range pSpec.BucketsPath {
					bindNestedPainlessParam(dummyParams, k, 0.0)
				}
				if unboundNullParamInBucketScriptR65(src, dummyParams) {
					return fmt.Errorf("script_exception: NullPointerException: cannot access null property")
				}
				if _, err := painless.EvalFilter(map[string]any{}, src, dummyParams); err != nil {
					return fmt.Errorf("script_exception: %w", err)
				}
			}
			return nil
		}
		for _, b := range buckets {
			if err := validateTopHitsBucket(b, subAggs, pSpec.BucketsPath); err != nil {
				return err
			}
			painlessParams := make(map[string]any, len(pSpec.BucketsPath)+len(scriptParams))
			for k, v := range scriptParams {
				bindNestedPainlessParam(painlessParams, k, v)
			}
			hasSkippedGap := false
			for k, bpVal := range pSpec.BucketsPath {
				if val, ok := extractBucketMetricByPath(b, bpVal); ok {
					bindNestedPainlessParam(painlessParams, k, val)
					continue
				}
				if mVal, okMap := extractBucketMetricMapByPath(b, bpVal); okMap {
					bindNestedPainlessParam(painlessParams, k, mVal)
					continue
				}
				if insertZeros {
					bindNestedPainlessParam(painlessParams, k, 0.0)
				} else if keepValues {
					bindNestedPainlessParam(painlessParams, k, nil)
				} else {
					hasSkippedGap = true
					break
				}
			}
			if hasSkippedGap {
				continue
			}
			if unboundNullParamInBucketScriptR65(src, painlessParams) {
				return fmt.Errorf("script_exception: NullPointerException: cannot access null property")
			}
			if isSelector {
				if _, err := painless.EvalFilter(map[string]any{}, src, painlessParams); err != nil {
					return fmt.Errorf("script_exception: %w", err)
				}
			} else if !strings.ContainsAny(src, ";{}") && !strings.Contains(src, "def ") && !strings.Contains(src, "if ") && !strings.Contains(src, "if(") {
				// Arithmetic expressions may use painless.Eval or evalBucketArithmeticExprDepth.
				if _, err := painless.Eval(map[string]any{}, src, painlessParams); err != nil {
					return fmt.Errorf("script_exception: %w", err)
				}
			} else {
				if _, err := painless.Eval(map[string]any{}, src, painlessParams); err != nil {
					return fmt.Errorf("script_exception: %w", err)
				}
			}
		}
		return nil
	}

	var walk func(prefix string, currAggs map[string]esast.AggSpec, currOut map[string]any) error
	walk = func(prefix string, currAggs map[string]esast.AggSpec, currOut map[string]any) error {
		for aggName, spec := range currAggs {
			subAggs := spec.SubAggs()
			if len(subAggs) == 0 {
				continue
			}
			subMap, ok := currOut[aggName].(map[string]any)
			if !ok {
				continue
			}
			fullPath := aggName
			if prefix != "" {
				fullPath = prefix + "." + aggName
			}
			switch rawB := subMap["buckets"].(type) {
			case []map[string]any:
				for _, ss := range subAggs {
					if err := validateScriptSpecOnBuckets(fullPath, rawB, subAggs, ss); err != nil {
						return err
					}
				}
				for _, b := range rawB {
					if err := walk(fullPath, subAggs, b); err != nil {
						return err
					}
				}
			case []any:
				conv := make([]map[string]any, 0, len(rawB))
				for _, item := range rawB {
					if m, okM := item.(map[string]any); okM {
						conv = append(conv, m)
					}
				}
				for _, ss := range subAggs {
					if err := validateScriptSpecOnBuckets(fullPath, conv, subAggs, ss); err != nil {
						return err
					}
				}
				for _, m := range conv {
					if err := walk(fullPath, subAggs, m); err != nil {
						return err
					}
				}
			case map[string]any:
				for _, item := range rawB {
					if m, okM := item.(map[string]any); okM {
						if err := walk(fullPath, subAggs, m); err != nil {
							return err
						}
					}
				}
			default:
				if err := walk(fullPath, subAggs, subMap); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk("", aggs, aggsOut)
}

func aggsHaveRuntimeEvalR65(aggs map[string]esast.AggSpec) bool {
	return aggsHaveRuntimeScript(aggs) ||
		aggsHaveStringStatsR65(aggs) ||
		aggsHaveSignificantTextR63(aggs) ||
		aggsHaveHDRPercentilesRound60(aggs) ||
		aggsHaveCategorizeOrFISR71(aggs) ||
		aggsHavePValueSignificantTermsR71(aggs)
}

func emitRuntimeHistogramFieldHDRRawRowsR65(
	fullKey string,
	parentBucketKey string,
	pSpec *esast.PercentilesAggSpec,
	docs []runtimeMatchedDoc,
	aggRows []AggRow,
) []AggRow {
	if pSpec == nil {
		return aggRows
	}
	rawKey := transpiler.RawValuesAggPrefix + fullKey
	kept := make([]AggRow, 0, len(aggRows))
	for _, r := range aggRows {
		if r.AggName == rawKey && (parentBucketKey == "" || r.BucketKey == parentBucketKey || strings.HasPrefix(r.BucketKey, parentBucketKey+"\x1f") || strings.HasPrefix(r.BucketKey, parentBucketKey+"\x00")) {
			continue
		}
		kept = append(kept, r)
	}
	mSpec := &esast.MetricAggSpec{
		Field:   pSpec.Field,
		Missing: pSpec.Missing,
		Script:  pSpec.Script,
	}
	const maxTotalHDRSamplesR66 = 1000000
	var vals []float64
	for _, d := range docs {
		rem := maxTotalHDRSamplesR66 - len(vals)
		if rem <= 0 {
			break
		}
		docVals := extractDocNumericValuesForMetric(d, mSpec)
		if len(docVals) > rem {
			docVals = docVals[:rem]
		}
		vals = append(vals, docVals...)
		if len(vals) >= maxTotalHDRSamplesR66 {
			break
		}
	}
	if len(vals) == 0 {
		return kept
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.FormatFloat(v, 'g', -1, 64)
	}
	bKey := "_vals:" + strings.Join(parts, ",")
	if parentBucketKey != "" {
		bKey = parentBucketKey + "\x1f" + bKey
	}
	kept = append(kept, AggRow{
		AggName:   rawKey,
		BucketKey: bKey,
		DocCount:  int64(len(vals)),
	})
	return kept
}

func resolveDateHistogramWithSchemaFormatR65(dh *esast.DateHistogramAggSpec, idxSchema *schema.IndexSchema, docLookup func(string) *HitRow) *esast.DateHistogramAggSpec {
	if dh == nil || dh.Format != "" || dh.Field == "" {
		return dh
	}
	b := resolveFieldAcrossDocLookupAndSchemaR65(dh.Field, idxSchema, docLookup)
	if b.Format == "" {
		return dh
	}
	firstFmt := strings.TrimSpace(strings.Split(b.Format, "||")[0])
	if firstFmt == "" || firstFmt == "strict_date_optional_time" || firstFmt == "date_optional_time" || firstFmt == "epoch_millis" || firstFmt == "epoch_second" {
		return dh
	}
	cp := *dh
	cp.Format = firstFmt
	return &cp
}

func extractRawHistBoundsFromBodyR65(rawBody []byte) map[string]transpiler.RawHistParamStrings {
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return nil
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawBody))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return nil
	}
	out := make(map[string]transpiler.RawHistParamStrings)
	var walk func(prefix string, aggs map[string]any)
	walk = func(prefix string, aggs map[string]any) {
		for name, rawSpec := range aggs {
			specMap, ok := rawSpec.(map[string]any)
			if !ok {
				continue
			}
			fullKey := name
			if prefix != "" {
				fullKey = prefix + "." + name
			}
			if histMap, okH := specMap["histogram"].(map[string]any); okH {
				var p transpiler.RawHistParamStrings
				if jn, okI := histMap["interval"].(json.Number); okI {
					p.Interval = jn.String()
				}
				if jn, okO := histMap["offset"].(json.Number); okO {
					p.Offset = jn.String()
				}
				if p.Interval != "" || p.Offset != "" {
					out[fullKey] = p
				}
			}
			if compMap, okC := specMap["composite"].(map[string]any); okC {
				if srcs, okS := compMap["sources"].([]any); okS {
					for _, srcAny := range srcs {
						srcMap, okSM := srcAny.(map[string]any)
						if !okSM {
							continue
						}
						for srcName, srcSpecAny := range srcMap {
							if srcSpecMap, okSS := srcSpecAny.(map[string]any); okSS {
								if histMap, okH := srcSpecMap["histogram"].(map[string]any); okH {
									var p transpiler.RawHistParamStrings
									if jn, okI := histMap["interval"].(json.Number); okI {
										p.Interval = jn.String()
									}
									if jn, okO := histMap["offset"].(json.Number); okO {
										p.Offset = jn.String()
									}
									if p.Interval != "" || p.Offset != "" {
										out[fullKey+"."+srcName] = p
									}
								}
							}
						}
					}
				}
			}
			if subAggs, okA := specMap["aggs"].(map[string]any); okA {
				walk(fullKey, subAggs)
			}
			if subAggs, okA := specMap["aggregations"].(map[string]any); okA {
				walk(fullKey, subAggs)
			}
		}
	}
	if a, okA := root["aggs"].(map[string]any); okA {
		walk("", a)
	}
	if a, okA := root["aggregations"].(map[string]any); okA {
		walk("", a)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) injectZeroFieldTermsAggRowsR65(
	ctx context.Context,
	req *esast.SearchRequest,
	targets []string,
	aliasFilters map[string]*esast.Query,
	allAggRows []AggRow,
) []AggRow {
	if s == nil || req == nil {
		return allAggRows
	}
	effAggs := req.EffectiveAggs()
	if len(effAggs) == 0 {
		return allAggRows
	}
	for aggName, spec := range effAggs {
		t := spec.EffectiveTerms()
		if t == nil || t.Field == "" || t.Field == "_index" || t.Script != nil || t.MinDocCount == nil || *t.MinDocCount != 0 || t.Include != nil || t.Exclude != nil || strings.HasPrefix(t.Field, "_") {
			continue
		}
		existing := make(map[string]bool)
		for _, r := range allAggRows {
			if r.AggName == aggName {
				existing[r.BucketKey] = true
			}
		}
		clean := strings.TrimSuffix(strings.TrimSuffix(t.Field, ".keyword"), ".ngram")
		for _, idxName := range targets {
			sc := s.getOrCompileReadOnlySchema(ctx, idxName)
			if sc == nil || !indexSchemaHasField(sc, t.Field) {
				continue
			}
			b := sc.ResolveField(t.Field)
			if b.NestedPath != "" {
				continue
			}
			pathSegs := strings.Split(clean, ".")
			if len(b.SourceJSONPath) > 0 {
				pathSegs = b.SourceJSONPath
			}
			docs := s.collectIndexedDocsWithIDsRound61(ctx, idxName, aliasFilters[idxName])
			for _, d := range docs {
				for _, rv := range collectSchemaAwareScalarValues(d.Source, t.Field, pathSegs, sc) {
					if rv == nil {
						continue
					}
					key := fmt.Sprintf("%v", rv)
					if key == "" || existing[key] {
						continue
					}
					existing[key] = true
					allAggRows = append(allAggRows, AggRow{
						AggName:   aggName,
						BucketKey: key,
						DocCount:  0,
					})
				}
			}
		}
	}
	return allAggRows
}

func schemaHasDerivedDocFieldsR68(s *schema.IndexSchema) bool {
	if s == nil {
		return false
	}
	if s.DefaultIgnoreMalformed != nil && *s.DefaultIgnoreMalformed {
		return true
	}
	if s.RawMapping == nil {
		return false
	}
	return propsHaveDerivedDocFieldsWithSubfieldR69(s.RawMapping.Properties, false)
}

func propsHaveDerivedDocFieldsWithSubfieldR69(props map[string]esast.FieldProperty, isSubfield bool) bool {
	for name, p := range props {
		if p.Script != nil || p.CopyTo != nil || p.NullValue != nil || (p.IgnoreMalformed != nil && *p.IgnoreMalformed) {
			return true
		}
		if p.IgnoreAbove > 0 {
			isStdKeywordSubfield := isSubfield && name == "keyword" && strings.EqualFold(strings.TrimSpace(p.Type), "keyword") && p.IgnoreAbove == 256
			if !isStdKeywordSubfield {
				return true
			}
		}
		if len(p.Properties) > 0 && propsHaveDerivedDocFieldsWithSubfieldR69(p.Properties, false) {
			return true
		}
		if len(p.Fields) > 0 && propsHaveDerivedDocFieldsWithSubfieldR69(p.Fields, true) {
			return true
		}
	}
	return false
}

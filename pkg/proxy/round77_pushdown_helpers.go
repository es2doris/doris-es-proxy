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
	"maps"
	"math"
	"net/http"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func runtimeFieldNameMatchesPatternR77(pattern string, rtNames map[string]struct{}) bool {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return false
	}
	// Check exact runtime field names (and .keyword suffix) before stripping boost syntax
	// so literal caret names like "secret^field" or "^lead" still match.
	if _, exact := rtNames[pat]; exact {
		return true
	}
	if rawBase := strings.TrimSuffix(pat, ".keyword"); rawBase != pat {
		if _, exact := rtNames[rawBase]; exact {
			return true
		}
	}
	if lastCaret := strings.LastIndexByte(pat, '^'); lastCaret > 0 {
		noBoost := pat[:lastCaret]
		if _, exact := rtNames[noBoost]; exact {
			return true
		}
		if nbBase := strings.TrimSuffix(noBoost, ".keyword"); nbBase != noBoost {
			if _, exact := rtNames[nbBase]; exact {
				return true
			}
		}
	}
	pat = strings.SplitN(pat, "^", 2)[0]
	if pat == "" {
		return false
	}
	patBase := strings.TrimSuffix(pat, ".keyword")
	if pat == "*" {
		return len(rtNames) > 0
	}
	for rt := range rtNames {
		if pat == rt || patBase == rt || strings.HasPrefix(rt, patBase+".") || strings.HasPrefix(patBase, rt+".") {
			return true
		}
		if strings.ContainsAny(pat, "*?") && matchWildcardPattern(pat, rt) {
			return true
		}
	}
	return false
}

func scriptMentionsAnyRuntimeFieldR77(src, storedID string, rtNames map[string]struct{}) bool {
	if strings.TrimSpace(storedID) != "" {
		return true
	}
	if strings.TrimSpace(src) == "" {
		return false
	}
	for rt := range rtNames {
		if strings.Contains(src, rt) {
			return true
		}
	}
	return false
}

func jsonQueryNodeUsesRuntimeFieldR77(node any, rtNames map[string]struct{}, depth int) bool {
	if node == nil || depth > maxExprDepthR74 {
		return false
	}
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			if runtimeFieldNameMatchesPatternR77(k, rtNames) {
				return true
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			switch kl {
			case "field", "default_field", "path":
				if fs, ok := val.(string); ok && runtimeFieldNameMatchesPatternR77(fs, rtNames) {
					return true
				}
			case "fields":
				if arr, ok := val.([]any); ok {
					for _, item := range arr {
						if fs, okS := item.(string); okS && runtimeFieldNameMatchesPatternR77(fs, rtNames) {
							return true
						}
					}
				} else if m, okM := val.(map[string]any); okM {
					for fk := range m {
						if runtimeFieldNameMatchesPatternR77(fk, rtNames) {
							return true
						}
					}
				}
			case "query_string", "simple_query_string":
				if sub, okM := val.(map[string]any); okM {
					hasExplicitFields := false
					if arr, okA := sub["fields"].([]any); okA && len(arr) > 0 {
						hasExplicitFields = true
						for _, item := range arr {
							if fs, okS := item.(string); okS && runtimeFieldNameMatchesPatternR77(fs, rtNames) {
								return true
							}
						}
					}
					if df, okDF := sub["default_field"].(string); okDF && df != "" {
						hasExplicitFields = true
						if runtimeFieldNameMatchesPatternR77(df, rtNames) {
							return true
						}
					}
					if !hasExplicitFields {
						return true
					}
				}
			case "multi_match", "combined_fields":
				if sub, okM := val.(map[string]any); okM {
					arr, okA := sub["fields"].([]any)
					if !okA || len(arr) == 0 {
						return true
					}
					for _, item := range arr {
						if fs, okS := item.(string); okS && runtimeFieldNameMatchesPatternR77(fs, rtNames) {
							return true
						}
					}
				}
			case "script":
				if sub, okM := val.(map[string]any); okM {
					src, _ := sub["source"].(string)
					if src == "" {
						src, _ = sub["inline"].(string)
					}
					sid, _ := sub["id"].(string)
					if scriptMentionsAnyRuntimeFieldR77(src, sid, rtNames) {
						return true
					}
				} else if s, okS := val.(string); okS && scriptMentionsAnyRuntimeFieldR77(s, "", rtNames) {
					return true
				}
			}
			if jsonQueryNodeUsesRuntimeFieldR77(val, rtNames, depth+1) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if jsonQueryNodeUsesRuntimeFieldR77(item, rtNames, depth+1) {
				return true
			}
		}
	}
	return false
}

func queryASTHasHiddenRuntimeFieldR77(q *esast.Query, rtNames map[string]struct{}) bool {
	if q == nil || len(rtNames) == 0 {
		return false
	}
	if q.GeoShape != nil && runtimeFieldNameMatchesPatternR77(q.GeoShape.Field, rtNames) {
		return true
	}
	if q.GeoDistance != nil && runtimeFieldNameMatchesPatternR77(q.GeoDistance.Field, rtNames) {
		return true
	}
	if q.GeoBoundingBox != nil && runtimeFieldNameMatchesPatternR77(q.GeoBoundingBox.Field, rtNames) {
		return true
	}
	if q.GeoPolygon != nil && runtimeFieldNameMatchesPatternR77(q.GeoPolygon.Field, rtNames) {
		return true
	}
	if q.GeoGrid != nil && runtimeFieldNameMatchesPatternR77(q.GeoGrid.Field, rtNames) {
		return true
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryASTHasHiddenRuntimeFieldR77(&q.Bool.Must[i], rtNames) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryASTHasHiddenRuntimeFieldR77(&q.Bool.Filter[i], rtNames) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryASTHasHiddenRuntimeFieldR77(&q.Bool.Should[i], rtNames) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryASTHasHiddenRuntimeFieldR77(&q.Bool.MustNot[i], rtNames) {
				return true
			}
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryASTHasHiddenRuntimeFieldR77(&q.DisMax.Queries[i], rtNames) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		if queryASTHasHiddenRuntimeFieldR77(&q.Boosting.Positive, rtNames) || queryASTHasHiddenRuntimeFieldR77(&q.Boosting.Negative, rtNames) {
			return true
		}
	}
	if q.ConstantScore != nil && queryASTHasHiddenRuntimeFieldR77(&q.ConstantScore.Filter, rtNames) {
		return true
	}
	if q.FunctionScore != nil {
		if queryASTHasHiddenRuntimeFieldR77(q.FunctionScore.Query, rtNames) {
			return true
		}
		for i := range q.FunctionScore.Functions {
			if queryASTHasHiddenRuntimeFieldR77(q.FunctionScore.Functions[i].Filter, rtNames) {
				return true
			}
		}
	}
	if q.ScriptScore != nil && queryASTHasHiddenRuntimeFieldR77(q.ScriptScore.Query, rtNames) {
		return true
	}
	if q.Nested != nil && queryASTHasHiddenRuntimeFieldR77(&q.Nested.Query, rtNames) {
		return true
	}
	if q.HasChild != nil && queryASTHasHiddenRuntimeFieldR77(&q.HasChild.Query, rtNames) {
		return true
	}
	if q.HasParent != nil && queryASTHasHiddenRuntimeFieldR77(&q.HasParent.Query, rtNames) {
		return true
	}
	if q.Pinned != nil && queryASTHasHiddenRuntimeFieldR77(q.Pinned.Organic, rtNames) {
		return true
	}
	if q.Wrapper != nil && queryASTHasHiddenRuntimeFieldR77(q.Wrapper.Decoded, rtNames) {
		return true
	}
	return false
}

func queryUsesRuntimeFieldR77(q *esast.Query, rtNames map[string]struct{}) bool {
	if q == nil || len(rtNames) == 0 {
		return false
	}
	if queryASTHasHiddenRuntimeFieldR77(q, rtNames) {
		return true
	}
	raw, err := json.Marshal(q)
	if err != nil {
		return true
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return true
	}
	return jsonQueryNodeUsesRuntimeFieldR77(generic, rtNames, 0)
}

func aggsUseRuntimeFieldR77(aggs map[string]esast.AggSpec, rtNames map[string]struct{}) bool {
	if len(aggs) == 0 || len(rtNames) == 0 {
		return false
	}
	for _, spec := range aggs {
		for _, f := range aggSpecReferencedFieldsR69(spec) {
			if runtimeFieldNameMatchesPatternR77(f, rtNames) {
				return true
			}
		}
		if spec.Filter != nil && queryUsesRuntimeFieldR77(spec.Filter, rtNames) {
			return true
		}
		if spec.Filters != nil {
			for _, fq := range spec.Filters.Filters {
				if queryUsesRuntimeFieldR77(&fq, rtNames) {
					return true
				}
			}
			for _, fq := range spec.Filters.AnonymousFilters {
				if queryUsesRuntimeFieldR77(&fq, rtNames) {
					return true
				}
			}
		}
		raw, err := json.Marshal(spec)
		if err == nil {
			var generic any
			if json.Unmarshal(raw, &generic) == nil && jsonQueryNodeUsesRuntimeFieldR77(generic, rtNames, 0) {
				return true
			}
		}
		if aggsUseRuntimeFieldR77(spec.SubAggs(), rtNames) {
			return true
		}
	}
	return false
}

func searchRequestUsesRuntimeFieldsR77(
	req *esast.SearchRequest,
	singleAliasFilter *esast.Query,
	allAliasFilters map[string]*esast.Query,
	rtFields map[string]esast.FieldProperty,
) bool {
	if req == nil || len(rtFields) == 0 {
		return false
	}
	rtNames := make(map[string]struct{}, len(rtFields))
	for k := range rtFields {
		if k != "" {
			rtNames[k] = struct{}{}
		}
	}
	if len(rtNames) == 0 {
		return false
	}
	for _, fSpec := range req.Fields {
		if runtimeFieldNameMatchesPatternR77(fSpec.Field, rtNames) {
			return true
		}
	}
	for _, dv := range req.DocvalueFields {
		if runtimeFieldNameMatchesPatternR77(dv.Field, rtNames) {
			return true
		}
	}
	if req.Collapse != nil {
		if runtimeFieldNameMatchesPatternR77(req.Collapse.Field, rtNames) {
			return true
		}
		if innerHitsListUseRuntimeFieldR78(req.Collapse.InnerHits, rtNames) {
			return true
		}
	}
	for i := range req.KNN {
		if runtimeFieldNameMatchesPatternR77(req.KNN[i].Field, rtNames) {
			return true
		}
		for j := range req.KNN[i].Filter {
			if queryUsesRuntimeFieldR77(&req.KNN[i].Filter[j], rtNames) {
				return true
			}
		}
	}
	if req.Highlight != nil {
		for f := range req.Highlight.Fields {
			if runtimeFieldNameMatchesPatternR77(f, rtNames) {
				return true
			}
		}
		if queryUsesRuntimeFieldR77(req.Highlight.HighlightQuery, rtNames) {
			return true
		}
	}
	if req.Suggest != nil {
		raw, err := json.Marshal(req.Suggest)
		if err == nil {
			var generic any
			if json.Unmarshal(raw, &generic) == nil && jsonQueryNodeUsesRuntimeFieldR77(generic, rtNames, 0) {
				return true
			}
		}
	}
	for _, sSpec := range req.Sort {
		if runtimeFieldNameMatchesPatternR77(sSpec.Entry.Field, rtNames) {
			return true
		}
		if sSpec.Entry.Script != nil {
			if raw, err := json.Marshal(sSpec.Entry.Script); err == nil {
				var generic any
				if json.Unmarshal(raw, &generic) == nil && jsonQueryNodeUsesRuntimeFieldR77(generic, rtNames, 0) {
					return true
				}
			}
			src, _ := extractScriptSourceAndParams(sSpec.Entry.Script)
			if scriptMentionsAnyRuntimeFieldR77(src, "", rtNames) {
				return true
			}
		}
	}
	for _, sf := range req.ScriptFields {
		if sf != nil {
			if raw, err := json.Marshal(sf); err == nil {
				var generic any
				if json.Unmarshal(raw, &generic) == nil && jsonQueryNodeUsesRuntimeFieldR77(generic, rtNames, 0) {
					return true
				}
			}
			src, _ := extractScriptSourceAndParams(sf)
			if scriptMentionsAnyRuntimeFieldR77(src, "", rtNames) {
				return true
			}
		}
	}
	for _, rs := range req.Rescore {
		if rs.Query != nil && queryUsesRuntimeFieldR77(rs.Query.RescoreQuery, rtNames) {
			return true
		}
	}
	if queryUsesRuntimeFieldR77(req.Query, rtNames) || queryUsesRuntimeFieldR77(req.PostFilter, rtNames) {
		return true
	}
	if queryUsesRuntimeFieldR77(singleAliasFilter, rtNames) {
		return true
	}
	for _, af := range allAliasFilters {
		if queryUsesRuntimeFieldR77(af, rtNames) {
			return true
		}
	}
	return aggsUseRuntimeFieldR77(req.EffectiveAggs(), rtNames)
}

func pruneQueryClausesByPredicateR79(q *esast.Query, shouldDrop func(*esast.Query) bool) *esast.Query {
	if q == nil || shouldDrop == nil {
		return q
	}
	if !shouldDrop(q) {
		return q
	}
	if q.Bool != nil {
		var must []esast.Query
		for i := range q.Bool.Must {
			if p := pruneQueryClausesByPredicateR79(&q.Bool.Must[i], shouldDrop); p != nil {
				must = append(must, *p)
			}
		}
		var filter []esast.Query
		for i := range q.Bool.Filter {
			if p := pruneQueryClausesByPredicateR79(&q.Bool.Filter[i], shouldDrop); p != nil {
				filter = append(filter, *p)
			}
		}
		var mustNot []esast.Query
		for i := range q.Bool.MustNot {
			// Dropping part of a negated conjunction would over-exclude; only keep wholly pushable must_not leaves.
			if !shouldDrop(&q.Bool.MustNot[i]) {
				mustNot = append(mustNot, q.Bool.MustNot[i])
			}
		}
		var should []esast.Query
		allShouldPushable := true
		for i := range q.Bool.Should {
			if p := pruneQueryClausesByPredicateR79(&q.Bool.Should[i], shouldDrop); p != nil {
				should = append(should, *p)
			} else {
				allShouldPushable = false
			}
		}
		msm := q.Bool.MinimumShouldMatch
		if !allShouldPushable {
			should = nil
			msm = nil
		}
		if len(must) == 0 && len(filter) == 0 && len(mustNot) == 0 && len(should) == 0 {
			return nil
		}
		return &esast.Query{
			Bool: &esast.BoolQuery{
				Must:               must,
				Filter:             filter,
				MustNot:            mustNot,
				Should:             should,
				MinimumShouldMatch: msm,
			},
		}
	}
	if q.ConstantScore != nil {
		if p := pruneQueryClausesByPredicateR79(&q.ConstantScore.Filter, shouldDrop); p != nil {
			return &esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: *p}}
		}
		return nil
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		return pruneQueryClausesByPredicateR79(q.FunctionScore.Query, shouldDrop)
	}
	if q.Boosting != nil {
		return pruneQueryClausesByPredicateR79(&q.Boosting.Positive, shouldDrop)
	}
	if q.DisMax != nil && len(q.DisMax.Queries) > 0 {
		var kept []esast.Query
		for i := range q.DisMax.Queries {
			p := pruneQueryClausesByPredicateR79(&q.DisMax.Queries[i], shouldDrop)
			if p == nil {
				return nil
			}
			kept = append(kept, *p)
		}
		return &esast.Query{DisMax: &esast.DisMaxQuery{Queries: kept, TieBreaker: q.DisMax.TieBreaker}}
	}
	return nil
}

func pruneRuntimeClausesFromQueryR79(q *esast.Query, rtNames map[string]struct{}) *esast.Query {
	if q == nil || len(rtNames) == 0 {
		return q
	}
	return pruneQueryClausesByPredicateR79(q, func(cur *esast.Query) bool {
		return queryUsesRuntimeFieldR77(cur, rtNames)
	})
}

func pruneSpatialClausesFromQueryR79(idxSchema *schema.IndexSchema, q *esast.Query) *esast.Query {
	if q == nil {
		return nil
	}
	return pruneQueryClausesByPredicateR79(q, func(cur *esast.Query) bool {
		return queryNeedsRuntimeSpatialEvalR64(cur, idxSchema)
	})
}

func innerHitsListUseRuntimeFieldR78(ihs []esast.InnerHitsSpec, rtNames map[string]struct{}) bool {
	for _, ih := range ihs {
		for _, fSpec := range ih.Fields {
			if runtimeFieldNameMatchesPatternR77(fSpec.Field, rtNames) {
				return true
			}
		}
		for _, dv := range ih.DocvalueFields {
			if runtimeFieldNameMatchesPatternR77(dv.Field, rtNames) {
				return true
			}
		}
		if ih.Highlight != nil {
			for f := range ih.Highlight.Fields {
				if runtimeFieldNameMatchesPatternR77(f, rtNames) {
					return true
				}
			}
			if queryUsesRuntimeFieldR77(ih.Highlight.HighlightQuery, rtNames) {
				return true
			}
		}
		for _, sSpec := range ih.Sort {
			if runtimeFieldNameMatchesPatternR77(sSpec.Entry.Field, rtNames) {
				return true
			}
			if sSpec.Entry.Script != nil {
				if raw, err := json.Marshal(sSpec.Entry.Script); err == nil {
					var generic any
					if json.Unmarshal(raw, &generic) == nil && jsonQueryNodeUsesRuntimeFieldR77(generic, rtNames, 0) {
						return true
					}
				}
				src, _ := extractScriptSourceAndParams(sSpec.Entry.Script)
				if scriptMentionsAnyRuntimeFieldR77(src, "", rtNames) {
					return true
				}
			}
		}
		for _, sf := range ih.ScriptFields {
			if sf == nil {
				continue
			}
			if raw, err := json.Marshal(sf); err == nil {
				var generic any
				if json.Unmarshal(raw, &generic) == nil && jsonQueryNodeUsesRuntimeFieldR77(generic, rtNames, 0) {
					return true
				}
			}
			src, _ := extractScriptSourceAndParams(sf)
			if scriptMentionsAnyRuntimeFieldR77(src, "", rtNames) {
				return true
			}
		}
		if ih.Collapse != nil {
			if runtimeFieldNameMatchesPatternR77(ih.Collapse.Field, rtNames) {
				return true
			}
			if innerHitsListUseRuntimeFieldR78(ih.Collapse.InnerHits, rtNames) {
				return true
			}
		}
	}
	return false
}

func (s *Server) applyFusedPostProcessingR77(
	ctx context.Context,
	targets []string,
	req *esast.SearchRequest,
	orderedHits []map[string]any,
	from, size int,
) ([]map[string]any, int64, any) {
	if req == nil {
		return orderedHits, int64(len(orderedHits)), nil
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
	for _, t := range targets {
		if sc := getSchema(t); sc != nil {
			schemaCache[t] = sc
			if primarySchema == nil {
				primarySchema = sc
			}
		}
	}

	toHitRow := func(hm map[string]any) (HitRow, map[string]any, *schema.IndexSchema) {
		idxName, _ := hm["_index"].(string)
		docID, _ := hm["_id"].(string)
		hitSchema := getSchema(idxName)
		if hitSchema == nil {
			hitSchema = primarySchema
		}
		srcBytes, _ := json.Marshal(hm["_source"])
		var docMap map[string]any
		if m, okM := hm["_source"].(map[string]any); okM && m != nil {
			docMap = maps.Clone(m)
		} else if len(srcBytes) > 0 && string(srcBytes) != "null" {
			dec := json.NewDecoder(bytes.NewReader(srcBytes))
			dec.UseNumber()
			_ = dec.Decode(&docMap)
		}
		if docMap != nil && docID != "" {
			if _, hasMetaID := docMap["__meta_id"]; !hasMetaID {
				docMap["__meta_id"] = docID
			}
		}
		scVal, _ := extractNumericScoreR72(hm["_score"])
		return HitRow{
			ID:     docID,
			Index:  idxName,
			Score:  scVal,
			Source: srcBytes,
			Schema: hitSchema,
		}, docMap, hitSchema
	}

	if req.PostFilter != nil && len(orderedHits) > 0 {
		filtered := make([]map[string]any, 0, len(orderedHits))
		for _, hm := range orderedHits {
			if hm == nil {
				continue
			}
			_, docMap, hitSchema := toHitRow(hm)
			evalDoc := docMap
			if evalDoc == nil {
				evalDoc = make(map[string]any)
			}
			if evalBranchMatchesDocWithServerR77(s, hitSchema, evalDoc, req.PostFilter) {
				filtered = append(filtered, hm)
			}
		}
		orderedHits = filtered
	}

	dequeueHM := func(queues map[string][]map[string]any, key string) map[string]any {
		q := queues[key]
		if len(q) == 0 {
			return nil
		}
		hm := q[0]
		queues[key] = q[1:]
		return hm
	}

	if len(req.Rescore) > 0 && len(orderedHits) > 0 {
		rows := make([]HitRow, 0, len(orderedHits))
		queues := make(map[string][]map[string]any, len(orderedHits))
		for _, hm := range orderedHits {
			if hm == nil {
				continue
			}
			hr, _, _ := toHitRow(hm)
			rowKey := hr.Index + "\x00" + hr.ID
			queues[rowKey] = append(queues[rowKey], hm)
			rows = append(rows, hr)
		}
		rows = s.applyRescoreToHits(req, rows, schemaCache, primarySchema, from+size)
		reordered := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			if hm := dequeueHM(queues, r.Index+"\x00"+r.ID); hm != nil {
				hm["_score"] = r.Score
				reordered = append(reordered, hm)
			}
		}
		orderedHits = reordered
	}

	effSorts := transpiler.EffectiveSortsForRequest(req)
	sortAndExtractHits := func(inputHits []map[string]any, applySearchAfter, computeSort bool) []map[string]any {
		rows := make([]HitRow, 0, len(inputHits))
		queues := make(map[string][]map[string]any, len(inputHits))
		for _, hm := range inputHits {
			if hm == nil {
				continue
			}
			hr, _, _ := toHitRow(hm)
			rowKey := hr.Index + "\x00" + hr.ID
			queues[rowKey] = append(queues[rowKey], hm)
			rows = append(rows, hr)
		}
		if len(req.Sort) > 0 {
			sortHitRowsSchwartzianR75(rows, effSorts, schemaCache, primarySchema, false)
		}
		if applySearchAfter && len(req.SearchAfter) > 0 {
			afterFiltered := make([]HitRow, 0, len(rows))
			for _, hr := range rows {
				hitSchema := hr.Schema
				if hitSchema == nil {
					hitSchema = primarySchema
				}
				if hitIsAfterSearchAfter(hr, effSorts, req.SearchAfter, hitSchema) {
					afterFiltered = append(afterFiltered, hr)
				}
			}
			rows = afterFiltered
			from = 0
		}
		reordered := make([]map[string]any, 0, len(rows))
		for _, hr := range rows {
			hm := dequeueHM(queues, hr.Index+"\x00"+hr.ID)
			if hm == nil {
				continue
			}
			if computeSort && len(req.Sort) > 0 {
				hitSchema := hr.Schema
				if hitSchema == nil {
					hitSchema = primarySchema
				}
				hm["sort"] = extractHitSortValues(hr, effSorts, hitSchema)
			}
			reordered = append(reordered, hm)
		}
		return reordered
	}

	if len(req.Sort) > 0 && len(orderedHits) > 0 {
		hasAfterOrCollapse := len(req.SearchAfter) > 0 || (req.Collapse != nil && req.Collapse.Field != "")
		if req.Collapse != nil && req.Collapse.Field != "" {
			// Sort first so collapse keeps the highest-ranked hit per group; search_after runs after collapse.
			orderedHits = sortAndExtractHits(orderedHits, false, false)
		} else if !hasAfterOrCollapse {
			orderedHits = sortAndExtractHits(orderedHits, false, true)
		}
	}
	orderedHits = s.applyFusedCollapseOnHitsR75(ctx, targets, req, orderedHits)
	totalAfterPost := int64(len(orderedHits))
	var maxScore any
	for _, hm := range orderedHits {
		if sc, ok := extractNumericScoreR72(hm["_score"]); ok {
			if maxScore == nil || sc > maxScore.(float64) {
				maxScore = sc
			}
		}
	}
	if (len(req.SearchAfter) > 0 || (len(req.Sort) > 0 && req.Collapse != nil && req.Collapse.Field != "")) && len(orderedHits) > 0 {
		orderedHits = sortAndExtractHits(orderedHits, true, true)
	}
	var outHits []map[string]any
	if from < len(orderedHits) && size > 0 {
		end := from + size
		if end > len(orderedHits) {
			end = len(orderedHits)
		}
		outHits = orderedHits[from:end]
	} else {
		outHits = []map[string]any{}
	}
	return outHits, totalAfterPost, maxScore
}

func (s *Server) canPushSliceRequestR78(
	targets []string,
	schemasByIndex map[string]*schema.IndexSchema,
	req *esast.SearchRequest,
) bool {
	if s == nil || req == nil || req.Slice == nil || req.Slice.Max <= 1 || len(targets) == 0 {
		return false
	}
	sf := strings.TrimSpace(req.Slice.Field)
	for _, tName := range targets {
		nShards, _, _ := s.getIndexShardAndReplicaCounts(tName)
		if nShards >= req.Slice.Max {
			return false
		}
		if len(s.getUnrefreshedDocsForIndex(tName)) > 0 {
			return false
		}
		if sf != "" && sf != "_id" {
			sc := schemasByIndex[tName]
			if sc == nil {
				return false
			}
			b := sc.ResolveEffectiveField(sf, false)
			if b.Kind != schema.StoragePromotedScalar || b.ColumnName == "" ||
				sc.AutoPartitionColumn == b.ColumnName || sc.AutoPartitionDateColumn() == b.ColumnName {
				return false
			}
		}
	}
	return true
}

func aggsHaveOtherRuntimeOnlyFeaturesExceptTopAutoDateR78(aggs map[string]esast.AggSpec, isTopLevel bool) (hasTopAutoDate bool, hasOtherRuntime bool) {
	for _, spec := range aggs {
		if spec.AutoDateHistogram != nil {
			if !isTopLevel {
				return false, true
			}
			hasTopAutoDate = true
		}
		if spec.SignificantText != nil || spec.CategorizeText != nil || spec.FrequentItemSets != nil ||
			(spec.IsSignificantTerms() && spec.EffectiveTerms() != nil && (spec.EffectiveTerms().BackgroundFilter != nil || spec.EffectiveTerms().PValue != nil)) {
			return false, true
		}
		if spec.Composite != nil {
			for _, sm := range spec.Composite.Sources {
				for _, cs := range sm {
					if cs.GeotileGrid != nil {
						return false, true
					}
				}
			}
		}
		if sub := spec.SubAggs(); len(sub) > 0 {
			_, subOther := aggsHaveOtherRuntimeOnlyFeaturesExceptTopAutoDateR78(sub, false)
			if subOther {
				return false, true
			}
		}
	}
	return hasTopAutoDate, false
}

func (s *Server) tryRewriteTwoPhaseAutoDateHistogramR78(
	ctx context.Context,
	httpReq *http.Request,
	targets []string,
	req *esast.SearchRequest,
	aliasFilters map[string]*esast.Query,
	rawSchemas map[string]*schema.IndexSchema,
) (*esast.SearchRequest, map[string]string) {
	if s == nil || s.backend == nil || req == nil || len(targets) == 0 {
		return nil, nil
	}
	effAggs := req.EffectiveAggs()
	if len(effAggs) == 0 {
		return nil, nil
	}
	hasTopAutoDate, hasOtherRuntime := aggsHaveOtherRuntimeOnlyFeaturesExceptTopAutoDateR78(effAggs, true)
	if !hasTopAutoDate || hasOtherRuntime {
		return nil, nil
	}
	if len(req.RuntimeMappings) > 0 || req.MinScore != nil || req.Slice != nil || queryHasRuntimeScript(req.Query) || queryHasMinScore(req.Query) || aliasFiltersHaveRuntimeScript(aliasFilters) {
		return nil, nil
	}
	autoAggs := make(map[string]*esast.AutoDateHistogramAggSpec)
	boundsAggs := make(map[string]esast.AggSpec)
	for aggName, spec := range effAggs {
		if spec.AutoDateHistogram == nil {
			continue
		}
		adh := spec.AutoDateHistogram
		if adh.Field == "" || adh.Script != nil || adh.Missing != nil || strings.ContainsAny(adh.Field, "*?") {
			return nil, nil
		}
		for _, tName := range targets {
			sc := rawSchemas[tName]
			if sc == nil || sc.IsRuntimeEvalSchema || len(s.getUnrefreshedDocsForIndex(tName)) > 0 {
				return nil, nil
			}
			if queryNeedsRuntimeSpatialEvalR64(req.Query, sc) ||
				queryNeedsRuntimeSpatialEvalR64(aliasFilters[tName], sc) ||
				queryNeedsRuntimeSpatialEvalR64(req.PostFilter, sc) {
				return nil, nil
			}
			for _, fb := range sc.Fields {
				if fb.FromRuntime {
					return nil, nil
				}
			}
			b := sc.ResolveEffectiveField(adh.Field, false)
			if b.ESType != "date" && b.ESType != "date_nanos" {
				return nil, nil
			}
		}
		autoAggs[aggName] = adh
		boundsAggs["__r78_adh_min_"+aggName] = esast.AggSpec{Min: &esast.MetricAggSpec{Field: adh.Field}}
		boundsAggs["__r78_adh_max_"+aggName] = esast.AggSpec{Max: &esast.MetricAggSpec{Field: adh.Field}}
	}
	if len(autoAggs) == 0 {
		return nil, nil
	}
	zero := 0
	minVals := make(map[string]float64, len(autoAggs))
	maxVals := make(map[string]float64, len(autoAggs))
	hasMin := make(map[string]bool, len(autoAggs))
	hasMax := make(map[string]bool, len(autoAggs))
	for _, tName := range targets {
		sc := rawSchemas[tName]
		boundsReq := &esast.SearchRequest{
			From:           &zero,
			Size:           &zero,
			TrackTotalHits: false,
			Query:          req.Query,
			Aggs:           boundsAggs,
		}
		boundsPtr := applyIndexAliasFilter(boundsReq, aliasFilters[tName])
		trOpts := s.effectiveTranspileOptsForIndexR62Search(httpReq, tName, sc, nil)
		trOpts.CallerSize = 0
		plan, err := transpiler.NewTranspiler(sc, trOpts).BuildSearchPlan(boundsPtr)
		if err != nil || plan.AggsSQL == "" {
			return nil, nil
		}
		rows, qErr := s.backend.QueryAggs(ctx, plan.AggsSQL)
		if qErr != nil {
			if isTableNotFoundError(qErr) {
				continue
			}
			return nil, nil
		}
		for _, r := range rows {
			if strings.HasPrefix(r.AggName, "__r78_adh_min_") {
				name := strings.TrimPrefix(r.AggName, "__r78_adh_min_")
				if !math.IsNaN(r.Value) && !math.IsInf(r.Value, 0) && r.Weight >= 0 && (r.BucketKey == "_metric" || r.effectiveCount() > 0) && (!hasMin[name] || r.Value < minVals[name]) {
					minVals[name] = r.Value
					hasMin[name] = true
				}
			} else if strings.HasPrefix(r.AggName, "__r78_adh_max_") {
				name := strings.TrimPrefix(r.AggName, "__r78_adh_max_")
				if !math.IsNaN(r.Value) && !math.IsInf(r.Value, 0) && r.Weight >= 0 && (r.BucketKey == "_metric" || r.effectiveCount() > 0) && (!hasMax[name] || r.Value > maxVals[name]) {
					maxVals[name] = r.Value
					hasMax[name] = true
				}
			}
		}
	}

	intervals := make(map[string]string, len(autoAggs))
	newAggs := make(map[string]esast.AggSpec, len(effAggs))
	for aggName, spec := range effAggs {
		adh := spec.AutoDateHistogram
		if adh == nil {
			newAggs[aggName] = spec
			continue
		}
		var minTS, maxTS int64
		if hasMin[aggName] && hasMax[aggName] {
			minTS = int64(minVals[aggName])
			maxTS = int64(maxVals[aggName])
		}
		loc := resolveAutoDateTimeZoneLocR62Search(adh.TimeZone)
		cand := selectAutoDateCandR62Search(minTS, maxTS, adh.EffectiveBuckets(), adh.MinimumInterval, loc)
		if cand.calYear > 1 {
			return nil, nil
		}
		dh := &esast.DateHistogramAggSpec{
			Field:    adh.Field,
			Format:   adh.Format,
			TimeZone: adh.TimeZone,
			Missing:  adh.Missing,
		}
		switch {
		case cand.calMonth == 1:
			dh.CalendarInterval = "month"
		case cand.calMonth == 3:
			dh.CalendarInterval = "quarter"
		case cand.calYear == 1:
			dh.CalendarInterval = "year"
		default:
			dh.FixedInterval = cand.label
		}
		specCopy := spec
		specCopy.AutoDateHistogram = nil
		specCopy.DateHistogram = dh
		newAggs[aggName] = specCopy
		intervals[aggName] = cand.label
	}
	rewrittenReq := *req
	rewrittenReq.Aggs = newAggs
	rewrittenReq.Aggregations = nil
	return &rewrittenReq, intervals
}

func queryUsesFulltextBM25ScoringR78(q *esast.Query) bool {
	if q == nil || q.ConstantScore != nil {
		return false
	}
	if len(q.Match) > 0 || len(q.MatchPhrase) > 0 || len(q.MatchPhrasePrefix) > 0 ||
		len(q.MatchBoolPrefix) > 0 || len(q.Common) > 0 || q.MultiMatch != nil ||
		q.CombinedFields != nil || q.QueryString != nil || q.SimpleQueryString != nil ||
		q.MoreLikeThis != nil || len(q.Intervals) > 0 || len(q.SpanTerm) > 0 ||
		q.SpanNear != nil || q.SpanOr != nil || q.SpanNot != nil || q.SpanFirst != nil ||
		q.SpanMulti != nil || q.SpanContaining != nil || q.SpanWithin != nil ||
		q.FieldMaskingSpan != nil || len(q.Fuzzy) > 0 || len(q.TermsSet) > 0 ||
		q.RankFeature != nil || q.DistanceFeature != nil || q.KNN != nil {
		return true
	}
	if q.Wrapper != nil {
		if q.Wrapper.Decoded != nil {
			if queryUsesFulltextBM25ScoringR78(q.Wrapper.Decoded) {
				return true
			}
		} else if strings.TrimSpace(q.Wrapper.Query) != "" {
			return true
		}
	}
	if q.Pinned != nil && queryUsesFulltextBM25ScoringR78(q.Pinned.Organic) {
		return true
	}
	if q.HasChild != nil && queryUsesFulltextBM25ScoringR78(&q.HasChild.Query) {
		return true
	}
	if q.HasParent != nil && queryUsesFulltextBM25ScoringR78(&q.HasParent.Query) {
		return true
	}
	if q.Hybrid != nil {
		for i := range q.Hybrid.Queries {
			if queryUsesFulltextBM25ScoringR78(&q.Hybrid.Queries[i]) {
				return true
			}
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryUsesFulltextBM25ScoringR78(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryUsesFulltextBM25ScoringR78(&q.Bool.Should[i]) {
				return true
			}
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryUsesFulltextBM25ScoringR78(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		if queryUsesFulltextBM25ScoringR78(&q.Boosting.Positive) || queryUsesFulltextBM25ScoringR78(&q.Boosting.Negative) {
			return true
		}
	}
	if q.FunctionScore != nil && queryUsesFulltextBM25ScoringR78(q.FunctionScore.Query) {
		return true
	}
	if q.ScriptScore != nil && queryUsesFulltextBM25ScoringR78(q.ScriptScore.Query) {
		return true
	}
	if q.SparseVector != nil {
		return true
	}
	if q.Nested != nil && queryUsesFulltextBM25ScoringR78(&q.Nested.Query) {
		return true
	}
	return false
}

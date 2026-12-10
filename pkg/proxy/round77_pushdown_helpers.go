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
	pat = strings.SplitN(pat, "^", 2)[0]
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
			docMap = m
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
	if (len(req.Sort) > 0 || len(req.SearchAfter) > 0) && len(orderedHits) > 0 {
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
		if len(req.Sort) > 0 {
			sortHitRowsSchwartzianR75(rows, effSorts, schemaCache, primarySchema, false)
		}
		if len(req.SearchAfter) > 0 {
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
			if len(req.Sort) > 0 {
				hitSchema := hr.Schema
				if hitSchema == nil {
					hitSchema = primarySchema
				}
				hm["sort"] = extractHitSortValues(hr, effSorts, hitSchema)
			}
			reordered = append(reordered, hm)
		}
		orderedHits = reordered
	}

	totalAfterPost := int64(len(orderedHits))
	var maxScore any
	for _, hm := range orderedHits {
		if sc, ok := extractNumericScoreR72(hm["_score"]); ok {
			if maxScore == nil || sc > maxScore.(float64) {
				maxScore = sc
			}
		}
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

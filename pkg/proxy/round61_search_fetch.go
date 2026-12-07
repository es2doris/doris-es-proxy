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
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// ============================================================================
// F11: Hybrid `knn` Validation & Nested Vector `inner_hits`
// ============================================================================

// validateSearchKNNRequestR61Search validates top-level and query-level `knn` constraints:
//   - Rejects explicit `?search_type=` when top-level `req.KNN` is present (`400 illegal_argument_exception`).
//   - Enforces `k > 0`, `num_candidates > 0`, `k <= 10000`, `num_candidates <= 10000`, and `k <= num_candidates`.
func validateSearchKNNRequestR61Search(r *http.Request, req *esast.SearchRequest) (int, string, string) {
	if req == nil {
		return 0, "", ""
	}
	if len(req.KNN) > 0 && r != nil && r.URL != nil {
		if st := strings.TrimSpace(r.URL.Query().Get("search_type")); st != "" {
			return http.StatusBadRequest,
				"illegal_argument_exception",
				"cannot set [search_type] when using [knn] search, since the search type is determined automatically"
		}
	}
	for i := range req.KNN {
		if status, errType, errReason := validateSingleKNNClauseR61Search(&req.KNN[i]); status != 0 {
			return status, errType, errReason
		}
	}
	if req.Query != nil {
		var queryKNNs []*esast.KNNQuery
		collectKNNClausesFromQueryR61Search(req.Query, &queryKNNs)
		for _, kq := range queryKNNs {
			if status, errType, errReason := validateSingleKNNClauseR61Search(kq); status != 0 {
				return status, errType, errReason
			}
		}
	}
	return 0, "", ""
}

func validateSingleKNNClauseR61Search(kq *esast.KNNQuery) (int, string, string) {
	if kq == nil {
		return 0, "", ""
	}
	hasK := kq.HasK || kq.K != 0
	hasNC := kq.HasNumCandidates || kq.NumCandidates != 0
	if hasK {
		if kq.K <= 0 {
			return http.StatusBadRequest, "illegal_argument_exception", "[k] must be greater than 0"
		}
		if kq.K > 10000 {
			return http.StatusBadRequest, "illegal_argument_exception", "[k] cannot be greater than [10000]"
		}
	}
	if hasNC {
		if kq.NumCandidates <= 0 {
			return http.StatusBadRequest, "illegal_argument_exception", "[num_candidates] must be greater than 0"
		}
		if kq.NumCandidates > 10000 {
			return http.StatusBadRequest, "illegal_argument_exception", "[num_candidates] cannot be greater than [10000]"
		}
	}
	if kq.MinScore != nil && (math.IsNaN(*kq.MinScore) || math.IsInf(*kq.MinScore, 0)) {
		return http.StatusBadRequest, "illegal_argument_exception", "[knn] [min_score] must be a finite number"
	}
	if kq.MaxDistance != nil && (math.IsNaN(*kq.MaxDistance) || math.IsInf(*kq.MaxDistance, 0) || *kq.MaxDistance < 0) {
		return http.StatusBadRequest, "illegal_argument_exception", "[knn] [max_distance] must be a finite non-negative number"
	}
	if kq.MinScore != nil && kq.MaxDistance != nil {
		return http.StatusBadRequest, "illegal_argument_exception", "[knn] cannot specify both [min_score] and [max_distance]"
	}
	if hasK && hasNC && kq.K > kq.NumCandidates {
		return http.StatusBadRequest, "illegal_argument_exception", "[num_candidates] cannot be less than [k]"
	}
	for i := range kq.Filter {
		var subKNNs []*esast.KNNQuery
		collectKNNClausesFromQueryR61Search(&kq.Filter[i], &subKNNs)
		for _, sub := range subKNNs {
			if status, errType, errReason := validateSingleKNNClauseR61Search(sub); status != 0 {
				return status, errType, errReason
			}
		}
	}
	return 0, "", ""
}

func collectKNNClausesFromQueryR61Search(q *esast.Query, out *[]*esast.KNNQuery) {
	if q == nil || out == nil {
		return
	}
	if q.KNN != nil {
		*out = append(*out, q.KNN)
		for i := range q.KNN.Filter {
			collectKNNClausesFromQueryR61Search(&q.KNN.Filter[i], out)
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			collectKNNClausesFromQueryR61Search(&q.Bool.Must[i], out)
		}
		for i := range q.Bool.Filter {
			collectKNNClausesFromQueryR61Search(&q.Bool.Filter[i], out)
		}
		for i := range q.Bool.Should {
			collectKNNClausesFromQueryR61Search(&q.Bool.Should[i], out)
		}
		for i := range q.Bool.MustNot {
			collectKNNClausesFromQueryR61Search(&q.Bool.MustNot[i], out)
		}
	}
	if q.ConstantScore != nil {
		collectKNNClausesFromQueryR61Search(&q.ConstantScore.Filter, out)
	}
	if q.Boosting != nil {
		collectKNNClausesFromQueryR61Search(&q.Boosting.Positive, out)
		collectKNNClausesFromQueryR61Search(&q.Boosting.Negative, out)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			collectKNNClausesFromQueryR61Search(&q.DisMax.Queries[i], out)
		}
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		collectKNNClausesFromQueryR61Search(q.FunctionScore.Query, out)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		collectKNNClausesFromQueryR61Search(q.ScriptScore.Query, out)
	}
	if q.Nested != nil {
		collectKNNClausesFromQueryR61Search(&q.Nested.Query, out)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		collectKNNClausesFromQueryR61Search(q.Pinned.Organic, out)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		collectKNNClausesFromQueryR61Search(q.Wrapper.Decoded, out)
	}
}

func resolveKNNQueryVectorR61Search(kq *esast.KNNQuery, elemType string, dims int) []float64 {
	if kq == nil {
		return nil
	}
	et := strings.ToLower(strings.TrimSpace(elemType))
	if et == "" {
		et = "float"
	}
	if kq.QueryVectorFromHex && kq.QueryVectorHex != "" {
		switch et {
		case "bit":
			if vec, err := esast.ExpandHexBitVector(kq.QueryVectorHex); err == nil {
				return vec
			}
		case "byte":
			if vec, err := esast.DecodeHexSignedByteVector(kq.QueryVectorHex); err == nil {
				return vec
			}
		}
	}
	if et == "bit" && dims > 0 && len(kq.QueryVector)*8 == dims {
		expanded := make([]float64, 0, dims)
		for _, fv := range kq.QueryVector {
			iv := int64(fv)
			b := byte(int8(iv)) // #nosec G115 -- intentional two's-complement signed-byte bit expansion
			for bit := 7; bit >= 0; bit-- {
				if (b>>uint(bit))&1 == 1 {
					expanded = append(expanded, 1.0)
				} else {
					expanded = append(expanded, 0.0)
				}
			}
		}
		return expanded
	}
	return kq.QueryVector
}

func extractNestedChildMapsPreservingOffsetsR61Search(doc map[string]any, nestedPath string) []map[string]any {
	if doc == nil || strings.TrimSpace(nestedPath) == "" {
		return nil
	}
	segs := strings.Split(nestedPath, ".")
	var walk func(cur any, idx int) []map[string]any
	walk = func(cur any, idx int) []map[string]any {
		if cur == nil {
			return nil
		}
		if idx >= len(segs) {
			switch v := cur.(type) {
			case []any:
				out := make([]map[string]any, 0, len(v))
				for _, item := range v {
					if em, ok := item.(map[string]any); ok {
						out = append(out, em)
					}
				}
				return out
			case []map[string]any:
				out := make([]map[string]any, len(v))
				copy(out, v)
				return out
			case map[string]any:
				return []map[string]any{v}
			}
			return nil
		}
		switch node := cur.(type) {
		case map[string]any:
			var out []map[string]any
			if next, exists := node[segs[idx]]; exists {
				out = append(out, walk(next, idx+1)...)
			}
			if idx < len(segs)-1 {
				if rem := strings.Join(segs[idx:], "."); node[rem] != nil {
					out = append(out, walk(node[rem], len(segs))...)
				}
			}
			return out
		case []any:
			var merged []map[string]any
			for _, item := range node {
				merged = append(merged, walk(item, idx)...)
			}
			return merged
		case []map[string]any:
			var merged []map[string]any
			for _, item := range node {
				merged = append(merged, walk(item, idx)...)
			}
			return merged
		}
		return nil
	}
	return walk(doc, 0)
}

// populateNestedKNNInnerHitsR61Search evaluates nested `dense_vector` kNN clauses that request `inner_hits`
// using `transpiler.EvaluateNestedKNNParentScore` and builds the ES `inner_hits.<name>` envelope.
func populateNestedKNNInnerHitsR61Search(
	h *HitRow,
	doc map[string]any,
	idxSchema *schema.IndexSchema,
	req *esast.SearchRequest,
) map[string]any {
	if req == nil || idxSchema == nil {
		return nil
	}
	if doc == nil && h != nil {
		src := h.EffectiveSource()
		if len(src) > 0 {
			dec := json.NewDecoder(bytes.NewReader(src))
			dec.UseNumber()
			_ = dec.Decode(&doc)
		}
	}
	if doc == nil {
		return nil
	}

	var candidates []*esast.KNNQuery
	for i := range req.KNN {
		if req.KNN[i].InnerHits != nil {
			candidates = append(candidates, &req.KNN[i])
		}
	}
	if req.Query != nil {
		var qKNNs []*esast.KNNQuery
		collectKNNClausesFromQueryR61Search(req.Query, &qKNNs)
		for _, kq := range qKNNs {
			if kq.InnerHits != nil {
				candidates = append(candidates, kq)
			}
		}
		collectNestedKNNWithInnerHitsR63(req.Query, &candidates)
	}
	if req.PostFilter != nil {
		var pfKNNs []*esast.KNNQuery
		collectKNNClausesFromQueryR61Search(req.PostFilter, &pfKNNs)
		for _, kq := range pfKNNs {
			if kq.InnerHits != nil {
				candidates = append(candidates, kq)
			}
		}
		collectNestedKNNWithInnerHitsR63(req.PostFilter, &candidates)
	}
	if len(candidates) == 0 {
		return nil
	}

	hitIdx := idxSchema.IndexName
	hitID := ""
	if h != nil {
		if h.Index != "" {
			hitIdx = h.Index
		}
		hitID = h.ID
	}

	outInnerHits := make(map[string]any)
	for _, kq := range candidates {
		b := idxSchema.ResolveField(kq.Field)
		nestedPath := b.NestedPath
		if b.Kind != schema.StorageNestedSubfield || nestedPath == "" {
			// Check if any ancestor segment of `kq.Field` is a registered nested root.
			parts := strings.Split(kq.Field, ".")
			for pLen := len(parts) - 1; pLen >= 1; pLen-- {
				candRoot := strings.Join(parts[:pLen], ".")
				if idxSchema.NestedRoots != nil && idxSchema.NestedRoots[candRoot] != "" {
					nestedPath = candRoot
					break
				}
			}
		}
		if nestedPath == "" {
			continue
		}

		relVecField := strings.TrimPrefix(kq.Field, nestedPath+".")
		if len(b.RelativeJSONPath) > 0 {
			relVecField = strings.Join(b.RelativeJSONPath, ".")
		}

		children := extractNestedChildMapsPreservingOffsetsR61Search(doc, nestedPath)
		vecMetric := b.VectorMetric
		vecElemType := b.VectorElementType
		vecDims := b.VectorDims
		if vecMetric == "" || vecElemType == "" || vecDims == 0 {
			if fp, okRaw := lookupRawPropertyWithMultiFieldR61Search(idxSchema, kq.Field); okRaw {
				if vecMetric == "" {
					vecMetric = fp.Similarity
				}
				if vecElemType == "" {
					vecElemType = fp.ElementType
				}
				if vecDims == 0 {
					vecDims = fp.Dims
				}
			}
		}
		qVec := resolveKNNQueryVectorR61Search(kq, vecElemType, vecDims)
		boost := 1.0
		if kq.Boost != nil {
			boost = *kq.Boost
		}

		effSim := kq.Similarity
		metricLower := strings.ToLower(strings.TrimSpace(vecMetric))
		isL2Sim := kq.Similarity != nil && (metricLower == "" || metricLower == "l2_norm")
		if isL2Sim {
			effSim = nil
		}

		_, _, childHits := transpiler.EvaluateNestedKNNParentScore(
			children,
			relVecField,
			qVec,
			vecMetric,
			vecElemType,
			effSim,
			boost,
		)
		if isL2Sim && kq.Similarity != nil {
			simD := *kq.Similarity
			minScore := boost * (1.0 / (1.0 + simD*simD))
			filtered := childHits[:0]
			for _, ch := range childHits {
				if ch.Score+1e-12 >= minScore {
					filtered = append(filtered, ch)
				}
			}
			childHits = filtered
		}

		ih := kq.InnerHits
		ihName := strings.TrimSpace(ih.Name)
		if ihName == "" {
			ihName = nestedPath
		}

		nestedEvalSchema := deriveNestedEvalSchema(idxSchema, nestedPath)
		nestedSegs := strings.Split(nestedPath, ".")

		if len(ih.Sort) > 0 && len(childHits) > 1 {
			sort.SliceStable(childHits, func(i, j int) bool {
				docI, _ := json.Marshal(buildSingleNestedElementDoc(nestedSegs, childHits[i].Child))
				docJ, _ := json.Marshal(buildSingleNestedElementDoc(nestedSegs, childHits[j].Child))
				hrI := HitRow{ID: hitID, Index: hitIdx, Score: childHits[i].Score, Source: docI, Schema: nestedEvalSchema}
				hrJ := HitRow{ID: hitID, Index: hitIdx, Score: childHits[j].Score, Source: docJ, Schema: nestedEvalSchema}
				if cmp := compareHitRowsBySortWithSchemas(hrI, hrJ, ih.Sort, nestedEvalSchema, nestedEvalSchema); cmp != 0 {
					return cmp < 0
				}
				if childHits[i].Score != childHits[j].Score {
					return childHits[i].Score > childHits[j].Score
				}
				return childHits[i].Offset < childHits[j].Offset
			})
		}

		totalMatched := int64(len(childHits))
		var maxElemScore float64
		for _, ch := range childHits {
			if ch.Score > maxElemScore {
				maxElemScore = ch.Score
			}
		}

		from := ih.From
		if from < 0 {
			from = 0
		}
		size := ih.EffectiveSize()
		var paged []transpiler.NestedKNNChildHit
		if from < len(childHits) {
			end := from + size
			if end > len(childHits) {
				end = len(childHits)
			}
			paged = childHits[from:end]
		}

		trackScores := (ih.TrackScores != nil && *ih.TrackScores) || (req.TrackScores != nil && *req.TrackScores)
		nullifyScore := len(ih.Sort) > 0 && !sortSpecsUseScore(ih.Sort) && !trackScores

		hitItems := make([]map[string]any, 0, len(paged))
		for _, ch := range paged {
			var scoreVal any = ch.Score
			if nullifyScore {
				scoreVal = nil
			}
			item := map[string]any{
				"_index": hitIdx,
				"_id":    hitID,
				"_nested": map[string]any{
					"field":  nestedPath,
					"offset": ch.Offset,
				},
				"_score": scoreVal,
			}

			elemFullDoc := buildSingleNestedElementDoc(nestedSegs, ch.Child)
			elemFullBytes, _ := json.Marshal(elemFullDoc)
			childBytes, _ := json.Marshal(ch.Child)

			includeSource := (ih.Source == nil || !ih.Source.Disabled) && (!ih.HasStoredFieldsNone() || ih.Source != nil)
			if includeSource {
				if ih.Source != nil && (len(ih.Source.Includes) > 0 || len(ih.Source.Excludes) > 0) {
					relFilter := stripNestedPrefixSourceFilterR61Search(ih.Source, nestedPath)
					filteredBytes := filterSourceJSON(childBytes, relFilter)
					var srcObj map[string]any
					dec := json.NewDecoder(bytes.NewReader(filteredBytes))
					dec.UseNumber()
					if dec.Decode(&srcObj) == nil && srcObj != nil {
						item["_source"] = srcObj
					} else {
						item["_source"] = map[string]any{}
					}
				} else {
					item["_source"] = deepCloneDocMap(ch.Child)
				}
			}

			if len(ih.Sort) > 0 {
				hrChild := HitRow{ID: hitID, Index: hitIdx, Score: ch.Score, Source: elemFullBytes, Schema: nestedEvalSchema}
				item["sort"] = extractHitSortValues(hrChild, ih.Sort, nestedEvalSchema)
			}

			if childFields := extractNestedChildInnerHitFieldsR61Search(hitID, hitIdx, nestedPath, ch.Child, elemFullBytes, ih, idxSchema); len(childFields) > 0 {
				item["fields"] = childFields
			}
			hitItems = append(hitItems, item)
		}

		var maxScoreAny any = maxElemScore
		if nullifyScore || totalMatched == 0 {
			maxScoreAny = nil
		}
		outInnerHits[ihName] = map[string]any{
			"hits": map[string]any{
				"total":     map[string]any{"value": totalMatched, "relation": "eq"},
				"max_score": maxScoreAny,
				"hits":      hitItems,
			},
		}
	}

	if len(outInnerHits) == 0 {
		return nil
	}
	return outInnerHits
}

func collectNestedKNNWithInnerHitsR63(q *esast.Query, out *[]*esast.KNNQuery) {
	if q == nil || out == nil {
		return
	}
	if q.Nested != nil {
		if q.Nested.InnerHits != nil {
			var subKNNs []*esast.KNNQuery
			collectKNNClausesFromQueryR61Search(&q.Nested.Query, &subKNNs)
			for _, kq := range subKNNs {
				if kq != nil && kq.InnerHits == nil {
					cp := *kq
					cp.InnerHits = q.Nested.InnerHits
					*out = append(*out, &cp)
				}
			}
		}
		collectNestedKNNWithInnerHitsR63(&q.Nested.Query, out)
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			collectNestedKNNWithInnerHitsR63(&q.Bool.Must[i], out)
		}
		for i := range q.Bool.Filter {
			collectNestedKNNWithInnerHitsR63(&q.Bool.Filter[i], out)
		}
		for i := range q.Bool.Should {
			collectNestedKNNWithInnerHitsR63(&q.Bool.Should[i], out)
		}
	}
	if q.ConstantScore != nil {
		collectNestedKNNWithInnerHitsR63(&q.ConstantScore.Filter, out)
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			collectNestedKNNWithInnerHitsR63(&q.DisMax.Queries[i], out)
		}
	}
	if q.Boosting != nil {
		collectNestedKNNWithInnerHitsR63(&q.Boosting.Positive, out)
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		collectNestedKNNWithInnerHitsR63(q.FunctionScore.Query, out)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		collectNestedKNNWithInnerHitsR63(q.ScriptScore.Query, out)
	}
}

func evalNestedKNNParentScoreOnDocR63(idxSchema *schema.IndexSchema, doc map[string]any, nq *esast.NestedQuery) (float64, bool) {
	if nq == nil || nq.Query.KNN == nil || doc == nil || idxSchema == nil {
		return 0, false
	}
	if strings.EqualFold(strings.TrimSpace(nq.ScoreMode), "none") {
		return 0, true
	}
	kq := nq.Query.KNN
	b := idxSchema.ResolveField(kq.Field)
	nestedPath := nq.Path
	if nestedPath == "" {
		nestedPath = b.NestedPath
	}
	if nestedPath == "" {
		return 0, false
	}
	relVecField := strings.TrimPrefix(kq.Field, nestedPath+".")
	if len(b.RelativeJSONPath) > 0 {
		relVecField = strings.Join(b.RelativeJSONPath, ".")
	}
	children := extractNestedChildMapsPreservingOffsetsR61Search(doc, nestedPath)
	vecMetric := b.VectorMetric
	vecElemType := b.VectorElementType
	vecDims := b.VectorDims
	if vecMetric == "" || vecElemType == "" || vecDims == 0 {
		if fp, okRaw := lookupRawPropertyWithMultiFieldR61Search(idxSchema, kq.Field); okRaw {
			if vecMetric == "" {
				vecMetric = fp.Similarity
			}
			if vecElemType == "" {
				vecElemType = fp.ElementType
			}
			if vecDims == 0 {
				vecDims = fp.Dims
			}
		}
	}
	qVec := resolveKNNQueryVectorR61Search(kq, vecElemType, vecDims)
	if len(qVec) == 0 {
		return 0, false
	}
	knnBoost := 1.0
	if kq.Boost != nil {
		knnBoost = *kq.Boost
	}
	effSim := kq.Similarity
	metricLower := strings.ToLower(strings.TrimSpace(vecMetric))
	isL2Sim := kq.Similarity != nil && (metricLower == "" || metricLower == "l2_norm")
	if isL2Sim {
		effSim = nil
	}
	bestSc, matched, childHits := transpiler.EvaluateNestedKNNParentScore(
		children,
		relVecField,
		qVec,
		vecMetric,
		vecElemType,
		effSim,
		knnBoost,
	)
	if isL2Sim && kq.Similarity != nil {
		simD := *kq.Similarity
		minScore := knnBoost * (1.0 / (1.0 + simD*simD))
		filtered := childHits[:0]
		bestSc = 0
		matched = false
		for _, ch := range childHits {
			if ch.Score+1e-12 >= minScore {
				filtered = append(filtered, ch)
				if !matched || ch.Score > bestSc {
					bestSc = ch.Score
					matched = true
				}
			}
		}
		childHits = filtered
	}
	if !matched || len(childHits) == 0 {
		return 0, true
	}
	res := bestSc
	switch strings.ToLower(strings.TrimSpace(nq.ScoreMode)) {
	case "sum":
		res = 0
		for _, ch := range childHits {
			res += ch.Score
		}
	case "min":
		res = childHits[0].Score
		for _, ch := range childHits[1:] {
			if ch.Score < res {
				res = ch.Score
			}
		}
	}
	if nq.Boost != nil {
		res *= *nq.Boost
	}
	return res, true
}

func stripNestedPrefixSourceFilterR61Search(sf *esast.SourceFilter, nestedPath string) *esast.SourceFilter {
	if sf == nil {
		return nil
	}
	pfx := nestedPath + "."
	strip := func(in []string) []string {
		if len(in) == 0 {
			return nil
		}
		out := make([]string, 0, len(in))
		for _, p := range in {
			if strings.HasPrefix(p, pfx) {
				out = append(out, strings.TrimPrefix(p, pfx))
			} else {
				out = append(out, p)
			}
		}
		return out
	}
	return &esast.SourceFilter{
		Fetch:    sf.Fetch,
		Disabled: sf.Disabled,
		Includes: strip(sf.Includes),
		Excludes: strip(sf.Excludes),
	}
}

func extractNestedChildInnerHitFieldsR61Search(
	hitID, hitIdx, nestedPath string,
	childDoc map[string]any,
	elemFullBytes json.RawMessage,
	ih *esast.InnerHitsSpec,
	idxSchema *schema.IndexSchema,
) map[string][]any {
	if ih == nil || ih.HasStoredFieldsNone() {
		return nil
	}
	out := make(map[string][]any)
	hrElem := HitRow{
		ID:     hitID,
		Index:  hitIdx,
		Source: elemFullBytes,
		Schema: idxSchema,
	}
	nestedPrefix := nestedPath + "."

	if len(ih.Fields) > 0 {
		subReq := &esast.SearchRequest{Fields: ih.Fields}
		if fm, status, _, _ := extractUnifiedFieldsR61Search(hrElem, hitIdx, subReq, idxSchema, nil); status == 0 && len(fm) > 0 {
			var flattenNestedMap func(prefix string, m map[string]any)
			flattenNestedMap = func(prefix string, m map[string]any) {
				for sk, sv := range m {
					fullK := prefix + "." + sk
					switch tv := sv.(type) {
					case []any:
						if len(tv) > 0 {
							if _, isSubMap := tv[0].(map[string]any); isSubMap {
								for _, el := range tv {
									if em, okM := el.(map[string]any); okM {
										flattenNestedMap(fullK, em)
									}
								}
								continue
							}
						}
						out[fullK] = tv
					case map[string]any:
						flattenNestedMap(fullK, tv)
					}
				}
			}
			for k, v := range fm {
				if (idxSchema == nil || !idxSchema.ES8Mode) && k == nestedPath && len(v) > 0 {
					if em, okM := v[0].(map[string]any); okM {
						flattenNestedMap(nestedPath, em)
						continue
					}
				}
				out[k] = v
			}
		}
		// Also support relative child field names without `nestedPath.` prefix (e.g. `"paragraph_id"`).
		for _, fs := range ih.Fields {
			if strings.Contains(fs.Field, ".") || strings.HasPrefix(fs.Field, "_") || out[fs.Field] != nil {
				continue
			}
			fullName := nestedPrefix + fs.Field
			if vals := collectScalarValuesAtPath(childDoc, []string{fs.Field}); len(vals) > 0 {
				formatted, _, _, _ := formatUnifiedFieldSliceR61Search(fullName, fs.Field, vals, fs.Format, false, idxSchema)
				if len(formatted) > 0 {
					out[fs.Field] = formatted
				}
			}
		}
	}

	if len(ih.DocvalueFields) > 0 {
		subReq := &esast.SearchRequest{DocvalueFields: ih.DocvalueFields}
		if fm, status, _, _ := extractUnifiedFieldsR61Search(hrElem, hitIdx, subReq, idxSchema, nil); status == 0 && len(fm) > 0 {
			for k, v := range fm {
				out[k] = v
			}
		}
	}

	if ih.StoredFields != nil {
		if sfMap, _, _ := extractStoredFieldsOnlyR61Search(hrElem, hitIdx, ih.StoredFields, idxSchema); len(sfMap) > 0 {
			for k, v := range sfMap {
				out[k] = v
			}
		}
	}

	if len(out) == 0 {
		return nil
	}
	return out
}

// ============================================================================
// F13: Unified Search Fetch Pipeline (`fields` vs `stored_fields` vs `docvalue_fields`),
// `_ignored`, `?force_synthetic_source=true` & `date_nanos` Precision
// ============================================================================

// validateAndResolveForceSyntheticSourceR61Search parses and validates `?force_synthetic_source=...`
// and verifies every target schema supports synthetic `_source` via `schema.ValidateForceSyntheticSource`.
func validateAndResolveForceSyntheticSourceR61Search(
	r *http.Request,
	schemas []*schema.IndexSchema,
) (bool, int, string, string) {
	force := false
	if r != nil && r.URL != nil {
		q := r.URL.Query()
		if rawVals, exists := q["force_synthetic_source"]; exists {
			raw := ""
			if len(rawVals) > 0 {
				raw = strings.TrimSpace(rawVals[0])
			}
			switch strings.ToLower(raw) {
			case "", "true":
				force = true
			case "false":
				force = false
			default:
				return false,
					http.StatusBadRequest,
					"illegal_argument_exception",
					fmt.Sprintf("Failed to parse value [%s] as only [true] or [false] are allowed.", raw)
			}
		}
	}
	if !force {
		return false, 0, "", ""
	}
	for _, sc := range schemas {
		if sc == nil {
			continue
		}
		if err := schema.ValidateForceSyntheticSource(sc); err != nil {
			errType, errReason := splitESExceptionErrorR61Search(err, "illegal_argument_exception")
			return false, http.StatusBadRequest, errType, errReason
		}
	}
	return true, 0, "", ""
}

// reconstructHitSyntheticSourceR61Search reconstructs deterministic synthetic `_source` JSON for a hit.
func reconstructHitSyntheticSourceR61Search(rawSrc json.RawMessage, idxSchema *schema.IndexSchema) json.RawMessage {
	if idxSchema != nil && idxSchema.SourceDisabled() {
		return nil
	}
	var rawDoc map[string]any
	trimmed := bytes.TrimSpace(rawSrc)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		_ = dec.Decode(&rawDoc)
	}
	if rawDoc == nil {
		rawDoc = map[string]any{}
	}

	var shreddedRow map[string]any
	if idxSchema != nil && len(trimmed) > 0 {
		rowBytes, err := schema.ShredDocument(idxSchema, "_synth", 1, false, trimmed)
		if err == nil && len(rowBytes) > 0 {
			decRow := json.NewDecoder(bytes.NewReader(rowBytes))
			decRow.UseNumber()
			_ = decRow.Decode(&shreddedRow)
		}
	}

	recon := schema.ReconstructSyntheticSource(idxSchema, rawDoc, shreddedRow)
	if recon == nil {
		return nil
	}
	// Inject `constant_keyword` fields (only when present in `rawDoc` or TSDB dimension) and canonicalize `ip` fields.
	if idxSchema != nil {
		injectMissingConstantKeywordsInSyntheticMapR61Search(recon, rawDoc, idxSchema)
		canonicalizeSyntheticIPsInMapR61Search(recon, idxSchema)
	}
	encoded, err := json.Marshal(recon)
	if err != nil {
		return rawSrc
	}
	return json.RawMessage(encoded)
}

func canonicalizeSyntheticIPsInMapR61Search(dst map[string]any, idxSchema *schema.IndexSchema) {
	if dst == nil || idxSchema == nil || len(idxSchema.Fields) == 0 {
		return
	}
	for k, b := range idxSchema.Fields {
		if !strings.EqualFold(b.ESType, "ip") || b.AliasTarget != "" || b.Kind == schema.StorageNestedSubfield {
			continue
		}
		segs := effectiveSourceSegsR61Search(k, b)
		rawVal, exists := lookupNestedMapPathR61Search(dst, segs)
		if !exists || rawVal == nil {
			continue
		}
		switch tv := rawVal.(type) {
		case string:
			if addr, err := netip.ParseAddr(strings.TrimSpace(tv)); err == nil {
				setNestedMapPathR61Search(dst, segs, addr.Unmap().String())
			}
		case []any:
			valid := make([]string, 0, len(tv))
			malformed := make([]any, 0)
			for _, elem := range tv {
				if s, ok := elem.(string); ok {
					if addr, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil {
						valid = append(valid, addr.Unmap().String())
						continue
					}
				}
				malformed = append(malformed, elem)
			}
			sort.Strings(valid)
			arr := make([]any, 0, len(valid)+len(malformed))
			for _, c := range valid {
				arr = append(arr, c)
			}
			arr = append(arr, malformed...)
			if len(arr) == 1 {
				setNestedMapPathR61Search(dst, segs, arr[0])
			} else if len(arr) > 1 {
				setNestedMapPathR61Search(dst, segs, arr)
			}
		}
	}
}

func injectMissingConstantKeywordsInSyntheticMapR61Search(dst, rawDoc map[string]any, idxSchema *schema.IndexSchema) {
	if dst == nil || idxSchema == nil || len(idxSchema.Fields) == 0 {
		return
	}
	inc, exc := idxSchema.SourceIncludesExcludes()
	hasFilter := len(inc) > 0 || len(exc) > 0
	keys := make([]string, 0, len(idxSchema.Fields))
	for k := range idxSchema.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b := idxSchema.Fields[k]
		if !strings.EqualFold(b.ESType, "constant_keyword") || !b.HasConstantValue || b.ConstantValue == nil {
			continue
		}
		if b.AliasTarget != "" || strings.Contains(k, ".keyword") {
			continue
		}
		if b.Kind == schema.StorageNestedSubfield {
			continue
		}
		segs := strings.Split(k, ".")
		if idxSchema.ES8Mode && len(rawDoc) > 0 && (!strings.EqualFold(idxSchema.IndexMode, "time_series") || b.TimeSeriesDimension == nil || !*b.TimeSeriesDimension) {
			if _, inRaw := lookupNestedMapPathR61Search(rawDoc, segs); !inRaw {
				continue
			}
		}
		if hasFilter {
			probe, _ := json.Marshal(map[string]any{k: b.ConstantValue})
			filtered := schema.FilterSourceBytesIncludesExcludes(probe, inc, exc)
			if bytes.Equal(bytes.TrimSpace(filtered), []byte("{}")) {
				continue
			}
		}
		if _, exists := lookupNestedMapPathR61Search(dst, segs); !exists {
			setNestedMapPathR61Search(dst, segs, b.ConstantValue)
		}
	}
}

func lookupNestedMapPathR61Search(m map[string]any, segs []string) (any, bool) {
	if m == nil || len(segs) == 0 {
		return nil, false
	}
	if v, ok := m[segs[0]]; ok {
		if len(segs) == 1 {
			return v, true
		}
		if sub, okM := v.(map[string]any); okM {
			if res, found := lookupNestedMapPathR61Search(sub, segs[1:]); found {
				return res, true
			}
		}
	}
	for i := len(segs); i >= 2; i-- {
		joined := strings.Join(segs[:i], ".")
		if v, ok := m[joined]; ok {
			if i == len(segs) {
				return v, true
			}
			if sub, okM := v.(map[string]any); okM {
				if res, found := lookupNestedMapPathR61Search(sub, segs[i:]); found {
					return res, true
				}
			}
		}
	}
	return nil, false
}

func setNestedMapPathR61Search(m map[string]any, segs []string, val any) {
	if m == nil || len(segs) == 0 {
		return
	}
	cur := m
	for i := 0; i < len(segs)-1; i++ {
		nxt, ok := cur[segs[i]].(map[string]any)
		if !ok {
			nxt = make(map[string]any)
			cur[segs[i]] = nxt
		}
		cur = nxt
	}
	cur[segs[len(segs)-1]] = val
}

func collectExplicitStoreTrueFieldsR61Search(idxSchema *schema.IndexSchema) map[string]bool {
	out := make(map[string]bool)
	if idxSchema == nil || idxSchema.RawMapping == nil {
		return out
	}
	var walk func(props map[string]esast.FieldProperty, prefix string)
	walk = func(props map[string]esast.FieldProperty, prefix string) {
		for name, prop := range props {
			full := name
			if prefix != "" {
				full = prefix + "." + name
			}
			if prop.Store != nil && *prop.Store {
				out[full] = true
			}
			for subName, subProp := range prop.Fields {
				if subProp.Store != nil && *subProp.Store {
					out[full+"."+subName] = true
				}
			}
			if len(prop.Properties) > 0 {
				walk(prop.Properties, full)
			}
		}
	}
	walk(idxSchema.RawMapping.Properties, "")
	return out
}

// extractStoredFieldsOnlyR61Search separates `stored_fields` from `fields`:
//   - `stored_fields: "_none_"` -> `(nil, true, true)` (suppresses default `_source` and `fields`)
//   - `stored_fields: []`       -> `(nil, true, false)` (suppresses default `_source` without returning `fields`)
//   - `stored_fields: ["f1"]`   -> suppresses default `_source` and ONLY returns fields with `store: true` in `idxSchema` (plus `_routing`).
func extractStoredFieldsOnlyR61Search(
	h HitRow,
	hitIdx string,
	storedFieldsRaw any,
	idxSchema *schema.IndexSchema,
) (fields map[string][]any, suppressDefaultSource bool, hasNone bool) {
	if storedFieldsRaw == nil {
		return nil, false, false
	}
	sfList := esast.StoredFieldsSlice(storedFieldsRaw)
	for _, f := range sfList {
		if f == "_none_" {
			return nil, true, true
		}
	}
	if len(sfList) == 0 {
		// Explicit `stored_fields: []` or `stored_fields: ""`
		return nil, true, false
	}

	storeTrue := collectExplicitStoreTrueFieldsR61Search(idxSchema)
	var doc map[string]any
	src := h.EffectiveSource()
	if len(src) > 0 {
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}

	out := make(map[string][]any)
	sortedStored := make([]string, 0, len(storeTrue))
	for fn := range storeTrue {
		sortedStored = append(sortedStored, fn)
	}
	sort.Strings(sortedStored)

	hasSource := false
	for _, pat := range sfList {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if pat == "_source" {
			hasSource = true
			continue
		}
		if pat == "_routing" {
			routingVal := h.Routing
			if routingVal == "" && hitIdx != "" {
				activeStoredScriptsServerMu.RLock()
				srv := activeStoredScriptsServer
				activeStoredScriptsServerMu.RUnlock()
				if srv != nil {
					routingVal = srv.getDocRouting(hitIdx, h.ID)
				}
			}
			if routingVal != "" {
				out["_routing"] = []any{routingVal}
			}
			continue
		}
		if strings.HasPrefix(pat, "_") {
			// Metadata fields (`_ignored`, `_seq_no`, `_id`, `_index`, `_version`) are NOT stored fields in ES 8 (`520_fetch_fields.yml`).
			continue
		}
		if strings.ContainsAny(pat, "*?") {
			for _, cand := range sortedStored {
				if matchWildcardPattern(pat, cand) {
					if _, exists := out[cand]; exists {
						continue
					}
					vals := extractRawStoredValuesForFieldR61Search(doc, cand, idxSchema)
					if len(vals) > 0 {
						out[cand] = vals
					}
				}
			}
			continue
		}
		targetField := pat
		if idxSchema != nil {
			if b, ok := idxSchema.Fields[pat]; ok && b.AliasTarget != "" {
				targetField = b.AliasTarget
			}
		}
		if !storeTrue[targetField] {
			continue
		}
		vals := extractRawStoredValuesForFieldR61Search(doc, targetField, idxSchema)
		if len(vals) > 0 {
			out[pat] = vals
		}
	}
	suppressSrc := !hasSource
	if len(out) == 0 {
		return nil, suppressSrc, false
	}
	return out, suppressSrc, false
}

func extractRawStoredValuesForFieldR61Search(doc map[string]any, fieldName string, idxSchema *schema.IndexSchema) []any {
	if doc == nil {
		return nil
	}
	cleanField := strings.TrimSuffix(strings.TrimSuffix(fieldName, ".keyword"), ".ngram")
	if idxSchema != nil {
		if fp, ok := lookupRawPropertyWithMultiFieldR61Search(idxSchema, fieldName); ok && fp.Store != nil && *fp.Store {
			// Multi-field with store: true reads from parent JSON path
			if _, isTopProp := idxSchema.Fields[fieldName]; isTopProp {
				b := idxSchema.Fields[fieldName]
				if len(b.SourceJSONPath) > 0 {
					cleanField = strings.Join(b.SourceJSONPath, ".")
				}
			} else if dotIdx := strings.LastIndexByte(fieldName, '.'); dotIdx > 0 {
				cleanField = fieldName[:dotIdx]
			}
		}
	}
	segs := strings.Split(cleanField, ".")
	rawVals := collectSchemaAwareScalarValues(doc, fieldName, segs, idxSchema)
	if len(rawVals) == 0 {
		return nil
	}
	formatted, status, _, _ := formatUnifiedFieldSliceR61Search(fieldName, fieldName, rawVals, "", false, idxSchema)
	if status != 0 {
		return rawVals
	}
	if idxSchema != nil && strings.EqualFold(idxSchema.ResolveField(fieldName).ESType, "unsigned_long") {
		strOut := make([]any, 0, len(formatted))
		for _, fv := range formatted {
			switch tv := fv.(type) {
			case uint64:
				strOut = append(strOut, strconv.FormatUint(tv, 10))
			case int64:
				strOut = append(strOut, strconv.FormatInt(tv, 10))
			default:
				strOut = append(strOut, fmt.Sprintf("%v", tv))
			}
		}
		return strOut
	}
	return formatted
}

func lookupRawPropertyWithMultiFieldR61Search(idxSchema *schema.IndexSchema, fieldPath string) (esast.FieldProperty, bool) {
	if idxSchema == nil || idxSchema.RawMapping == nil {
		return esast.FieldProperty{}, false
	}
	parts := strings.Split(fieldPath, ".")
	var walk func(props map[string]esast.FieldProperty, segs []string) (esast.FieldProperty, bool)
	walk = func(props map[string]esast.FieldProperty, segs []string) (esast.FieldProperty, bool) {
		if len(segs) == 0 || len(props) == 0 {
			return esast.FieldProperty{}, false
		}
		if fp, ok := props[segs[0]]; ok {
			if len(segs) == 1 {
				return fp, true
			}
			if len(segs) == 2 && len(fp.Fields) > 0 {
				if mfp, okM := fp.Fields[segs[1]]; okM {
					return mfp, true
				}
			}
			if sub, okSub := walk(fp.Properties, segs[1:]); okSub {
				return sub, true
			}
		}
		for i := len(segs); i >= 2; i-- {
			joined := strings.Join(segs[:i], ".")
			if fp, ok := props[joined]; ok {
				if i == len(segs) {
					return fp, true
				}
				if i == len(segs)-1 && len(fp.Fields) > 0 {
					if mfp, okM := fp.Fields[segs[len(segs)-1]]; okM {
						return mfp, true
					}
				}
				if sub, okSub := walk(fp.Properties, segs[i:]); okSub {
					return sub, true
				}
			}
		}
		return esast.FieldProperty{}, false
	}
	return walk(idxSchema.RawMapping.Properties, parts)
}

// extractHitIgnoredFieldsR61Search extracts sorted `_ignored` field names recorded during shredding
// (or exceeding `ignore_above` / `ignore_malformed`) so hits include `"_ignored": [...]` when non-empty.
func extractHitIgnoredFieldsR61Search(h HitRow, idxSchema *schema.IndexSchema) []string {
	src := h.Source
	if len(bytes.TrimSpace(src)) == 0 {
		src = h.EffectiveSource()
	}
	if len(bytes.TrimSpace(src)) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	addField := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" {
			seen[name] = true
		}
	}

	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	if dec.Decode(&doc) == nil && doc != nil {
		switch ig := doc["_ignored"].(type) {
		case []string:
			for _, f := range ig {
				addField(f)
			}
		case []any:
			for _, f := range ig {
				if s, ok := f.(string); ok {
					addField(s)
				}
			}
		case string:
			addField(ig)
		}
	}

	if idxSchema != nil {
		if rowBytes, err := schema.ShredDocument(idxSchema, h.ID, h.Version, false, src); err == nil && len(rowBytes) > 0 {
			var row map[string]any
			if json.Unmarshal(rowBytes, &row) == nil && row != nil {
				switch ig := row["_ignored"].(type) {
				case []string:
					for _, f := range ig {
						addField(f)
					}
				case []any:
					for _, f := range ig {
						if s, ok := f.(string); ok {
							addField(s)
						}
					}
				}
			}
		}
		if doc != nil {
			for fieldName, fb := range idxSchema.Fields {
				if fb.AliasTarget != "" || strings.HasSuffix(fieldName, ".ngram") {
					continue
				}
				segs := strings.Split(strings.TrimSuffix(fieldName, ".keyword"), ".")
				if len(fb.SourceJSONPath) > 0 {
					segs = fb.SourceJSONPath
				}
				vals := collectScalarValuesAtPath(doc, segs)
				if fb.IgnoreAbove > 0 {
					for _, v := range vals {
						if s, ok := v.(string); ok && utf8.RuneCountInString(s) > fb.IgnoreAbove {
							addField(strings.TrimSuffix(fieldName, ".keyword"))
						}
					}
				}
				if idxSchema.EffectiveIgnoreMalformed(fb) {
					for _, v := range vals {
						if isMalformedValueForBindingR61Search(v, fb) {
							addField(strings.TrimSuffix(fieldName, ".keyword"))
						}
					}
				}
			}
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func isMalformedValueForBindingR61Search(v any, b schema.FieldBinding) bool {
	if v == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(b.ESType)) {
	case "byte", "short", "integer", "long":
		_, ok := parseExactInt64R61Search(v, b.EffectiveCoerceBool())
		return !ok
	case "unsigned_long":
		_, _, ok := parseExactUint64R61Search(v, b.EffectiveCoerceBool())
		return !ok
	case "float", "half_float", "double", "scaled_float":
		_, ok := parseFiniteFloatFromAnyR61Search(v, b.EffectiveCoerceBool())
		return !ok
	case "boolean":
		_, ok := parseStrictESBoolR61Search(v)
		return !ok
	case "ip":
		s := strings.TrimSpace(formatRawScalarStringR61Search(v))
		_, err := netip.ParseAddr(s)
		return err != nil
	case "date":
		_, ok := parseEpochMillisExactR61Search(v, b.Format)
		return !ok
	case "date_nanos":
		_, ok := parseEpochNanosExactR61Search(v, b.Format)
		return !ok
	}
	return false
}

// extractUnifiedFieldsR61Search executes unified `fields` and `docvalue_fields` extraction & formatting:
//   - Enforces format compatibility and pattern validity (`400 illegal_argument_exception`).
//   - Preserves exact 64-bit `int64` / `uint64` precision on `date_nanos`, `long`, and `unsigned_long`.
//   - Formats `boolean`, `float`/`half_float` (`float32` rounded), `scaled_float`, `ip`, `version`,
//     `constant_keyword` (even when absent in `_source`), `flattened`, `token_count`, nested objects, and `runtime` fields.
func extractUnifiedFieldsR61Search(
	h HitRow,
	hitIdx string,
	req *esast.SearchRequest,
	idxSchema *schema.IndexSchema,
	runtimeDoc map[string]any,
) (map[string][]any, int, string, string) {
	if req == nil {
		return nil, 0, "", ""
	}
	if req.HasStoredFieldsNone() {
		if len(req.Fields) > 0 {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				"Cannot specify both [fields] and [stored_fields] with [_none_]"
		}
		return nil, 0, "", ""
	}
	if len(req.Fields) == 0 && len(req.DocvalueFields) == 0 {
		return nil, 0, "", ""
	}
	if len(req.Fields) > 0 && idxSchema != nil && idxSchema.SourceDisabled() {
		if h.SearchScope != nil && h.SearchScope.srv != nil && !h.SearchScope.srv.isES8Mode(nil) {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Unable to retrieve the requested [fields] since _source is disabled in the mappings for index [%s]", idxSchema.IndexName)
		}
	}

	includeUnmappedByPat := extractIncludeUnmappedPatternsR63(scopeRawBodyR63(h.SearchScope))

	if runtimeDoc == nil && h.RuntimeFields != nil {
		runtimeDoc = h.RuntimeFields
	}

	var doc map[string]any
	src := h.EffectiveSource()
	if len(src) > 0 {
		dec := json.NewDecoder(bytes.NewReader(src))
		dec.UseNumber()
		_ = dec.Decode(&doc)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	if hitIdx == "" && idxSchema != nil {
		hitIdx = idxSchema.IndexName
	}

	out := make(map[string][]any)
	var allLeafScalars map[string][]any
	ensureAllLeafScalars := func() map[string][]any {
		if allLeafScalars == nil {
			allLeafScalars = make(map[string][]any)
			leafSrcDoc := doc
			if h.RuntimeFields != nil && len(h.Source) > 0 {
				var cleanDoc map[string]any
				cDec := json.NewDecoder(bytes.NewReader(h.Source))
				cDec.UseNumber()
				if cDec.Decode(&cleanDoc) == nil && cleanDoc != nil {
					leafSrcDoc = cleanDoc
				}
			}
			collectAllLeafScalarPathsExceptFlattenedR61Search(leafSrcDoc, "", idxSchema, allLeafScalars)
		}
		return allLeafScalars
	}

	rawMergedRT := effectiveRuntimeMappings(idxSchema, req.RuntimeMappings)
	mergedRuntimeDefs := rawMergedRT
	for rtName, rtProp := range rawMergedRT {
		if rtProp.IsCompositeRuntime() {
			if mergedRuntimeDefs == nil || len(mergedRuntimeDefs) == len(rawMergedRT) {
				cp := make(map[string]esast.FieldProperty, len(rawMergedRT)+len(rtProp.Fields))
				for k, v := range rawMergedRT {
					cp[k] = v
				}
				mergedRuntimeDefs = cp
			}
			for subName, subProp := range rtProp.Fields {
				if subProp.Script == nil {
					subProp.Script = rtProp.Script
				}
				mergedRuntimeDefs[rtName+"."+subName] = subProp
			}
		}
	}

	processSpec := func(spec esast.FieldRequestSpec, isDocvalue bool) (int, string, string) {
		rawPattern := strings.TrimSpace(spec.Field)
		if rawPattern == "" {
			return 0, "", ""
		}

		// Direct metadata fields (note `_` wildcards like `"_*"` do NOT match metadata fields per `330_fetch_fields.yml:1019`)
		if !strings.ContainsAny(rawPattern, "*?") {
			if metaVals, handled, status, errT, errR := extractMetadataFieldR61Search(h, hitIdx, rawPattern, spec.Format, isDocvalue, idxSchema); handled {
				if status != 0 {
					return status, errT, errR
				}
				if len(metaVals) > 0 {
					out[rawPattern] = metaVals
				}
				return 0, "", ""
			}
			// Check field `alias` pointing to a metadata field (e.g. `idAlias -> _id`)
			if idxSchema != nil {
				if b, ok := idxSchema.Fields[rawPattern]; ok && b.AliasTarget != "" && strings.HasPrefix(b.AliasTarget, "_") {
					metaVals, handled, status, errT, errR := extractMetadataFieldR61Search(h, hitIdx, b.AliasTarget, spec.Format, isDocvalue, idxSchema)
					if handled {
						if status != 0 {
							return status, errT, errR
						}
						if len(metaVals) > 0 {
							out[rawPattern] = metaVals
						}
						return 0, "", ""
					}
				}
			}
		}

		// Expand candidate target fields
		incUnmapped := includeUnmappedByPat[rawPattern]
		srcDisabled := idxSchema != nil && idxSchema.SourceDisabled()
		allowFieldWhenSourceDisabled := func(fn string) bool {
			if isDocvalue || !srcDisabled {
				return true
			}
			if _, isRT := mergedRuntimeDefs[fn]; isRT {
				return true
			}
			return fieldIsStoredInSchemaR61Search(idxSchema, fn)
		}
		if strings.ContainsAny(rawPattern, "*?") {
			matchedAny := make(map[string]bool)
			if idxSchema != nil {
				fieldNames := collectSchemaCandidateFetchFieldsR61Search(idxSchema, mergedRuntimeDefs, strings.Contains(rawPattern, "."))
				for _, fn := range fieldNames {
					if !matchWildcardPattern(rawPattern, fn) || !allowFieldWhenSourceDisabled(fn) {
						continue
					}
					matchedAny[fn] = true
					if status, errT, errR := emitSingleMatchedFieldIntoOutR61Search(h, hitIdx, doc, runtimeDoc, mergedRuntimeDefs, fn, rawPattern, spec.Format, isDocvalue, idxSchema, out); status != 0 {
						return status, errT, errR
					}
				}
				if incUnmapped && !isDocvalue && !isIndexSourceDisabledRound59(idxSchema) {
					// Flatten `enabled: false` object/array fields into scalar leaf paths (`330_fetch_fields.yml`).
					for fn, fb := range idxSchema.Fields {
						if !fb.EnabledFalse || fb.NestedPath != "" {
							continue
						}
						if rawVal, exists := lookupNestedMapPathR61Search(doc, strings.Split(fn, ".")); exists && rawVal != nil {
							emitFlattenedEnabledFalseFieldR64(fn, rawPattern, rawVal, matchedAny, out)
						}
					}
				}
				if !isDocvalue && !isIndexSourceDisabledRound59(idxSchema) {
					// Expand nested dynamic/unmapped leaf subfields (including doubly nested like `user.address.city`).
					for nestedRoot := range idxSchema.NestedRoots {
						if strings.Contains(nestedRoot, ".") {
							continue
						}
						children := extractNestedChildMapsPreservingOffsetsR61Search(doc, nestedRoot)
						if len(children) == 0 {
							continue
						}
						var dynamicRels []string
						relHasString := make(map[string]bool)
						seenRel := make(map[string]bool)
						for _, ch := range children {
							subLeaves := make(map[string][]any)
							collectAllLeafScalarPathsExceptFlattenedR61Search(ch, "", nil, subLeaves)
							for relK, vals := range subLeaves {
								fullCand := nestedRoot + "." + relK
								isDynBlocked := idxSchema.IsDynamicFalseUnmappedField(fullCand) || isUnderEnabledFalseInSchemaR64(idxSchema, fullCand)
								if isDynBlocked && !incUnmapped {
									continue
								}
								for _, v := range vals {
									if _, okS := v.(string); okS {
										relHasString[relK] = true
										break
									}
								}
								if !seenRel[relK] && !matchedAny[fullCand] && matchWildcardPattern(rawPattern, fullCand) {
									if _, isMapped := idxSchema.Fields[fullCand]; !isMapped {
										seenRel[relK] = true
										dynamicRels = append(dynamicRels, relK)
									}
								}
							}
						}
						sort.Strings(dynamicRels)
						for _, relK := range dynamicRels {
							fullCand := nestedRoot + "." + relK
							matchedAny[fullCand] = true
							if st, errT, errR := mergeNestedFieldIntoUnifiedOutR61Search(doc, nestedRoot, relK, fullCand, rawPattern, spec.Format, idxSchema, out); st != 0 {
								return st, errT, errR
							}
							if relHasString[relK] && !strings.HasSuffix(relK, ".keyword") && !idxSchema.IsDynamicFalseUnmappedField(fullCand) && !isUnderEnabledFalseInSchemaR64(idxSchema, fullCand) {
								kwRel := relK + ".keyword"
								kwFull := fullCand + ".keyword"
								if !matchedAny[kwFull] && matchWildcardPattern(rawPattern, kwFull) {
									matchedAny[kwFull] = true
									if st, errT, errR := mergeNestedFieldIntoUnifiedOutR61Search(doc, nestedRoot, kwRel, kwFull, rawPattern, spec.Format, idxSchema, out); st != 0 {
										return st, errT, errR
									}
								}
							}
						}
					}
				}
			}
			if !isDocvalue && !strings.HasPrefix(rawPattern, "_") && !isIndexSourceDisabledRound59(idxSchema) {
				leaves := ensureAllLeafScalars()
				leafKeys := make([]string, 0, len(leaves))
				for lk := range leaves {
					leafKeys = append(leafKeys, lk)
				}
				sort.Strings(leafKeys)
				for _, lk := range leafKeys {
					if matchedAny[lk] || !matchWildcardPattern(rawPattern, lk) {
						continue
					}
					if !incUnmapped && idxSchema != nil && idxSchema.IsDynamicFalseUnmappedField(lk) {
						continue
					}
					if status, errT, errR := emitSingleMatchedFieldIntoOutR61Search(h, hitIdx, doc, runtimeDoc, mergedRuntimeDefs, lk, rawPattern, spec.Format, false, idxSchema, out); status != 0 {
						return status, errT, errR
					}
				}
			}
			return 0, "", ""
		}

		if incUnmapped && !isDocvalue && idxSchema != nil && !isIndexSourceDisabledRound59(idxSchema) {
			if isUnderEnabledFalseInSchemaR64(idxSchema, rawPattern) && idxSchema.ResolveField(rawPattern).NestedPath == "" {
				if rawVal, exists := lookupNestedMapPathR61Search(doc, strings.Split(rawPattern, ".")); exists && rawVal != nil {
					matchedTmp := make(map[string]bool)
					emitFlattenedEnabledFalseFieldR64(rawPattern, rawPattern, rawVal, matchedTmp, out)
				}
				return 0, "", ""
			}
		}

		if !allowFieldWhenSourceDisabled(rawPattern) {
			return 0, "", ""
		}
		return emitSingleMatchedFieldIntoOutR61Search(h, hitIdx, doc, runtimeDoc, mergedRuntimeDefs, rawPattern, rawPattern, spec.Format, isDocvalue, idxSchema, out)
	}

	for _, spec := range req.Fields {
		if status, errT, errR := processSpec(spec, false); status != 0 {
			return nil, status, errT, errR
		}
	}
	dvWrittenFields := make(map[string]bool, len(req.DocvalueFields))
	for _, spec := range req.DocvalueFields {
		isRepeatDV := dvWrittenFields[spec.Field] && !strings.ContainsAny(spec.Field, "*?")
		var prevSlice []any
		if isRepeatDV {
			prevSlice = append([]any(nil), out[spec.Field]...)
		}
		if status, errT, errR := processSpec(spec, true); status != 0 {
			return nil, status, errT, errR
		}
		if !strings.ContainsAny(spec.Field, "*?") {
			if isRepeatDV && len(prevSlice) > 0 && len(out[spec.Field]) > 0 {
				merged := append([]any(nil), prevSlice...)
				for _, nv := range out[spec.Field] {
					dup := false
					for _, pv := range merged {
						if fmt.Sprintf("%T:%v", pv, pv) == fmt.Sprintf("%T:%v", nv, nv) {
							dup = true
							break
						}
					}
					if !dup {
						merged = append(merged, nv)
					}
				}
				out[spec.Field] = merged
			}
			dvWrittenFields[spec.Field] = true
		}
	}

	stripEmptyNestedMapsInFieldsOutR64(out)
	if len(out) == 0 {
		return nil, 0, "", ""
	}
	return out, 0, "", ""
}

func stripEmptyNestedSliceR64(vals []any) ([]any, bool) {
	if len(vals) == 0 {
		return vals, false
	}
	hasMap := false
	for _, item := range vals {
		if _, ok := item.(map[string]any); ok {
			hasMap = true
			break
		}
	}
	if !hasMap {
		return vals, false
	}
	kept := make([]any, 0, len(vals))
	for _, item := range vals {
		em, ok := item.(map[string]any)
		if !ok {
			kept = append(kept, item)
			continue
		}
		for k, v := range em {
			if subSlice, isSlice := v.([]any); isSlice {
				cleaned, wasNested := stripEmptyNestedSliceR64(subSlice)
				if wasNested {
					if len(cleaned) == 0 {
						delete(em, k)
					} else {
						em[k] = cleaned
					}
				}
			}
		}
		if len(em) > 0 {
			kept = append(kept, em)
		}
	}
	return kept, true
}

func stripEmptyNestedMapsInFieldsOutR64(out map[string][]any) {
	for k, vals := range out {
		cleaned, wasNested := stripEmptyNestedSliceR64(vals)
		if wasNested {
			if len(cleaned) == 0 {
				delete(out, k)
			} else {
				out[k] = cleaned
			}
		}
	}
}

func collectAllLeafScalarPathsExceptFlattenedR61Search(
	node any,
	prefix string,
	idxSchema *schema.IndexSchema,
	out map[string][]any,
) {
	if prefix != "" && idxSchema != nil {
		if b, ok := idxSchema.Fields[prefix]; ok {
			if b.EnabledFalse || isNonTraversableMappedLeafTypeR63(b.ESType) {
				return
			}
			if idxSchema.NestedRoots != nil && idxSchema.NestedRoots[prefix] != "" {
				return
			}
		} else if fp, okRaw := lookupRawPropertyWithMultiFieldR61Search(idxSchema, prefix); okRaw {
			if (fp.Enabled != nil && !*fp.Enabled) || isNonTraversableMappedLeafTypeR63(fp.Type) {
				return
			}
		}
		if idxSchema.NestedRoots != nil && idxSchema.NestedRoots[prefix] != "" {
			return
		}
	}
	switch curr := node.(type) {
	case map[string]any:
		for k, v := range curr {
			if prefix == "" && strings.HasPrefix(k, "__") {
				continue
			}
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			collectAllLeafScalarPathsExceptFlattenedR61Search(v, full, idxSchema, out)
		}
	case []any:
		for _, item := range curr {
			collectAllLeafScalarPathsExceptFlattenedR61Search(item, prefix, idxSchema, out)
		}
	case nil:
	default:
		if prefix != "" {
			out[prefix] = append(out[prefix], curr)
		}
	}
}

func collectSchemaCandidateFetchFieldsR61Search(
	idxSchema *schema.IndexSchema,
	runtimeDefs map[string]esast.FieldProperty,
	includeDefaultMultiFields bool,
) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		if !includeDefaultMultiFields && strings.HasSuffix(name, ".ngram") {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	subobjFalse := idxSchema != nil && idxSchema.RawMapping != nil && idxSchema.RawMapping.Subobjects != nil && !*idxSchema.RawMapping.Subobjects
	isReservedMetaName := func(n string) bool {
		switch n {
		case "_id", "_index", "_routing", "_version", "_seq_no", "_primary_term", "_source", "_ignored", "_size", "_field_names", "_tsid", "_ts_routing_hash", "_doc_count":
			return true
		}
		return false
	}
	if idxSchema != nil {
		srcDisabled := idxSchema.SourceDisabled()
		for fn, fb := range idxSchema.Fields {
			if fb.EnabledFalse || fb.IsVirtualSAYTSubfield || isReservedMetaName(fn) {
				continue
			}
			if (strings.HasSuffix(fn, ".lat") || strings.HasSuffix(fn, ".lon")) && idxSchema.Fields[strings.TrimSuffix(strings.TrimSuffix(fn, ".lat"), ".lon")].ESType == "geo_point" {
				if _, explicit := lookupRawPropertyWithMultiFieldR61Search(idxSchema, fn); !explicit {
					continue
				}
			}
			if srcDisabled {
				if strings.HasPrefix(fb.AliasTarget, "_") {
					continue
				}
				esT := strings.ToLower(strings.TrimSpace(fb.ESType))
				isStored := fieldIsStoredInSchemaR61Search(idxSchema, fn)
				if !isStored && (fb.DocValuesFalse || esT == "text" || esT == "match_only_text" || esT == "annotated-text" || esT == "annotated_text" || esT == "geo_shape" || esT == "shape") {
					continue
				}
			}
			if !includeDefaultMultiFields && !subobjFalse && fb.NestedPath == "" && strings.HasSuffix(fn, ".keyword") {
				// Include explicit multi-fields from RawMapping, skip auto synthetic `.keyword` unless pattern has `.` or `subobjects: false` or inside `nested`
				if _, ok := lookupRawPropertyWithMultiFieldR61Search(idxSchema, fn); !ok {
					continue
				}
			}
			add(fn)
		}
		if idxSchema.RawMapping != nil {
			var walkRaw func(props map[string]esast.FieldProperty, prefix string)
			walkRaw = func(props map[string]esast.FieldProperty, prefix string) {
				for k, fp := range props {
					full := k
					if prefix != "" {
						full = prefix + "." + k
					}
					if isReservedMetaName(full) || (fp.Enabled != nil && !*fp.Enabled) {
						continue
					}
					ft := strings.ToLower(strings.TrimSpace(fp.Type))
					if ft != "" && ft != "object" && ft != "nested" {
						skipRaw := false
						if srcDisabled {
							if ft == "alias" && strings.HasPrefix(strings.TrimSpace(fp.Path), "_") {
								skipRaw = true
							}
							isStored := fp.Store != nil && *fp.Store
							dvFalse := fp.DocValues != nil && !*fp.DocValues
							if !isStored && (dvFalse || ft == "text" || ft == "match_only_text" || ft == "annotated-text" || ft == "annotated_text" || ft == "geo_shape" || ft == "shape") {
								skipRaw = true
							}
						}
						if !skipRaw {
							add(full)
						}
					}
					for mfk, mfp := range fp.Fields {
						mft := strings.ToLower(strings.TrimSpace(mfp.Type))
						if mft != "" {
							mfFull := full + "." + mfk
							if srcDisabled {
								isStored := mfp.Store != nil && *mfp.Store
								dvFalse := mfp.DocValues != nil && !*mfp.DocValues
								if !isStored && (dvFalse || mft == "text" || mft == "match_only_text" || mft == "annotated-text" || mft == "annotated_text" || mft == "geo_shape" || mft == "shape") {
									continue
								}
							}
							add(mfFull)
						}
					}
					if len(fp.Properties) > 0 {
						walkRaw(fp.Properties, full)
					}
				}
			}
			walkRaw(idxSchema.RawMapping.Properties, "")
		}
	}
	for rtName, rtProp := range runtimeDefs {
		if rtProp.IsCompositeRuntime() {
			continue
		}
		add(rtName)
	}
	sort.Strings(out)
	return out
}

func extractMetadataFieldR61Search(
	h HitRow,
	hitIdx string,
	field string,
	format string,
	isDocvalue bool,
	idxSchema *schema.IndexSchema,
) ([]any, bool, int, string, string) {
	switch field {
	case "_id":
		if isDocvalue {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception", "Field [_id] of type [_id] does not support doc_values"
		}
		if format != "" {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception", "error fetching [_id]: Field [_id] of type [_id] doesn't support formats."
		}
		return []any{h.ID}, true, 0, "", ""
	case "_index":
		if format != "" {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception", "error fetching [_index]: Field [_index] of type [_index] doesn't support formats."
		}
		return []any{hitIdx}, true, 0, "", ""
	case "_routing":
		if format != "" {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception", "error fetching [_routing]: Field [_routing] of type [_routing] doesn't support formats."
		}
		if h.Routing != "" {
			return []any{h.Routing}, true, 0, "", ""
		}
		return nil, true, 0, "", ""
	case "_version":
		if format != "" {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception", "error fetching [_version]: Field [_version] of type [_version] doesn't support formats."
		}
		ver := h.Version
		if ver <= 0 {
			ver = 1
		}
		return []any{ver}, true, 0, "", ""
	case "_seq_no":
		if !isDocvalue && h.SearchScope != nil && h.SearchScope.srv != nil && h.SearchScope.srv.hasExplicitTargetESVersion() {
			return nil, true, http.StatusInternalServerError, "unsupported_operation_exception", "Field [_seq_no] cannot be retrieved via [fields]; use [seq_no_primary_term] or [docvalue_fields] instead"
		}
		if format != "" {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception", "error fetching [_seq_no]: Field [_seq_no] of type [_seq_no] doesn't support formats."
		}
		seqNo := h.SeqNo
		if !h.HasSeqNo {
			if h.Version > 0 {
				seqNo = h.Version - 1
			} else {
				seqNo = 0
			}
		}
		return []any{seqNo}, true, 0, "", ""
	case "_primary_term":
		if !isDocvalue && h.SearchScope != nil && h.SearchScope.srv != nil && h.SearchScope.srv.hasExplicitTargetESVersion() {
			return nil, true, http.StatusInternalServerError, "unsupported_operation_exception", "Field [_primary_term] cannot be retrieved via [fields]; use [seq_no_primary_term] or [docvalue_fields] instead"
		}
		return []any{int64(1)}, true, 0, "", ""
	case "_tsid":
		if format != "" {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception", "error fetching [_tsid]: Field [_tsid] of type [_tsid] doesn't support formats."
		}
		if idxSchema != nil && strings.EqualFold(idxSchema.IndexMode, "time_series") {
			docMap := decodeHitDocMapRound60(h)
			row := map[string]any{}
			schema.PopulateTSDBColumnsForShred(idxSchema, docMap, row)
			if tsid, _ := row["__tsid"].(string); tsid != "" {
				return []any{tsid}, true, 0, "", ""
			}
		}
		return nil, true, 0, "", ""
	case "_ts_routing_hash":
		if format != "" {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception", "error fetching [_ts_routing_hash]: Field [_ts_routing_hash] of type [_ts_routing_hash] doesn't support formats."
		}
		if rh, ok := extractTSDBRoutingHashValueR63(h, hitIdx, idxSchema); ok {
			return []any{rh}, true, 0, "", ""
		}
		return nil, true, 0, "", ""
	case "_ignored":
		if format != "" {
			return nil, true, http.StatusBadRequest, "illegal_argument_exception", "error fetching [_ignored]: Field [_ignored] of type [_ignored] doesn't support formats."
		}
		ig := extractHitIgnoredFieldsR61Search(h, idxSchema)
		if len(ig) == 0 {
			return nil, true, 0, "", ""
		}
		res := make([]any, len(ig))
		for i, s := range ig {
			res[i] = s
		}
		return res, true, 0, "", ""
	}
	return nil, false, 0, "", ""
}

func emitSingleMatchedFieldIntoOutR61Search(
	h HitRow,
	hitIdx string,
	doc map[string]any,
	runtimeDoc map[string]any,
	runtimeDefs map[string]esast.FieldProperty,
	fieldName string,
	requestedPattern string,
	format string,
	isDocvalue bool,
	idxSchema *schema.IndexSchema,
	out map[string][]any,
) (int, string, string) {
	// Alias to metadata field (e.g. `idAlias -> _id`) when matched via `"*"`
	if idxSchema != nil {
		if b, ok := idxSchema.Fields[fieldName]; ok && b.AliasTarget != "" && strings.HasPrefix(b.AliasTarget, "_") {
			metaVals, handled, status, errT, errR := extractMetadataFieldR61Search(h, hitIdx, b.AliasTarget, format, isDocvalue, idxSchema)
			if handled {
				if status != 0 {
					return status, errT, errR
				}
				if len(metaVals) > 0 {
					out[fieldName] = metaVals
				}
				return 0, "", ""
			}
		}
	}

	// Resolve effective binding / type
	var b schema.FieldBinding
	hasBinding := false
	if idxSchema != nil {
		if directB, ok := idxSchema.Fields[fieldName]; ok {
			b = directB
			hasBinding = true
			if b.AliasTarget != "" {
				if targetB, okT := idxSchema.Fields[b.AliasTarget]; okT {
					b = targetB
					b.AliasTarget = directB.AliasTarget
				}
			}
		} else if fp, okRaw := lookupRawPropertyWithMultiFieldR61Search(idxSchema, fieldName); okRaw {
			b = schema.FieldBinding{
				ESFieldPath:         fieldName,
				ESType:              strings.ToLower(strings.TrimSpace(fp.Type)),
				Format:              fp.Format,
				Analyzer:            fp.Analyzer,
				LowercaseNormalizer: strings.EqualFold(fp.Normalizer, "lowercase"),
				IgnoreAbove:         fp.IgnoreAbove,
				IgnoreMalformed:     fp.IgnoreMalformed,
				Coerce:              fp.Coerce,
				ScalingFactor:       fp.ScalingFactor,
				NullValue:           fp.NullValue,
				ConstantValue:       fp.Value,
				HasConstantValue:    fp.Value != nil,
				DocValuesFalse:      fp.DocValues != nil && !*fp.DocValues,
				EnabledFalse:        fp.Enabled != nil && !*fp.Enabled,
			}
			hasBinding = true
		} else {
			// Check if `fieldName` is a dotted subkey under a `flattened` field!
			if flatRoot, subKey, okFlat := resolveFlattenedSubkeyR61Search(idxSchema, fieldName); okFlat {
				if format != "" {
					return http.StatusBadRequest, "illegal_argument_exception", formatUnsupportedErrorMsgR61Search(fieldName, requestedPattern, "flattened")
				}
				if strings.ContainsAny(subKey, "*?") && strings.ContainsAny(requestedPattern, "*?") {
					// Per `340_flattened.yml:232`, `fields: ["flattened.some*"]` wildcard on flattened subkey returns nothing!
					return 0, "", ""
				}
				flatVals := extractFlattenedSubkeyValuesR61Search(doc, flatRoot, subKey)
				if len(flatVals) > 0 {
					out[fieldName] = flatVals
				}
				return 0, "", ""
			}
		}
	}

	if rtProp, isRT := runtimeDefs[fieldName]; isRT {
		rtType := strings.ToLower(strings.TrimSpace(rtProp.Type))
		if rtType == "" {
			rtType = "keyword"
		}
		b = schema.FieldBinding{
			ESFieldPath: fieldName,
			ESType:      rtType,
			Format:      rtProp.Format,
		}
		hasBinding = true
	}

	if hasBinding && b.EnabledFalse {
		return 0, "", ""
	}

	esType := strings.ToLower(strings.TrimSpace(b.ESType))

	// Validate `docvalue_fields` capability
	if isDocvalue && hasBinding {
		if b.DocValuesFalse || esType == "text" || esType == "match_only_text" || esType == "annotated-text" || esType == "annotated_text" ||
			esType == "dense_vector" || esType == "sparse_vector" || esType == "percolator" || esType == "rank_feature" || esType == "rank_features" || esType == "completion" {
			return http.StatusBadRequest,
				"illegal_argument_exception",
				fmt.Sprintf("Can't load fielddata on [%s] because fielddata is unsupported on fields of type [%s]. Use doc values instead.", fieldName, esType)
		}
	}

	// Validate `format` parameter before extracting values (`330_fetch_fields.yml:892-975` fails even if field value is absent or present!)
	if format != "" && hasBinding && esType != "" {
		if status, errT, errR := validateFieldFetchFormatR61Search(fieldName, requestedPattern, esType, format); status != 0 {
			return status, errT, errR
		}
	}

	// Runtime field extraction from `runtimeDoc` (or fallback `doc`)
	rtDefProp, inRTDefs := runtimeDefs[fieldName]
	hasRTVal := false
	if runtimeDoc != nil {
		if _, ok := runtimeDoc[fieldName]; ok {
			hasRTVal = true
		} else if _, ok := lookupNestedMapPathR61Search(runtimeDoc, strings.Split(fieldName, ".")); ok {
			hasRTVal = true
		}
	}
	if inRTDefs && strings.EqualFold(strings.TrimSpace(rtDefProp.Type), "lookup") {
		if isDocvalue {
			return http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Fielddata is not supported on field [%s] of type [lookup]", fieldName)
		}
		if h.SearchScope != nil && h.SearchScope.srv != nil {
			reqCtx := h.SearchScope.ctx
			if reqCtx == nil {
				reqCtx = context.Background()
			}
			lVals, lSt, lErrT, lErrR := h.SearchScope.srv.resolveLookupRuntimeFieldFetchR62Search(reqCtx, doc, runtimeDoc, idxSchema, fieldName, rtDefProp)
			if lSt != 0 {
				return lSt, lErrT, lErrR
			}
			if len(lVals) > 0 {
				out[fieldName] = lVals
			}
		}
		return 0, "", ""
	}
	if inRTDefs || (!hasBinding && hasRTVal) {
		rtType := esType
		if inRTDefs && strings.TrimSpace(rtDefProp.Type) != "" {
			rtType = strings.ToLower(strings.TrimSpace(rtDefProp.Type))
		}
		if rtType == "geo_point" || rtType == "point" {
			fLower := strings.ToLower(strings.TrimSpace(format))
			if fLower == "use_field_mapping" {
				fLower = ""
			}
			if fLower != "" && fLower != "geojson" && fLower != "wkt" {
				return http.StatusBadRequest, "illegal_argument_exception", formatUnsupportedErrorMsgR61Search(fieldName, requestedPattern, rtType)
			}
			var pts [][2]float64
			if runtimeDoc != nil {
				if v, ok := runtimeDoc[fieldName]; ok && v != nil {
					pts = extractGeoPointsFromRawNodeR61Search(v)
				}
				if len(pts) == 0 && (!inRTDefs || rtDefProp.Script == nil) {
					pts = extractGeoPointsAtPathR62Search(runtimeDoc, strings.Split(fieldName, "."))
				}
			}
			if len(pts) == 0 && doc != nil && (!inRTDefs || rtDefProp.Script == nil) {
				if v, ok := doc[fieldName]; ok && v != nil {
					pts = extractGeoPointsFromRawNodeR61Search(v)
				}
				if len(pts) == 0 {
					pts = extractGeoPointsAtPathR62Search(doc, strings.Split(fieldName, "."))
				}
			}
			if len(pts) > 0 {
				formattedPts := make([]any, 0, len(pts))
				for _, pt := range pts {
					if fLower == "wkt" || (isDocvalue && fLower == "") {
						formattedPts = append(formattedPts, fmt.Sprintf("POINT (%s %s)", formatShortestFloatR61Search(pt[0]), formatShortestFloatR61Search(pt[1])))
					} else {
						formattedPts = append(formattedPts, map[string]any{
							"type":        "Point",
							"coordinates": []float64{pt[0], pt[1]},
						})
					}
				}
				out[fieldName] = formattedPts
			}
			return 0, "", ""
		}
		if rtType == "geo_shape" || rtType == "shape" {
			fLower := strings.ToLower(strings.TrimSpace(format))
			if fLower == "use_field_mapping" {
				fLower = ""
			}
			if fLower != "" && fLower != "geojson" && fLower != "wkt" {
				return http.StatusBadRequest, "illegal_argument_exception",
					fmt.Sprintf("Invalid format [%s] for [%s]: only [geojson] and [wkt] are supported", strings.TrimSpace(format), fieldName)
			}
			var rawShapes []any
			if runtimeDoc != nil {
				if v, ok := runtimeDoc[fieldName]; ok && v != nil {
					if arr, isArr := v.([]any); isArr {
						rawShapes = arr
					} else {
						rawShapes = []any{v}
					}
				} else if !inRTDefs || rtDefProp.Script == nil {
					if v, ok := lookupNestedMapPathR61Search(runtimeDoc, strings.Split(fieldName, ".")); ok && v != nil {
						if arr, isArr := v.([]any); isArr {
							rawShapes = arr
						} else {
							rawShapes = []any{v}
						}
					}
				}
			}
			if len(rawShapes) == 0 && doc != nil && (!inRTDefs || rtDefProp.Script == nil) {
				if v, ok := doc[fieldName]; ok && v != nil {
					if arr, isArr := v.([]any); isArr {
						rawShapes = arr
					} else {
						rawShapes = []any{v}
					}
				} else if v, ok := lookupNestedMapPathR61Search(doc, strings.Split(fieldName, ".")); ok && v != nil {
					if arr, isArr := v.([]any); isArr {
						rawShapes = arr
					} else {
						rawShapes = []any{v}
					}
				}
			}
			if len(rawShapes) > 0 {
				wantWKT := fLower == "wkt" || (isDocvalue && fLower == "")
				if formatted := formatGeoShapeValuesForFieldsR64(rawShapes, wantWKT); len(formatted) > 0 {
					out[fieldName] = formatted
				}
			}
			return 0, "", ""
		}
		var rawRTVals []any
		if runtimeDoc != nil {
			if v, ok := runtimeDoc[fieldName]; ok && v != nil {
				rawRTVals = flattenAnyToSliceR61Search(v)
			} else if !inRTDefs || rtDefProp.Script == nil {
				if v, ok := lookupNestedMapPathR61Search(runtimeDoc, strings.Split(fieldName, ".")); ok && v != nil {
					rawRTVals = flattenAnyToSliceR61Search(v)
				} else {
					rawRTVals = collectScalarValuesAtPath(runtimeDoc, strings.Split(fieldName, "."))
				}
			}
		}
		if len(rawRTVals) == 0 && doc != nil && (!inRTDefs || rtDefProp.Script == nil) {
			if v, ok := doc[fieldName]; ok && v != nil {
				rawRTVals = flattenAnyToSliceR61Search(v)
			} else if v, ok := lookupNestedMapPathR61Search(doc, strings.Split(fieldName, ".")); ok && v != nil {
				rawRTVals = flattenAnyToSliceR61Search(v)
			} else {
				rawRTVals = collectScalarValuesAtPath(doc, strings.Split(fieldName, "."))
			}
		}
		if len(rawRTVals) == 0 {
			return 0, "", ""
		}
		effSchemaForFmt := idxSchema
		if inRTDefs && !hasBinding {
			var synth schema.IndexSchema
			if idxSchema != nil {
				synth = *idxSchema
				synth.Fields = make(map[string]schema.FieldBinding, len(idxSchema.Fields)+1)
				for fk, fv := range idxSchema.Fields {
					synth.Fields[fk] = fv
				}
			} else {
				synth.Fields = make(map[string]schema.FieldBinding, 1)
			}
			synth.Fields[fieldName] = schema.FieldBinding{
				ESFieldPath:   fieldName,
				ESType:        rtType,
				Format:        rtDefProp.Format,
				IgnoreAbove:   rtDefProp.IgnoreAbove,
				Coerce:        rtDefProp.Coerce,
				ScalingFactor: rtDefProp.ScalingFactor,
				FromRuntime:   true,
				FromScript:    rtDefProp.Script != nil,
			}
			effSchemaForFmt = &synth
		}
		formatted, status, errT, errR := formatUnifiedFieldSliceR61Search(fieldName, requestedPattern, rawRTVals, format, isDocvalue, effSchemaForFmt)
		if status != 0 {
			return status, errT, errR
		}
		if len(formatted) > 0 {
			out[fieldName] = formatted
		}
		return 0, "", ""
	}

	// Whole `flattened` field (`fields: ["flattened"]` or `fields: ["flat*"]`)
	if hasBinding && esType == "flattened" {
		if isDocvalue {
			// `docvalue_fields` on whole `flattened` returns sorted leaf string values
			rawObj, ok := lookupNestedMapPathR61Search(doc, effectiveSourceSegsR61Search(fieldName, b))
			if !ok || rawObj == nil {
				return 0, "", ""
			}
			leaves := collectAllFlattenedScalarStringsR61Search(rawObj)
			if len(leaves) > 0 {
				out[fieldName] = leaves
			}
			return 0, "", ""
		}
		rawObj, ok := lookupNestedMapPathR61Search(doc, effectiveSourceSegsR61Search(fieldName, b))
		if !ok || rawObj == nil {
			return 0, "", ""
		}
		switch tv := rawObj.(type) {
		case map[string]any:
			if len(tv) > 0 {
				out[fieldName] = []any{tv}
			}
		case []any:
			var maps []any
			for _, elem := range tv {
				if m, okM := elem.(map[string]any); okM && len(m) > 0 {
					maps = append(maps, m)
				}
			}
			if len(maps) > 0 {
				out[fieldName] = maps
			}
		}
		return 0, "", ""
	}

	// `constant_keyword`: emits `[b.ConstantValue]` even when absent in `_source`!
	if hasBinding && esType == "constant_keyword" && b.HasConstantValue && b.ConstantValue != nil {
		out[fieldName] = []any{b.ConstantValue}
		return 0, "", ""
	}

	// Nested subfield handling (`fields` groups under `out[nestedRoot]` as per-element object maps; `docvalue_fields` flattens to `out[fieldName]`)
	if hasBinding && !isDocvalue {
		if nestedRoot, relField, okNested := resolveNestedFetchFieldR61Search(idxSchema, fieldName, b); okNested {
			return mergeNestedFieldIntoUnifiedOutR61Search(doc, nestedRoot, relField, fieldName, requestedPattern, format, idxSchema, out)
		}
	}

	// `geo_point` / `point` / `geo_shape` / `shape` structured or WKT formatting
	if hasBinding && (esType == "geo_point" || esType == "point" || esType == "geo_shape" || esType == "shape") {
		geoVals, status, errT, errR := extractFormattedSpatialFieldValuesR61Search(doc, fieldName, requestedPattern, b, format, isDocvalue)
		if status != 0 {
			return status, errT, errR
		}
		if len(geoVals) > 0 {
			out[fieldName] = geoVals
		}
		return 0, "", ""
	}

	if hasBinding {
		if rjVals, rjHandled, rjSt, rjErrT, rjErrR := extractRangeOrJoinFieldObjectsR62Search(doc, fieldName, b, esType, format, isDocvalue); rjHandled {
			if rjSt != 0 {
				return rjSt, rjErrT, rjErrR
			}
			if len(rjVals) > 0 {
				out[fieldName] = rjVals
			}
			return 0, "", ""
		}
	}

	if hasBinding && esType == "aggregate_metric_double" {
		if isDocvalue {
			return http.StatusBadRequest, "illegal_argument_exception",
				fmt.Sprintf("Can't load fielddata on [%s] because fielddata is unsupported on fields of type [%s]. Use doc values instead.", fieldName, esType)
		}
		rawObj, ok := lookupNestedMapPathR61Search(doc, effectiveSourceSegsR61Search(fieldName, b))
		if !ok || rawObj == nil {
			return 0, "", ""
		}
		normalizeAggMetricObj := func(m map[string]any) (map[string]any, bool) {
			if len(m) == 0 {
				return nil, false
			}
			res := make(map[string]any, len(m))
			allowed := make(map[string]bool, len(b.AggregateMetrics))
			for _, am := range b.AggregateMetrics {
				allowed[strings.ToLower(strings.TrimSpace(am))] = true
			}
			for mk, mv := range m {
				if len(allowed) > 0 && !allowed[strings.ToLower(mk)] {
					continue
				}
				if mv == nil {
					continue
				}
				switch tv := mv.(type) {
				case json.Number:
					if iv, err := tv.Int64(); err == nil {
						res[mk] = iv
					} else if fv, err := tv.Float64(); err == nil {
						res[mk] = fv
					} else {
						res[mk] = tv
					}
				default:
					res[mk] = mv
				}
			}
			if len(res) == 0 {
				return nil, false
			}
			return res, true
		}
		switch tv := rawObj.(type) {
		case map[string]any:
			if obj, okN := normalizeAggMetricObj(tv); okN {
				out[fieldName] = []any{obj}
			}
		case []any:
			var objs []any
			for _, elem := range tv {
				if m, okM := elem.(map[string]any); okM {
					if obj, okN := normalizeAggMetricObj(m); okN {
						objs = append(objs, obj)
					}
				}
			}
			if len(objs) > 0 {
				out[fieldName] = objs
			}
		}
		return 0, "", ""
	}

	// `token_count` multi-field or standalone field (`330_fetch_fields.yml:750-785`)
	if hasBinding && esType == "token_count" {
		segs := effectiveTokenCountSourceSegsR61Search(fieldName, b, idxSchema)
		rawVals := collectSchemaAwareScalarValues(doc, fieldName, segs, idxSchema)
		if len(rawVals) == 0 {
			return 0, "", ""
		}
		an := b.Analyzer
		if an == "" {
			an = "standard"
		}
		counts := make([]any, 0, len(rawVals))
		for _, rv := range rawVals {
			s := formatRawScalarStringR61Search(rv)
			toks := transpiler.TokenizeByAnalyzer(s, an)
			cnt := int64(len(toks))
			if format != "" {
				counts = append(counts, formatNumericWithDecimalPatternR61Search(float64(cnt), format))
			} else {
				counts = append(counts, cnt)
			}
		}
		if len(counts) > 0 {
			out[fieldName] = counts
		}
		return 0, "", ""
	}

	segs := effectiveSourceSegsR61Search(fieldName, b)
	if hasBinding && esType == "murmur3" {
		segs = effectiveTokenCountSourceSegsR61Search(fieldName, b, idxSchema)
	}
	rawVals := collectSchemaAwareScalarValues(doc, fieldName, segs, idxSchema)
	fromIndexTimeScript := false
	if idxSchema != nil && idxSchema.RawMapping != nil {
		if rawProp, okP := lookupRawPropertyWithMultiFieldR61Search(idxSchema, fieldName); okP && rawProp.Script != nil {
			if calcMap := evalIndexTimeMappedFieldsForHitR62Search(idxSchema, doc); len(calcMap) > 0 {
				if cv, okC := calcMap[fieldName]; okC && len(cv) > 0 {
					rawVals = cv
					fromIndexTimeScript = true
				}
			}
		} else if len(rawVals) == 0 && hasMappedPropertyScriptsR62Search(idxSchema.RawMapping.Properties) {
			if calcMap := evalIndexTimeMappedFieldsForHitR62Search(idxSchema, doc); len(calcMap) > 0 {
				if cv, okC := calcMap[fieldName]; okC && len(cv) > 0 {
					rawVals = cv
					fromIndexTimeScript = true
				}
			}
		}
	}
	if len(rawVals) == 0 {
		return 0, "", ""
	}
	if fromIndexTimeScript && !isDocvalue && format == "" && esType != "date" && esType != "date_nanos" && esType != "geo_point" && esType != "point" {
		// Index-time mapped `script` fields preserve script emission order on `fields` fetch (`13_keyword_calculated_at_index.yml`, `23_long_calculated_at_index.yml`)!
		out[fieldName] = append([]any(nil), rawVals...)
		return 0, "", ""
	}
	formatted, status, errT, errR := formatUnifiedFieldSliceR61Search(fieldName, requestedPattern, rawVals, format, isDocvalue, idxSchema)
	if status != 0 {
		return status, errT, errR
	}
	if isDocvalue && esType == "date" && strings.EqualFold(strings.TrimSpace(format), "epoch_millis") &&
		h.SearchScope != nil && h.SearchScope.srv != nil && h.SearchScope.srv.hasExplicitTargetESVersion() {
		for i, fv := range formatted {
			if iv, ok := fv.(int64); ok {
				formatted[i] = strconv.FormatInt(iv, 10)
			}
		}
	}
	if isDocvalue && esType == "date_nanos" && strings.EqualFold(strings.TrimSpace(format), "epoch_millis") &&
		(h.SearchScope == nil || h.SearchScope.srv == nil || !h.SearchScope.srv.hasExplicitTargetESVersion()) {
		for i, fv := range formatted {
			if sv, ok := fv.(string); ok {
				intPart := strings.SplitN(sv, ".", 2)[0]
				if iv, errP := strconv.ParseInt(intPart, 10, 64); errP == nil {
					formatted[i] = iv
				}
			}
		}
	}
	if fromIndexTimeScript && isDocvalue && len(formatted) > 1 && (esType == "keyword" || esType == "ip" || esType == "boolean") {
		dedup := make([]any, 0, len(formatted))
		for i, fv := range formatted {
			if i == 0 || fmt.Sprintf("%v", fv) != fmt.Sprintf("%v", formatted[i-1]) {
				dedup = append(dedup, fv)
			}
		}
		formatted = dedup
	}
	if len(formatted) > 0 {
		out[fieldName] = formatted
	}
	return 0, "", ""
}

func effectiveSourceSegsR61Search(fieldName string, b schema.FieldBinding) []string {
	if len(b.SourceJSONPath) > 0 {
		return b.SourceJSONPath
	}
	target := fieldName
	if b.AliasTarget != "" {
		target = b.AliasTarget
	}
	clean := strings.TrimSuffix(strings.TrimSuffix(target, ".keyword"), ".ngram")
	// If multi-field like `owner.raw` where `owner` is in `SourceJSONPath` or parent property, strip multi-field suffix when parent is scalar.
	return strings.Split(clean, ".")
}

func effectiveTokenCountSourceSegsR61Search(fieldName string, b schema.FieldBinding, idxSchema *schema.IndexSchema) []string {
	if len(b.SourceJSONPath) > 0 {
		return b.SourceJSONPath
	}
	if idxSchema != nil && idxSchema.RawMapping != nil {
		if dotIdx := strings.LastIndexByte(fieldName, '.'); dotIdx > 0 {
			parent := fieldName[:dotIdx]
			sub := fieldName[dotIdx+1:]
			if pfp, ok := lookupRawPropertyWithMultiFieldR61Search(idxSchema, parent); ok {
				if _, isSub := pfp.Fields[sub]; isSub {
					return strings.Split(parent, ".")
				}
			}
		}
	}
	return strings.Split(fieldName, ".")
}

func resolveFlattenedSubkeyR61Search(idxSchema *schema.IndexSchema, fieldPath string) (string, string, bool) {
	if idxSchema == nil || !strings.Contains(fieldPath, ".") {
		return "", "", false
	}
	parts := strings.Split(fieldPath, ".")
	for i := len(parts) - 1; i >= 1; i-- {
		cand := strings.Join(parts[:i], ".")
		if b, ok := idxSchema.Fields[cand]; ok && strings.EqualFold(b.ESType, "flattened") {
			return cand, strings.Join(parts[i:], "."), true
		}
	}
	return "", "", false
}

func extractFlattenedSubkeyValuesR61Search(doc map[string]any, flatRoot, subKey string) []any {
	rawObj, ok := lookupNestedMapPathR61Search(doc, strings.Split(flatRoot, "."))
	if !ok || rawObj == nil {
		return nil
	}
	vals := collectScalarValuesAtPath(rawObj, strings.Split(subKey, "."))
	if len(vals) == 0 {
		return nil
	}
	out := make([]any, 0, len(vals))
	for _, v := range vals {
		if v == nil {
			continue
		}
		out = append(out, formatRawScalarStringR61Search(v))
	}
	if len(out) > 1 {
		sort.Slice(out, func(i, j int) bool {
			return fmt.Sprintf("%v", out[i]) < fmt.Sprintf("%v", out[j])
		})
	}
	return out
}

func collectAllFlattenedScalarStringsR61Search(node any) []any {
	var strs []string
	var walk func(cur any)
	walk = func(cur any) {
		switch tv := cur.(type) {
		case map[string]any:
			for _, v := range tv {
				walk(v)
			}
		case []any:
			for _, v := range tv {
				walk(v)
			}
		case nil:
		default:
			strs = append(strs, formatRawScalarStringR61Search(tv))
		}
	}
	walk(node)
	if len(strs) == 0 {
		return nil
	}
	sort.Strings(strs)
	out := make([]any, len(strs))
	for i, s := range strs {
		out[i] = s
	}
	return out
}

func resolveNestedFetchFieldR61Search(idxSchema *schema.IndexSchema, fieldName string, b schema.FieldBinding) (string, string, bool) {
	if idxSchema == nil || len(idxSchema.NestedRoots) == 0 {
		return "", "", false
	}
	parts := strings.Split(fieldName, ".")
	// Resolve outermost nested root so doubly-nested structures (`user` -> `address`) nest recursively inside `out[user]`.
	for i := 1; i < len(parts); i++ {
		cand := strings.Join(parts[:i], ".")
		if idxSchema.NestedRoots[cand] != "" {
			return cand, strings.Join(parts[i:], "."), true
		}
	}
	if b.Kind == schema.StorageNestedSubfield && b.NestedPath != "" {
		rel := strings.TrimPrefix(fieldName, b.NestedPath+".")
		if rel != fieldName && rel != "" {
			return b.NestedPath, rel, true
		}
	}
	return "", "", false
}

func mergeNestedFieldIntoUnifiedOutR61Search(
	doc map[string]any,
	nestedRoot string,
	relField string,
	fullFieldName string,
	requestedPattern string,
	format string,
	idxSchema *schema.IndexSchema,
	out map[string][]any,
) (int, string, string) {
	return mergeNestedFieldWithFullPrefixR63Search(doc, nestedRoot, nestedRoot, relField, fullFieldName, requestedPattern, format, idxSchema, out)
}

func mergeNestedFieldWithFullPrefixR63Search(
	doc map[string]any,
	localKey string,
	fullNestedPrefix string,
	relField string,
	fullFieldName string,
	requestedPattern string,
	format string,
	idxSchema *schema.IndexSchema,
	out map[string][]any,
) (int, string, string) {
	children := extractNestedChildMapsPreservingOffsetsR61Search(doc, localKey)
	if len(children) == 0 {
		return 0, "", ""
	}
	var b schema.FieldBinding
	if idxSchema != nil {
		b = idxSchema.ResolveField(fullFieldName)
	}
	esType := strings.ToLower(strings.TrimSpace(b.ESType))

	existing := out[localKey]
	if existing != nil && len(existing) != len(children) {
		existing = nil
	}
	if existing == nil {
		existing = make([]any, len(children))
		for i := range children {
			existing[i] = make(map[string]any)
		}
	}

	// Check if `relField` itself crosses a child nested root (`user.address` under `user`)
	subNestedRel := ""
	subLeafRel := ""
	if idxSchema != nil && len(idxSchema.NestedRoots) > 0 && strings.Contains(relField, ".") {
		rParts := strings.Split(relField, ".")
		for i := 1; i < len(rParts); i++ {
			candSub := strings.Join(rParts[:i], ".")
			if idxSchema.NestedRoots[fullNestedPrefix+"."+candSub] != "" {
				subNestedRel = candSub
				subLeafRel = strings.Join(rParts[i:], ".")
				break
			}
		}
	}

	anyPopulated := false
	for idx, ch := range children {
		if ch == nil {
			continue
		}
		if subNestedRel != "" {
			em, _ := existing[idx].(map[string]any)
			if em == nil {
				em = make(map[string]any)
				existing[idx] = em
			}
			subOut := make(map[string][]any, 1)
			if prevSub, okP := em[subNestedRel].([]any); okP {
				subOut[subNestedRel] = prevSub
			}
			st, errT, errR := mergeNestedFieldWithFullPrefixR63Search(
				ch,
				subNestedRel,
				fullNestedPrefix+"."+subNestedRel,
				subLeafRel,
				fullFieldName,
				requestedPattern,
				format,
				idxSchema,
				subOut,
			)
			if st != 0 {
				return st, errT, errR
			}
			if len(subOut[subNestedRel]) > 0 {
				em[subNestedRel] = subOut[subNestedRel]
				anyPopulated = true
			}
			continue
		}
		var formatted []any
		if esType == "token_count" {
			srcSegs := strings.Split(relField, ".")
			if dotIdx := strings.LastIndexByte(relField, '.'); dotIdx > 0 {
				srcSegs = strings.Split(relField[:dotIdx], ".")
			}
			rawVals := collectScalarValuesAtPath(ch, srcSegs)
			an := b.Analyzer
			if an == "" {
				an = "standard"
			}
			for _, rv := range rawVals {
				cnt := int64(len(transpiler.TokenizeByAnalyzer(formatRawScalarStringR61Search(rv), an)))
				if format != "" {
					formatted = append(formatted, formatNumericWithDecimalPatternR61Search(float64(cnt), format))
				} else {
					formatted = append(formatted, cnt)
				}
			}
		} else if esType == "constant_keyword" && b.HasConstantValue && b.ConstantValue != nil {
			formatted = []any{b.ConstantValue}
		} else {
			defaultRelSegs := strings.Split(strings.TrimSuffix(strings.TrimSuffix(relField, ".keyword"), ".ngram"), ".")
			relSegs := defaultRelSegs
			if len(b.RelativeJSONPath) > 0 {
				relSegs = b.RelativeJSONPath
			}
			rawVals := collectScalarValuesAtPathWithNull(ch, relSegs, b.NullValue)
			if len(rawVals) == 0 && len(b.RelativeJSONPath) > 0 {
				rawVals = collectScalarValuesAtPathWithNull(ch, defaultRelSegs, b.NullValue)
			}
			if len(rawVals) > 0 {
				var status int
				var errT, errR string
				formatted, status, errT, errR = formatUnifiedFieldSliceR61Search(fullFieldName, requestedPattern, rawVals, format, false, idxSchema)
				if status != 0 {
					return status, errT, errR
				}
			}
		}
		if len(formatted) > 0 {
			em, _ := existing[idx].(map[string]any)
			if em == nil {
				em = make(map[string]any)
				existing[idx] = em
			}
			em[relField] = formatted
			anyPopulated = true
		}
	}
	if !anyPopulated && out[localKey] == nil {
		return 0, "", ""
	}
	// Preserve slot alignment in `existing` across subfields; `stripEmptyNestedMapsInFieldsOutR64`
	// strips unpopulated nested objects right before `extractUnifiedFieldsR61Search` returns.
	out[localKey] = existing
	return 0, "", ""
}

func formatUnsupportedErrorMsgR61Search(fieldName, requestedPattern, esType string) string {
	if strings.ContainsAny(requestedPattern, "*?") && requestedPattern != fieldName {
		return fmt.Sprintf("error fetching [%s] which matched [%s]: Field [%s] of type [%s] doesn't support formats.", fieldName, requestedPattern, fieldName, esType)
	}
	return fmt.Sprintf("error fetching [%s]: Field [%s] of type [%s] doesn't support formats.", fieldName, fieldName, esType)
}

func validateFieldFetchFormatR61Search(fieldName, requestedPattern, esType, format string) (int, string, string) {
	fTrim := strings.TrimSpace(format)
	if fTrim == "" || strings.EqualFold(fTrim, "use_field_mapping") {
		return 0, "", ""
	}
	switch strings.ToLower(strings.TrimSpace(esType)) {
	case "date", "date_nanos", "date_range":
		if !isValidESDateFetchFormatR61Search(fTrim) {
			return http.StatusBadRequest,
				"illegal_argument_exception",
				fmt.Sprintf("Invalid format: [%s]: Illegal pattern component", fTrim)
		}
		return 0, "", ""
	case "byte", "short", "integer", "long", "unsigned_long",
		"half_float", "float", "double", "scaled_float",
		"integer_range", "long_range", "float_range", "double_range",
		"token_count", "murmur3", "aggregate_metric_double":
		if !isValidESDecimalFetchFormatR61Search(fTrim) {
			return http.StatusBadRequest,
				"illegal_argument_exception",
				fmt.Sprintf("Malformed numeric format [%s] for field [%s]", fTrim, fieldName)
		}
		return 0, "", ""
	case "geo_point", "geo_shape", "point", "shape":
		switch strings.ToLower(fTrim) {
		case "geojson", "wkt":
			return 0, "", ""
		default:
			return http.StatusBadRequest,
				"illegal_argument_exception",
				fmt.Sprintf("Invalid format [%s] for [%s]: only [geojson] and [wkt] are supported", fTrim, fieldName)
		}
	default:
		return http.StatusBadRequest,
			"illegal_argument_exception",
			formatUnsupportedErrorMsgR61Search(fieldName, requestedPattern, esType)
	}
}

var validNamedESDateFormatsR61Search = map[string]bool{
	"epoch_millis":                             true,
	"epoch_second":                             true,
	"epoch_nanos":                              true,
	"iso8601":                                  true,
	"date_optional_time":                       true,
	"strict_date_optional_time":                true,
	"strict_date_optional_time_nanos":          true,
	"date_optional_time_nanos":                 true,
	"basic_date":                               true,
	"basic_date_time":                          true,
	"basic_date_time_no_millis":                true,
	"basic_ordinal_date":                       true,
	"basic_ordinal_date_time":                  true,
	"basic_ordinal_date_time_no_millis":        true,
	"basic_time":                               true,
	"basic_time_no_millis":                     true,
	"basic_t_time":                             true,
	"basic_t_time_no_millis":                   true,
	"basic_week_date":                          true,
	"strict_basic_week_date":                   true,
	"basic_week_date_time":                     true,
	"strict_basic_week_date_time":              true,
	"basic_week_date_time_no_millis":           true,
	"strict_basic_week_date_time_no_millis":    true,
	"date":                                     true,
	"strict_date":                              true,
	"date_hour":                                true,
	"strict_date_hour":                         true,
	"date_hour_minute":                         true,
	"strict_date_hour_minute":                  true,
	"date_hour_minute_second":                  true,
	"strict_date_hour_minute_second":           true,
	"date_hour_minute_second_fraction":         true,
	"strict_date_hour_minute_second_fraction":  true,
	"date_hour_minute_second_millis":           true,
	"strict_date_hour_minute_second_millis":    true,
	"date_time":                                true,
	"strict_date_time":                         true,
	"date_time_no_millis":                      true,
	"strict_date_time_no_millis":               true,
	"hour":                                     true,
	"strict_hour":                              true,
	"hour_minute":                              true,
	"strict_hour_minute":                       true,
	"hour_minute_second":                       true,
	"strict_hour_minute_second":                true,
	"hour_minute_second_fraction":              true,
	"strict_hour_minute_second_fraction":       true,
	"hour_minute_second_millis":                true,
	"strict_hour_minute_second_millis":         true,
	"ordinal_date":                             true,
	"strict_ordinal_date":                      true,
	"ordinal_date_time":                        true,
	"strict_ordinal_date_time":                 true,
	"ordinal_date_time_no_millis":              true,
	"strict_ordinal_date_time_no_millis":       true,
	"time":                                     true,
	"strict_time":                              true,
	"time_no_millis":                           true,
	"strict_time_no_millis":                    true,
	"t_time":                                   true,
	"strict_t_time":                            true,
	"t_time_no_millis":                         true,
	"strict_t_time_no_millis":                  true,
	"week_date":                                true,
	"strict_week_date":                         true,
	"week_date_time":                           true,
	"strict_week_date_time":                    true,
	"week_date_time_no_millis":                 true,
	"strict_week_date_time_no_millis":          true,
	"weekyear":                                 true,
	"strict_weekyear":                          true,
	"weekyear_week":                            true,
	"strict_weekyear_week":                     true,
	"weekyear_week_day":                        true,
	"strict_weekyear_week_day":                 true,
	"year":                                     true,
	"strict_year":                              true,
	"year_month":                               true,
	"strict_year_month":                        true,
	"year_month_day":                           true,
	"strict_year_month_day":                    true,
	"rfc1123":                                  true,
	"rfc822":                                   true,
	"strict_basic_date":                        true,
	"strict_basic_date_time":                   true,
	"strict_basic_date_time_no_millis":         true,
	"strict_basic_ordinal_date":                true,
	"strict_basic_ordinal_date_time":           true,
	"strict_basic_ordinal_date_time_no_millis": true,
	"strict_basic_time":                        true,
	"strict_basic_time_no_millis":              true,
}

func isValidESDateFetchFormatR61Search(format string) bool {
	parts := strings.Split(format, "||")
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			return false
		}
		if validNamedESDateFormatsR61Search[strings.ToLower(p)] {
			continue
		}
		// Validate Java DateTimeFormatter pattern characters and balanced quotes.
		inQuote := false
		hasToken := false
		for i := 0; i < len(p); i++ {
			ch := p[i]
			if ch == '\'' {
				if i+1 < len(p) && p[i+1] == '\'' {
					i++
					continue
				}
				inQuote = !inQuote
				continue
			}
			if inQuote {
				continue
			}
			if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') {
				switch ch {
				case 'G', 'u', 'y', 'Y', 'Q', 'q', 'M', 'L', 'w', 'W', 'd', 'D', 'F', 'g',
					'E', 'e', 'c', 'a', 'h', 'H', 'k', 'K', 'm', 's', 'S', 'A', 'n', 'N',
					'V', 'z', 'O', 'X', 'x', 'Z', 'p', 'T':
					hasToken = true
				default:
					return false
				}
			}
		}
		if inQuote || !hasToken {
			return false
		}
	}
	return true
}

func isValidESDecimalFetchFormatR61Search(format string) bool {
	subPatterns := strings.Split(format, ";")
	if len(subPatterns) > 2 {
		return false
	}
	for _, sp := range subPatterns {
		p := strings.TrimSpace(sp)
		if p == "" {
			return false
		}
		inQuote := false
		dotCount := 0
		hasDigitPlaceholder := false
		for _, ch := range p {
			if ch == '\'' {
				inQuote = !inQuote
				continue
			}
			if inQuote {
				continue
			}
			switch ch {
			case '0', '#':
				hasDigitPlaceholder = true
			case '.':
				dotCount++
				if dotCount > 1 {
					return false
				}
			case ',', '-', '+', '%', 'E', '\u2030', '\u00a4', ' ':
			default:
				// Reject invalid unquoted format syntax such as multiple random symbols
				if ch == '[' || ch == ']' || ch == '{' || ch == '}' {
					return false
				}
			}
		}
		if inQuote || !hasDigitPlaceholder {
			return false
		}
	}
	return true
}

func formatNumericWithDecimalPatternR61Search(val float64, pattern string) string {
	p := strings.TrimSpace(strings.Split(pattern, ";")[0])
	isPercent := strings.Contains(p, "%")
	if isPercent {
		val *= 100.0
	}
	decimals := 0
	minIntDigits := 0
	if dotIdx := strings.IndexByte(p, '.'); dotIdx >= 0 {
		intPart := p[:dotIdx]
		fracPart := p[dotIdx+1:]
		for i := 0; i < len(intPart); i++ {
			if intPart[i] == '0' {
				minIntDigits++
			}
		}
		maxFrac := 0
		minFrac := 0
		for i := 0; i < len(fracPart); i++ {
			switch fracPart[i] {
			case '0':
				minFrac++
				maxFrac++
			case '#':
				maxFrac++
			}
		}
		decimals = maxFrac
		s := fmt.Sprintf("%.*f", decimals, val)
		if maxFrac > minFrac && strings.Contains(s, ".") {
			for len(s) > 0 && s[len(s)-1] == '0' {
				dotPos := strings.IndexByte(s, '.')
				if len(s)-1-dotPos <= minFrac {
					break
				}
				s = s[:len(s)-1]
			}
			s = strings.TrimSuffix(s, ".")
		}
		if minIntDigits > 1 {
			neg := strings.HasPrefix(s, "-")
			unsigned := strings.TrimPrefix(s, "-")
			curIntLen := len(unsigned)
			if dp := strings.IndexByte(unsigned, '.'); dp >= 0 {
				curIntLen = dp
			}
			if curIntLen < minIntDigits {
				pad := strings.Repeat("0", minIntDigits-curIntLen)
				if neg {
					s = "-" + pad + unsigned
				} else {
					s = pad + unsigned
				}
			}
		}
		if isPercent {
			s += "%"
		}
		return s
	}
	for i := 0; i < len(p); i++ {
		if p[i] == '0' {
			minIntDigits++
		}
	}
	rounded := int64(math.Round(val))
	var s string
	if minIntDigits > 1 {
		if rounded < 0 {
			s = fmt.Sprintf("-%0*d", minIntDigits, -rounded)
		} else {
			s = fmt.Sprintf("%0*d", minIntDigits, rounded)
		}
	} else {
		s = strconv.FormatInt(rounded, 10)
	}
	if isPercent {
		s += "%"
	}
	return s
}

func extractFormattedSpatialFieldValuesR61Search(
	doc map[string]any,
	fieldName string,
	requestedPattern string,
	b schema.FieldBinding,
	format string,
	isDocvalue bool,
) ([]any, int, string, string) {
	esType := strings.ToLower(strings.TrimSpace(b.ESType))
	fLower := strings.ToLower(strings.TrimSpace(format))
	if fLower == "use_field_mapping" {
		fLower = ""
	}
	if fLower != "" && fLower != "geojson" && fLower != "wkt" {
		return nil, http.StatusBadRequest, "illegal_argument_exception", formatUnsupportedErrorMsgR61Search(fieldName, requestedPattern, esType)
	}
	segs := effectiveSourceSegsR61Search(fieldName, b)
	rawNode, exists := lookupNestedMapPathR61Search(doc, segs)
	if !exists || rawNode == nil {
		return nil, 0, "", ""
	}
	if esType == "geo_point" || esType == "point" {
		pts := extractGeoPointsFromRawNodeR61Search(rawNode)
		if len(pts) == 0 {
			return nil, 0, "", ""
		}
		out := make([]any, 0, len(pts))
		for _, pt := range pts {
			if fLower == "wkt" || (isDocvalue && fLower == "") {
				if isDocvalue && fLower == "" {
					out = append(out, fmt.Sprintf("POINT (%s %s)", formatShortestFloatR61Search(pt[0]), formatShortestFloatR61Search(pt[1])))
				} else {
					out = append(out, fmt.Sprintf("POINT (%s %s)", formatShortestFloatR61Search(pt[0]), formatShortestFloatR61Search(pt[1])))
				}
			} else {
				out = append(out, map[string]any{
					"type":        "Point",
					"coordinates": []float64{pt[0], pt[1]},
				})
			}
		}
		return out, 0, "", ""
	}
	// `geo_shape` / `shape`
	wantWKT := fLower == "wkt"
	var rawShapes []any
	if arr, ok := rawNode.([]any); ok {
		rawShapes = arr
	} else if rawNode != nil {
		rawShapes = []any{rawNode}
	}
	if formatted := formatGeoShapeValuesForFieldsR64(rawShapes, wantWKT); len(formatted) > 0 {
		return formatted, 0, "", ""
	}
	if arr, ok := rawNode.([]any); ok {
		conv := make([]any, 0, len(arr))
		for _, el := range arr {
			conv = append(conv, convertSpatialWKTAndGeoJSONR63(el, wantWKT))
		}
		return conv, 0, "", ""
	}
	return []any{convertSpatialWKTAndGeoJSONR63(rawNode, wantWKT)}, 0, "", ""
}

func extractGeoPointsFromRawNodeR61Search(raw any) [][2]float64 {
	if raw == nil {
		return nil
	}
	// Check `[lon, lat]` numeric array first!
	if arr, isArr := raw.([]any); isArr {
		if len(arr) == 2 {
			lon, okLon := parseFiniteFloatFromAnyR61Search(arr[0], true)
			lat, okLat := parseFiniteFloatFromAnyR61Search(arr[1], true)
			if okLon && okLat {
				return [][2]float64{{lon, lat}}
			}
		}
		var out [][2]float64
		for _, elem := range arr {
			out = append(out, extractGeoPointsFromRawNodeR61Search(elem)...)
		}
		return out
	}
	lat, lon, err := esast.ParseGeoPoint(raw)
	if err == nil {
		return [][2]float64{{lon, lat}}
	}
	return nil
}

func formatShortestFloatR61Search(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func formatUnifiedFieldSliceR61Search(
	fieldName string,
	requestedPattern string,
	vals []any,
	format string,
	isDocvalue bool,
	idxSchema *schema.IndexSchema,
) ([]any, int, string, string) {
	var b schema.FieldBinding
	hasBinding := false
	if idxSchema != nil {
		if db, ok := idxSchema.Fields[fieldName]; ok {
			b = db
			hasBinding = true
			if b.AliasTarget != "" {
				if tb, okT := idxSchema.Fields[b.AliasTarget]; okT {
					b = tb
				}
			}
		} else if fp, okRaw := lookupRawPropertyWithMultiFieldR61Search(idxSchema, fieldName); okRaw {
			b = schema.FieldBinding{
				ESFieldPath:         fieldName,
				ESType:              strings.ToLower(strings.TrimSpace(fp.Type)),
				Format:              fp.Format,
				LowercaseNormalizer: strings.EqualFold(fp.Normalizer, "lowercase"),
				IgnoreAbove:         fp.IgnoreAbove,
				IgnoreMalformed:     fp.IgnoreMalformed,
				Coerce:              fp.Coerce,
				ScalingFactor:       fp.ScalingFactor,
			}
			hasBinding = true
		}
	}

	esType := strings.ToLower(strings.TrimSpace(b.ESType))
	if esType == "" && strings.TrimSuffix(fieldName, ".keyword") == "@timestamp" {
		esType = "date"
	}
	wasUseFieldMapping := strings.EqualFold(strings.TrimSpace(format), "use_field_mapping")
	if wasUseFieldMapping {
		format = ""
	}
	if format != "" && esType != "" {
		if status, errT, errR := validateFieldFetchFormatR61Search(fieldName, requestedPattern, esType, format); status != 0 {
			return nil, status, errT, errR
		}
	}
	effDateFormat := format
	if effDateFormat == "" && strings.TrimSpace(b.Format) != "" {
		firstMappedFmt := strings.ToLower(strings.TrimSpace(strings.Split(b.Format, "||")[0]))
		if wasUseFieldMapping || (firstMappedFmt != "epoch_millis" && firstMappedFmt != "epoch_second" && firstMappedFmt != "epoch_nanos") {
			effDateFormat = b.Format
		}
	}

	ignoreMalformed := hasBinding && b.IgnoreMalformed != nil && *b.IgnoreMalformed
	coerce := !hasBinding || b.EffectiveCoerceBool()
	out := make([]any, 0, len(vals))

	for _, rawV := range vals {
		if rawV == nil {
			continue
		}
		if hasBinding && b.IgnoreAbove > 0 {
			if s, ok := rawV.(string); ok && utf8.RuneCountInString(s) > b.IgnoreAbove {
				continue
			}
		}

		switch esType {
		case "date_nanos":
			ns, ok := parseEpochNanosExactR61Search(rawV, b.Format)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			out = append(out, formatDateNanosExactR61Search(ns, effDateFormat))

		case "date":
			ms, ok := parseEpochMillisExactR61Search(rawV, b.Format)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			out = append(out, formatDateMillisExactR61Search(ms, effDateFormat))

		case "long":
			iv, ok := parseExactInt64R61Search(rawV, coerce)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			if format != "" {
				out = append(out, formatNumericWithDecimalPatternR61Search(float64(iv), format))
			} else {
				out = append(out, iv)
			}

		case "unsigned_long":
			if strV, isStr := rawV.(string); isStr && strings.TrimSpace(strV) == "" {
				if coerce && hasBinding && b.NullValue != nil {
					rawV = b.NullValue
				} else {
					continue
				}
			}
			uVal, asInt64, ok := parseExactUint64R61Search(rawV, coerce)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			if format != "" {
				out = append(out, formatNumericWithDecimalPatternR61Search(float64(uVal), format))
			} else if asInt64 {
				out = append(out, int64(uVal)) // #nosec G115 -- asInt64 guarantees uVal <= math.MaxInt64
			} else {
				out = append(out, uVal)
			}

		case "integer", "short", "byte":
			iv, ok := parseExactInt64R61Search(rawV, coerce)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			switch esType {
			case "byte":
				if iv < math.MinInt8 || iv > math.MaxInt8 {
					if ignoreMalformed {
						continue
					}
				}
			case "short":
				if iv < math.MinInt16 || iv > math.MaxInt16 {
					if ignoreMalformed {
						continue
					}
				}
			case "integer":
				if iv < math.MinInt32 || iv > math.MaxInt32 {
					if ignoreMalformed {
						continue
					}
				}
			}
			if format != "" {
				out = append(out, formatNumericWithDecimalPatternR61Search(float64(iv), format))
			} else {
				out = append(out, iv)
			}

		case "float":
			fv, ok := parseFiniteFloatFromAnyR61Search(rawV, coerce)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			f32 := float32(fv)
			if math.IsInf(float64(f32), 0) || math.IsNaN(float64(f32)) {
				continue
			}
			rounded, _ := strconv.ParseFloat(strconv.FormatFloat(float64(f32), 'g', -1, 32), 64)
			if format != "" {
				out = append(out, formatNumericWithDecimalPatternR61Search(rounded, format))
			} else {
				out = append(out, rounded)
			}

		case "half_float":
			fv, ok := parseFiniteFloatFromAnyR61Search(rawV, coerce)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			hf := painless.QuantizeHalfFloat(fv)
			if math.IsInf(float64(hf), 0) || math.IsNaN(float64(hf)) {
				continue
			}
			rounded, _ := strconv.ParseFloat(strconv.FormatFloat(float64(hf), 'g', -1, 32), 64)
			if format != "" {
				out = append(out, formatNumericWithDecimalPatternR61Search(rounded, format))
			} else {
				out = append(out, rounded)
			}

		case "scaled_float":
			fv, ok := parseFiniteFloatFromAnyR61Search(rawV, coerce)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			if b.ScalingFactor > 0 {
				fv = math.Round(fv*b.ScalingFactor) / b.ScalingFactor
			}
			if format != "" {
				out = append(out, formatNumericWithDecimalPatternR61Search(fv, format))
			} else {
				out = append(out, fv)
			}

		case "double":
			fv, ok := parseFiniteFloatFromAnyR61Search(rawV, coerce)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			if format != "" {
				out = append(out, formatNumericWithDecimalPatternR61Search(fv, format))
			} else {
				out = append(out, fv)
			}

		case "boolean":
			bv, ok := parseStrictESBoolR61Search(rawV)
			if !ok {
				if ignoreMalformed {
					continue
				}
				continue
			}
			out = append(out, bv)

		case "ip":
			ipStr := strings.TrimSpace(formatRawScalarStringR61Search(rawV))
			addr, err := netip.ParseAddr(ipStr)
			if err != nil {
				if ignoreMalformed {
					continue
				}
				continue
			}
			out = append(out, addr.Unmap().String())

		case "version", "keyword", "wildcard":
			s := formatRawScalarStringR61Search(rawV)
			if hasBinding && b.EffectiveLowercase(strings.HasSuffix(fieldName, ".keyword")) {
				s = strings.ToLower(s)
			}
			out = append(out, s)

		case "murmur3":
			if !isDocvalue {
				out = append(out, rawV)
				continue
			}
			hv := painless.ComputePainlessMurmur3Hash(formatRawScalarStringR61Search(rawV))
			if format != "" {
				out = append(out, formatNumericWithDecimalPatternR61Search(float64(hv), format))
			} else {
				out = append(out, hv)
			}

		default:
			if jn, ok := rawV.(json.Number); ok {
				s := jn.String()
				if !strings.ContainsAny(s, ".eE") {
					if iv, err := jn.Int64(); err == nil {
						out = append(out, iv)
						continue
					}
					if uv, err := strconv.ParseUint(s, 10, 64); err == nil {
						out = append(out, uv)
						continue
					}
				}
				if fv, err := jn.Float64(); err == nil {
					out = append(out, fv)
					continue
				}
			}
			out = append(out, rawV)
		}
	}

	// Sort scalar multi-values in `fields` / `docvalue_fields` for doc_values-backed scalar types when > 1 value
	// (matching ES doc_values ordinal/numeric ordering in `330_fetch_fields.yml`!).
	if len(out) > 1 && shouldSortFetchedFieldValuesR61Search(esType, isDocvalue) {
		sortFetchedScalarSliceR61Search(out)
	}
	return out, 0, "", ""
}

func shouldSortFetchedFieldValuesR61Search(esType string, isDocvalue bool) bool {
	if isDocvalue {
		return true
	}
	switch esType {
	case "byte", "short", "integer", "long", "unsigned_long",
		"half_float", "float", "double", "scaled_float",
		"boolean", "keyword", "wildcard":
		return true
	default:
		return false
	}
}

func sortFetchedScalarSliceR61Search(vals []any) {
	sort.SliceStable(vals, func(i, j int) bool {
		switch ai := vals[i].(type) {
		case int64:
			if aj, ok := vals[j].(int64); ok {
				return ai < aj
			}
		case uint64:
			if aj, ok := vals[j].(uint64); ok {
				return ai < aj
			}
		case float64:
			if aj, ok := vals[j].(float64); ok {
				return ai < aj
			}
		case bool:
			if aj, ok := vals[j].(bool); ok {
				return !ai && aj
			}
		case string:
			if aj, ok := vals[j].(string); ok {
				return ai < aj
			}
		}
		return fmt.Sprintf("%v", vals[i]) < fmt.Sprintf("%v", vals[j])
	})
}

func parseExactInt64R61Search(v any, coerce bool) (int64, bool) {
	switch tv := v.(type) {
	case int:
		return int64(tv), true
	case int64:
		return tv, true
	case uint64:
		if tv <= math.MaxInt64 {
			return int64(tv), true
		}
		return 0, false
	case json.Number:
		s := strings.TrimSpace(tv.String())
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, true
		}
		if !coerce {
			return 0, false
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			if fv >= -9223372036854775808.0 && fv < 9223372036854775808.0 {
				return int64(math.Trunc(fv)), true
			}
		}
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		if !coerce && tv != math.Trunc(tv) {
			return 0, false
		}
		if tv >= -9223372036854775808.0 && tv < 9223372036854775808.0 {
			return int64(math.Trunc(tv)), true
		}
	case string:
		if !coerce {
			return 0, false
		}
		s := strings.TrimSpace(tv)
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv, true
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
			if fv >= -9223372036854775808.0 && fv < 9223372036854775808.0 {
				return int64(math.Trunc(fv)), true
			}
		}
	}
	return 0, false
}

func parseExactUint64R61Search(v any, coerce bool) (uint64, bool, bool) {
	switch tv := v.(type) {
	case uint64:
		return tv, tv <= math.MaxInt64, true
	case int:
		if tv < 0 {
			return 0, false, false
		}
		u := uint64(tv)
		return u, true, true
	case int64:
		if tv < 0 {
			return 0, false, false
		}
		u := uint64(tv)
		return u, true, true
	case json.Number:
		s := strings.TrimSpace(tv.String())
		if uv, err := strconv.ParseUint(s, 10, 64); err == nil {
			return uv, uv <= math.MaxInt64, true
		}
		if coerce {
			if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && fv >= 0 && fv < 18446744073709551616.0 {
				uv := uint64(math.Trunc(fv))
				return uv, uv <= math.MaxInt64, true
			}
		}
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) || tv < 0 || tv >= 18446744073709551616.0 {
			return 0, false, false
		}
		if !coerce && tv != math.Trunc(tv) {
			return 0, false, false
		}
		uv := uint64(math.Trunc(tv))
		return uv, uv <= math.MaxInt64, true
	case string:
		if !coerce {
			return 0, false, false
		}
		s := strings.TrimSpace(tv)
		if uv, err := strconv.ParseUint(s, 10, 64); err == nil {
			return uv, uv <= math.MaxInt64, true
		}
	}
	return 0, false, false
}

func parseFiniteFloatFromAnyR61Search(v any, coerce bool) (float64, bool) {
	switch tv := v.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return tv, true
	case float32:
		f := float64(tv)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case int:
		return float64(tv), true
	case int64:
		return float64(tv), true
	case uint64:
		return float64(tv), true
	case json.Number:
		f, err := tv.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case string:
		if !coerce {
			return 0, false
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(tv), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	}
	return 0, false
}

func parseStrictESBoolR61Search(v any) (bool, bool) {
	switch tv := v.(type) {
	case bool:
		return tv, true
	case string:
		switch strings.ToLower(strings.TrimSpace(tv)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func parseEpochNanosExactR61Search(v any, mappedFormat string) (int64, bool) {
	fmtLower := strings.ToLower(strings.TrimSpace(mappedFormat))
	isExplicitNanos := strings.Contains(fmtLower, "epoch_nanos")
	isExplicitSeconds := strings.Contains(fmtLower, "epoch_second") && !strings.Contains(fmtLower, "epoch_millis") && !isExplicitNanos

	scaleInt := func(iv int64) int64 {
		if isExplicitNanos {
			return iv
		}
		if isExplicitSeconds && iv > -1e11 && iv < 1e11 {
			return iv * 1_000_000_000
		}
		// Heuristic matching ES default `strict_date_optional_time_nanos||epoch_millis`:
		// epoch_millis is ~1.7e12; epoch_nanos is ~1.7e18 (`|iv| >= 1e15` -> already nanos; otherwise millis -> *1_000_000).
		if iv >= 1_000_000_000_000_000 || iv <= -1_000_000_000_000_000 {
			return iv
		}
		return iv * 1_000_000
	}

	switch tv := v.(type) {
	case int64:
		return scaleInt(tv), true
	case int:
		return scaleInt(int64(tv)), true
	case json.Number:
		s := strings.TrimSpace(tv.String())
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return scaleInt(iv), true
		}
		return schema.ParseESDateWithFormatToEpochNanos(s, mappedFormat, time.Now().UTC())
	case string:
		s := strings.TrimSpace(tv)
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			if isExplicitNanos || iv >= 1_000_000_000_000_000 || iv <= -1_000_000_000_000_000 {
				return scaleInt(iv), true
			}
		}
		return schema.ParseESDateWithFormatToEpochNanos(s, mappedFormat, time.Now().UTC())
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return scaleInt(int64(tv)), true
	}
	return 0, false
}

func formatDateNanosExactR61Search(ns int64, requestedFormat string) any {
	eff := strings.TrimSpace(strings.Split(requestedFormat, "||")[0])
	switch strings.ToLower(eff) {
	case "", "strict_date_optional_time_nanos", "date_optional_time_nanos":
		tUTC := epochNanosToUTCTimeRound58(ns)
		rem := ns % 1_000_000_000
		if rem < 0 {
			rem += 1_000_000_000
		}
		if rem%1_000_000 == 0 {
			return tUTC.Format("2006-01-02T15:04:05.000Z")
		}
		if rem%1_000 == 0 {
			return tUTC.Format("2006-01-02T15:04:05.000000Z")
		}
		return tUTC.Format("2006-01-02T15:04:05.000000000Z")
	case "epoch_nanos":
		return ns
	case "epoch_millis":
		ms := ns / 1_000_000
		rem := ns % 1_000_000
		if rem < 0 {
			ms--
			rem += 1_000_000
		}
		if rem != 0 {
			return fmt.Sprintf("%d.%06d", ms, rem)
		}
		return strconv.FormatInt(ms, 10)
	case "epoch_second":
		sec := ns / 1_000_000_000
		if ns < 0 && ns%1_000_000_000 != 0 {
			sec--
		}
		return sec
	case "strict_date_optional_time", "date_optional_time", "date_time", "strict_date_time", "iso8601":
		return epochNanosToUTCTimeRound58(ns).Format("2006-01-02T15:04:05.000Z")
	default:
		if ns == 0 {
			tm := time.Unix(0, 0).UTC()
			if strings.Contains(eff, "SSSSSSSSS") || strings.Contains(eff, "nnnnnnnnn") {
				return transpiler.FormatESDateWithNamedOrJavaPattern(0, 0, strings.ReplaceAll(eff, "SSSSSSSSS", "000000000"), time.UTC)
			}
			_ = tm
		}
		return transpiler.FormatESDateWithNamedOrJavaPattern(0, ns, eff, time.UTC)
	}
}

func parseEpochMillisExactR61Search(v any, mappedFormat string) (int64, bool) {
	fmtLower := strings.ToLower(strings.TrimSpace(mappedFormat))
	isExplicitSeconds := strings.Contains(fmtLower, "epoch_second") && !strings.Contains(fmtLower, "epoch_millis")
	switch tv := v.(type) {
	case int64:
		if isExplicitSeconds {
			return tv * 1000, true
		}
		return tv, true
	case int:
		if isExplicitSeconds {
			return int64(tv) * 1000, true
		}
		return int64(tv), true
	case json.Number:
		s := strings.TrimSpace(tv.String())
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			if isExplicitSeconds {
				return iv * 1000, true
			}
			return iv, true
		}
		return schema.ParseESDateWithFormatToEpochMillis(s, mappedFormat, time.Now().UTC())
	case string:
		return schema.ParseESDateWithFormatToEpochMillis(strings.TrimSpace(tv), mappedFormat, time.Now().UTC())
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		if isExplicitSeconds {
			return int64(math.Round(tv * 1000.0)), true
		}
		return int64(tv), true
	}
	return 0, false
}

func formatDateMillisExactR61Search(ms int64, requestedFormat string) any {
	eff := strings.TrimSpace(strings.Split(requestedFormat, "||")[0])
	switch strings.ToLower(eff) {
	case "", "strict_date_optional_time", "date_optional_time", "strict_date_optional_time_nanos", "date_optional_time_nanos":
		return epochNanosToUTCTimeRound58(ms * 1_000_000).Format("2006-01-02T15:04:05.000Z")
	case "epoch_millis":
		return ms
	case "epoch_nanos":
		return ms * 1_000_000
	case "epoch_second":
		sec := ms / 1000
		if ms < 0 && ms%1000 != 0 {
			sec--
		}
		return sec
	default:
		return transpiler.FormatESDateWithNamedOrJavaPattern(ms, 0, eff, time.UTC)
	}
}

func formatRawScalarStringR61Search(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case json.Number:
		return tv.String()
	case float64:
		if tv == math.Trunc(tv) && math.Abs(tv) < 1e16 {
			return strconv.FormatInt(int64(tv), 10)
		}
		return strconv.FormatFloat(tv, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", v)
	}
}

func flattenAnyToSliceR61Search(v any) []any {
	if v == nil {
		return nil
	}
	if arr, ok := v.([]any); ok {
		var out []any
		for _, elem := range arr {
			out = append(out, flattenAnyToSliceR61Search(elem)...)
		}
		return out
	}
	return []any{v}
}

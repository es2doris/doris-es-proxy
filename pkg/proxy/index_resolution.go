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
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func (s *Server) resolveTargetIndices(pattern string) []string {
	out, _ := s.resolveTargetIndicesWithFilters(pattern)
	return out
}

func (s *Server) resolveTargetIndicesWithFilters(pattern string) ([]string, map[string]*esast.Query) {
	return s.resolveTargetIndicesWithOptions(pattern, false)
}

func (s *Server) resolveTargetIndicesWithOptions(pattern string, includeHidden bool) ([]string, map[string]*esast.Query) {
	out, filters := s.resolveTargetIndicesWithOptionsOnce(pattern, includeHidden)
	if len(out) == 0 {
		_ = s.syncCatalogFromBackend(context.Background())
		out, filters = s.resolveTargetIndicesWithOptionsOnce(pattern, includeHidden)
	}
	return out, filters
}

func (s *Server) applySearchRoutingToAliasFilters(rawIndexPattern string, targets []string, reqRouting string, aliasFilters map[string]*esast.Query) map[string]*esast.Query {
	reqRouting = strings.TrimSpace(reqRouting)
	var reqRoutingVals []string
	if reqRouting != "" {
		for _, p := range strings.Split(reqRouting, ",") {
			if p = strings.TrimSpace(p); p != "" {
				reqRoutingVals = append(reqRoutingVals, p)
			}
		}
	}

	s.mu.RLock()
	aliasRoutingsByIdx := make(map[string][]string)
	directNoAliasRouting := make(map[string]bool)
	if len(reqRoutingVals) == 0 && rawIndexPattern != "" && rawIndexPattern != "_all" && rawIndexPattern != "*" {
		for _, part := range strings.Split(rawIndexPattern, ",") {
			part = strings.TrimSpace(part)
			if part == "" || strings.HasPrefix(part, "-") {
				continue
			}
			if part == "_all" || part == "*" {
				for _, t := range targets {
					directNoAliasRouting[t] = true
				}
				continue
			}
			for _, t := range targets {
				if matchWildcardPattern(part, t) {
					directNoAliasRouting[t] = true
				}
			}
			for alias, aTargets := range s.aliases {
				if matchWildcardPattern(part, alias) {
					metaByIdx := s.aliasMeta[alias]
					for _, t := range aTargets {
						var sr string
						if metaByIdx != nil {
							sr = strings.TrimSpace(metaByIdx[t].SearchRouting)
							if sr == "" {
								sr = strings.TrimSpace(metaByIdx[t].Routing)
							}
						}
						if sr == "" {
							directNoAliasRouting[t] = true
						} else {
							for _, rv := range strings.Split(sr, ",") {
								if rv = strings.TrimSpace(rv); rv != "" {
									aliasRoutingsByIdx[t] = append(aliasRoutingsByIdx[t], rv)
								}
							}
						}
					}
				}
			}
		}
	}

	routingRestrictions := make(map[string]map[string]bool)
	for _, t := range targets {
		if len(reqRoutingVals) > 0 {
			set := make(map[string]bool, len(reqRoutingVals))
			for _, rv := range reqRoutingVals {
				set[rv] = true
			}
			routingRestrictions[t] = set
		} else if !directNoAliasRouting[t] && len(aliasRoutingsByIdx[t]) > 0 {
			set := make(map[string]bool, len(aliasRoutingsByIdx[t]))
			for _, rv := range aliasRoutingsByIdx[t] {
				set[rv] = true
			}
			routingRestrictions[t] = set
		}
	}

	if len(routingRestrictions) == 0 {
		s.mu.RUnlock()
		return aliasFilters
	}

	if aliasFilters == nil {
		aliasFilters = make(map[string]*esast.Query, len(routingRestrictions))
	} else {
		cp := make(map[string]*esast.Query, len(aliasFilters)+len(routingRestrictions))
		for k, v := range aliasFilters {
			cp[k] = v
		}
		aliasFilters = cp
	}

	for idxName, allowedSet := range routingRestrictions {
		numShards := 1
		routingNumShards := 1
		if cs := s.indexCustomSettings[idxName]; cs != nil {
			for _, k := range []string{"number_of_shards", "index.number_of_shards"} {
				if raw, ok := cs[k]; ok && raw != nil {
					if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", raw))); err == nil && n > 0 {
						numShards = n
						break
					}
				}
			}
			for _, k := range []string{"number_of_routing_shards", "index.number_of_routing_shards"} {
				if raw, ok := cs[k]; ok && raw != nil {
					if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", raw))); err == nil && n > 0 {
						routingNumShards = n
						break
					}
				}
			}
		}
		if routingNumShards <= 1 {
			routingNumShards = defaultESRoutingNumShards(numShards)
		}

		allowedIDsMap := make(map[string]bool)
		excludedDefaultIDs := make(map[string]bool)
		if numShards > 1 {
			allowedShards := make(map[int]bool, len(allowedSet))
			for rv := range allowedSet {
				allowedShards[esMurmur3Shard(rv, numShards, routingNumShards)] = true
			}
			seenCandidates := make(map[string]bool)
			docRtMap := s.docRouting[idxName]
			for docID := range docRtMap {
				seenCandidates[docID] = true
			}
			for docID := range s.docVersions[idxName] {
				seenCandidates[docID] = true
			}
			for docID := range s.docSeqNos[idxName] {
				if s.docDeleted == nil || !s.docDeleted[idxName][docID] {
					seenCandidates[docID] = true
				}
			}
			for docID := range seenCandidates {
				effRt := strings.TrimSpace(docRtMap[docID])
				if effRt == "" {
					effRt = docID
				}
				if allowedShards[esMurmur3Shard(effRt, numShards, routingNumShards)] {
					allowedIDsMap[docID] = true
				} else {
					excludedDefaultIDs[docID] = true
				}
			}
			for rv := range allowedSet {
				if !excludedDefaultIDs[rv] {
					allowedIDsMap[rv] = true
				}
			}
		} else {
			if docMap := s.docRouting[idxName]; len(docMap) > 0 {
				for docID, rt := range docMap {
					effRt := strings.TrimSpace(rt)
					if effRt == "" {
						effRt = docID
					}
					if allowedSet[effRt] {
						allowedIDsMap[docID] = true
					} else {
						excludedDefaultIDs[docID] = true
					}
				}
			}
			for rv := range allowedSet {
				if !excludedDefaultIDs[rv] {
					allowedIDsMap[rv] = true
				}
			}
		}
		allowedIDs := make([]string, 0, len(allowedIDsMap))
		for id := range allowedIDsMap {
			allowedIDs = append(allowedIDs, id)
		}
		sort.Strings(allowedIDs)
		if len(allowedIDs) == 0 {
			allowedIDs = []string{"__NO_MATCHING_ROUTING_SHARD_DOCS__"}
		}
		idsQuery := esast.Query{
			Ids: &esast.IdsQuery{Values: allowedIDs},
		}
		if prev := aliasFilters[idxName]; prev != nil {
			combined := esast.Query{
				Bool: &esast.BoolQuery{
					Filter: []esast.Query{*prev, idsQuery},
				},
			}
			aliasFilters[idxName] = &combined
		} else {
			cp := idsQuery
			aliasFilters[idxName] = &cp
		}
	}
	s.mu.RUnlock()
	return aliasFilters
}

func (s *Server) resolveTargetIndicesWithOptionsOnce(pattern string, includeHidden bool) ([]string, map[string]*esast.Query) {
	if pattern == "" || pattern == "_all" || pattern == "*" {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var all []string
		for name := range s.indices {
			if !includeHidden && s.isIndexExplicitlyHiddenLocked(name) {
				continue
			}
			all = append(all, name)
		}
		sort.Strings(all)
		return all, nil
	}

	parts := strings.Split(pattern, ",")
	seen := make(map[string]bool)
	directNoFilter := make(map[string]bool)
	aliasFilters := make(map[string][]esast.Query)
	var out []string
	var needsSync bool

	addTarget := func(idx string, f *esast.Query) {
		if idx == "" {
			return
		}
		if !seen[idx] {
			seen[idx] = true
			out = append(out, idx)
		}
		if f == nil {
			directNoFilter[idx] = true
			delete(aliasFilters, idx)
		} else if !directNoFilter[idx] {
			aliasFilters[idx] = append(aliasFilters[idx], *f)
		}
	}

	removeTarget := func(idx string) {
		if !seen[idx] {
			return
		}
		delete(seen, idx)
		delete(directNoFilter, idx)
		delete(aliasFilters, idx)
		filtered := out[:0]
		for _, existing := range out {
			if existing != idx {
				filtered = append(filtered, existing)
			}
		}
		out = filtered
	}

	scanLocked := func(checkUnknown bool) {
		var excls []string
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "-") {
				if excl := strings.TrimSpace(strings.TrimPrefix(part, "-")); excl != "" {
					excls = append(excls, excl)
				}
			}
		}
		isExcluded := func(name string) bool {
			for _, excl := range excls {
				if matchWildcardPattern(excl, name) {
					return true
				}
			}
			return false
		}
		isIndexExcluded := func(idxName string) bool {
			if isExcluded(idxName) {
				return true
			}
			for alias, targets := range s.aliases {
				if isExcluded(alias) {
					for _, t := range targets {
						if t == idxName {
							return true
						}
					}
				}
			}
			return false
		}

		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.HasPrefix(part, "-") {
				excl := strings.TrimSpace(strings.TrimPrefix(part, "-"))
				if excl == "" {
					continue
				}
				snapshot := append([]string(nil), out...)
				for _, idxName := range snapshot {
					if matchWildcardPattern(excl, idxName) || (directNoFilter[idxName] && isIndexExcluded(idxName)) {
						removeTarget(idxName)
					}
				}
				continue
			}
			if part == "_all" || part == "*" {
				for idxName := range s.indices {
					if !includeHidden && (s.isIndexExplicitlyHiddenLocked(idxName) || strings.HasPrefix(idxName, ".") || s.findOwningDataStreamLockedR62Search(idxName) != "") {
						continue
					}
					if !isIndexExcluded(idxName) {
						addTarget(idxName, nil)
					}
				}
				for dsName, ds := range s.dataStreams {
					if isExcluded(dsName) {
						continue
					}
					if !includeHidden {
						if hv, okH := ds["hidden"].(bool); (okH && hv) || strings.HasPrefix(dsName, ".") {
							continue
						}
					}
					if rawIndices, ok := ds["indices"].([]any); ok {
						for _, item := range rawIndices {
							if m, okM := item.(map[string]any); okM {
								if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
									addTarget(bIdx, nil)
								}
							}
						}
					}
				}
				continue
			}
			if strings.ContainsAny(part, "*?") {
				matchedAny := false
				partStartsDot := strings.HasPrefix(part, ".")
				for idxName := range s.indices {
					if matchWildcardPattern(part, idxName) {
						matchedAny = true
						if !includeHidden && !partStartsDot && (s.isIndexExplicitlyHiddenLocked(idxName) || strings.HasPrefix(idxName, ".") || s.findOwningDataStreamLockedR62Search(idxName) != "") {
							continue
						}
						if !isIndexExcluded(idxName) {
							addTarget(idxName, nil)
						}
					}
				}
				for alias, targets := range s.aliases {
					if matchWildcardPattern(part, alias) {
						matchedAny = true
						if isExcluded(alias) {
							continue
						}
						metaByIdx := s.aliasMeta[alias]
						for _, t := range targets {
							if isExcluded(t) {
								continue
							}
							var f *esast.Query
							if metaByIdx != nil {
								f = metaByIdx[t].Filter
							}
							if ds := s.dataStreams[t]; ds != nil {
								if !includeHidden && !partStartsDot {
									if hv, okH := ds["hidden"].(bool); okH && hv {
										continue
									}
								}
								if rawIndices, okI := ds["indices"].([]any); okI {
									for _, item := range rawIndices {
										if m, okM := item.(map[string]any); okM {
											if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
												addTarget(bIdx, f)
											}
										}
									}
								}
								continue
							}
							if !includeHidden && !partStartsDot {
								if metaByIdx != nil && metaByIdx[t].IsHidden != nil && *metaByIdx[t].IsHidden {
									continue
								}
								if s.isIndexExplicitlyHiddenLocked(t) && (metaByIdx == nil || metaByIdx[t].IsHidden == nil) {
									continue
								}
							}
							addTarget(t, f)
						}
					}
				}
				for dsName, ds := range s.dataStreams {
					if matchWildcardPattern(part, dsName) {
						matchedAny = true
						if isExcluded(dsName) {
							continue
						}
						if !includeHidden && !partStartsDot && ds != nil {
							if hv, okH := ds["hidden"].(bool); (okH && hv) || strings.HasPrefix(dsName, ".") {
								continue
							}
						}
						if rawIndices, ok := ds["indices"].([]any); ok {
							for _, item := range rawIndices {
								if m, okM := item.(map[string]any); okM {
									if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
										addTarget(bIdx, nil)
									}
								}
							}
						}
					}
				}
				if checkUnknown && !matchedAny {
					needsSync = true
				}
				continue
			}
			if targets, ok := s.aliases[part]; ok && len(targets) > 0 {
				if isExcluded(part) {
					continue
				}
				metaByIdx := s.aliasMeta[part]
				for _, t := range targets {
					if isExcluded(t) {
						continue
					}
					var f *esast.Query
					if metaByIdx != nil {
						f = metaByIdx[t].Filter
					}
					if ds := s.dataStreams[t]; ds != nil {
						if rawIndices, okI := ds["indices"].([]any); okI {
							for _, item := range rawIndices {
								if m, okM := item.(map[string]any); okM {
									if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
										addTarget(bIdx, f)
									}
								}
							}
						}
						continue
					}
					addTarget(t, f)
				}
				continue
			}
			if ds, ok := s.dataStreams[part]; ok {
				if isExcluded(part) {
					continue
				}
				addedDS := false
				if rawIndices, okI := ds["indices"].([]any); okI {
					for _, item := range rawIndices {
						if m, okM := item.(map[string]any); okM {
							if bIdx, okS := m["index_name"].(string); okS && bIdx != "" && !isExcluded(bIdx) {
								addTarget(bIdx, nil)
								addedDS = true
							}
						}
					}
				}
				if addedDS {
					continue
				}
			}
			if checkUnknown {
				if _, isKnownIndex := s.indices[part]; !isKnownIndex {
					needsSync = true
				}
			}
			if !isIndexExcluded(part) {
				addTarget(part, nil)
			}
		}
	}

	s.mu.RLock()
	scanLocked(true)
	s.mu.RUnlock()

	if needsSync {
		_ = s.syncCatalogFromBackend(context.Background())
		seen = make(map[string]bool)
		directNoFilter = make(map[string]bool)
		aliasFilters = make(map[string][]esast.Query)
		out = nil
		s.mu.RLock()
		scanLocked(false)
		s.mu.RUnlock()
	}

	sort.Strings(out)
	var finalFilters map[string]*esast.Query
	if len(aliasFilters) > 0 {
		finalFilters = make(map[string]*esast.Query, len(aliasFilters))
		for idx, qs := range aliasFilters {
			if len(qs) == 1 {
				qCopy := qs[0]
				finalFilters[idx] = &qCopy
			} else if len(qs) > 1 {
				finalFilters[idx] = &esast.Query{
					Bool: &esast.BoolQuery{
						Should:             append([]esast.Query(nil), qs...),
						MinimumShouldMatch: 1,
					},
				}
			}
		}
	}
	return out, finalFilters
}

func combineQueryWithAliasFilter(q, aliasFilter *esast.Query) *esast.Query {
	if aliasFilter == nil {
		return q
	}
	if q == nil || q.MatchAll != nil {
		return &esast.Query{
			Bool: &esast.BoolQuery{
				Filter: []esast.Query{*aliasFilter},
			},
		}
	}
	return &esast.Query{
		Bool: &esast.BoolQuery{
			Must:   []esast.Query{*q},
			Filter: []esast.Query{*aliasFilter},
		},
	}
}

func applyIndexAliasFilter(req *esast.SearchRequest, aliasFilter *esast.Query) *esast.SearchRequest {
	if req == nil || aliasFilter == nil {
		return req
	}
	cp := *req
	cp.AliasFilter = combineQueryWithAliasFilter(req.AliasFilter, aliasFilter)
	if len(req.KNN) > 0 {
		cpKNN := make([]esast.KNNQuery, len(req.KNN))
		for i, k := range req.KNN {
			cpK := k
			cpK.Filter = append(append([]esast.Query(nil), k.Filter...), *aliasFilter)
			cpKNN[i] = cpK
		}
		cp.KNN = cpKNN
	}
	return &cp
}

func (s *Server) resolveWriteIndex(nameOrAlias string) (string, error) {
	idx, _, err := s.resolveWriteIndexWithFilter(nameOrAlias)
	return idx, err
}

func (s *Server) resolveWriteIndexWithFilter(nameOrAlias string) (string, *esast.Query, error) {
	if nameOrAlias == "" {
		return "default_index", nil, nil
	}
	validated, vErr := validateSingleDocTargetName(nameOrAlias)
	if vErr != nil {
		return "", nil, vErr
	}
	nameOrAlias = validated
	resolveLocked := func() (string, *esast.Query, bool, error) {
		if targets, ok := s.aliases[nameOrAlias]; ok && len(targets) > 0 {
			metaByIdx := s.aliasMeta[nameOrAlias]
			if len(targets) == 1 {
				if metaByIdx != nil && metaByIdx[targets[0]].IsWriteIndex != nil && !*metaByIdx[targets[0]].IsWriteIndex {
					return "", nil, true, fmt.Errorf("no write index is defined for alias [%s]. The write index may be explicitly disabled using is_write_index=false or the alias points to multiple indices without one being designated as a write index", nameOrAlias)
				}
				var f *esast.Query
				if metaByIdx != nil && metaByIdx[targets[0]].Filter != nil {
					cp := *metaByIdx[targets[0]].Filter
					f = &cp
				}
				return targets[0], f, true, nil
			}
			var writeTargets []string
			for _, t := range targets {
				if metaByIdx != nil && metaByIdx[t].IsWriteIndex != nil && *metaByIdx[t].IsWriteIndex {
					writeTargets = append(writeTargets, t)
				}
			}
			if len(writeTargets) == 1 {
				var f *esast.Query
				if metaByIdx != nil && metaByIdx[writeTargets[0]].Filter != nil {
					cp := *metaByIdx[writeTargets[0]].Filter
					f = &cp
				}
				return writeTargets[0], f, true, nil
			}
			return "", nil, true, fmt.Errorf("no write index is defined for alias [%s]. The write index may be explicitly disabled using is_write_index=false or the alias points to multiple indices without one being designated as a write index", nameOrAlias)
		}
		if ds, ok := s.dataStreams[nameOrAlias]; ok {
			if rawIndices, okI := ds["indices"].([]any); okI && len(rawIndices) > 0 {
				if m, okM := rawIndices[len(rawIndices)-1].(map[string]any); okM {
					if bIdx, okS := m["index_name"].(string); okS && bIdx != "" {
						return bIdx, nil, true, nil
					}
				}
			}
		}
		if _, ok := s.indices[nameOrAlias]; ok {
			return nameOrAlias, nil, true, nil
		}
		return "", nil, false, nil
	}

	s.mu.RLock()
	resolved, filter, found, err := resolveLocked()
	s.mu.RUnlock()
	if found {
		return resolved, filter, err
	}

	_ = s.syncCatalogFromBackend(context.Background())
	s.mu.RLock()
	defer s.mu.RUnlock()
	resolved, filter, found, err = resolveLocked()
	if found {
		return resolved, filter, err
	}
	return nameOrAlias, nil, nil
}

func (s *Server) resolveReadDocIndexWithFilter(nameOrAlias string) (string, *esast.Query, error) {
	if nameOrAlias == "" {
		return "default_index", nil, nil
	}
	validated, vErr := validateSingleDocTargetName(nameOrAlias)
	if vErr != nil {
		return "", nil, vErr
	}
	nameOrAlias = validated
	resolveLocked := func() (string, *esast.Query, bool, error) {
		if targets, ok := s.aliases[nameOrAlias]; ok && len(targets) > 0 {
			if len(targets) > 1 {
				sortedTargets := append([]string(nil), targets...)
				sort.Strings(sortedTargets)
				return "", nil, true, esWireError(fmt.Sprintf("Alias [%s] has more than one index associated with it [%s], can't execute a single index op", nameOrAlias, strings.Join(sortedTargets, ", ")))
			}
			var f *esast.Query
			if metaByIdx := s.aliasMeta[nameOrAlias]; metaByIdx != nil && metaByIdx[targets[0]].Filter != nil {
				cp := *metaByIdx[targets[0]].Filter
				f = &cp
			}
			return targets[0], f, true, nil
		}
		if ds, ok := s.dataStreams[nameOrAlias]; ok {
			if rawIndices, okI := ds["indices"].([]any); okI && len(rawIndices) > 0 {
				if m, okM := rawIndices[len(rawIndices)-1].(map[string]any); okM {
					if bIdx, okS := m["index_name"].(string); okS && bIdx != "" {
						return bIdx, nil, true, nil
					}
				}
			}
		}
		if _, ok := s.indices[nameOrAlias]; ok {
			return nameOrAlias, nil, true, nil
		}
		return "", nil, false, nil
	}

	s.mu.RLock()
	resolved, filter, found, err := resolveLocked()
	s.mu.RUnlock()
	if found {
		return resolved, filter, err
	}

	_ = s.syncCatalogFromBackend(context.Background())
	s.mu.RLock()
	defer s.mu.RUnlock()
	resolved, filter, found, err = resolveLocked()
	if found {
		return resolved, filter, err
	}
	return nameOrAlias, nil, nil
}

func (s *Server) resolveEffectiveIndexRouting(rawIndex, resolvedIndex string) string {
	return s.resolveEffectiveWriteRouting(rawIndex, resolvedIndex, "", "")
}

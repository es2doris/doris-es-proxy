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
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

const (
	maxDeflateReplayBytesR74     = 64 << 10
	maxExprDepthR74              = 64
	maxPPLStagesR74              = 64
	maxPPLSourceIndexLenR74      = 255
	maxCompositeBucketsR74       = 65536
	maxCatalogLocalWriteKeysR74  = 65536
	maxGlobalScrollSessionsR74   = 500
	maxScrollPerPrincipalR74     = 128
	maxESQLAsyncPerPrincipalR74  = 64
	defaultESQLAsyncKeepAliveR74 = 5 * time.Minute
	maxESQLAsyncKeepAliveR74     = time.Hour
)

var (
	errDeflateReplayTooLargeR74 = errors.New("deflate header probe exceeded 64 KiB replay limit")
	emptyGzipPayloadR74         = buildEmptyGzipPayloadR74()
)

func buildEmptyGzipPayloadR74() []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_ = zw.Close()
	return buf.Bytes()
}

func resetAndPutGzipReaderR74(gz *gzip.Reader) {
	if gz == nil {
		return
	}
	if err := gz.Reset(bytes.NewReader(emptyGzipPayloadR74)); err == nil {
		gzipReaderPool.Put(gz)
	}
}

type boundedReplayWriterR74 struct {
	buf bytes.Buffer
	max int
}

func (w *boundedReplayWriterR74) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		return 0, errDeflateReplayTooLargeR74
	}
	return w.buf.Write(p)
}

func randomCryptoUint64R74() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		v := binary.BigEndian.Uint64(b[:])
		if v != 0 {
			return v
		}
	}
	return scrollSessionNonceSeqR62Admin.Add(1)
}

func validatePPLSourceTargetR74(srcIdx string) error {
	trimmed := strings.TrimSpace(srcIdx)
	if trimmed == "" {
		return fmt.Errorf("PPL search command requires non-empty source=<index>")
	}
	if len(trimmed) > maxPPLSourceIndexLenR74 {
		return fmt.Errorf("invalid PPL source index length [%d]: exceeds %d", len(trimmed), maxPPLSourceIndexLenR74)
	}
	if strings.ContainsAny(trimmed, " \t\r\n|;\"'`") || strings.Contains(trimmed, "..") {
		return fmt.Errorf("invalid PPL source target [%s]", srcIdx)
	}
	upper := strings.ToUpper(trimmed)
	if upper == "METADATA" || strings.HasPrefix(upper, "METADATA:") {
		return fmt.Errorf("disallowed PPL source target [%s]", srcIdx)
	}
	return nil
}

const maxFLSGlobPatternLenR76 = 128

func collapseGlobStarsR76(p string) string {
	if !strings.Contains(p, "**") {
		return p
	}
	var sb strings.Builder
	sb.Grow(len(p))
	prevStar := false
	for i := 0; i < len(p); i++ {
		if p[i] == '*' {
			if !prevStar {
				sb.WriteByte('*')
				prevStar = true
			}
		} else {
			prevStar = false
			sb.WriteByte(p[i])
		}
	}
	return sb.String()
}

func globPatternsIntersectR76(p1, p2 string) bool {
	if p1 == "*" || p1 == "_all" || p2 == "*" || p2 == "_all" {
		return true
	}
	p1 = collapseGlobStarsR76(p1)
	p2 = collapseGlobStarsR76(p2)
	n, m := len(p1), len(p2)
	if n > maxFLSGlobPatternLenR76 || m > maxFLSGlobPatternLenR76 {
		return true
	}
	memo := make([]uint8, (n+1)*(m+1))
	var dfs func(i, j int) bool
	dfs = func(i, j int) bool {
		idx := i*(m+1) + j
		if v := memo[idx]; v != 0 {
			return v == 2
		}
		var res bool
		switch {
		case i == n && j == m:
			res = true
		case i < n && p1[i] == '*':
			res = dfs(i+1, j) || (j < m && dfs(i, j+1))
		case j < m && p2[j] == '*':
			res = dfs(i, j+1) || (i < n && dfs(i+1, j))
		case i < n && j < m:
			if p1[i] == p2[j] || p1[i] == '?' || p2[j] == '?' {
				res = dfs(i+1, j+1)
			}
		}
		if res {
			memo[idx] = 2
		} else {
			memo[idx] = 1
		}
		return res
	}
	return dfs(0, 0)
}

func globPatternSubsetR76(sub, sup string) bool {
	if sup == "*" || sup == "_all" || sub == sup {
		return true
	}
	if !strings.ContainsAny(sub, "*?") {
		return matchWildcardPattern(sup, sub)
	}
	sub = collapseGlobStarsR76(sub)
	sup = collapseGlobStarsR76(sup)
	n, m := len(sub), len(sup)
	if n > maxFLSGlobPatternLenR76 || m > maxFLSGlobPatternLenR76 {
		return false
	}
	allStars := func(s string) bool {
		for k := 0; k < len(s); k++ {
			if s[k] != '*' {
				return false
			}
		}
		return true
	}
	memo := make([]uint8, (n+1)*(m+1))
	var dfs func(i, j int) bool
	dfs = func(i, j int) bool {
		idx := i*(m+1) + j
		if v := memo[idx]; v != 0 {
			return v == 2
		}
		var res bool
		switch {
		case i == n:
			res = allStars(sup[j:])
		case j == m:
			res = false
		case sub[i] == '*':
			if sup[j] == '*' {
				res = dfs(i+1, j)
			}
		case sub[i] == '?':
			switch sup[j] {
			case '*':
				res = dfs(i, j+1) || dfs(i+1, j)
			case '?':
				res = dfs(i+1, j+1)
			}
		default:
			switch sup[j] {
			case '*':
				res = dfs(i, j+1) || dfs(i+1, j)
			case '?', sub[i]:
				res = dfs(i+1, j+1)
			}
		}
		if res {
			memo[idx] = 2
		} else {
			memo[idx] = 1
		}
		return res
	}
	return dfs(0, 0)
}

func flsRuleAllowsIntervalsRuleR84(ir *esast.IntervalsRule, fls flsRuleR68) bool {
	if ir == nil {
		return true
	}
	checkFilter := func(f *esast.IntervalsFilter) bool {
		if f == nil {
			return true
		}
		if f.Script != nil && flsRuleIsActiveR78(fls) {
			return false
		}
		for _, sub := range []*esast.IntervalsRule{
			f.After, f.Before, f.ContainedBy, f.Containing,
			f.NotContainedBy, f.NotContaining, f.NotOverlapping, f.Overlapping,
		} {
			if !flsRuleAllowsIntervalsRuleR84(sub, fls) {
				return false
			}
		}
		return true
	}
	if ir.Match != nil {
		if ir.Match.UseField != "" && !flsRuleAllowsFieldR74(ir.Match.UseField, fls) {
			return false
		}
		if !checkFilter(ir.Match.Filter) {
			return false
		}
	}
	if ir.Prefix != nil {
		if ir.Prefix.UseField != "" && !flsRuleAllowsFieldR74(ir.Prefix.UseField, fls) {
			return false
		}
		if !checkFilter(ir.Prefix.Filter) {
			return false
		}
	}
	if ir.Wildcard != nil {
		if ir.Wildcard.UseField != "" && !flsRuleAllowsFieldR74(ir.Wildcard.UseField, fls) {
			return false
		}
		if !checkFilter(ir.Wildcard.Filter) {
			return false
		}
	}
	if ir.Fuzzy != nil {
		if ir.Fuzzy.UseField != "" && !flsRuleAllowsFieldR74(ir.Fuzzy.UseField, fls) {
			return false
		}
		if !checkFilter(ir.Fuzzy.Filter) {
			return false
		}
	}
	if ir.AllOf != nil {
		if !checkFilter(ir.AllOf.Filter) {
			return false
		}
		for i := range ir.AllOf.Intervals {
			if !flsRuleAllowsIntervalsRuleR84(&ir.AllOf.Intervals[i], fls) {
				return false
			}
		}
	}
	if ir.AnyOf != nil {
		if !checkFilter(ir.AnyOf.Filter) {
			return false
		}
		for i := range ir.AnyOf.Intervals {
			if !flsRuleAllowsIntervalsRuleR84(&ir.AnyOf.Intervals[i], fls) {
				return false
			}
		}
	}
	return true
}

func isFLSVirtualMetadataFieldR96(field string) bool {
	switch field {
	case "_id", "_index", "_type", "_version", "_seq_no", "_primary_term", "_routing", "_score", "_doc", "_tier", "_tsid":
		return true
	}
	return false
}

func flsRuleAllowsFieldR74(field string, rule flsRuleR68) bool {
	if field == "" {
		return true
	}
	switch {
	case field == "_source" || strings.HasPrefix(field, "_source."),
		field == "_all" || strings.HasPrefix(field, "_all."),
		field == "_all_text" || strings.HasPrefix(field, "_all_text."),
		field == "_ignored" || strings.HasPrefix(field, "_ignored."),
		field == "_field_names" || strings.HasPrefix(field, "_field_names."):
		field = "*"
	}
	if isFLSVirtualMetadataFieldR96(field) {
		return true
	}
	if rule.hasGrant && len(rule.grants) == 0 {
		return false
	}
	if !strings.ContainsAny(field, "*?") {
		return fieldOrBaseAllowedByFLSR68(field, rule.grants, rule.excepts)
	}
	checkWildcard := func(pat string) bool {
		if len(rule.excepts) > 0 && (matchWildcardPattern(pat, "_all") || matchWildcardPattern(pat, "_all_text")) {
			return false
		}
		for _, ex := range rule.excepts {
			if ex == "" {
				continue
			}
			if globPatternsIntersectR76(pat, ex) || globPatternsIntersectR76(pat, ex+".*") {
				return false
			}
		}
		if rule.grants != nil {
			for _, g := range rule.grants {
				if g != "" && globPatternSubsetR76(pat, g) {
					return true
				}
			}
			return false
		}
		return true
	}
	if !checkWildcard(field) {
		return false
	}
	if strings.HasSuffix(field, ".keyword") {
		base := strings.TrimSuffix(field, ".keyword")
		if !checkWildcard(base) {
			return false
		}
	}
	return true
}

func redactSearchRequestForFLSR74(req *esast.SearchRequest, target string, rulesByIdx map[string]flsRuleR68, targets []string) *esast.SearchRequest {
	if req == nil || len(rulesByIdx) == 0 {
		return req
	}
	var effRule flsRuleR68
	found := false
	if target != "" {
		if r, ok := rulesByIdx[target]; ok {
			effRule = r
			found = true
		}
	}
	if !found && len(targets) > 0 {
		for _, t := range targets {
			if r, ok := rulesByIdx[t]; ok {
				effRule = r
				found = true
				break
			}
		}
	}
	if !found {
		return req
	}
	cp := *req
	if cp.Query != nil {
		cp.Query = rewriteQueryForFLSR74(cp.Query, effRule, 0)
	}
	if cp.PostFilter != nil {
		cp.PostFilter = rewriteQueryForFLSR74(cp.PostFilter, effRule, 0)
	}
	if len(cp.KNN) > 0 {
		knnCopy := make(esast.KNNSlice, len(cp.KNN))
		for i, kq := range cp.KNN {
			if !flsRuleAllowsFieldR74(kq.Field, effRule) {
				kq.Field = "__fls_denied_vector_field__"
			}
			if len(kq.Filter) > 0 {
				nf := make(esast.QuerySlice, len(kq.Filter))
				for j := range kq.Filter {
					nf[j] = *rewriteQueryForFLSR74(&kq.Filter[j], effRule, 0)
				}
				kq.Filter = nf
			}
			knnCopy[i] = kq
		}
		cp.KNN = knnCopy
	}
	if len(cp.Rescore) > 0 {
		rescoreCopy := make([]esast.RescoreSpec, len(cp.Rescore))
		for i, rs := range cp.Rescore {
			if rs.Query != nil && rs.Query.RescoreQuery != nil {
				rqCopy := *rs.Query
				rqCopy.RescoreQuery = rewriteQueryForFLSR74(rqCopy.RescoreQuery, effRule, 0)
				rs.Query = &rqCopy
			}
			rescoreCopy[i] = rs
		}
		cp.Rescore = rescoreCopy
	}
	if len(cp.Sort) > 0 {
		cp.Sort = filterSortSliceByFLSR78(cp.Sort, effRule)
	}
	if cp.Slice != nil {
		sliceCopy := *cp.Slice
		sf := strings.TrimSpace(sliceCopy.Field)
		if sf != "" && sf != "_id" && !flsRuleAllowsFieldR74(sf, effRule) {
			cp.Slice = nil
		} else {
			cp.Slice = &sliceCopy
		}
	}
	if cp.Highlight != nil {
		cp.Highlight = sanitizeHighlightSpecForFLSR78(cp.Highlight, effRule)
	}
	if cp.Collapse != nil {
		colCopy := *cp.Collapse
		if colCopy.Field != "" && !flsRuleAllowsFieldR74(colCopy.Field, effRule) {
			cp.Collapse = nil
		} else {
			if len(colCopy.InnerHits) > 0 {
				ihCopy := append(esast.CollapseInnerHits(nil), colCopy.InnerHits...)
				for i := range ihCopy {
					sanitizeInnerHitsSpecForFLSR78(&ihCopy[i], effRule)
				}
				colCopy.InnerHits = ihCopy
			}
			cp.Collapse = &colCopy
		}
	}
	if len(cp.Aggs) > 0 {
		cp.Aggs = redactAggMapForFLSR77(cp.Aggs, effRule, 0)
	}
	if len(cp.Aggregations) > 0 {
		cp.Aggregations = redactAggMapForFLSR77(cp.Aggregations, effRule, 0)
	}
	return &cp
}

func flsRuleIsActiveR78(rule flsRuleR68) bool {
	return rule.hasGrant || len(rule.excepts) > 0
}

func filterFieldRequestSpecsByFLSR78(specs []esast.FieldRequestSpec, rule flsRuleR68) []esast.FieldRequestSpec {
	if len(specs) == 0 {
		return specs
	}
	kept := make([]esast.FieldRequestSpec, 0, len(specs))
	for _, sp := range specs {
		if sp.Field == "" || flsRuleAllowsFieldR74(sp.Field, rule) {
			kept = append(kept, sp)
		}
	}
	return kept
}

func sanitizeHighlightSpecForFLSR78(hl *esast.HighlightSpec, rule flsRuleR68) *esast.HighlightSpec {
	if hl == nil {
		return nil
	}
	cp := *hl
	if cp.HighlightQuery != nil {
		cp.HighlightQuery = rewriteQueryForFLSR74(cp.HighlightQuery, rule, 0)
	}
	if len(cp.Fields) > 0 {
		fields := make(map[string]any, len(cp.Fields))
		for k, v := range cp.Fields {
			if flsRuleAllowsFieldR74(k, rule) {
				if fm, okFM := v.(map[string]any); okFM && fm != nil {
					fmCopy := deepCloneDocMap(fm)
					if rawHQ, hasHQ := fmCopy["highlight_query"]; hasHQ && rawHQ != nil {
						if hqBytes, mErr := json.Marshal(rawHQ); mErr == nil {
							var hq esast.Query
							if uErr := json.Unmarshal(hqBytes, &hq); uErr == nil {
								rewritten := rewriteQueryForFLSR74(&hq, rule, 0)
								if rBytes, rErr := json.Marshal(rewritten); rErr == nil {
									var outHQ any
									if dErr := json.Unmarshal(rBytes, &outHQ); dErr == nil {
										fmCopy["highlight_query"] = outHQ
									}
								}
							}
						}
					}
					if rawMF, hasMF := fmCopy["matched_fields"].([]any); hasMF {
						strList := make([]string, 0, len(rawMF))
						for _, item := range rawMF {
							if s, okS := item.(string); okS {
								strList = append(strList, s)
							}
						}
						keptMF, _ := filterFieldListByFLSR74(strList, rule)
						outMF := make([]any, 0, len(keptMF))
						for _, s := range keptMF {
							outMF = append(outMF, s)
						}
						fmCopy["matched_fields"] = outMF
					} else if strMF, okMF := fmCopy["matched_fields"].([]string); okMF {
						keptMF, _ := filterFieldListByFLSR74(strMF, rule)
						fmCopy["matched_fields"] = keptMF
					}
					fields[k] = fmCopy
				} else {
					fields[k] = v
				}
			}
		}
		cp.Fields = fields
	}
	if len(cp.OrderedFieldNames) > 0 {
		names, _ := filterFieldListByFLSR74(cp.OrderedFieldNames, rule)
		cp.OrderedFieldNames = names
	}
	return &cp
}

func sanitizeInnerHitsSpecForFLSR78(ih *esast.InnerHitsSpec, rule flsRuleR68) {
	if ih == nil {
		return
	}
	if len(ih.Sort) > 0 {
		ih.Sort = filterSortSliceByFLSR78(ih.Sort, rule)
	}
	if flsRuleIsActiveR78(rule) {
		ih.ScriptFields = nil
	}
	if len(ih.Fields) > 0 {
		ih.Fields = filterFieldRequestSpecsByFLSR78(ih.Fields, rule)
	}
	if len(ih.DocvalueFields) > 0 {
		ih.DocvalueFields = filterFieldRequestSpecsByFLSR78(ih.DocvalueFields, rule)
	}
	if ih.Highlight != nil {
		ih.Highlight = sanitizeHighlightSpecForFLSR78(ih.Highlight, rule)
	}
}

func geoDistanceSortHasDeniedFieldR78(script any, rule flsRuleR68) bool {
	m, ok := script.(map[string]any)
	if !ok || len(m) == 0 {
		return flsRuleIsActiveR78(rule)
	}
	hasField := false
	for k := range m {
		switch k {
		case "order", "unit", "mode", "distance_type", "validation_method", "ignore_unmapped":
			continue
		}
		hasField = true
		if !flsRuleAllowsFieldR74(k, rule) {
			return true
		}
	}
	return !hasField && flsRuleIsActiveR78(rule)
}

func filterSortSliceByFLSR78(sorts esast.SortSlice, rule flsRuleR68) esast.SortSlice {
	if len(sorts) == 0 {
		return sorts
	}
	keptSorts := make(esast.SortSlice, 0, len(sorts))
	for _, ss := range sorts {
		field := strings.TrimSpace(ss.Entry.Field)
		if field == "_script" {
			continue
		}
		if field == "_geo_distance" {
			if geoDistanceSortHasDeniedFieldR78(ss.Entry.Script, rule) {
				continue
			}
		} else if ss.Entry.Script != nil {
			continue
		}
		if field != "" && field != "_score" && field != "_doc" && field != "_geo_distance" && !flsRuleAllowsFieldR74(field, rule) {
			continue
		}
		if ss.Entry.Nested != nil {
			ns := *ss.Entry.Nested
			if ns.Path != "" && !flsRuleAllowsFieldR74(ns.Path, rule) {
				continue
			}
			if ns.Filter != nil {
				ns.Filter = rewriteQueryForFLSR74(ns.Filter, rule, 0)
			}
			ss.Entry.Nested = &ns
		}
		keptSorts = append(keptSorts, ss)
	}
	return keptSorts
}

func redactAggMapForFLSR77(aggs map[string]esast.AggSpec, rule flsRuleR68, depth int) map[string]esast.AggSpec {
	if len(aggs) == 0 {
		return aggs
	}
	if depth > maxExprDepthR74 {
		return map[string]esast.AggSpec{}
	}
	out := make(map[string]esast.AggSpec, len(aggs))
	deniedAggNames := make(map[string]bool)
	for name, spec := range aggs {
		redacted, denied := redactSingleAggSpecForFLSR77(spec, rule, depth)
		if denied {
			deniedAggNames[name] = true
		}
		out[name] = redacted
	}
	if len(deniedAggNames) > 0 {
		for name, spec := range out {
			if spec.Terms != nil && spec.Terms.Order != nil {
				switch ov := spec.Terms.Order.(type) {
				case map[string]any:
					cleaned := make(map[string]any, len(ov))
					for okK, okV := range ov {
						if !deniedAggNames[okK] {
							cleaned[okK] = okV
						}
					}
					if len(cleaned) != len(ov) {
						nt := *spec.Terms
						if len(cleaned) == 0 {
							nt.Order = nil
						} else {
							nt.Order = cleaned
						}
						spec.Terms = &nt
						out[name] = spec
					}
				case []any:
					cleaned := make([]any, 0, len(ov))
					for _, item := range ov {
						if m, okM := item.(map[string]any); okM {
							kept := true
							for k := range m {
								if deniedAggNames[k] {
									kept = false
									break
								}
							}
							if kept {
								cleaned = append(cleaned, item)
							}
						} else {
							cleaned = append(cleaned, item)
						}
					}
					if len(cleaned) != len(ov) {
						nt := *spec.Terms
						nt.Order = cleaned
						spec.Terms = &nt
						out[name] = spec
					}
				}
			}
		}
	}
	return out
}

func redactSingleAggSpecForFLSR77(spec esast.AggSpec, rule flsRuleR68, depth int) (esast.AggSpec, bool) {
	cp := spec
	if cp.Filter != nil {
		cp.Filter = rewriteQueryForFLSR74(cp.Filter, rule, 0)
	}
	if cp.Filters != nil {
		nf := *cp.Filters
		if len(nf.Filters) > 0 {
			m := make(map[string]esast.Query, len(nf.Filters))
			for k, q := range nf.Filters {
				m[k] = *rewriteQueryForFLSR74(&q, rule, 0)
			}
			nf.Filters = m
		}
		if len(nf.AnonymousFilters) > 0 {
			nf.AnonymousFilters = redactQueryListForFLSR74(nf.AnonymousFilters, rule, 0)
		}
		cp.Filters = &nf
	}
	if cp.AdjacencyMatrix != nil {
		nam := *cp.AdjacencyMatrix
		if len(nam.Filters) > 0 {
			m := make(map[string]esast.Query, len(nam.Filters))
			for k, q := range nam.Filters {
				m[k] = *rewriteQueryForFLSR74(&q, rule, 0)
			}
			nam.Filters = m
		}
		cp.AdjacencyMatrix = &nam
	}
	if cp.TTest != nil {
		nt := *cp.TTest
		if nt.A.Filter != nil {
			nt.A.Filter = rewriteQueryForFLSR74(nt.A.Filter, rule, 0)
		}
		if nt.B.Filter != nil {
			nt.B.Filter = rewriteQueryForFLSR74(nt.B.Filter, rule, 0)
		}
		cp.TTest = &nt
	}
	if cp.SignificantTerms != nil && cp.SignificantTerms.BackgroundFilter != nil {
		nst := *cp.SignificantTerms
		nst.BackgroundFilter = rewriteQueryForFLSR74(nst.BackgroundFilter, rule, 0)
		cp.SignificantTerms = &nst
	}
	if cp.SignificantText != nil && cp.SignificantText.BackgroundFilter != nil {
		nst := *cp.SignificantText
		nst.BackgroundFilter = rewriteQueryForFLSR74(nst.BackgroundFilter, rule, 0)
		cp.SignificantText = &nst
	}
	if cp.FrequentItemSets != nil && cp.FrequentItemSets.Filter != nil {
		nfis := *cp.FrequentItemSets
		nfis.Filter = rewriteQueryForFLSR74(nfis.Filter, rule, 0)
		cp.FrequentItemSets = &nfis
	}
	if cp.TopHits != nil {
		nth := *cp.TopHits
		if len(nth.Sort) > 0 {
			nth.Sort = filterSortSliceByFLSR78(nth.Sort, rule)
		}
		if flsRuleIsActiveR78(rule) {
			nth.ScriptFields = nil
		}
		if len(nth.Fields) > 0 {
			nth.Fields = filterFieldRequestSpecsByFLSR78(nth.Fields, rule)
		}
		if len(nth.DocvalueFields) > 0 {
			nth.DocvalueFields = filterFieldRequestSpecsByFLSR78(nth.DocvalueFields, rule)
		}
		if nth.Highlight != nil {
			nth.Highlight = sanitizeHighlightSpecForFLSR78(nth.Highlight, rule)
		}
		cp.TopHits = &nth
	}
	topMetricsSortDenied := false
	if cp.TopMetrics != nil && len(cp.TopMetrics.Sort) > 0 && flsRuleIsActiveR78(rule) {
		ntm := *cp.TopMetrics
		filtered := filterSortSliceByFLSR78(ntm.Sort, rule)
		if len(filtered) != len(ntm.Sort) {
			topMetricsSortDenied = true
		}
		ntm.Sort = filtered
		cp.TopMetrics = &ntm
	}
	denied := topMetricsSortDenied
	for _, f := range aggSpecReferencedFieldsR69(cp) {
		if f != "" && !flsRuleAllowsFieldR74(f, rule) {
			denied = true
			break
		}
	}
	if !denied && (rule.hasGrant || len(rule.excepts) > 0) && aggSpecHasDirectDocScriptR77(cp) {
		denied = true
	}
	if denied {
		cp = neutralizeAggSpecForFLSR77(cp)
	}
	if len(cp.Aggs) > 0 {
		cp.Aggs = redactAggMapForFLSR77(cp.Aggs, rule, depth+1)
	}
	if len(cp.Aggregations) > 0 {
		cp.Aggregations = redactAggMapForFLSR77(cp.Aggregations, rule, depth+1)
	}
	return cp, denied
}

func aggSpecHasDirectDocScriptR77(spec esast.AggSpec) bool {
	if spec.ScriptedMetric != nil {
		return true
	}
	for _, m := range []*esast.MetricAggSpec{
		spec.Cardinality, spec.ValueCount, spec.Avg, spec.Sum, spec.Min, spec.Max,
		spec.MedianAbsoluteDeviation, spec.Stats, spec.ExtendedStats, spec.StringStats,
		spec.Boxplot, spec.GeoCentroid, spec.CartesianCentroid,
	} {
		if m != nil && m.Script != nil {
			return true
		}
	}
	if spec.WeightedAvg != nil && (spec.WeightedAvg.Value.Script != nil || spec.WeightedAvg.Weight.Script != nil) {
		return true
	}
	if spec.TTest != nil && (spec.TTest.A.Script != nil || spec.TTest.B.Script != nil) {
		return true
	}
	if spec.Percentiles != nil && spec.Percentiles.Script != nil {
		return true
	}
	if spec.PercentileRanks != nil && spec.PercentileRanks.Script != nil {
		return true
	}
	for _, t := range []*esast.TermsAggSpec{spec.Terms, spec.CountedTerms, spec.SignificantTerms, spec.SignificantText} {
		if t != nil && t.Script != nil {
			return true
		}
	}
	if spec.MultiTerms != nil {
		for _, mt := range spec.MultiTerms.Terms {
			if mt.Script != nil {
				return true
			}
		}
	}
	if spec.Composite != nil {
		for _, srcMap := range spec.Composite.Sources {
			for _, subSpec := range srcMap {
				if aggSpecHasDirectDocScriptR77(subSpec) {
					return true
				}
			}
		}
	}
	if spec.Histogram != nil && spec.Histogram.Script != nil {
		return true
	}
	if spec.DateHistogram != nil && spec.DateHistogram.Script != nil {
		return true
	}
	if spec.AutoDateHistogram != nil && spec.AutoDateHistogram.Script != nil {
		return true
	}
	if spec.VariableWidthHistogram != nil && spec.VariableWidthHistogram.Script != nil {
		return true
	}
	if spec.Range != nil && spec.Range.Script != nil {
		return true
	}
	if spec.DateRange != nil && spec.DateRange.Script != nil {
		return true
	}
	if spec.DiversifiedSampler != nil && spec.DiversifiedSampler.Script != nil {
		return true
	}
	if spec.Rate != nil && spec.Rate.Script != nil {
		return true
	}
	if spec.TopMetrics != nil {
		for _, ss := range spec.TopMetrics.Sort {
			if ss.Entry.Field == "_script" || (ss.Entry.Field != "_geo_distance" && ss.Entry.Script != nil) {
				return true
			}
		}
	}
	return false
}

func neutralizeAggSpecForFLSR77(spec esast.AggSpec) esast.AggSpec {
	const deniedField = "__fls_denied_field__"
	if spec.Terms != nil {
		nt := *spec.Terms
		nt.Field = deniedField
		nt.Script = nil
		nt.Missing = nil
		nt.MissingBucket = false
		spec.Terms = &nt
	}
	if spec.CountedTerms != nil {
		nt := *spec.CountedTerms
		nt.Field = deniedField
		nt.Script = nil
		nt.Missing = nil
		nt.MissingBucket = false
		spec.CountedTerms = &nt
	}
	if spec.MultiTerms != nil {
		nm := *spec.MultiTerms
		nm.Terms = []esast.MultiTermTermSpec{{Field: deniedField}}
		spec.MultiTerms = &nm
	}
	if spec.RareTerms != nil {
		nr := *spec.RareTerms
		nr.Field = deniedField
		nr.Missing = nil
		spec.RareTerms = &nr
	}
	if spec.SignificantTerms != nil {
		ns := *spec.SignificantTerms
		ns.Field = deniedField
		ns.Script = nil
		spec.SignificantTerms = &ns
	}
	if spec.SignificantText != nil {
		ns := *spec.SignificantText
		ns.Field = deniedField
		ns.SourceFields = nil
		ns.Script = nil
		spec.SignificantText = &ns
	}
	if spec.CategorizeText != nil {
		nc := *spec.CategorizeText
		nc.Field = deniedField
		spec.CategorizeText = &nc
	}
	if spec.FrequentItemSets != nil {
		nf := *spec.FrequentItemSets
		nf.Fields = []esast.FrequentItemSetsFieldSpec{{Field: deniedField}}
		spec.FrequentItemSets = &nf
	}
	if spec.DateHistogram != nil {
		nd := *spec.DateHistogram
		nd.Field = deniedField
		nd.Script = nil
		nd.Missing = nil
		spec.DateHistogram = &nd
	}
	if spec.AutoDateHistogram != nil {
		na := *spec.AutoDateHistogram
		na.Field = deniedField
		na.Script = nil
		na.Missing = nil
		spec.AutoDateHistogram = &na
	}
	if spec.VariableWidthHistogram != nil {
		nv := *spec.VariableWidthHistogram
		nv.Field = deniedField
		nv.Script = nil
		nv.Missing = nil
		spec.VariableWidthHistogram = &nv
	}
	if spec.Histogram != nil {
		nh := *spec.Histogram
		nh.Field = deniedField
		nh.Script = nil
		nh.Missing = nil
		spec.Histogram = &nh
	}
	if spec.Range != nil {
		nr := *spec.Range
		nr.Field = deniedField
		nr.Script = nil
		nr.Missing = nil
		spec.Range = &nr
	}
	if spec.DateRange != nil {
		nr := *spec.DateRange
		nr.Field = deniedField
		nr.Script = nil
		nr.Missing = nil
		spec.DateRange = &nr
	}
	if spec.IPRange != nil {
		nr := *spec.IPRange
		nr.Field = deniedField
		nr.Script = nil
		nr.Missing = nil
		spec.IPRange = &nr
	}
	if spec.Composite != nil {
		nc := *spec.Composite
		nc.Sources = []map[string]esast.AggSpec{{"_denied": {Terms: &esast.TermsAggSpec{Field: deniedField}}}}
		spec.Composite = &nc
	}
	if spec.Missing != nil {
		nm := *spec.Missing
		nm.Field = deniedField
		spec.Missing = &nm
	}
	if spec.Nested != nil {
		nn := *spec.Nested
		nn.Path = deniedField
		spec.Nested = &nn
	}
	if spec.DiversifiedSampler != nil {
		nds := *spec.DiversifiedSampler
		nds.Field = deniedField
		nds.Script = nil
		spec.DiversifiedSampler = &nds
	}
	neutralMetric := func(m *esast.MetricAggSpec) *esast.MetricAggSpec {
		if m == nil {
			return nil
		}
		nm := *m
		nm.Field = deniedField
		nm.Script = nil
		nm.Missing = nil
		return &nm
	}
	spec.Cardinality = neutralMetric(spec.Cardinality)
	spec.ValueCount = neutralMetric(spec.ValueCount)
	spec.Avg = neutralMetric(spec.Avg)
	spec.Sum = neutralMetric(spec.Sum)
	spec.Min = neutralMetric(spec.Min)
	spec.Max = neutralMetric(spec.Max)
	spec.MedianAbsoluteDeviation = neutralMetric(spec.MedianAbsoluteDeviation)
	spec.Stats = neutralMetric(spec.Stats)
	spec.ExtendedStats = neutralMetric(spec.ExtendedStats)
	spec.StringStats = neutralMetric(spec.StringStats)
	spec.Boxplot = neutralMetric(spec.Boxplot)
	spec.GeoCentroid = neutralMetric(spec.GeoCentroid)
	spec.CartesianCentroid = neutralMetric(spec.CartesianCentroid)
	if spec.WeightedAvg != nil {
		nw := *spec.WeightedAvg
		nw.Value.Field = deniedField
		nw.Value.Script = nil
		nw.Value.Missing = nil
		nw.Weight.Field = deniedField
		nw.Weight.Script = nil
		nw.Weight.Missing = nil
		spec.WeightedAvg = &nw
	}
	if spec.MatrixStats != nil {
		nm := *spec.MatrixStats
		nm.Fields = []string{deniedField}
		spec.MatrixStats = &nm
	}
	if spec.TTest != nil {
		nt := *spec.TTest
		nt.A.Field = deniedField
		nt.A.Script = nil
		nt.B.Field = deniedField
		nt.B.Script = nil
		spec.TTest = &nt
	}
	if spec.Percentiles != nil {
		np := *spec.Percentiles
		np.Field = deniedField
		np.Script = nil
		np.Missing = nil
		spec.Percentiles = &np
	}
	if spec.PercentileRanks != nil {
		np := *spec.PercentileRanks
		np.Field = deniedField
		np.Script = nil
		np.Missing = nil
		spec.PercentileRanks = &np
	}
	if spec.TopMetrics != nil {
		ntm := *spec.TopMetrics
		ntm.Metrics = []esast.TopMetricsValSpec{{Field: deniedField}}
		ntm.Sort = nil
		spec.TopMetrics = &ntm
	}
	if spec.Rate != nil {
		nr := *spec.Rate
		nr.Field = deniedField
		nr.Script = nil
		spec.Rate = &nr
	}
	if spec.GeoBounds != nil {
		ng := *spec.GeoBounds
		ng.Field = deniedField
		spec.GeoBounds = &ng
	}
	if spec.CartesianBounds != nil {
		ng := *spec.CartesianBounds
		ng.Field = deniedField
		spec.CartesianBounds = &ng
	}
	if spec.GeoLine != nil {
		ng := *spec.GeoLine
		ng.Point.Field = deniedField
		if ng.Sort != nil {
			s := *ng.Sort
			s.Field = deniedField
			ng.Sort = &s
		}
		spec.GeoLine = &ng
	}
	if spec.GeoDistance != nil {
		ng := *spec.GeoDistance
		ng.Field = deniedField
		spec.GeoDistance = &ng
	}
	if spec.GeohashGrid != nil {
		ng := *spec.GeohashGrid
		ng.Field = deniedField
		spec.GeohashGrid = &ng
	}
	if spec.GeotileGrid != nil {
		ng := *spec.GeotileGrid
		ng.Field = deniedField
		spec.GeotileGrid = &ng
	}
	if spec.GeoHexGrid != nil {
		ng := *spec.GeoHexGrid
		ng.Field = deniedField
		spec.GeoHexGrid = &ng
	}
	if spec.IPPrefix != nil {
		ni := *spec.IPPrefix
		ni.Field = deniedField
		spec.IPPrefix = &ni
	}
	if spec.ScriptedMetric != nil {
		spec.ScriptedMetric = &esast.ScriptedMetricAggSpec{
			InitScript:    map[string]any{"source": "state.empty = true"},
			MapScript:     map[string]any{"source": ""},
			CombineScript: map[string]any{"source": "return null"},
			ReduceScript:  map[string]any{"source": "return null"},
		}
	}
	return spec
}

func redactQueryListForFLSR74(qs esast.QuerySlice, rule flsRuleR68, depth int) esast.QuerySlice {
	if len(qs) == 0 {
		return qs
	}
	out := make(esast.QuerySlice, len(qs))
	for i := range qs {
		out[i] = *rewriteQueryForFLSR74(&qs[i], rule, depth+1)
	}
	return out
}

func matchNoneQueryWithNameR74(name string) *esast.Query {
	return &esast.Query{MatchNone: map[string]any{}, Name: name}
}

func filterFieldListByFLSR74(fields []string, rule flsRuleR68) (kept []string, allDenied bool) {
	if len(fields) == 0 {
		return nil, false
	}
	for _, f := range fields {
		clean := strings.SplitN(strings.TrimSuffix(f, "^"), "^", 2)[0]
		if flsRuleAllowsFieldR74(clean, rule) {
			kept = append(kept, f)
		}
	}
	return kept, len(kept) == 0
}

func unescapeLuceneTokenR74(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func findFirstUnescapedColonR76(s string) int {
	if len(s) == 0 || s[0] == '"' || s[0] == '\'' || s[0] == '(' || s[0] == '[' || s[0] == '{' || s[0] == '/' || s[0] == '~' {
		return -1
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			i++
			continue
		}
		if c == '"' || c == '\'' || c == '(' || c == '[' || c == '{' || c == '~' {
			return -1
		}
		if c == ':' && i > 0 {
			return i
		}
	}
	return -1
}

func stripLuceneTrailingBoostR76(s string) string {
	idx := strings.LastIndexByte(s, '^')
	if idx <= 0 {
		return s
	}
	backslashes := 0
	for i := idx - 1; i >= 0 && s[i] == '\\'; i-- {
		backslashes++
	}
	if backslashes%2 == 1 {
		return s
	}
	suffix := strings.TrimSpace(s[idx+1:])
	if suffix == "" {
		return s
	}
	hasDigit := false
	hasDot := false
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
			continue
		}
		if c == '.' && !hasDot {
			hasDot = true
			continue
		}
		return s
	}
	if !hasDigit {
		return s
	}
	return s[:idx]
}

func isExistsOrMissingFieldPrefixR76(tok string) bool {
	tok = strings.TrimLeft(tok, "+-!(")
	if !strings.HasSuffix(tok, ":") {
		return false
	}
	field := unescapeLuceneTokenR74(strings.TrimSpace(tok[:len(tok)-1]))
	return field == "_exists_" || field == "_missing_"
}

func extractExistsTargetFieldR76(raw string) string {
	val := strings.TrimSpace(raw)
	val = strings.TrimSpace(stripLuceneTrailingBoostR76(val))
	val = strings.TrimLeft(val, "+-!")
	val = strings.Trim(strings.TrimSpace(val), `"'`)
	val = strings.TrimLeft(strings.TrimSpace(val), "+-!")
	return unescapeLuceneTokenR74(strings.TrimSpace(val))
}

func isRegexStartPrefixR76(curTok string) bool {
	return curTok == "" || curTok == "+" || curTok == "-" || curTok == "!" ||
		strings.HasSuffix(curTok, ":") || strings.HasSuffix(curTok, ":+") ||
		strings.HasSuffix(curTok, ":-") || strings.HasSuffix(curTok, ":!")
}

func queryStringHasDeniedFieldR75(q string, rule flsRuleR68) bool {
	if q == "" {
		return false
	}
	inDouble := false
	inSingle := false
	inRegex := false
	existsQuoted := false
	existsQuoteStart := -1
	pendingExistsTarget := false
	escaped := false
	bracketDepth := 0
	braceDepth := 0
	parenDepth := 0
	var existsParenDepths []int
	tokStart := -1
	checkToken := func(tok string) bool {
		if strings.HasPrefix(tok, "/") {
			pendingExistsTarget = false
			return false
		}
		tok = strings.TrimLeft(tok, "+-!(")
		colon := findFirstUnescapedColonR76(tok)
		if colon <= 0 {
			if pendingExistsTarget {
				pendingExistsTarget = false
				clean := extractExistsTargetFieldR76(tok)
				upper := strings.ToUpper(clean)
				if clean != "" && upper != "AND" && upper != "OR" && upper != "NOT" {
					if !flsRuleAllowsFieldR74(clean, rule) {
						return true
					}
				}
				return false
			}
			if len(existsParenDepths) > 0 && parenDepth >= existsParenDepths[len(existsParenDepths)-1] {
				clean := extractExistsTargetFieldR76(tok)
				upper := strings.ToUpper(clean)
				if clean != "" && upper != "AND" && upper != "OR" && upper != "NOT" {
					if !flsRuleAllowsFieldR74(clean, rule) {
						return true
					}
				}
			}
			return false
		}
		pendingExistsTarget = false
		field := unescapeLuceneTokenR74(strings.TrimSpace(tok[:colon]))
		if field == "" {
			return false
		}
		if esast.IsAllASCIIDigits(field) && !isExceptedByFLSRulesR69(field, rule.excepts) && (!rule.hasGrant || len(rule.grants) > 0) {
			return false
		}
		if len(tok) > colon+2 && tok[colon+1] == '/' && tok[colon+2] == '/' {
			if (field == "http" || field == "https") && !isExceptedByFLSRulesR69(field, rule.excepts) && (!rule.hasGrant || len(rule.grants) > 0) {
				return false
			}
		}
		if field == "_exists_" || field == "_missing_" {
			targetField := extractExistsTargetFieldR76(tok[colon+1:])
			if targetField == "" {
				pendingExistsTarget = true
				return false
			}
			return !flsRuleAllowsFieldR74(targetField, rule)
		}
		return !flsRuleAllowsFieldR74(field, rule)
	}
	for i := 0; i < len(q); i++ {
		ch := q[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			if tokStart < 0 && !inDouble && !inSingle && !inRegex && bracketDepth == 0 && braceDepth == 0 && existsQuoteStart < 0 {
				tokStart = i
			}
			continue
		}
		if ch == '/' && !inDouble && !inSingle && bracketDepth == 0 && braceDepth == 0 {
			if inRegex {
				inRegex = false
				continue
			}
			curTok := ""
			if tokStart >= 0 {
				curTok = q[tokStart:i]
			}
			if strings.ContainsRune(q[i+1:], '/') && isRegexStartPrefixR76(curTok) {
				inRegex = true
				pendingExistsTarget = false
				if tokStart < 0 {
					tokStart = i
				}
				continue
			}
		}
		if inRegex {
			continue
		}
		if ch == '"' && !inSingle && bracketDepth == 0 && braceDepth == 0 {
			if !inDouble {
				if tokStart >= 0 && isExistsOrMissingFieldPrefixR76(q[tokStart:i]) {
					inDouble = true
					existsQuoted = true
					pendingExistsTarget = false
					continue
				}
				if pendingExistsTarget && tokStart < 0 {
					inDouble = true
					existsQuoted = true
					existsQuoteStart = i + 1
					pendingExistsTarget = false
					continue
				}
				inDouble = true
				pendingExistsTarget = false
				if tokStart >= 0 {
					if checkToken(q[tokStart:i]) {
						return true
					}
					tokStart = -1
				}
			} else {
				inDouble = false
				if existsQuoted {
					existsQuoted = false
					if existsQuoteStart >= 0 {
						targetField := extractExistsTargetFieldR76(q[existsQuoteStart:i])
						existsQuoteStart = -1
						if targetField != "" && !flsRuleAllowsFieldR74(targetField, rule) {
							return true
						}
					}
					continue
				}
				if tokStart >= 0 {
					if checkToken(q[tokStart:i]) {
						return true
					}
					tokStart = -1
				}
			}
			continue
		}
		if ch == '\'' && !inDouble && bracketDepth == 0 && braceDepth == 0 {
			if !inSingle {
				if tokStart >= 0 && isExistsOrMissingFieldPrefixR76(q[tokStart:i]) {
					inSingle = true
					existsQuoted = true
					pendingExistsTarget = false
					continue
				}
				if pendingExistsTarget && tokStart < 0 {
					inSingle = true
					existsQuoted = true
					existsQuoteStart = i + 1
					pendingExistsTarget = false
					continue
				}
				inSingle = true
				pendingExistsTarget = false
				if tokStart >= 0 {
					if checkToken(q[tokStart:i]) {
						return true
					}
					tokStart = -1
				}
			} else {
				inSingle = false
				if existsQuoted {
					existsQuoted = false
					if existsQuoteStart >= 0 {
						targetField := extractExistsTargetFieldR76(q[existsQuoteStart:i])
						existsQuoteStart = -1
						if targetField != "" && !flsRuleAllowsFieldR74(targetField, rule) {
							return true
						}
					}
					continue
				}
				if tokStart >= 0 {
					if checkToken(q[tokStart:i]) {
						return true
					}
					tokStart = -1
				}
			}
			continue
		}
		if inDouble || inSingle {
			continue
		}
		if ch == '[' {
			pendingExistsTarget = false
			if tokStart >= 0 {
				if checkToken(q[tokStart:i]) {
					return true
				}
				tokStart = -1
			}
			bracketDepth++
			continue
		}
		if ch == ']' && bracketDepth > 0 {
			bracketDepth--
			continue
		}
		if ch == '{' {
			pendingExistsTarget = false
			if tokStart >= 0 {
				if checkToken(q[tokStart:i]) {
					return true
				}
				tokStart = -1
			}
			braceDepth++
			continue
		}
		if ch == '}' && braceDepth > 0 {
			braceDepth--
			continue
		}
		if bracketDepth > 0 || braceDepth > 0 {
			continue
		}
		if ch == '(' {
			isExistsGroup := (tokStart >= 0 && isExistsOrMissingFieldPrefixR76(q[tokStart:i])) || (pendingExistsTarget && tokStart < 0)
			pendingExistsTarget = false
			if tokStart >= 0 {
				if checkToken(q[tokStart:i]) {
					return true
				}
				tokStart = -1
			}
			parenDepth++
			if isExistsGroup {
				existsParenDepths = append(existsParenDepths, parenDepth)
				pendingExistsTarget = false
			}
			continue
		}
		if ch == ')' {
			if tokStart >= 0 {
				if checkToken(q[tokStart:i]) {
					return true
				}
				tokStart = -1
			}
			pendingExistsTarget = false
			if len(existsParenDepths) > 0 && parenDepth == existsParenDepths[len(existsParenDepths)-1] {
				existsParenDepths = existsParenDepths[:len(existsParenDepths)-1]
			}
			if parenDepth > 0 {
				parenDepth--
			}
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '|' || ch == '&' {
			if tokStart >= 0 {
				if checkToken(q[tokStart:i]) {
					return true
				}
				tokStart = -1
			}
			if ch == '|' || ch == '&' {
				pendingExistsTarget = false
			}
			continue
		}
		if tokStart < 0 {
			tokStart = i
		}
	}
	if existsQuoteStart >= 0 {
		targetField := extractExistsTargetFieldR76(q[existsQuoteStart:])
		if targetField != "" && !flsRuleAllowsFieldR74(targetField, rule) {
			return true
		}
	}
	if tokStart >= 0 {
		if checkToken(q[tokStart:]) {
			return true
		}
	}
	return false
}

func queryStringAllTermsExplicitlyFieldedR76(q string) bool {
	trimmed := strings.TrimSpace(q)
	if trimmed == "" || trimmed == "*" || trimmed == "*:*" {
		return false
	}
	inDouble := false
	inSingle := false
	inRegex := false
	escaped := false
	bracketDepth := 0
	braceDepth := 0
	parenDepth := 0
	var fieldScopedDepths []int
	tokStart := -1
	sawClause := false
	expectFieldedLiteral := false
	isFieldQualifierPrefix := func(tok string) bool {
		tok = strings.TrimLeft(tok, "+-!(")
		if !strings.HasSuffix(tok, ":") {
			return false
		}
		colon := findFirstUnescapedColonR76(tok)
		if colon <= 0 || colon != len(tok)-1 {
			return false
		}
		field := unescapeLuceneTokenR74(strings.TrimSpace(tok[:colon]))
		return field != "" && field != "*" && field != "_all"
	}
	checkNonScopedToken := func(tok string) bool {
		if len(fieldScopedDepths) > 0 && parenDepth >= fieldScopedDepths[len(fieldScopedDepths)-1] {
			sawClause = true
			return true
		}
		tok = strings.TrimLeft(tok, "+-!(")
		if tok == "" {
			return true
		}
		upper := strings.ToUpper(tok)
		if upper == "AND" || upper == "OR" || upper == "NOT" {
			return true
		}
		if strings.HasPrefix(tok, "/") {
			return false
		}
		colon := findFirstUnescapedColonR76(tok)
		if colon <= 0 {
			return false
		}
		field := unescapeLuceneTokenR74(strings.TrimSpace(tok[:colon]))
		if field == "" || field == "*" || field == "_all" || esast.IsAllASCIIDigits(field) {
			return false
		}
		sawClause = true
		return true
	}
	for i := 0; i < len(q); i++ {
		ch := q[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			if tokStart < 0 && !inDouble && !inSingle && !inRegex && bracketDepth == 0 && braceDepth == 0 {
				tokStart = i
			}
			continue
		}
		if ch == '/' && !inDouble && !inSingle && bracketDepth == 0 && braceDepth == 0 {
			if inRegex {
				inRegex = false
				continue
			}
			curTok := ""
			if tokStart >= 0 {
				curTok = q[tokStart:i]
			}
			if strings.ContainsRune(q[i+1:], '/') && isRegexStartPrefixR76(curTok) {
				inRegex = true
				if tokStart < 0 {
					tokStart = i
				}
				continue
			}
		}
		if inRegex {
			continue
		}
		if (ch == '"' && !inSingle || ch == '\'' && !inDouble) && bracketDepth == 0 && braceDepth == 0 {
			opening := (!inDouble && ch == '"') || (!inSingle && ch == '\'')
			if opening {
				inFieldScope := len(fieldScopedDepths) > 0 && parenDepth >= fieldScopedDepths[len(fieldScopedDepths)-1]
				hasPrefix := tokStart >= 0 && isFieldQualifierPrefix(q[tokStart:i])
				if !inFieldScope && !hasPrefix {
					return false
				}
				if tokStart >= 0 {
					if !checkNonScopedToken(q[tokStart:i]) {
						return false
					}
					tokStart = -1
				}
				expectFieldedLiteral = true
			} else {
				expectFieldedLiteral = false
				sawClause = true
			}
			if ch == '"' {
				inDouble = !inDouble
			} else {
				inSingle = !inSingle
			}
			continue
		}
		if inDouble || inSingle {
			continue
		}
		if ch == '[' || ch == '{' {
			inFieldScope := len(fieldScopedDepths) > 0 && parenDepth >= fieldScopedDepths[len(fieldScopedDepths)-1]
			hasPrefix := tokStart >= 0 && isFieldQualifierPrefix(q[tokStart:i])
			if !inFieldScope && !hasPrefix {
				return false
			}
			if tokStart >= 0 {
				if !checkNonScopedToken(q[tokStart:i]) {
					return false
				}
				tokStart = -1
			}
			if ch == '[' {
				bracketDepth++
			} else {
				braceDepth++
			}
			sawClause = true
			continue
		}
		if ch == ']' && bracketDepth > 0 {
			bracketDepth--
			continue
		}
		if ch == '}' && braceDepth > 0 {
			braceDepth--
			continue
		}
		if bracketDepth > 0 || braceDepth > 0 {
			continue
		}
		if ch == '(' {
			scopedGroup := tokStart >= 0 && isFieldQualifierPrefix(q[tokStart:i])
			if tokStart >= 0 {
				if !checkNonScopedToken(q[tokStart:i]) {
					return false
				}
				tokStart = -1
			}
			parenDepth++
			if scopedGroup {
				fieldScopedDepths = append(fieldScopedDepths, parenDepth)
			}
			continue
		}
		if ch == ')' {
			if tokStart >= 0 {
				if !checkNonScopedToken(q[tokStart:i]) {
					return false
				}
				tokStart = -1
			}
			if len(fieldScopedDepths) > 0 && parenDepth == fieldScopedDepths[len(fieldScopedDepths)-1] {
				fieldScopedDepths = fieldScopedDepths[:len(fieldScopedDepths)-1]
			}
			if parenDepth > 0 {
				parenDepth--
			}
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '|' || ch == '&' {
			if tokStart >= 0 {
				if !checkNonScopedToken(q[tokStart:i]) {
					return false
				}
				tokStart = -1
			}
			continue
		}
		if tokStart < 0 {
			tokStart = i
		}
	}
	if inDouble || inSingle || inRegex || expectFieldedLiteral || bracketDepth > 0 || braceDepth > 0 || parenDepth > 0 {
		return false
	}
	if tokStart >= 0 {
		if !checkNonScopedToken(q[tokStart:]) {
			return false
		}
	}
	return sawClause
}

func rewriteQueryForFLSR74(q *esast.Query, rule flsRuleR68, depth int) *esast.Query {
	if q == nil {
		return q
	}
	if depth > maxExprDepthR74 {
		return matchNoneQueryWithNameR74(q.Name)
	}
	cp := *q
	if cp.Bool != nil {
		nb := *cp.Bool
		nb.Must = redactQueryListForFLSR74(nb.Must, rule, depth)
		nb.Filter = redactQueryListForFLSR74(nb.Filter, rule, depth)
		nb.Should = redactQueryListForFLSR74(nb.Should, rule, depth)
		nb.MustNot = redactQueryListForFLSR74(nb.MustNot, rule, depth)
		cp.Bool = &nb
		return &cp
	}
	if cp.DisMax != nil {
		nd := *cp.DisMax
		nd.Queries = redactQueryListForFLSR74(nd.Queries, rule, depth)
		cp.DisMax = &nd
		return &cp
	}
	if cp.Boosting != nil {
		nb := *cp.Boosting
		nb.Positive = *rewriteQueryForFLSR74(&nb.Positive, rule, depth+1)
		nb.Negative = *rewriteQueryForFLSR74(&nb.Negative, rule, depth+1)
		cp.Boosting = &nb
		return &cp
	}
	if cp.ConstantScore != nil {
		nc := *cp.ConstantScore
		nc.Filter = *rewriteQueryForFLSR74(&nc.Filter, rule, depth+1)
		cp.ConstantScore = &nc
		return &cp
	}
	if cp.FunctionScore != nil {
		nf := *cp.FunctionScore
		nf.Query = rewriteQueryForFLSR74(nf.Query, rule, depth+1)
		checkFuncSpecDenied := func(sc *esast.ScriptScoreFunctionSpec, fvf *esast.FieldValueFactorSpec, rs *esast.RandomScoreSpec, g, e, l *esast.DecayFunctionSpec) bool {
			if sc != nil {
				return true
			}
			if fvf != nil && !flsRuleAllowsFieldR74(fvf.Field, rule) {
				return true
			}
			if rs != nil && rs.Field != "" && !flsRuleAllowsFieldR74(rs.Field, rule) {
				return true
			}
			for _, dec := range []*esast.DecayFunctionSpec{g, e, l} {
				if dec != nil && dec.Field != "" && !flsRuleAllowsFieldR74(dec.Field, rule) {
					return true
				}
			}
			return false
		}
		if checkFuncSpecDenied(nf.ScriptScore, nf.FieldValueFactor, nf.RandomScore, nf.Gauss, nf.Exp, nf.Linear) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		if len(nf.Functions) > 0 {
			fns := append([]esast.ScoreFunctionSpec(nil), nf.Functions...)
			for i := range fns {
				if checkFuncSpecDenied(fns[i].ScriptScore, fns[i].FieldValueFactor, fns[i].RandomScore, fns[i].Gauss, fns[i].Exp, fns[i].Linear) {
					return matchNoneQueryWithNameR74(cp.Name)
				}
				if fns[i].Filter != nil {
					fns[i].Filter = rewriteQueryForFLSR74(fns[i].Filter, rule, depth+1)
				}
			}
			nf.Functions = fns
		}
		cp.FunctionScore = &nf
		return &cp
	}
	if cp.Hybrid != nil {
		nh := *cp.Hybrid
		nh.Queries = redactQueryListForFLSR74(nh.Queries, rule, depth)
		nh.Filter = rewriteQueryForFLSR74(nh.Filter, rule, depth+1)
		cp.Hybrid = &nh
		return &cp
	}
	if cp.Nested != nil {
		nn := *cp.Nested
		if nn.Path != "" && !flsRuleAllowsFieldR74(nn.Path, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		nn.Query = *rewriteQueryForFLSR74(&nn.Query, rule, depth+1)
		if nn.InnerHits != nil {
			nih := *nn.InnerHits
			sanitizeInnerHitsSpecForFLSR78(&nih, rule)
			nn.InnerHits = &nih
		}
		cp.Nested = &nn
		return &cp
	}
	if cp.HasChild != nil {
		nh := *cp.HasChild
		nh.Query = *rewriteQueryForFLSR74(&nh.Query, rule, depth+1)
		if nh.InnerHits != nil {
			nih := *nh.InnerHits
			sanitizeInnerHitsSpecForFLSR78(&nih, rule)
			nh.InnerHits = &nih
		}
		cp.HasChild = &nh
		return &cp
	}
	if cp.HasParent != nil {
		nh := *cp.HasParent
		nh.Query = *rewriteQueryForFLSR74(&nh.Query, rule, depth+1)
		if nh.InnerHits != nil {
			nih := *nh.InnerHits
			sanitizeInnerHitsSpecForFLSR78(&nih, rule)
			nh.InnerHits = &nih
		}
		cp.HasParent = &nh
		return &cp
	}
	if cp.Exists != nil && !flsRuleAllowsFieldR74(cp.Exists.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.Terms != nil {
		for f := range cp.Terms.Fields {
			if !flsRuleAllowsFieldR74(f, rule) {
				return matchNoneQueryWithNameR74(cp.Name)
			}
		}
	}
	if cp.MultiMatch != nil {
		if len(cp.MultiMatch.Fields) == 0 {
			if len(rule.grants) > 0 {
				if kept, allDenied := filterFieldListByFLSR74(rule.grants, rule); allDenied {
					return matchNoneQueryWithNameR74(cp.Name)
				} else {
					nm := *cp.MultiMatch
					nm.Fields = kept
					cp.MultiMatch = &nm
				}
			} else if rule.hasGrant || len(rule.excepts) > 0 {
				return matchNoneQueryWithNameR74(cp.Name)
			}
		} else if kept, allDenied := filterFieldListByFLSR74(cp.MultiMatch.Fields, rule); allDenied {
			return matchNoneQueryWithNameR74(cp.Name)
		} else if len(kept) > 0 {
			nm := *cp.MultiMatch
			nm.Fields = kept
			cp.MultiMatch = &nm
		}
	}
	if cp.CombinedFields != nil {
		if len(cp.CombinedFields.Fields) == 0 {
			if len(rule.grants) > 0 {
				if kept, allDenied := filterFieldListByFLSR74(rule.grants, rule); allDenied {
					return matchNoneQueryWithNameR74(cp.Name)
				} else {
					nc := *cp.CombinedFields
					nc.Fields = kept
					cp.CombinedFields = &nc
				}
			} else if rule.hasGrant || len(rule.excepts) > 0 {
				return matchNoneQueryWithNameR74(cp.Name)
			}
		} else if kept, allDenied := filterFieldListByFLSR74(cp.CombinedFields.Fields, rule); allDenied {
			return matchNoneQueryWithNameR74(cp.Name)
		} else if len(kept) > 0 {
			nc := *cp.CombinedFields
			nc.Fields = kept
			cp.CombinedFields = &nc
		}
	}
	if cp.QueryString != nil {
		nq := *cp.QueryString
		if queryStringHasDeniedFieldR75(nq.Query, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		if nq.DefaultField != "" {
			cleanDF := strings.SplitN(strings.TrimSuffix(nq.DefaultField, "^"), "^", 2)[0]
			if (cleanDF == "*" || cleanDF == "_all") && (len(nq.Fields) > 0 || len(rule.grants) > 0) {
				nq.DefaultField = ""
			} else if !flsRuleAllowsFieldR74(cleanDF, rule) {
				return matchNoneQueryWithNameR74(cp.Name)
			}
		}
		if len(nq.Fields) > 0 {
			if kept, allDenied := filterFieldListByFLSR74(nq.Fields, rule); allDenied {
				return matchNoneQueryWithNameR74(cp.Name)
			} else if len(kept) > 0 {
				nq.Fields = kept
			}
		} else if nq.DefaultField == "" {
			if len(rule.grants) > 0 {
				if kept, allDenied := filterFieldListByFLSR74(rule.grants, rule); allDenied {
					return matchNoneQueryWithNameR74(cp.Name)
				} else {
					nq.Fields = kept
				}
			} else if rule.hasGrant || len(rule.excepts) > 0 {
				if !queryStringAllTermsExplicitlyFieldedR76(nq.Query) {
					return matchNoneQueryWithNameR74(cp.Name)
				}
			}
		}
		cp.QueryString = &nq
	}
	if cp.SimpleQueryString != nil {
		nq := *cp.SimpleQueryString
		if queryStringHasDeniedFieldR75(nq.Query, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		if len(nq.Fields) > 0 {
			if kept, allDenied := filterFieldListByFLSR74(nq.Fields, rule); allDenied {
				return matchNoneQueryWithNameR74(cp.Name)
			} else if len(kept) > 0 {
				nq.Fields = kept
			}
		} else if len(rule.grants) > 0 {
			if kept, allDenied := filterFieldListByFLSR74(rule.grants, rule); allDenied {
				return matchNoneQueryWithNameR74(cp.Name)
			} else {
				nq.Fields = kept
			}
		} else if rule.hasGrant || len(rule.excepts) > 0 {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		cp.SimpleQueryString = &nq
	}
	if cp.Wrapper != nil {
		nw := *cp.Wrapper
		if nw.Decoded == nil && strings.TrimSpace(nw.Query) != "" {
			rawDecoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(nw.Query))
			if err != nil {
				return matchNoneQueryWithNameR74(cp.Name)
			}
			var decodedQ esast.Query
			if err := json.Unmarshal(rawDecoded, &decodedQ); err != nil {
				return matchNoneQueryWithNameR74(cp.Name)
			}
			nw.Decoded = &decodedQ
		}
		if nw.Decoded != nil {
			nw.Decoded = rewriteQueryForFLSR74(nw.Decoded, rule, depth+1)
			if encoded, err := json.Marshal(nw.Decoded); err == nil {
				nw.Query = base64.StdEncoding.EncodeToString(encoded)
			}
		}
		cp.Wrapper = &nw
	}
	if cp.Script != nil {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.ScriptScore != nil {
		if cp.ScriptScore.Script != nil {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		nss := *cp.ScriptScore
		if nss.Query != nil {
			nss.Query = rewriteQueryForFLSR74(nss.Query, rule, depth+1)
		}
		cp.ScriptScore = &nss
	}
	if cp.Pinned != nil {
		np := *cp.Pinned
		if np.Organic != nil {
			np.Organic = rewriteQueryForFLSR74(np.Organic, rule, depth+1)
		}
		cp.Pinned = &np
	}
	if cp.Rule != nil {
		nr := *cp.Rule
		if nr.Organic != nil {
			nr.Organic = rewriteQueryForFLSR74(nr.Organic, rule, depth+1)
		}
		cp.Rule = &nr
	}
	if cp.SpanNear != nil {
		ns := *cp.SpanNear
		if len(ns.Clauses) > 0 {
			clauses := make([]esast.Query, len(ns.Clauses))
			for i := range ns.Clauses {
				clauses[i] = *rewriteQueryForFLSR74(&ns.Clauses[i], rule, depth+1)
			}
			ns.Clauses = clauses
		}
		cp.SpanNear = &ns
	}
	if cp.SpanOr != nil {
		ns := *cp.SpanOr
		if len(ns.Clauses) > 0 {
			clauses := make([]esast.Query, len(ns.Clauses))
			for i := range ns.Clauses {
				clauses[i] = *rewriteQueryForFLSR74(&ns.Clauses[i], rule, depth+1)
			}
			ns.Clauses = clauses
		}
		cp.SpanOr = &ns
	}
	if cp.SpanNot != nil {
		ns := *cp.SpanNot
		ns.Include = rewriteQueryForFLSR74(ns.Include, rule, depth+1)
		ns.Exclude = rewriteQueryForFLSR74(ns.Exclude, rule, depth+1)
		cp.SpanNot = &ns
	}
	if cp.SpanFirst != nil {
		ns := *cp.SpanFirst
		ns.Match = rewriteQueryForFLSR74(ns.Match, rule, depth+1)
		cp.SpanFirst = &ns
	}
	if cp.SpanMulti != nil {
		ns := *cp.SpanMulti
		ns.Match = rewriteQueryForFLSR74(ns.Match, rule, depth+1)
		cp.SpanMulti = &ns
	}
	if cp.SpanContaining != nil {
		ns := *cp.SpanContaining
		ns.Little = rewriteQueryForFLSR74(ns.Little, rule, depth+1)
		ns.Big = rewriteQueryForFLSR74(ns.Big, rule, depth+1)
		cp.SpanContaining = &ns
	}
	if cp.SpanWithin != nil {
		ns := *cp.SpanWithin
		ns.Little = rewriteQueryForFLSR74(ns.Little, rule, depth+1)
		ns.Big = rewriteQueryForFLSR74(ns.Big, rule, depth+1)
		cp.SpanWithin = &ns
	}
	if cp.FieldMaskingSpan != nil {
		if !flsRuleAllowsFieldR74(cp.FieldMaskingSpan.Field, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		nf := *cp.FieldMaskingSpan
		nf.Query = rewriteQueryForFLSR74(nf.Query, rule, depth+1)
		cp.FieldMaskingSpan = &nf
	}
	if cp.MoreLikeThis != nil {
		if len(cp.MoreLikeThis.Fields) == 0 {
			if len(rule.grants) > 0 {
				if kept, allDenied := filterFieldListByFLSR74(rule.grants, rule); allDenied {
					return matchNoneQueryWithNameR74(cp.Name)
				} else {
					nm := *cp.MoreLikeThis
					nm.Fields = kept
					cp.MoreLikeThis = &nm
				}
			} else if rule.hasGrant || len(rule.excepts) > 0 {
				return matchNoneQueryWithNameR74(cp.Name)
			}
		} else if kept, allDenied := filterFieldListByFLSR74(cp.MoreLikeThis.Fields, rule); allDenied {
			return matchNoneQueryWithNameR74(cp.Name)
		} else if len(kept) > 0 {
			nm := *cp.MoreLikeThis
			nm.Fields = kept
			cp.MoreLikeThis = &nm
		}
	}
	if cp.KNN != nil {
		if !flsRuleAllowsFieldR74(cp.KNN.Field, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		if len(cp.KNN.Filter) > 0 {
			nk := *cp.KNN
			nk.Filter = redactQueryListForFLSR74(nk.Filter, rule, depth)
			cp.KNN = &nk
		}
	}
	for f := range cp.Term {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f, entry := range cp.TermsSet {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		if entry.MinimumShouldMatchField != "" && !flsRuleAllowsFieldR74(entry.MinimumShouldMatchField, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		if entry.MinimumShouldMatchScript != nil && (rule.hasGrant || len(rule.excepts) > 0) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.Range {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.Prefix {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.Wildcard {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.Regexp {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.Fuzzy {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.Match {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.MatchPhrase {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.MatchPhrasePrefix {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.MatchBoolPrefix {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.Common {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f, ir := range cp.Intervals {
		if !flsRuleAllowsFieldR74(f, rule) || !flsRuleAllowsIntervalsRuleR84(&ir, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	for f := range cp.SpanTerm {
		if !flsRuleAllowsFieldR74(f, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
	}
	if cp.GeoDistance != nil && !flsRuleAllowsFieldR74(cp.GeoDistance.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.GeoBoundingBox != nil && !flsRuleAllowsFieldR74(cp.GeoBoundingBox.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.GeoPolygon != nil && !flsRuleAllowsFieldR74(cp.GeoPolygon.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.GeoShape != nil && !flsRuleAllowsFieldR74(cp.GeoShape.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.GeoGrid != nil && !flsRuleAllowsFieldR74(cp.GeoGrid.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.RankFeature != nil && !flsRuleAllowsFieldR74(cp.RankFeature.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.DistanceFeature != nil && !flsRuleAllowsFieldR74(cp.DistanceFeature.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.Percolate != nil && !flsRuleAllowsFieldR74(cp.Percolate.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
	}
	if cp.SparseVector != nil {
		if !flsRuleAllowsFieldR74(cp.SparseVector.Field, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		if cp.SparseVector.Filter != nil {
			ns := *cp.SparseVector
			ns.Filter = rewriteQueryForFLSR74(ns.Filter, rule, depth+1)
			cp.SparseVector = &ns
		}
	}
	return &cp
}

func parseFilterMapToQueryR74(rawFilter map[string]any) (*esast.Query, bool) {
	if len(rawFilter) == 0 {
		return nil, false
	}
	b, err := json.Marshal(rawFilter)
	if err != nil {
		return nil, false
	}
	var q esast.Query
	if err := json.Unmarshal(b, &q); err != nil {
		return nil, false
	}
	return &q, true
}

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

func flsRuleAllowsFieldR74(field string, rule flsRuleR68) bool {
	if field == "" || strings.HasPrefix(field, "_") {
		return true
	}
	return fieldOrBaseAllowedByFLSR68(field, rule.grants, rule.excepts)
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
		keptSorts := make(esast.SortSlice, 0, len(cp.Sort))
		for _, ss := range cp.Sort {
			field := strings.TrimSpace(ss.Entry.Field)
			if field == "_script" || ss.Entry.Script != nil {
				continue
			}
			if field != "" && field != "_score" && field != "_doc" && !strings.HasPrefix(field, "_") && !flsRuleAllowsFieldR74(field, effRule) {
				continue
			}
			if ss.Entry.Nested != nil {
				ns := *ss.Entry.Nested
				if ns.Path != "" && !flsRuleAllowsFieldR74(ns.Path, effRule) {
					continue
				}
				if ns.Filter != nil {
					ns.Filter = rewriteQueryForFLSR74(ns.Filter, effRule, 0)
				}
				ss.Entry.Nested = &ns
			}
			keptSorts = append(keptSorts, ss)
		}
		cp.Sort = keptSorts
	}
	return &cp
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

func isASCIIAllDigitsR75(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func queryStringHasDeniedFieldR75(q string, rule flsRuleR68) bool {
	if q == "" {
		return false
	}
	inDouble := false
	inSingle := false
	escaped := false
	bracketDepth := 0
	braceDepth := 0
	tokStart := -1
	checkToken := func(tok string) bool {
		if strings.HasPrefix(tok, "/") {
			return false
		}
		tok = strings.TrimLeft(tok, "+-!(")
		colon := strings.IndexByte(tok, ':')
		if colon <= 0 {
			return false
		}
		if len(tok) > colon+2 && tok[colon+1] == '/' && tok[colon+2] == '/' {
			return false
		}
		field := strings.TrimSpace(tok[:colon])
		if field == "" || isASCIIAllDigitsR75(field) {
			return false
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
			continue
		}
		if ch == '"' && !inSingle && bracketDepth == 0 && braceDepth == 0 {
			inDouble = !inDouble
			if tokStart >= 0 {
				if checkToken(q[tokStart:i]) {
					return true
				}
				tokStart = -1
			}
			continue
		}
		if ch == '\'' && !inDouble && bracketDepth == 0 && braceDepth == 0 {
			inSingle = !inSingle
			if tokStart >= 0 {
				if checkToken(q[tokStart:i]) {
					return true
				}
				tokStart = -1
			}
			continue
		}
		if inDouble || inSingle {
			continue
		}
		if ch == '[' {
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
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '(' || ch == ')' {
			if tokStart >= 0 {
				if checkToken(q[tokStart:i]) {
					return true
				}
				tokStart = -1
			}
			continue
		}
		if tokStart < 0 {
			tokStart = i
		}
	}
	if tokStart >= 0 {
		if checkToken(q[tokStart:]) {
			return true
		}
	}
	return false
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
		if len(nf.Functions) > 0 {
			fns := append([]esast.ScoreFunctionSpec(nil), nf.Functions...)
			for i := range fns {
				if fns[i].ScriptScore != nil {
					return matchNoneQueryWithNameR74(cp.Name)
				}
				if fns[i].FieldValueFactor != nil && !flsRuleAllowsFieldR74(fns[i].FieldValueFactor.Field, rule) {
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
		cp.Nested = &nn
		return &cp
	}
	if cp.HasChild != nil {
		nh := *cp.HasChild
		nh.Query = *rewriteQueryForFLSR74(&nh.Query, rule, depth+1)
		cp.HasChild = &nh
		return &cp
	}
	if cp.HasParent != nil {
		nh := *cp.HasParent
		nh.Query = *rewriteQueryForFLSR74(&nh.Query, rule, depth+1)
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
		if len(cp.MultiMatch.Fields) == 0 && len(rule.grants) > 0 {
			nm := *cp.MultiMatch
			nm.Fields = append([]string(nil), rule.grants...)
			cp.MultiMatch = &nm
		} else if kept, allDenied := filterFieldListByFLSR74(cp.MultiMatch.Fields, rule); allDenied {
			return matchNoneQueryWithNameR74(cp.Name)
		} else if len(kept) > 0 {
			nm := *cp.MultiMatch
			nm.Fields = kept
			cp.MultiMatch = &nm
		}
	}
	if cp.CombinedFields != nil {
		if kept, allDenied := filterFieldListByFLSR74(cp.CombinedFields.Fields, rule); allDenied {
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
		if nq.DefaultField != "" && !flsRuleAllowsFieldR74(nq.DefaultField, rule) {
			return matchNoneQueryWithNameR74(cp.Name)
		}
		if len(nq.Fields) > 0 {
			if kept, allDenied := filterFieldListByFLSR74(nq.Fields, rule); allDenied {
				return matchNoneQueryWithNameR74(cp.Name)
			} else if len(kept) > 0 {
				nq.Fields = kept
			}
		} else if nq.DefaultField == "" && len(rule.grants) > 0 {
			nq.Fields = append([]string(nil), rule.grants...)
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
			nq.Fields = append([]string(nil), rule.grants...)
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
		if kept, allDenied := filterFieldListByFLSR74(cp.MoreLikeThis.Fields, rule); allDenied {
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
	for f := range cp.TermsSet {
		if !flsRuleAllowsFieldR74(f, rule) {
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
	for f := range cp.Intervals {
		if !flsRuleAllowsFieldR74(f, rule) {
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
	if cp.SparseVector != nil && !flsRuleAllowsFieldR74(cp.SparseVector.Field, rule) {
		return matchNoneQueryWithNameR74(cp.Name)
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

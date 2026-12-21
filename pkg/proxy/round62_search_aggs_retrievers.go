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
	"encoding/json"
	"fmt"
	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// Wave-3 Batch A: Analysis Settings Validation, Phrase Suggester & SAYT Highlighting
// ============================================================================

func normalizeJSONNumbersForAnalysisR65(settings map[string]any) map[string]any {
	if len(settings) == 0 {
		return settings
	}
	var conv func(v any) any
	conv = func(v any) any {
		switch tv := v.(type) {
		case json.Number:
			if i, err := tv.Int64(); err == nil {
				return i
			}
			if f, err := tv.Float64(); err == nil {
				return f
			}
			return tv.String()
		case map[string]any:
			out := make(map[string]any, len(tv))
			for k, val := range tv {
				out[k] = conv(val)
			}
			return out
		case []any:
			out := make([]any, len(tv))
			for i, val := range tv {
				out[i] = conv(val)
			}
			return out
		default:
			return v
		}
	}
	res, _ := conv(settings).(map[string]any)
	return res
}

func (s *Server) validateIndexAnalysisSettingsR62Search(settings map[string]any) (int, string, string) {
	if len(settings) == 0 {
		return 0, "", ""
	}
	settings = normalizeJSONNumbersForAnalysisR65(settings)
	flat := make(map[string]any)
	flattenSettingsInput("", settings, flat)
	hasAnalysis := false
	for k := range flat {
		clean := strings.TrimPrefix(strings.TrimPrefix(k, "settings."), "index.")
		if strings.HasPrefix(clean, "analysis.") || strings.HasPrefix(clean, "analyze.") {
			hasAnalysis = true
			break
		}
	}
	if !hasAnalysis {
		return 0, "", ""
	}
	var opts analysis.Options
	if s != nil {
		opts = s.analysisOptionsR62Admin()
	}
	if _, err := analysis.ParseIndexAnalysisConfig(settings, opts); err != nil {
		if aErr, isAE := analysis.AsAnalysisError(err); isAE {
			return aErr.Status, aErr.ErrType, aErr.Reason
		}
		return http.StatusBadRequest, "illegal_argument_exception", err.Error()
	}
	return 0, "", ""
}

func reverseRunesR62Search(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func (s *Server) evaluatePhraseSuggestR62Search(
	targets []string,
	primarySchema *schema.IndexSchema,
	ps *esast.PhraseSuggestSpec,
	text string,
	rawDocStrings []string,
	tokenizeWords func(string) []string,
	levenshtein func(string, string) int,
) ([]map[string]any, int, string, string) {
	textRuneLen := len([]rune(text))
	targetIdx := ""
	if len(targets) > 0 {
		targetIdx = targets[0]
	}
	var cfg *analysis.IndexAnalysisConfig
	if s != nil && targetIdx != "" {
		cfg, _ = s.buildIndexAnalysisConfigR62Admin(targetIdx)
	}
	anName := strings.TrimSpace(ps.Analyzer)
	if anName == "" && primarySchema != nil {
		b := primarySchema.ResolveField(ps.Field)
		anName = strings.TrimSpace(b.SearchAnalyzer)
		if anName == "" {
			anName = strings.TrimSpace(b.Analyzer)
		}
		if anName == "" {
			if rawProp, okP := lookupRawPropertyWithMultiFieldR61Search(primarySchema, ps.Field); okP {
				anName = strings.TrimSpace(rawProp.SearchAnalyzer)
				if anName == "" {
					anName = strings.TrimSpace(rawProp.Analyzer)
				}
			}
		}
	}

	hasBigrams := false
	emitsUnigrams := true
	if cfg != nil && anName != "" {
		if anDef, okA := cfg.AnalyzerDefs[anName]; okA && anDef != nil {
			var filterNames []string
			switch fv := anDef["filter"].(type) {
			case []any:
				for _, el := range fv {
					filterNames = append(filterNames, fmt.Sprintf("%v", el))
				}
			case []string:
				filterNames = append(filterNames, fv...)
			case string:
				filterNames = append(filterNames, fv)
			}
			for _, fn := range filterNames {
				if fDef, okF := cfg.FilterDefs[fn]; okF && fDef != nil {
					ft := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", fDef["type"])))
					if ft == "shingle" {
						if ou, hasOU := parseOptionalBoolAny(fDef["output_unigrams"]); hasOU && !ou {
							emitsUnigrams = false
						} else {
							hasBigrams = true
						}
					}
				}
			}
		}
	}

	if !emitsUnigrams {
		if ps.ForceUnigrams == nil || *ps.ForceUnigrams {
			return nil, http.StatusBadRequest, "search_phase_execution_exception",
				fmt.Sprintf("all_shards_failed|illegal_argument_exception|Analyzer [%s] cannot be used since it doesn't emit unigrams", anName)
		}
		return []map[string]any{
			{
				"text":    text,
				"offset":  0,
				"length":  textRuneLen,
				"options": []map[string]any{},
			},
		}, 0, "", ""
	}

	useReverse := false
	suggestAlways := false
	hasDirectGen := len(ps.DirectGenerator) > 0
	for _, dg := range ps.DirectGenerator {
		if strings.EqualFold(fmt.Sprintf("%v", dg["pre_filter"]), "reverse") &&
			strings.EqualFold(fmt.Sprintf("%v", dg["post_filter"]), "reverse") {
			useReverse = true
		}
		if strings.EqualFold(fmt.Sprintf("%v", dg["suggest_mode"]), "always") {
			suggestAlways = true
		}
	}

	limit := ps.Size
	if limit <= 0 {
		limit = 5
	}
	vocabFreq := make(map[string]int)
	bigramFreq := make(map[string]int)
	for _, str := range rawDocStrings {
		ws := tokenizeWords(str)
		for idx, w := range ws {
			vocabFreq[w]++
			if idx+1 < len(ws) {
				bigramFreq[w+" "+ws[idx+1]]++
			}
		}
	}

	words := tokenizeWords(text)
	if len(words) == 0 {
		return []map[string]any{
			{
				"text":    text,
				"offset":  0,
				"length":  textRuneLen,
				"options": []map[string]any{},
			},
		}, 0, "", ""
	}

	type wordCand struct {
		word string
		dist int
		freq int
	}
	perPos := make([][]wordCand, len(words))
	for i, w := range words {
		if !suggestAlways && vocabFreq[w] > 0 {
			perPos[i] = []wordCand{{word: w, dist: 0, freq: vocabFreq[w]}}
			continue
		}
		var cands []wordCand
		if vocabFreq[w] > 0 {
			cands = append(cands, wordCand{word: w, dist: 0, freq: vocabFreq[w]})
		}
		wCheck := w
		if useReverse {
			wCheck = reverseRunesR62Search(w)
		}
		wRunes := []rune(wCheck)
		for cand, freq := range vocabFreq {
			if cand == w {
				continue
			}
			cCheck := cand
			if useReverse {
				cCheck = reverseRunesR62Search(cand)
			}
			cRunes := []rune(cCheck)
			if hasDirectGen && len(wRunes) > 0 && len(cRunes) > 0 && wRunes[0] != cRunes[0] {
				continue
			}
			d := levenshtein(wCheck, cCheck)
			if d > 0 && d <= 2 {
				cands = append(cands, wordCand{word: cand, dist: d, freq: freq})
			}
		}
		sort.Slice(cands, func(a, b int) bool {
			if cands[a].dist != cands[b].dist {
				return cands[a].dist < cands[b].dist
			}
			if cands[a].freq != cands[b].freq {
				return cands[a].freq > cands[b].freq
			}
			return cands[a].word < cands[b].word
		})
		if len(cands) > 5 {
			cands = cands[:5]
		}
		if len(cands) == 0 {
			cands = []wordCand{{word: w, dist: 0, freq: 0}}
		}
		perPos[i] = cands
	}

	preTag, postTag := "<em>", "</em>"
	if ps.Highlight != nil {
		if ps.Highlight.PreTag != "" {
			preTag = ps.Highlight.PreTag
		}
		if ps.Highlight.PostTag != "" {
			postTag = ps.Highlight.PostTag
		}
	}

	type phraseOpt struct {
		text        string
		highlighted string
		score       float64
	}
	var phraseOpts []phraseOpt
	origJoined := strings.Join(words, " ")
	cur := make([]wordCand, len(words))
	var dfs func(pos int)
	dfs = func(pos int) {
		if len(phraseOpts) >= 256 {
			return
		}
		if pos == len(words) {
			parts := make([]string, len(words))
			hlParts := make([]string, len(words))
			var totalSim float64
			for idx, c := range cur {
				parts[idx] = c.word
				if c.word != words[idx] {
					hlParts[idx] = preTag + c.word + postTag
				} else {
					hlParts[idx] = c.word
				}
				maxL := len([]rune(words[idx]))
				if cl := len([]rune(c.word)); cl > maxL {
					maxL = cl
				}
				if maxL < 1 {
					maxL = 1
				}
				sim := 1.0 - float64(c.dist)/float64(maxL)
				totalSim += sim
			}
			joined := strings.Join(parts, " ")
			if joined == origJoined {
				return
			}
			sc := totalSim / float64(len(words))
			if hasBigrams {
				for idx := 0; idx+1 < len(parts); idx++ {
					if bf := bigramFreq[parts[idx]+" "+parts[idx+1]]; bf > 0 {
						sc += 0.1 * float64(bf)
					}
				}
			}
			sc = math.Round(sc*1e6) / 1e6
			phraseOpts = append(phraseOpts, phraseOpt{
				text:        joined,
				highlighted: strings.Join(hlParts, " "),
				score:       sc,
			})
			return
		}
		for _, c := range perPos[pos] {
			cur[pos] = c
			dfs(pos + 1)
		}
	}
	dfs(0)

	sort.Slice(phraseOpts, func(i, j int) bool {
		if math.Abs(phraseOpts[i].score-phraseOpts[j].score) > 1e-9 {
			return phraseOpts[i].score > phraseOpts[j].score
		}
		return phraseOpts[i].text < phraseOpts[j].text
	})
	if len(phraseOpts) > limit {
		phraseOpts = phraseOpts[:limit]
	}

	opts := make([]map[string]any, 0, len(phraseOpts))
	for _, po := range phraseOpts {
		opt := map[string]any{
			"text":  po.text,
			"score": po.score,
		}
		if ps.Highlight != nil {
			opt["highlighted"] = po.highlighted
		}
		opts = append(opts, opt)
	}
	return []map[string]any{
		{
			"text":    text,
			"offset":  0,
			"length":  textRuneLen,
			"options": opts,
		},
	}, 0, "", ""
}

func extractSAYTBoolPrefixQueryStringR62Search(q *esast.Query, baseField string) (string, bool) {
	if q == nil {
		return "", false
	}
	if len(q.MatchBoolPrefix) == 1 {
		for f, pe := range q.MatchBoolPrefix {
			clean := f
			if idx := strings.IndexByte(clean, '^'); idx >= 0 {
				clean = clean[:idx]
			}
			if clean == baseField {
				return pe.Query, true
			}
		}
	}
	if q.MultiMatch != nil && strings.EqualFold(strings.TrimSpace(q.MultiMatch.Type), "bool_prefix") && q.MultiMatch.Query != nil {
		matched := len(q.MultiMatch.Fields) == 0
		for _, f := range q.MultiMatch.Fields {
			clean := f
			if idx := strings.IndexByte(clean, '^'); idx >= 0 {
				clean = clean[:idx]
			}
			for _, sfx := range []string{"._2gram", "._3gram", "._4gram", "._index_prefix"} {
				clean = strings.TrimSuffix(clean, sfx)
			}
			if clean == baseField || matchWildcardPattern(clean, baseField) {
				matched = true
				break
			}
		}
		if matched {
			return fmt.Sprintf("%v", q.MultiMatch.Query), true
		}
	}
	return "", false
}

type wordSpanR62Search struct {
	lower string
	start int
	end   int
}

func scanWordSpansR62Search(s string) []wordSpanR62Search {
	var out []wordSpanR62Search
	inWord := false
	wordStart := 0
	for idx, r := range s {
		isWordChar := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r > 127
		if isWordChar {
			if !inWord {
				inWord = true
				wordStart = idx
			}
		} else if inWord {
			out = append(out, wordSpanR62Search{
				lower: strings.ToLower(s[wordStart:idx]),
				start: wordStart,
				end:   idx,
			})
			inWord = false
		}
	}
	if inWord {
		out = append(out, wordSpanR62Search{
			lower: strings.ToLower(s[wordStart:]),
			start: wordStart,
			end:   len(s),
		})
	}
	return out
}

func highlightSAYTBoolPrefixR62Search(
	q *esast.Query,
	field string,
	vals []string,
	preTag, postTag string,
	htmlEscape bool,
	hitSchema *schema.IndexSchema,
) ([]string, bool) {
	if hitSchema == nil || strings.HasSuffix(field, "._index_prefix") {
		return nil, false
	}
	b := hitSchema.ResolveField(field)
	if b.ESType != "search_as_you_type" {
		return nil, false
	}
	baseField := field
	gramN := 1
	switch {
	case strings.HasSuffix(field, "._2gram"):
		baseField = strings.TrimSuffix(field, "._2gram")
		gramN = 2
	case strings.HasSuffix(field, "._3gram"):
		baseField = strings.TrimSuffix(field, "._3gram")
		gramN = 3
	case strings.HasSuffix(field, "._4gram"):
		baseField = strings.TrimSuffix(field, "._4gram")
		gramN = 4
	}
	qStr, ok := extractSAYTBoolPrefixQueryStringR62Search(q, baseField)
	if !ok {
		return nil, false
	}
	qTokens := scanWordSpansR62Search(qStr)
	if len(qTokens) == 0 {
		return nil, true
	}
	complete := qTokens[:len(qTokens)-1]
	if len(complete) < gramN {
		return nil, true
	}

	var targetGrams [][]string
	if gramN == 1 {
		for _, w := range complete {
			targetGrams = append(targetGrams, []string{w.lower})
		}
	} else {
		for k := 0; k <= len(complete)-gramN; k++ {
			seq := make([]string, gramN)
			for j := 0; j < gramN; j++ {
				seq[j] = complete[k+j].lower
			}
			targetGrams = append(targetGrams, seq)
		}
	}

	type byteRange struct{ s, e int }
	var frags []string
	for _, val := range vals {
		docWords := scanWordSpansR62Search(val)
		if len(docWords) < gramN {
			continue
		}
		var spans []byteRange
		for i := 0; i <= len(docWords)-gramN; i++ {
			matched := false
			for _, tg := range targetGrams {
				eq := true
				for j := 0; j < gramN; j++ {
					if docWords[i+j].lower != tg[j] {
						eq = false
						break
					}
				}
				if eq {
					matched = true
					break
				}
			}
			if matched {
				spans = append(spans, byteRange{s: docWords[i].start, e: docWords[i+gramN-1].end})
			}
		}
		if len(spans) == 0 {
			continue
		}
		var merged []byteRange
		for _, sp := range spans {
			if len(merged) > 0 && ((gramN >= 2 && sp.s <= merged[len(merged)-1].e) || (gramN == 1 && sp.s < merged[len(merged)-1].e)) {
				if sp.e > merged[len(merged)-1].e {
					merged[len(merged)-1].e = sp.e
				}
			} else {
				merged = append(merged, sp)
			}
		}
		esc := func(part string) string {
			if !htmlEscape {
				return part
			}
			r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;")
			return r.Replace(part)
		}
		var sb strings.Builder
		pos := 0
		for _, sp := range merged {
			sb.WriteString(esc(val[pos:sp.s]))
			sb.WriteString(preTag)
			sb.WriteString(esc(val[sp.s:sp.e]))
			sb.WriteString(postTag)
			pos = sp.e
		}
		sb.WriteString(esc(val[pos:]))
		frags = append(frags, sb.String())
	}
	return frags, true
}

// ============================================================================
// Wave-3 Cluster 2: RRF Execution, Explain & Profile + DFS/Cardinality/Joining Polish
// ============================================================================

func hasJoiningQueryInSearchRequestR62Search(req *esast.SearchRequest) bool {
	if req == nil {
		return false
	}
	return queryContainsJoiningR62Search(req.Query) || queryContainsJoiningR62Search(req.PostFilter)
}

func queryContainsJoiningR62Search(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.HasChild != nil || q.HasParent != nil || q.ParentID != nil {
		return true
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryContainsJoiningR62Search(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryContainsJoiningR62Search(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryContainsJoiningR62Search(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryContainsJoiningR62Search(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	if q.ConstantScore != nil && queryContainsJoiningR62Search(&q.ConstantScore.Filter) {
		return true
	}
	if q.FunctionScore != nil && queryContainsJoiningR62Search(q.FunctionScore.Query) {
		return true
	}
	if q.ScriptScore != nil && queryContainsJoiningR62Search(q.ScriptScore.Query) {
		return true
	}
	if q.Boosting != nil && (queryContainsJoiningR62Search(&q.Boosting.Positive) || queryContainsJoiningR62Search(&q.Boosting.Negative)) {
		return true
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryContainsJoiningR62Search(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	return false
}

func searchReqHasInnerHitsR62Search(req *esast.SearchRequest) bool {
	if req == nil {
		return false
	}
	if req.Collapse != nil && len(req.Collapse.InnerHits) > 0 {
		return true
	}
	for i := range req.KNN {
		if req.KNN[i].InnerHits != nil {
			return true
		}
	}
	return queryContainsInnerHitsR62Search(req.Query)
}

func queryContainsInnerHitsR62Search(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.Nested != nil {
		if q.Nested.InnerHits != nil || queryContainsInnerHitsR62Search(&q.Nested.Query) {
			return true
		}
	}
	if q.HasChild != nil {
		if q.HasChild.InnerHits != nil || queryContainsInnerHitsR62Search(&q.HasChild.Query) {
			return true
		}
	}
	if q.HasParent != nil {
		if q.HasParent.InnerHits != nil || queryContainsInnerHitsR62Search(&q.HasParent.Query) {
			return true
		}
	}
	if q.KNN != nil && q.KNN.InnerHits != nil {
		return true
	}
	if q.Ids != nil && (q.Ids.InnerHitsSpec != nil || len(q.Ids.ResolvedInnerHits) > 0) {
		return true
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryContainsInnerHitsR62Search(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryContainsInnerHitsR62Search(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryContainsInnerHitsR62Search(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryContainsInnerHitsR62Search(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	if q.ConstantScore != nil && queryContainsInnerHitsR62Search(&q.ConstantScore.Filter) {
		return true
	}
	if q.FunctionScore != nil && queryContainsInnerHitsR62Search(q.FunctionScore.Query) {
		return true
	}
	if q.ScriptScore != nil && queryContainsInnerHitsR62Search(q.ScriptScore.Query) {
		return true
	}
	return false
}

func attachEmptyAggMetasR62Search(aggsOut map[string]any, aggs map[string]esast.AggSpec) {
	if len(aggsOut) == 0 || len(aggs) == 0 {
		return
	}
	for aggName, spec := range aggs {
		obj, ok := aggsOut[aggName].(map[string]any)
		if !ok || obj == nil {
			continue
		}
		if spec.Meta != nil {
			if _, exists := obj["meta"]; !exists {
				obj["meta"] = spec.Meta
			}
		}
		subAggs := spec.SubAggs()
		if len(subAggs) == 0 {
			continue
		}
		attachEmptyAggMetasR62Search(obj, subAggs)
		switch bs := obj["buckets"].(type) {
		case []map[string]any:
			for _, bm := range bs {
				attachEmptyAggMetasR62Search(bm, subAggs)
			}
		case []any:
			for _, el := range bs {
				if bm, okM := el.(map[string]any); okM {
					attachEmptyAggMetasR62Search(bm, subAggs)
				}
			}
		case map[string]any:
			for _, v := range bs {
				if bm, okM := v.(map[string]any); okM {
					attachEmptyAggMetasR62Search(bm, subAggs)
				}
			}
		}
	}
}

func replaceAutoDateAggRowsAcrossIndicesR62Search(
	existing []AggRow,
	aggs map[string]esast.AggSpec,
	allHits []HitRow,
	schemasByIndex map[string]*schema.IndexSchema,
	primarySchema *schema.IndexSchema,
) []AggRow {
	var autoNames map[string]esast.AggSpec
	for name, spec := range aggs {
		if spec.AutoDateHistogram != nil {
			if autoNames == nil {
				autoNames = make(map[string]esast.AggSpec)
			}
			autoNames[name] = spec
		}
	}
	if len(autoNames) == 0 {
		return existing
	}
	docs := make([]runtimeMatchedDoc, 0, len(allHits))
	for _, h := range allHits {
		hSc := schemasByIndex[h.Index]
		if hSc == nil {
			hSc = h.Schema
		}
		if hSc == nil {
			hSc = primarySchema
		}
		hCopy := h
		hCopy.Schema = hSc
		docs = append(docs, runtimeMatchedDoc{
			hit: hCopy,
			doc: decodeHitDocMapRound60(h),
		})
	}
	filtered := make([]AggRow, 0, len(existing))
	for _, r := range existing {
		drop := false
		for an := range autoNames {
			if r.AggName == an || strings.HasPrefix(r.AggName, an+".") || strings.HasPrefix(r.AggName, transpiler.RawValuesAggPrefix+an) {
				drop = true
				break
			}
		}
		if !drop {
			filtered = append(filtered, r)
		}
	}
	for an, spec := range autoNames {
		emitRuntimeAutoDateHistogramAggRowsR62Search(an, "", spec, docs, &filtered, primarySchema)
	}
	return filtered
}

func enrichSearchProfilePayloadWithReqR62Search(
	s *Server,
	httpReq *http.Request,
	targets []string,
	profilePayload map[string]any,
	idxSchema *schema.IndexSchema,
	req *esast.SearchRequest,
	aggsOut map[string]any,
	matchedDocCount int64,
	allHits []HitRow,
) map[string]any {
	out := enrichSearchProfilePayloadR62Search(s, profilePayload, idxSchema, req, aggsOut, matchedDocCount, allHits)
	if out == nil || httpReq == nil || httpReq.URL == nil {
		return out
	}
	if !strings.EqualFold(strings.TrimSpace(httpReq.URL.Query().Get("search_type")), "dfs_query_then_fetch") {
		return out
	}
	shards, ok := out["shards"].([]map[string]any)
	if !ok || len(shards) == 0 {
		return out
	}
	baseShard := shards[0]
	nodeID, _ := baseShard["node_id"].(string)
	if nodeID == "" {
		nodeID = "doris-es-proxy-node-01"
	}
	dfsStats := map[string]any{
		"type":          "statistics",
		"description":   "collect term statistics",
		"time_in_nanos": int64(50),
		"breakdown": map[string]any{
			"collect_term_stats":       int64(25),
			"collect_term_stats_count": int64(1),
		},
	}
	cloneShardForIdx := func(tIdx string, shardNum int) map[string]any {
		cp := make(map[string]any, len(baseShard)+1)
		for k, v := range baseShard {
			cp[k] = v
		}
		cp["index"] = tIdx
		cp["shard_id"] = shardNum
		cp["id"] = fmt.Sprintf("[%s][%s][%d]", nodeID, tIdx, shardNum)
		dfsMap := make(map[string]any)
		if existingDFS, okD := baseShard["dfs"].(map[string]any); okD {
			for k, v := range existingDFS {
				dfsMap[k] = v
			}
		}
		dfsMap["statistics"] = dfsStats
		cp["dfs"] = dfsMap
		return cp
	}
	var expanded []map[string]any
	effTargets := targets
	if len(effTargets) == 0 {
		if idxStr, _ := baseShard["index"].(string); idxStr != "" {
			effTargets = []string{idxStr}
		}
	}
	for _, tName := range effTargets {
		nShards := 1
		if s != nil {
			ns, _, _ := s.getIndexShardAndReplicaCounts(tName)
			if ns > 0 {
				nShards = ns
			}
		}
		for sh := 0; sh < nShards; sh++ {
			expanded = append(expanded, cloneShardForIdx(tName, sh))
		}
	}
	if len(expanded) > 0 {
		out["shards"] = expanded
	}
	return out
}

type rrfSubRetrieverSpecR62Search struct {
	isTopKNN  bool
	query     *esast.Query
	knn       *esast.KNNQuery
	retriever *esast.RetrieverSpec
	name      string
}

func unwrapRRFRetrieverR62Search(ret *esast.RetrieverSpec) *esast.RRFRetrieverSpec {
	if ret == nil {
		return nil
	}
	if ret.RRF != nil {
		return ret.RRF
	}
	if ret.Rule != nil {
		return unwrapRRFRetrieverR62Search(ret.Rule.Retriever)
	}
	if ret.TextSimilarityReranker != nil {
		return unwrapRRFRetrieverR62Search(ret.TextSimilarityReranker.Retriever)
	}
	return nil
}

func extractSubRetrieverQueryNameR62Search(q *esast.Query) string {
	if q == nil {
		return ""
	}
	if strings.TrimSpace(q.Name) != "" {
		return strings.TrimSpace(q.Name)
	}
	if q.KNN != nil && strings.TrimSpace(q.KNN.Name) != "" {
		return strings.TrimSpace(q.KNN.Name)
	}
	return ""
}

func applyRRFFilterToQueryR62Search(q *esast.Query, filter *esast.Query) *esast.Query {
	if filter == nil {
		return q
	}
	if q == nil {
		cp := *filter
		return &cp
	}
	return &esast.Query{
		Name: q.Name,
		Bool: &esast.BoolQuery{
			Must:   esast.QuerySlice{*q},
			Filter: esast.QuerySlice{*filter},
		},
	}
}

func (s *Server) executeRRFSearchR62Search(
	ctx context.Context,
	httpReq *http.Request,
	rawIndexPattern string,
	targets []string,
	req *esast.SearchRequest,
	start time.Time,
) (map[string]any, int, string, string) {
	rrfCfg := req.Rank.RRF
	size := 10
	if req.Size != nil {
		size = *req.Size
	}
	from := 0
	if req.From != nil && *req.From > 0 {
		from = *req.From
	}
	windowSize := 100
	if from+size > windowSize {
		windowSize = min(from+size, 10000)
	}
	if rrfCfg.WindowSize != nil {
		if *rrfCfg.WindowSize <= 0 {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				"[rank] requires [rank_window_size] to be greater than 0"
		}
		windowSize = *rrfCfg.WindowSize
		if windowSize > 10000 {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				"[rank] requires [rank_window_size] to be <= 10000"
		}
	}
	if windowSize < size {
		return nil, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("[rank] requires [rank_window_size: %d] be greater than or equal to [size: %d]", windowSize, size)
	}
	rankConstant := 60
	if rrfCfg.RankConstant != nil {
		if *rrfCfg.RankConstant < 1 {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				"[rank] requires [rank_constant] to be >= 1"
		}
		rankConstant = *rrfCfg.RankConstant
	}

	const maxRetrieverDepthR71 = 16
	const maxRetrieverFanoutR71 = 64
	if req.Retriever != nil {
		if err := validateRetrieverDepthAndFanoutR71(req.Retriever, 1); err != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
		}
	}
	if len(req.SubSearches)+len(req.KNN) > maxRetrieverFanoutR71 {
		return nil, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("retriever sub-retriever count exceeds maximum allowed [%d]", maxRetrieverFanoutR71)
	}
	var subs []rrfSubRetrieverSpecR62Search
	var globalFilter *esast.Query
	if rrfCfg.Filter != nil {
		cpF := *rrfCfg.Filter
		globalFilter = &cpF
	}
	if rrfRet := unwrapRRFRetrieverR62Search(req.Retriever); rrfRet != nil {
		if len(rrfRet.Filter) == 1 {
			f0 := rrfRet.Filter[0]
			globalFilter = &f0
		} else if len(rrfRet.Filter) > 1 {
			cpSlice := append([]esast.Query(nil), rrfRet.Filter...)
			globalFilter = &esast.Query{Bool: &esast.BoolQuery{Filter: esast.QuerySlice(cpSlice)}}
		}
		collectRet := func(node *esast.RetrieverSpec, activeFilter *esast.Query, depth int) error {
			if node == nil {
				return nil
			}
			if depth > maxRetrieverDepthR71 {
				return fmt.Errorf("retriever nesting depth exceeds maximum allowed [%d]", maxRetrieverDepthR71)
			}
			if len(subs) >= maxRetrieverFanoutR71 {
				return fmt.Errorf("retriever sub-retriever count exceeds maximum allowed [%d]", maxRetrieverFanoutR71)
			}
			switch {
			case node.Standard != nil:
				var q *esast.Query
				std := node.Standard
				if len(std.Filter) == 0 {
					if std.Query != nil {
						cpQ := *std.Query
						q = &cpQ
					} else {
						q = &esast.Query{MatchAll: map[string]any{}}
					}
				} else {
					bq := &esast.BoolQuery{Filter: std.Filter}
					name := ""
					if std.Query != nil {
						bq.Must = esast.QuerySlice{*std.Query}
						name = extractSubRetrieverQueryNameR62Search(std.Query)
					}
					q = &esast.Query{Name: name, Bool: bq}
				}
				subs = append(subs, rrfSubRetrieverSpecR62Search{
					isTopKNN: false,
					query:    applyRRFFilterToQueryR62Search(q, activeFilter),
					name:     extractSubRetrieverQueryNameR62Search(std.Query),
				})
			case node.KNN != nil:
				k := node.KNN
				knnSpec := esast.KNNQuery{
					Field:              k.Field,
					QueryVector:        k.QueryVector,
					QueryVectorHex:     k.QueryVectorHex,
					QueryVectorFromHex: k.QueryVectorFromHex,
					QueryVectorBuilder: k.QueryVectorBuilder,
					K:                  k.K,
					HasK:               k.HasK,
					NumCandidates:      k.NumCandidates,
					HasNumCandidates:   k.HasNumCandidates,
					Filter:             append(esast.QuerySlice(nil), k.Filter...),
					Similarity:         k.Similarity,
					MinScore:           k.MinScore,
					MaxDistance:        k.MaxDistance,
					Boost:              k.Boost,
					InnerHits:          k.InnerHits,
					Name:               k.Name,
				}
				if activeFilter != nil {
					knnSpec.Filter = append(knnSpec.Filter, *activeFilter)
				}
				subs = append(subs, rrfSubRetrieverSpecR62Search{
					isTopKNN: true,
					knn:      &knnSpec,
					name:     strings.TrimSpace(k.Name),
				})
			case node.RRF != nil, node.Linear != nil, node.Rule != nil, node.TextSimilarityReranker != nil:
				if (node.Rule != nil && node.Rule.Retriever == nil) ||
					(node.TextSimilarityReranker != nil && node.TextSimilarityReranker.Retriever == nil) {
					return nil
				}
				var extraF esast.QuerySlice
				if activeFilter != nil {
					extraF = esast.QuerySlice{*activeFilter}
				}
				childRet := cloneRetrieverWithFilterR70(node, extraF)
				childName := "sub_retriever"
				switch {
				case node.RRF != nil:
					childName = "rrf"
				case node.Linear != nil:
					childName = "linear"
				case node.Rule != nil:
					childName = "rule"
				case node.TextSimilarityReranker != nil:
					childName = "text_similarity_reranker"
				}
				subs = append(subs, rrfSubRetrieverSpecR62Search{
					retriever: childRet,
					name:      childName,
				})
			}
			return nil
		}
		for i := range rrfRet.Retrievers {
			if err := collectRet(&rrfRet.Retrievers[i], globalFilter, 1); err != nil {
				return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
			}
		}
	} else if len(req.SubSearches) > 0 {
		for _, ss := range req.SubSearches {
			name := strings.TrimSpace(ss.Name)
			if name == "" {
				name = extractSubRetrieverQueryNameR62Search(ss.Query)
			}
			subs = append(subs, rrfSubRetrieverSpecR62Search{
				isTopKNN: false,
				query:    applyRRFFilterToQueryR62Search(ss.Query, globalFilter),
				name:     name,
			})
		}
		for i := range req.KNN {
			kq := req.KNN[i]
			kq.Filter = append(esast.QuerySlice(nil), kq.Filter...)
			if globalFilter != nil {
				kq.Filter = append(kq.Filter, *globalFilter)
			}
			subs = append(subs, rrfSubRetrieverSpecR62Search{
				isTopKNN: true,
				knn:      &kq,
				name:     strings.TrimSpace(kq.Name),
			})
		}
	} else {
		if req.Query != nil {
			subs = append(subs, rrfSubRetrieverSpecR62Search{
				isTopKNN: false,
				query:    applyRRFFilterToQueryR62Search(req.Query, globalFilter),
				name:     extractSubRetrieverQueryNameR62Search(req.Query),
			})
		}
		for i := range req.KNN {
			kq := req.KNN[i]
			kq.Filter = append(esast.QuerySlice(nil), kq.Filter...)
			if globalFilter != nil {
				kq.Filter = append(kq.Filter, *globalFilter)
			}
			subs = append(subs, rrfSubRetrieverSpecR62Search{
				isTopKNN: true,
				knn:      &kq,
				name:     strings.TrimSpace(kq.Name),
			})
		}
	}

	type rrfSubDocRank struct {
		rank1Based int
		contrib32  float32
		explain    map[string]any
	}
	type rrfDocEntry struct {
		key            string
		hitMap         map[string]any
		score32        float32
		firstSeenOrder int
		subRanks       map[int]rrfSubDocRank
	}

	docEntries := make(map[string]*rrfDocEntry)
	var orderedEntries []*rrfDocEntry
	allMatchedIDsByIndex := make(map[string][]string)
	seenGlobalDocKeys := make(map[string]bool)
	seenOrderSeq := 0

	trackTotalHits := true
	explicitFullTotal := false
	if req.TrackTotalHits != nil {
		if b, okB := req.TrackTotalHits.(bool); okB {
			trackTotalHits = b
			explicitFullTotal = b
		} else if thr, hasThr := trackTotalHitsThreshold(req); hasThr {
			if thr <= 0 {
				trackTotalHits = false
			} else if thr > int64(windowSize) {
				explicitFullTotal = true
			}
		}
	}
	needsFullRRFMatchSet := len(req.EffectiveAggs()) > 0 || req.PostFilter != nil || req.Collapse != nil || len(req.SearchAfter) > 0 || explicitFullTotal
	var topDFSQueries []esast.KNNQuery
	var subHighlightQueries []esast.Query
	if req.Retriever != nil {
		collectHighlightQueriesFromRetrieverR75(req.Retriever, &subHighlightQueries)
	}
	type rrfSubExecResR80 struct {
		subResp map[string]any
		st      int
		eType   string
		eReason string
	}
	subReqs := make([]esast.SearchRequest, len(subs))
	for subIdx, sub := range subs {
		if sub.query != nil {
			subHighlightQueries = append(subHighlightQueries, *sub.query)
		}
		zero := 0
		subFetch := windowSize
		if sub.retriever != nil {
			if minW := minExplicitRRFRankWindowR70(sub.retriever); minW > 0 && subFetch > minW {
				subFetch = minW
			}
		} else if !sub.isTopKNN {
			if sub.query != nil && sub.query.KNN != nil {
				if sub.query.KNN.HasK && sub.query.KNN.K > 0 {
					subFetch = sub.query.KNN.K
				} else if sub.query.KNN.NumCandidates > 0 && sub.query.KNN.NumCandidates < subFetch {
					subFetch = sub.query.KNN.NumCandidates
				}
			} else if needsFullRRFMatchSet && subFetch < 10000 {
				subFetch = 10000
			}
		} else if sub.knn != nil {
			topDFSQueries = append(topDFSQueries, *sub.knn)
			if sub.knn.HasK && sub.knn.K > 0 {
				subFetch = sub.knn.K
			} else if sub.knn.NumCandidates > 0 {
				subFetch = sub.knn.NumCandidates
			}
		}
		subReq := *req
		subReq.Retriever = nil
		subReq.Rank = nil
		subReq.SubSearches = nil
		subReq.Aggs = nil
		subReq.Aggregations = nil
		subReq.PostFilter = nil
		subReq.Sort = nil
		subReq.SearchAfter = nil
		subReq.Collapse = nil
		subReq.Highlight = nil
		subReq.Rescore = nil
		subReq.Suggest = nil
		subReq.Profile = false
		subReq.Source = nil
		subReq.MinScore = nil
		subReq.From = &zero
		subReq.Size = &subFetch
		if sub.retriever != nil {
			subReq.Retriever = sub.retriever
			subReq.Query = nil
			subReq.KNN = nil
		} else if sub.isTopKNN && sub.knn != nil {
			kqCopy := *sub.knn
			if !kqCopy.HasK || kqCopy.K <= 0 {
				kqCopy.K = subFetch
				kqCopy.HasK = true
			}
			if !kqCopy.HasNumCandidates || kqCopy.NumCandidates < kqCopy.K {
				kqCopy.NumCandidates = kqCopy.K
				kqCopy.HasNumCandidates = true
			}
			subReq.Query = nil
			subReq.KNN = esast.KNNSlice{kqCopy}
		} else {
			subReq.Query = sub.query
			subReq.KNN = nil
		}
		subReqs[subIdx] = subReq
	}
	subResults := make([]rrfSubExecResR80, len(subs))
	if len(subs) == 1 {
		srCopy := subReqs[0]
		subCtx := withSubSearchMetaR73(ctx)
		resp0, st0, et0, er0 := s.executeSearchRequest(subCtx, rawIndexPattern, &srCopy)
		subResults[0] = rrfSubExecResR80{subResp: resp0, st: st0, eType: et0, eReason: er0}
	} else if len(subs) > 1 {
		fanoutCtx, fanoutCancel := context.WithCancel(ctx)
		defer fanoutCancel()
		var wg sync.WaitGroup
		for i := range subs {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				defer func() {
					if r := recover(); r != nil {
						subResults[idx] = rrfSubExecResR80{
							st:      http.StatusInternalServerError,
							eType:   "search_phase_execution_exception",
							eReason: fmt.Sprintf("rrf sub-retriever panic: %v", r),
						}
						fanoutCancel()
					}
				}()
				srCopy := subReqs[idx]
				subCtx := withSubSearchMetaR73(fanoutCtx)
				respI, stI, etI, erI := s.executeSearchRequest(subCtx, rawIndexPattern, &srCopy)
				subResults[idx] = rrfSubExecResR80{subResp: respI, st: stI, eType: etI, eReason: erI}
				if stI != http.StatusOK {
					fanoutCancel()
				}
			}(i)
		}
		wg.Wait()
	}
	var maxSubTotalReported int64
	for subIdx := range subs {
		subReq := subReqs[subIdx]
		subResp, st, eType, eReason := subResults[subIdx].subResp, subResults[subIdx].st, subResults[subIdx].eType, subResults[subIdx].eReason
		if st != http.StatusOK {
			return subResp, st, eType, eReason
		}
		hitsObj, _ := subResp["hits"].(map[string]any)
		if hitsObj != nil {
			if totMap, okT := hitsObj["total"].(map[string]any); okT {
				if v, okV := toFloat64(totMap["value"]); okV && int64(v) > maxSubTotalReported {
					maxSubTotalReported = int64(v)
				}
			}
		}
		var subHits []map[string]any
		if hitsObj != nil {
			if hs, okS := hitsObj["hits"].([]map[string]any); okS {
				subHits = hs
			} else if ha, okA := hitsObj["hits"].([]any); okA {
				for _, el := range ha {
					if m, okM := el.(map[string]any); okM {
						subHits = append(subHits, m)
					}
				}
			}
		}
		if len(subReq.Sort) == 0 && len(subHits) > 1 {
			anyMultiShard := false
			for _, hm := range subHits {
				hIdx, _ := hm["_index"].(string)
				if nShards, _, _ := s.getIndexShardAndReplicaCounts(hIdx); nShards > 1 {
					anyMultiShard = true
					break
				}
			}
			if anyMultiShard {
				sort.SliceStable(subHits, func(i, j int) bool {
					si, oki := toFloat64(subHits[i]["_score"])
					sj, okj := toFloat64(subHits[j]["_score"])
					if oki != okj {
						return oki
					}
					if oki && float32(si) != float32(sj) {
						return float32(si) > float32(sj)
					}
					idxI, _ := subHits[i]["_index"].(string)
					idI, _ := subHits[i]["_id"].(string)
					rtI, _ := subHits[i]["_routing"].(string)
					if rtI == "" {
						rtI = s.getDocRouting(idxI, idI)
					}
					idxJ, _ := subHits[j]["_index"].(string)
					idJ, _ := subHits[j]["_id"].(string)
					rtJ, _ := subHits[j]["_routing"].(string)
					if rtJ == "" {
						rtJ = s.getDocRouting(idxJ, idJ)
					}
					shI := s.shardForDocRoutingRound60(idxI, idI, rtI)
					shJ := s.shardForDocRoutingRound60(idxJ, idJ, rtJ)
					if shI != shJ {
						return shI < shJ
					}
					if idxI != idxJ {
						return idxI < idxJ
					}
					return idI < idJ
				})
			}
		}
		for idxInSub, hm := range subHits {
			hIdx, _ := hm["_index"].(string)
			hID, _ := hm["_id"].(string)
			dKey := hIdx + "\x00" + hID
			if !seenGlobalDocKeys[dKey] {
				seenGlobalDocKeys[dKey] = true
				allMatchedIDsByIndex[hIdx] = append(allMatchedIDsByIndex[hIdx], hID)
			}
			if idxInSub >= windowSize {
				continue
			}
			ent, exists := docEntries[dKey]
			if !exists {
				cpHit := make(map[string]any, len(hm)+2)
				for k, v := range hm {
					cpHit[k] = v
				}
				ent = &rrfDocEntry{
					key:            dKey,
					hitMap:         cpHit,
					firstSeenOrder: seenOrderSeq,
					subRanks:       make(map[int]rrfSubDocRank),
				}
				seenOrderSeq++
				docEntries[dKey] = ent
				orderedEntries = append(orderedEntries, ent)
			}
			r1 := idxInSub + 1
			c32 := float32(1.0 / float64(rankConstant+r1))
			ent.score32 += c32
			var subExp map[string]any
			if req.Explain {
				if rawExp, okE := hm["_explanation"].(map[string]any); okE && rawExp != nil {
					subExp = rawExp
				}
				sub := subs[subIdx]
				isKNNSub := sub.isTopKNN || (sub.query != nil && sub.query.KNN != nil)
				if isKNNSub {
					effTopK := windowSize
					if subReq.Size != nil {
						effTopK = *subReq.Size
					}
					scVal := 0.0
					if sv, okF := toFloat64(hm["_score"]); okF {
						scVal = sv
					} else if subExp != nil {
						scVal, _ = toFloat64(subExp["value"])
					}
					subExp = map[string]any{
						"value":       scVal,
						"description": fmt.Sprintf("within top %d", effTopK),
						"details":     []map[string]any{},
					}
				} else if subExp == nil {
					scVal, _ := toFloat64(hm["_score"])
					subExp = map[string]any{
						"value":       scVal,
						"description": "match",
						"details":     []map[string]any{},
					}
				}
			}
			ent.subRanks[subIdx] = rrfSubDocRank{
				rank1Based: r1,
				contrib32:  c32,
				explain:    subExp,
			}
		}
	}

	sort.SliceStable(orderedEntries, func(i, j int) bool {
		if orderedEntries[i].score32 != orderedEntries[j].score32 {
			return orderedEntries[i].score32 > orderedEntries[j].score32
		}
		return orderedEntries[i].firstSeenOrder < orderedEntries[j].firstSeenOrder
	})
	if len(orderedEntries) > windowSize {
		orderedEntries = orderedEntries[:windowSize]
	}

	prePostHits := make([]map[string]any, 0, len(orderedEntries))
	entryByKey := make(map[string]*rrfDocEntry, len(orderedEntries))
	for _, ent := range orderedEntries {
		hm := ent.hitMap
		hm["_score"] = float64(ent.score32)
		if req.Explain {
			details := make([]map[string]any, 0, len(subs))
			for m, sub := range subs {
				label := sub.name
				if label == "" {
					label = fmt.Sprintf("at index [%d]", m)
				}
				if sr, okFound := ent.subRanks[m]; okFound {
					cStr := strconv.FormatFloat(float64(sr.contrib32), 'f', -1, 32)
					var detSlice []map[string]any
					if sr.explain != nil {
						detSlice = []map[string]any{sr.explain}
					} else {
						detSlice = []map[string]any{}
					}
					details = append(details, map[string]any{
						"value":       sr.rank1Based,
						"description": fmt.Sprintf("rrf score: [%s], rank [%d] from sub-retriever [%s]", cStr, sr.rank1Based, label),
						"details":     detSlice,
					})
				} else {
					details = append(details, map[string]any{
						"value":       0,
						"description": fmt.Sprintf("rrf score: [0], result not found in sub-retriever [%s]", label),
						"details":     []map[string]any{},
					})
				}
			}
			totStr := strconv.FormatFloat(float64(ent.score32), 'f', -1, 32)
			hm["_explanation"] = map[string]any{
				"value":       float64(ent.score32),
				"description": fmt.Sprintf("rrf score: [%s] with rank_constant [%d]", totStr, rankConstant),
				"details":     details,
			}
		} else {
			delete(hm, "_explanation")
		}
		prePostHits = append(prePostHits, hm)
		entryByKey[ent.key] = ent
	}

	outHits, totalAfterPost, _ := s.applyFusedPostProcessingR77(ctx, targets, req, prePostHits, from, size)
	effFromRank := from
	if len(req.SearchAfter) > 0 {
		effFromRank = 0
	}
	for i, hm := range outHits {
		hm["_score"] = nil
		hm["_rank"] = effFromRank + i + 1
	}
	s.applyFusedHighlightOnHitsR75(ctx, req, subHighlightQueries, outHits)
	s.applyFusedSourceFilterR80(ctx, outHits, req.Source)
	_ = entryByKey

	totalMatched := int64(len(seenGlobalDocKeys))
	totalRelation := "eq"
	if req.PostFilter != nil || req.Collapse != nil || len(req.SearchAfter) > 0 {
		totalMatched = totalAfterPost
	} else if !needsFullRRFMatchSet && maxSubTotalReported > totalMatched {
		totalMatched = maxSubTotalReported
		totalRelation = "gte"
	}
	var aggsOut map[string]any
	if len(req.EffectiveAggs()) > 0 {
		var aggResp map[string]any
		var st int
		var eType, eReason string
		aggsOut, aggResp, st, eType, eReason = s.executeMergedAggsForMatchedByIndexR75(ctx, rawIndexPattern, targets, req, allMatchedIDsByIndex)
		if st != http.StatusOK {
			return aggResp, st, eType, eReason
		}
	}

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
		"relation": totalRelation,
	}
	if !trackTotalHits {
		hitsTotalAny = nil
	} else if capVal, okCap := toInt64(req.TrackTotalHits); okCap && capVal > 0 && totalMatched > capVal {
		hitsTotalAny = map[string]any{
			"value":    capVal,
			"relation": "gte",
		}
	}
	hitsEnv := map[string]any{
		"max_score": nil,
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
	if aggsOut != nil {
		resp["aggregations"] = aggsOut
	}
	if req.Profile {
		primaryIdx := rawIndexPattern
		if len(targets) > 0 && targets[0] != "" {
			primaryIdx = targets[0]
		}
		profReq := *req
		profReq.KNN = topDFSQueries
		prof := buildSearchProfilePayloadR61Search(primaryIdx, &profReq, time.Since(start).Nanoseconds())
		subProfileChildren := make([]map[string]any, 0, len(subs))
		mkBreakdown := func() map[string]any {
			return map[string]any{
				"set_min_competitive_score":       int64(0),
				"set_min_competitive_score_count": int64(0),
				"match":                           int64(0),
				"match_count":                     int64(0),
				"shallow_advance":                 int64(0),
				"shallow_advance_count":           int64(0),
				"compute_max_score":               int64(0),
				"compute_max_score_count":         int64(0),
				"advance":                         int64(0),
				"advance_count":                   int64(0),
				"create_weight":                   int64(10),
				"create_weight_count":             int64(1),
				"build_scorer":                    int64(10),
				"build_scorer_count":              int64(1),
				"next_doc":                        int64(10),
				"next_doc_count":                  int64(1),
				"score":                           int64(10),
				"score_count":                     int64(1),
			}
		}
		for _, sub := range subs {
			cType := "MatchAllDocsQuery"
			cDesc := "*:*"
			switch {
			case sub.isTopKNN && sub.knn != nil:
				cType = "KnnScoreDocQuery"
				cDesc = fmt.Sprintf("KnnScoreDocQuery[%s]", sub.knn.Field)
			case sub.query != nil && sub.query.KNN != nil:
				effC := sub.query.KNN.NumCandidates
				if effC <= 0 {
					effC = max(1, sub.query.KNN.K)
				}
				cType = "DocAndScoreQuery"
				cDesc = fmt.Sprintf("DocAndScore[%d]", effC)
			case sub.query != nil:
				cType, cDesc = describeProfileQueryNodeR61Search(&esast.SearchRequest{Query: sub.query})
			}
			subProfileChildren = append(subProfileChildren, map[string]any{
				"type":          cType,
				"description":   cDesc,
				"time_in_nanos": int64(50),
				"breakdown":     mkBreakdown(),
				"children":      []map[string]any{},
			})
		}
		rrfQueryNode := map[string]any{
			"type":          "ConstantScoreQuery",
			"description":   "ConstantScore(rrf)",
			"time_in_nanos": int64(120),
			"breakdown":     mkBreakdown(),
			"children": []map[string]any{
				{
					"type":          "BooleanQuery",
					"description":   "rrf_boolean",
					"time_in_nanos": int64(100),
					"breakdown":     mkBreakdown(),
					"children":      subProfileChildren,
				},
			},
		}
		if shards, okS := prof["shards"].([]map[string]any); okS && len(shards) > 0 {
			if searches, okSr := shards[0]["searches"].([]map[string]any); okSr && len(searches) > 0 {
				searches[0]["query"] = []map[string]any{rrfQueryNode}
			}
			if len(topDFSQueries) == 0 {
				delete(shards[0], "dfs")
			}
		}
		var pSchema *schema.IndexSchema
		if len(targets) > 0 {
			pSchema = s.getOrCompileReadOnlySchema(ctx, targets[0])
		}
		resp["profile"] = enrichSearchProfilePayloadWithReqR62Search(s, httpReq, targets, prof, pSchema, &profReq, aggsOut, totalMatched, nil)
	}
	return resp, http.StatusOK, "", ""
}

func cloneRetrieverWithFilterR70(ret *esast.RetrieverSpec, extraFilters esast.QuerySlice) *esast.RetrieverSpec {
	if ret == nil {
		return nil
	}
	cp := *ret
	if len(extraFilters) == 0 {
		return &cp
	}
	switch {
	case cp.Standard != nil:
		std := *cp.Standard
		std.Filter = append(append(esast.QuerySlice(nil), std.Filter...), extraFilters...)
		cp.Standard = &std
	case cp.KNN != nil:
		knn := *cp.KNN
		knn.Filter = append(append(esast.QuerySlice(nil), knn.Filter...), extraFilters...)
		cp.KNN = &knn
	case cp.RRF != nil:
		rrf := *cp.RRF
		rrf.Filter = append(append(esast.QuerySlice(nil), rrf.Filter...), extraFilters...)
		cp.RRF = &rrf
	case cp.Linear != nil:
		lin := *cp.Linear
		lin.Filter = append(append(esast.QuerySlice(nil), lin.Filter...), extraFilters...)
		cp.Linear = &lin
	case cp.Rule != nil:
		rule := *cp.Rule
		rule.Retriever = cloneRetrieverWithFilterR70(rule.Retriever, extraFilters)
		cp.Rule = &rule
	case cp.TextSimilarityReranker != nil:
		tsr := *cp.TextSimilarityReranker
		tsr.Filter = append(append(esast.QuerySlice(nil), tsr.Filter...), extraFilters...)
		cp.TextSimilarityReranker = &tsr
	}
	return &cp
}

func extractFieldValueStringR70(m map[string]any, dottedPath string) string {
	if m == nil || dottedPath == "" {
		return ""
	}
	var walk func(cur any, segs []string) []string
	walk = func(cur any, segs []string) []string {
		if cur == nil {
			return nil
		}
		if len(segs) == 0 {
			switch tv := cur.(type) {
			case string:
				return []string{tv}
			case []any:
				var out []string
				for _, elem := range tv {
					out = append(out, walk(elem, nil)...)
				}
				return out
			case []string:
				return append([]string(nil), tv...)
			default:
				return []string{fmt.Sprintf("%v", tv)}
			}
		}
		switch cm := cur.(type) {
		case map[string]any:
			if v, ok := cm[segs[0]]; ok {
				return walk(v, segs[1:])
			}
			// Fallback to dotted flat key if present at this level.
			joined := strings.Join(segs, ".")
			if v, ok := cm[joined]; ok {
				return walk(v, nil)
			}
		case []any:
			var out []string
			for _, elem := range cm {
				out = append(out, walk(elem, segs)...)
			}
			return out
		}
		return nil
	}
	parts := walk(m, strings.Split(dottedPath, "."))
	return strings.Join(parts, " ")
}

func extractRerankTextFromHitR70(hit map[string]any, field string) string {
	if hit == nil {
		return ""
	}
	switch src := hit["_source"].(type) {
	case map[string]any:
		if txt := extractFieldValueStringR70(src, field); txt != "" {
			return txt
		}
	case json.RawMessage:
		if len(src) > 0 {
			var srcMap map[string]any
			if json.Unmarshal(src, &srcMap) == nil {
				if txt := extractFieldValueStringR70(srcMap, field); txt != "" {
					return txt
				}
			}
		}
	case []byte:
		if len(src) > 0 {
			var srcMap map[string]any
			if json.Unmarshal(src, &srcMap) == nil {
				if txt := extractFieldValueStringR70(srcMap, field); txt != "" {
					return txt
				}
			}
		}
	case string:
		if src != "" {
			var srcMap map[string]any
			if json.Unmarshal([]byte(src), &srcMap) == nil {
				if txt := extractFieldValueStringR70(srcMap, field); txt != "" {
					return txt
				}
			}
		}
	}
	if fieldsMap, ok := hit["fields"].(map[string]any); ok {
		if txt := extractFieldValueStringR70(fieldsMap, field); txt != "" {
			return txt
		}
	}
	return ""
}

func validateRetrieverDepthAndFanoutR71(ret *esast.RetrieverSpec, depth int) error {
	totalNodes := 0
	return validateRetrieverDepthAndFanoutBoundedR73(ret, depth, &totalNodes)
}

func validateRetrieverDepthAndFanoutBoundedR73(ret *esast.RetrieverSpec, depth int, totalNodes *int) error {
	if ret == nil {
		return nil
	}
	const maxDepth = 16
	const maxChildren = 64
	if depth > maxDepth {
		return fmt.Errorf("retriever nesting depth exceeds maximum allowed [%d]", maxDepth)
	}
	*totalNodes++
	if *totalNodes > maxRetrieverTotalNodesR73 {
		return fmt.Errorf("retriever total node count exceeds maximum allowed [%d]", maxRetrieverTotalNodesR73)
	}
	switch {
	case ret.RRF != nil:
		if len(ret.RRF.Retrievers) > maxChildren {
			return fmt.Errorf("retriever sub-retriever count exceeds maximum allowed [%d]", maxChildren)
		}
		for i := range ret.RRF.Retrievers {
			if err := validateRetrieverDepthAndFanoutBoundedR73(&ret.RRF.Retrievers[i], depth+1, totalNodes); err != nil {
				return err
			}
		}
	case ret.Linear != nil:
		if len(ret.Linear.Retrievers) > maxChildren {
			return fmt.Errorf("retriever sub-retriever count exceeds maximum allowed [%d]", maxChildren)
		}
		for i := range ret.Linear.Retrievers {
			if err := validateRetrieverDepthAndFanoutBoundedR73(ret.Linear.Retrievers[i].Retriever, depth+1, totalNodes); err != nil {
				return err
			}
		}
	case ret.Rule != nil:
		return validateRetrieverDepthAndFanoutBoundedR73(ret.Rule.Retriever, depth+1, totalNodes)
	case ret.TextSimilarityReranker != nil:
		return validateRetrieverDepthAndFanoutBoundedR73(ret.TextSimilarityReranker.Retriever, depth+1, totalNodes)
	}
	return nil
}

func minExplicitRRFRankWindowR70(ret *esast.RetrieverSpec) int {
	if ret == nil {
		return 0
	}
	minW := 0
	consider := func(w int) {
		if w > 0 && (minW == 0 || w < minW) {
			minW = w
		}
	}
	if ret.RRF != nil {
		if ret.RRF.RankWindowSize != nil {
			consider(*ret.RRF.RankWindowSize)
		}
		for i := range ret.RRF.Retrievers {
			consider(minExplicitRRFRankWindowR70(&ret.RRF.Retrievers[i]))
		}
	}
	if ret.Linear != nil {
		if ret.Linear.RankWindowSize != nil {
			consider(*ret.Linear.RankWindowSize)
		}
		for i := range ret.Linear.Retrievers {
			consider(minExplicitRRFRankWindowR70(ret.Linear.Retrievers[i].Retriever))
		}
	}
	if ret.Rule != nil {
		consider(minExplicitRRFRankWindowR70(ret.Rule.Retriever))
	}
	if ret.TextSimilarityReranker != nil {
		consider(minExplicitRRFRankWindowR70(ret.TextSimilarityReranker.Retriever))
	}
	return minW
}

func (s *Server) executeTextSimilarityRerankerSearchR70(
	ctx context.Context,
	httpReq *http.Request,
	rawIndexPattern string,
	targets []string,
	req *esast.SearchRequest,
	start time.Time,
) (map[string]any, int, string, string) {
	tsr := req.Retriever.TextSimilarityReranker
	if len(targets) == 0 {
		_ = targets
	}
	ep, exists := s.getInferenceEndpointSnapshotR69(tsr.InferenceID)
	if !exists || ep == nil {
		return nil, http.StatusNotFound, "resource_not_found_exception", fmt.Sprintf("Inference endpoint not found: [%s]", tsr.InferenceID)
	}
	epTaskType := fmt.Sprintf("%v", ep["task_type"])
	if epTaskType != "rerank" {
		return nil, http.StatusBadRequest, "illegal_argument_exception",
			fmt.Sprintf("Inference endpoint [%s] has task_type [%s], expected [rerank]", tsr.InferenceID, epTaskType)
	}
	epService := fmt.Sprintf("%v", ep["service"])

	if err := validateRetrieverDepthAndFanoutR71(tsr.Retriever, 1); err != nil {
		return nil, http.StatusBadRequest, "illegal_argument_exception", err.Error()
	}
	size := 10
	if req.Size != nil {
		size = *req.Size
	}
	if size < 0 {
		size = 0
	}
	from := 0
	if req.From != nil && *req.From > 0 {
		from = *req.From
	}
	windowSize := 100
	if tsr.RankWindowSize != nil {
		if *tsr.RankWindowSize <= 0 {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				"[text_similarity_reranker] [rank_window_size] must be > 0"
		}
		windowSize = *tsr.RankWindowSize
		if windowSize > 10000 {
			return nil, http.StatusBadRequest, "illegal_argument_exception",
				"[text_similarity_reranker] [rank_window_size] must be <= 10000"
		}
	} else {
		if minRRF := minExplicitRRFRankWindowR70(tsr.Retriever); minRRF > 0 && minRRF < windowSize {
			windowSize = minRRF
		}
		if size > windowSize {
			windowSize = size
		}
	}
	fetchSize := windowSize
	if from+size > fetchSize {
		fetchSize = from + size
	}
	if len(req.SearchAfter) > 0 || req.PostFilter != nil || req.Collapse != nil {
		if fetchSize < 10000 {
			fetchSize = 10000
		}
	}
	if fetchSize > 10000 {
		fetchSize = 10000
	}
	if tsr.MinScore != nil && size > fetchSize {
		fetchSize = size
	}

	subRet := cloneRetrieverWithFilterR70(tsr.Retriever, tsr.Filter)
	subReq := req.CloneWithRetriever(subRet)
	subReq.MinScore = nil
	subReq.PostFilter = nil
	subReq.Collapse = nil
	subReq.SearchAfter = nil
	subReq.Sort = nil
	subReq.Rescore = nil
	subReq.Highlight = nil
	zero := 0
	subReq.From = &zero
	subReq.Size = &fetchSize
	origSource := req.Source
	subReq.Source = nil

	resp, st, et, er := s.executeSearchRequest(withSubSearchMetaR73(ctx), rawIndexPattern, subReq)
	if st != http.StatusOK || resp == nil {
		return resp, st, et, er
	}
	hitsEnv, okH := resp["hits"].(map[string]any)
	if !okH || hitsEnv == nil {
		return resp, st, et, er
	}
	var rawHits []map[string]any
	switch hv := hitsEnv["hits"].(type) {
	case []map[string]any:
		rawHits = hv
	case []any:
		rawHits = make([]map[string]any, 0, len(hv))
		for _, item := range hv {
			if hm, okM := item.(map[string]any); okM {
				rawHits = append(rawHits, hm)
			}
		}
	}

	type scoredHit struct {
		hit   map[string]any
		score float64
		orig  int
	}
	rerankLimit := min(windowSize, len(rawHits))
	scored := make([]scoredHit, 0, rerankLimit)
	for i := 0; i < rerankLimit; i++ {
		hm := rawHits[i]
		txt := extractRerankTextFromHitR70(hm, tsr.Field)
		sc := scoreRerankDocumentR70(epService, tsr.InferenceText, txt, i)
		if tsr.MinScore != nil && sc < *tsr.MinScore {
			continue
		}
		if req.MinScore != nil && sc < *req.MinScore {
			continue
		}
		scored = append(scored, scoredHit{hit: hm, score: sc, orig: i})
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].orig < scored[j].orig
	})

	orderedHits := make([]map[string]any, 0, len(scored)+len(rawHits)-rerankLimit)
	for _, sh := range scored {
		sh.hit["_score"] = sh.score
		orderedHits = append(orderedHits, sh.hit)
	}
	for i := rerankLimit; i < len(rawHits); i++ {
		if req.MinScore != nil {
			if sc, okS := extractNumericScoreR72(rawHits[i]["_score"]); !okS || sc < *req.MinScore {
				continue
			}
		}
		orderedHits = append(orderedHits, rawHits[i])
	}
	outHits, totalAfterPost, maxScore := s.applyFusedPostProcessingR77(ctx, targets, req, orderedHits, from, size)
	var subHighlightQueries []esast.Query
	collectHighlightQueriesFromRetrieverR75(req.Retriever, &subHighlightQueries)
	s.applyFusedHighlightOnHitsR75(ctx, req, subHighlightQueries, outHits)

	effFromRank := from
	if len(req.SearchAfter) > 0 {
		effFromRank = 0
	}
	for i, hm := range outHits {
		hm["_rank"] = effFromRank + i + 1
	}
	s.applyFusedSourceFilterR80(ctx, outHits, origSource)
	hitsEnv["hits"] = outHits
	hitsEnv["max_score"] = maxScore
	if tsr.MinScore != nil || req.MinScore != nil || req.PostFilter != nil || req.Collapse != nil || len(req.SearchAfter) > 0 {
		if totMap, okT := hitsEnv["total"].(map[string]any); okT {
			totMap["value"] = totalAfterPost
			totMap["relation"] = "eq"
		}
	}
	if thr, hasThr := trackTotalHitsThreshold(req); hasThr {
		if thr <= 0 {
			delete(hitsEnv, "total")
		} else if totMap, okT := hitsEnv["total"].(map[string]any); okT {
			if tv, okN := toInt64(totMap["value"]); okN && tv > int64(thr) {
				totMap["value"] = int64(thr)
				totMap["relation"] = "gte"
			}
		}
	}
	_ = httpReq
	_ = start
	return resp, http.StatusOK, "", ""
}

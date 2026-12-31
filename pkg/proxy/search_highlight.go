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
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func (s *Server) isHighlightWeightMatchesDisabledR65(indexName string) bool {
	if s == nil || indexName == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	cs := s.indexCustomSettings[indexName]
	if cs == nil {
		return false
	}
	for _, k := range []string{"index.highlight.weight_matches_mode.enabled", "highlight.weight_matches_mode.enabled"} {
		if v, ok := cs[k]; ok && v != nil {
			if b, isB := v.(bool); isB {
				return !b
			}
			sVal := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
			return sVal == "false" || sVal == "0" || sVal == "off" || sVal == "no"
		}
	}
	return false
}

func buildHighlightMapWithSchema(raw json.RawMessage, req *esast.SearchRequest, hitSchema *schema.IndexSchema) map[string][]string {
	var idxName string
	if hitSchema != nil {
		idxName = hitSchema.IndexName
	}
	return buildHighlightMapWithSchemaAndServerWave3R63(nil, idxName, raw, req, hitSchema)
}

type highlightPlanCacheR96 struct {
	fieldNames          []string
	regexByKey          map[highlightRegexCacheKeyR98]*regexp.Regexp
	weightMatchDisabled map[string]bool
	allowedFieldsByKey  map[string]map[string]bool
}

type highlightRegexCacheKeyR98 struct {
	q                 *esast.Query
	indexName         string
	targetFieldsKey   string
	requireFieldMatch bool
}

func newHighlightPlanCacheR96(req *esast.SearchRequest) *highlightPlanCacheR96 {
	if req == nil || req.Highlight == nil || len(req.Highlight.Fields) == 0 {
		return nil
	}
	fieldNames := make([]string, 0, len(req.Highlight.Fields))
	for field := range req.Highlight.Fields {
		fieldNames = append(fieldNames, field)
	}
	sort.Slice(fieldNames, func(i, j int) bool {
		wi := strings.ContainsAny(fieldNames[i], "*?")
		wj := strings.ContainsAny(fieldNames[j], "*?")
		if wi != wj {
			return !wi
		}
		return fieldNames[i] < fieldNames[j]
	})
	return &highlightPlanCacheR96{
		fieldNames:          fieldNames,
		regexByKey:          make(map[highlightRegexCacheKeyR98]*regexp.Regexp, len(fieldNames)),
		weightMatchDisabled: make(map[string]bool, 4),
		allowedFieldsByKey:  make(map[string]map[string]bool, len(fieldNames)),
	}
}

func (c *highlightPlanCacheR96) isWeightMatchesDisabled(srv *Server, indexName string) bool {
	if srv == nil || indexName == "" {
		return false
	}
	if c != nil {
		if v, ok := c.weightMatchDisabled[indexName]; ok {
			return v
		}
	}
	v := srv.isHighlightWeightMatchesDisabledR65(indexName)
	if c != nil {
		c.weightMatchDisabled[indexName] = v
	}
	return v
}

func (c *highlightPlanCacheR96) compileRegex(q *esast.Query, targetFields []string, requireFieldMatch bool, hitSchema *schema.IndexSchema) *regexp.Regexp {
	if c == nil {
		return compileHighlightRegexForFields(q, targetFields, requireFieldMatch, hitSchema)
	}
	idxName := ""
	if hitSchema != nil {
		idxName = hitSchema.IndexName
	}
	key := highlightRegexCacheKeyR98{
		q:                 q,
		indexName:         idxName,
		targetFieldsKey:   strings.Join(targetFields, "\x1f"),
		requireFieldMatch: requireFieldMatch,
	}
	if re, ok := c.regexByKey[key]; ok {
		return re
	}
	re := compileHighlightRegexForFields(q, targetFields, requireFieldMatch, hitSchema)
	c.regexByKey[key] = re
	return re
}

func prepareHighlightDocInPlaceR95(doc map[string]any, idxSchema *schema.IndexSchema) {
	if doc == nil || idxSchema == nil {
		return
	}
	if idxSchema.SyntheticSource {
		var shreddedRow map[string]any
		if rawBytes, err := json.Marshal(doc); err == nil && len(rawBytes) > 0 {
			if rowBytes, sErr := schema.ShredDocument(idxSchema, "_synth", 1, false, rawBytes); sErr == nil && len(rowBytes) > 0 {
				decRow := json.NewDecoder(bytes.NewReader(rowBytes))
				decRow.UseNumber()
				_ = decRow.Decode(&shreddedRow)
			}
		}
		if recon := schema.ReconstructSyntheticSource(idxSchema, doc, shreddedRow); recon != nil {
			injectMissingConstantKeywordsInSyntheticMapR61Search(recon, doc, idxSchema)
			canonicalizeSyntheticIPsInMapR61Search(recon, idxSchema)
			for k := range doc {
				if !strings.HasPrefix(k, "__") {
					delete(doc, k)
				}
			}
			for k, v := range recon {
				doc[k] = v
			}
		}
	}
	for _, b := range idxSchema.IgnoreAboveFields {
		if b.IgnoreAbove > 0 {
			segs := effectiveSourceSegsR61Search(b.ESFieldPath, b)
			filterIgnoreAboveInPlace(doc, segs, b.IgnoreAbove)
		}
	}
}

func buildHighlightMapWithSchemaAndServerWave3R63(srv *Server, indexName string, raw json.RawMessage, req *esast.SearchRequest, hitSchema *schema.IndexSchema) map[string][]string {
	return buildHighlightMapWithCacheR96(srv, indexName, raw, req, hitSchema, nil)
}

func buildHighlightMapWithCacheR96(srv *Server, indexName string, raw json.RawMessage, req *esast.SearchRequest, hitSchema *schema.IndexSchema, cache *highlightPlanCacheR96) map[string][]string {
	if req == nil || req.Highlight == nil || len(req.Highlight.Fields) == 0 {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	prepareHighlightDocInPlaceR95(doc, hitSchema)
	out := make(map[string][]string)
	var allLeafPaths map[string][]string
	var fieldNames []string
	if cache != nil && len(cache.fieldNames) > 0 {
		fieldNames = cache.fieldNames
	} else {
		fieldNames = make([]string, 0, len(req.Highlight.Fields))
		for field := range req.Highlight.Fields {
			fieldNames = append(fieldNames, field)
		}
		sort.Slice(fieldNames, func(i, j int) bool {
			wi := strings.ContainsAny(fieldNames[i], "*?")
			wj := strings.ContainsAny(fieldNames[j], "*?")
			if wi != wj {
				return !wi
			}
			return fieldNames[i] < fieldNames[j]
		})
	}
	for _, field := range fieldNames {
		fSpec := req.Highlight.FieldSpec(field)
		effTagSchema := req.Highlight.TagSchema
		if fSpec.TagSchema != "" {
			effTagSchema = fSpec.TagSchema
		}
		preTag := "<em>"
		postTag := "</em>"
		if strings.EqualFold(effTagSchema, "styled") {
			preTag = `<em class="hlt1">`
			postTag = "</em>"
		}
		if len(req.Highlight.PreTags) > 0 && req.Highlight.PreTags[0] != "" {
			preTag = req.Highlight.PreTags[0]
		}
		if len(req.Highlight.PostTags) > 0 && req.Highlight.PostTags[0] != "" {
			postTag = req.Highlight.PostTags[0]
		}
		if len(fSpec.PreTags) > 0 && fSpec.PreTags[0] != "" {
			preTag = fSpec.PreTags[0]
		}
		if len(fSpec.PostTags) > 0 && fSpec.PostTags[0] != "" {
			postTag = fSpec.PostTags[0]
		}
		effEncoder := req.Highlight.Encoder
		if fSpec.Encoder != "" {
			effEncoder = fSpec.Encoder
		}
		htmlEscape := strings.EqualFold(effEncoder, "html")

		effQuery := req.Query
		if req.Highlight.HighlightQuery != nil {
			effQuery = req.Highlight.HighlightQuery
		}
		if fSpec.HighlightQuery != nil {
			effQuery = fSpec.HighlightQuery
		}

		requireFieldMatch := true
		if req.Highlight.RequireFieldMatch != nil {
			requireFieldMatch = *req.Highlight.RequireFieldMatch
		}
		if fSpec.RequireFieldMatch != nil {
			requireFieldMatch = *fSpec.RequireFieldMatch
		}
		if fSpec.HighlightQuery != nil && fSpec.RequireFieldMatch == nil && req.Highlight.RequireFieldMatch == nil {
			requireFieldMatch = false
		}

		effFragSize := 0
		if req.Highlight.FragmentSize != nil {
			effFragSize = *req.Highlight.FragmentSize
		}
		if fSpec.FragmentSize != nil {
			effFragSize = *fSpec.FragmentSize
		}
		effNumFrags := -1
		if req.Highlight.NumberOfFragments != nil {
			effNumFrags = *req.Highlight.NumberOfFragments
		}
		if fSpec.NumberOfFragments != nil {
			effNumFrags = *fSpec.NumberOfFragments
		}
		if effNumFrags > 0 && effFragSize <= 0 {
			effFragSize = 100
		}
		effNoMatchSize := 0
		if req.Highlight.NoMatchSize != nil {
			effNoMatchSize = *req.Highlight.NoMatchSize
		}
		if fSpec.NoMatchSize != nil {
			effNoMatchSize = *fSpec.NoMatchSize
		}

		effHLType := strings.ToLower(strings.TrimSpace(fSpec.Type))
		if effHLType == "" {
			effHLType = strings.ToLower(strings.TrimSpace(req.Highlight.Type))
		}
		if effHLType == "" {
			effHLType = "unified"
		}
		forceSrc := (fSpec.ForceSource != nil && *fSpec.ForceSource) || (req.Highlight.ForceSource != nil && *req.Highlight.ForceSource)
		fieldMaxOffset := -1
		if fSpec.MaxAnalyzedOffset != nil {
			fieldMaxOffset = *fSpec.MaxAnalyzedOffset
		} else if req.Highlight.MaxAnalyzedOffset != nil {
			fieldMaxOffset = *req.Highlight.MaxAnalyzedOffset
		}

		cleanField := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
		if strings.ContainsAny(cleanField, "*?") {
			if allLeafPaths == nil {
				allLeafPaths = make(map[string][]string)
				collectAllLeafStringPaths(doc, "", allLeafPaths)
				if hitSchema != nil {
					for mfName, mfBind := range hitSchema.Fields {
						if mfBind.AliasTarget != "" || strings.HasSuffix(mfName, ".keyword") {
							continue
						}
						mfType := strings.ToLower(strings.TrimSpace(mfBind.ESType))
						if mfType != "text" && mfType != "search_as_you_type" && mfType != "match_only_text" {
							continue
						}
						if _, exists := allLeafPaths[mfName]; exists {
							continue
						}
						if mfVals := collectHighlightFieldStrings(doc, mfName, hitSchema); len(mfVals) > 0 {
							allLeafPaths[mfName] = mfVals
						}
					}
				}
			}
			leafKeys := make([]string, 0, len(allLeafPaths))
			for lk := range allLeafPaths {
				leafKeys = append(leafKeys, lk)
			}
			sort.Strings(leafKeys)
			queryHasNested := queryContainsNested(effQuery)
			effectiveHLMode := effHLType
			if effHLType == "unified" && (len(req.KNN) > 0 || queryHasNested || cache.isWeightMatchesDisabled(srv, indexName)) {
				effectiveHLMode = "plain"
			}
			for _, leafPath := range leafKeys {
				vals := allLeafPaths[leafPath]
				if _, alreadyExplicit := out[leafPath]; alreadyExplicit {
					continue
				}
				if hitSchema != nil && hitSchema.ResolveField(leafPath).NestedPath != "" && !queryHasNested {
					continue
				}
				if matchWildcardPattern(cleanField, leafPath) {
					targetFields := []string{leafPath}
					if len(fSpec.MatchedFields) > 0 {
						targetFields = append(targetFields, fSpec.MatchedFields...)
					}
					leafMaxOff := fieldMaxOffset
					if effHLType == "fvh" || effHLType == "fast-vector-highlighter" ||
						(effHLType == "unified" && fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(hitSchema, leafPath) && !forceSrc) {
						leafMaxOff = -1
					}
					isKw := false
					if hitSchema != nil {
						et := strings.ToLower(strings.TrimSpace(hitSchema.ResolveField(leafPath).ESType))
						isKw = et == "keyword" || et == "constant_keyword" || et == "wildcard"
					}
					re := cache.compileRegex(effQuery, targetFields, requireFieldMatch, hitSchema)
					frags := buildHighlightedSnippetsModeAwareWithFieldTypeR63(vals, re, preTag, postTag, htmlEscape, effFragSize, effNumFrags, effNoMatchSize, leafMaxOff, effectiveHLMode, isKw)
					if len(frags) > 0 {
						out[leafPath] = frags
					}
				}
			}
			continue
		}

		if effHLType == "fvh" || effHLType == "fast-vector-highlighter" ||
			(effHLType == "unified" && fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(hitSchema, field) && !forceSrc) {
			fieldMaxOffset = -1
		}
		targetFields := []string{field}
		if len(fSpec.MatchedFields) > 0 {
			targetFields = append(targetFields, fSpec.MatchedFields...)
		}
		vals := collectHighlightFieldStrings(doc, field, hitSchema)
		if saytFrags, handledSAYT := highlightSAYTBoolPrefixR62Search(effQuery, field, vals, preTag, postTag, htmlEscape, hitSchema); handledSAYT {
			if len(saytFrags) > 0 {
				out[field] = saytFrags
			}
			continue
		}
		effectiveHLMode := effHLType
		if effHLType == "unified" && (len(req.KNN) > 0 || queryContainsNested(effQuery) || cache.isWeightMatchesDisabled(srv, indexName)) {
			effectiveHLMode = "plain"
		}
		if effectiveHLMode == "annotated" {
			if frags := buildAnnotatedHighlightSnippetsWave3R63(vals, effQuery, fieldMaxOffset); len(frags) > 0 {
				out[field] = frags
			}
			continue
		}
		if frags, handledNG := srv.buildCustomNGramAnalyzerHighlightSnippetsWave3R63(indexName, hitSchema, field, vals, effQuery, preTag, postTag, htmlEscape); handledNG {
			if len(frags) > 0 {
				out[field] = frags
			}
			continue
		}
		isKw := false
		if hitSchema != nil {
			et := strings.ToLower(strings.TrimSpace(hitSchema.ResolveField(field).ESType))
			isKw = et == "keyword" || et == "constant_keyword" || et == "wildcard"
		}
		if !isKw && len(fSpec.MatchedFields) > 0 && strings.EqualFold(effectiveHLMode, "unified") {
			if frags, handledMF := srv.buildUnifiedMatchedFieldsHighlightSnippetsR66(indexName, hitSchema, field, fSpec.MatchedFields, vals, effQuery, requireFieldMatch, preTag, postTag, htmlEscape, effFragSize, effNumFrags, effNoMatchSize, fieldMaxOffset); handledMF {
				if len(frags) > 0 {
					out[field] = frags
				}
				continue
			}
		}
		re := cache.compileRegex(effQuery, targetFields, requireFieldMatch, hitSchema)
		frags := buildHighlightedSnippetsModeAwareWithFieldTypeR63(vals, re, preTag, postTag, htmlEscape, effFragSize, effNumFrags, effNoMatchSize, fieldMaxOffset, effectiveHLMode, isKw)
		if len(frags) > 0 {
			out[field] = frags
		}
	}
	return out
}

func collectHighlightFieldStrings(doc map[string]any, field string, hitSchema *schema.IndexSchema) []string {
	cleanField := strings.TrimSuffix(strings.TrimSuffix(field, ".keyword"), ".ngram")
	for _, sfx := range []string{"._2gram", "._3gram", "._4gram", "._index_prefix"} {
		cleanField = strings.TrimSuffix(cleanField, sfx)
	}
	pathSegs := strings.Split(cleanField, ".")
	if hitSchema != nil {
		b := hitSchema.ResolveField(field)
		if len(b.SourceJSONPath) > 0 {
			pathSegs = b.SourceJSONPath
			cleanField = strings.Join(b.SourceJSONPath, ".")
		} else if b.AliasTarget != "" {
			cleanField = strings.TrimSuffix(strings.TrimSuffix(b.AliasTarget, ".keyword"), ".ngram")
			pathSegs = strings.Split(cleanField, ".")
		} else if strings.Contains(cleanField, ".") {
			if dot := strings.LastIndexByte(cleanField, '.'); dot > 0 {
				parentPath := cleanField[:dot]
				subName := cleanField[dot+1:]
				if rawParent, okP := lookupRawPropertyWithMultiFieldR61Search(hitSchema, parentPath); okP {
					if _, isMF := rawParent.Fields[subName]; isMF {
						cleanField = parentPath
						pathSegs = strings.Split(cleanField, ".")
					}
				}
			}
		}
	}
	vals := collectStringValuesAtPath(doc, pathSegs)
	if len(vals) == 0 && hitSchema != nil && hitSchema.HasMappedPropertyScripts {
		if calcMap := evalIndexTimeMappedFieldsForHitR62Search(hitSchema, doc); len(calcMap) > 0 {
			for _, cv := range calcMap[cleanField] {
				vals = append(vals, fmt.Sprintf("%v", cv))
			}
		}
	}
	if len(vals) == 0 && hitSchema != nil && hitSchema.RawMapping != nil {
		visited := map[string]bool{cleanField: true}
		frontier := []string{cleanField}
		for hop := 0; hop < 4 && len(frontier) > 0; hop++ {
			var nextFrontier []string
			for _, target := range frontier {
				targetsToCheck := []string{target}
				for fn, fb := range hitSchema.Fields {
					if fb.AliasTarget == target || strings.TrimSuffix(fb.AliasTarget, ".keyword") == target {
						targetsToCheck = append(targetsToCheck, fn)
					}
				}
				for _, t := range targetsToCheck {
					for _, srcPath := range hitSchema.CopyToSourcePaths(t) {
						vals = append(vals, collectStringValuesAtPath(doc, strings.Split(srcPath, "."))...)
						if !visited[srcPath] {
							visited[srcPath] = true
							nextFrontier = append(nextFrontier, srcPath)
						}
					}
				}
			}
			frontier = nextFrontier
		}
	}
	return vals
}

func collectCopyToSourcePaths(props map[string]esast.FieldProperty, prefix, target string) []string {
	var out []string
	for name, prop := range props {
		full := name
		if prefix != "" {
			full = prefix + "." + name
		}
		for _, ct := range prop.CopyToSlice() {
			if ct == target || strings.TrimSuffix(ct, ".keyword") == target {
				out = append(out, full)
			}
		}
		if len(prop.Properties) > 0 {
			out = append(out, collectCopyToSourcePaths(prop.Properties, full, target)...)
		}
	}
	return out
}

func compileHighlightRegexForFields(q *esast.Query, targetFields []string, requireFieldMatch bool, hitSchema *schema.IndexSchema) *regexp.Regexp {
	var terms []string
	if !requireFieldMatch {
		terms = extractQueryTerms(q)
	} else {
		allowed := buildAllowedHighlightQueryFields(targetFields, hitSchema)
		collectTermsFromQueryForFields(q, allowed, &terms)
	}
	if len(terms) == 0 {
		return nil
	}
	var quotedTerms []string
	seenTerms := make(map[string]struct{}, len(terms))
	for _, term := range terms {
		term = strings.Trim(term, "\"")
		if len(strings.Trim(term, "*?")) == 0 {
			continue
		}
		lc := strings.ToLower(term)
		if _, exists := seenTerms[lc]; exists {
			continue
		}
		seenTerms[lc] = struct{}{}
		if strings.ContainsAny(term, "*?") {
			var sb strings.Builder
			for _, r := range term {
				switch r {
				case '*':
					sb.WriteString(`[\p{L}\p{N}_]*`)
				case '?':
					sb.WriteString(`[\p{L}\p{N}_]`)
				default:
					sb.WriteString(regexp.QuoteMeta(string(r)))
				}
			}
			quotedTerms = append(quotedTerms, sb.String())
		} else {
			quotedTerms = append(quotedTerms, regexp.QuoteMeta(term))
		}
	}
	if len(quotedTerms) == 0 {
		return nil
	}
	sort.SliceStable(quotedTerms, func(i, j int) bool {
		return len(quotedTerms[i]) > len(quotedTerms[j])
	})
	re, err := painless.CompileBoundedRawRegex("(?i)(" + strings.Join(quotedTerms, "|") + ")")
	if err != nil {
		return nil
	}
	return re
}

func buildAllowedHighlightQueryFields(targetFields []string, hitSchema *schema.IndexSchema) map[string]bool {
	allowed := make(map[string]bool, len(targetFields)*4)
	addField := func(f string) {
		if f == "" {
			return
		}
		clean := strings.TrimSuffix(strings.TrimSuffix(f, ".keyword"), ".ngram")
		allowed[f] = true
		allowed[clean] = true
		allowed[clean+".keyword"] = true
		allowed[clean+".ngram"] = true
	}
	for _, tf := range targetFields {
		addField(tf)
		if hitSchema != nil {
			b := hitSchema.ResolveField(tf)
			if b.ESFieldPath != "" {
				addField(b.ESFieldPath)
			}
			if len(b.SourceJSONPath) > 0 {
				addField(strings.Join(b.SourceJSONPath, "."))
			}
			if b.AliasTarget != "" {
				addField(b.AliasTarget)
			}
			clean := strings.TrimSuffix(strings.TrimSuffix(tf, ".keyword"), ".ngram")
			if len(b.SourceJSONPath) > 0 {
				clean = strings.Join(b.SourceJSONPath, ".")
			}
			for fn, fb := range hitSchema.Fields {
				if fb.AliasTarget == tf || fb.AliasTarget == clean || strings.TrimSuffix(fb.AliasTarget, ".keyword") == clean {
					addField(fn)
				}
				if len(fb.SourceJSONPath) > 0 && strings.Join(fb.SourceJSONPath, ".") == clean {
					addField(fn)
				}
			}
			for nestedRoot := range hitSchema.NestedRoots {
				if strings.HasPrefix(clean, nestedRoot+".") {
					addField(strings.TrimPrefix(clean, nestedRoot+"."))
				}
			}
			if hitSchema.RawMapping != nil {
				visitedSrc := map[string]bool{clean: true}
				frontierSrc := []string{clean}
				for hop := 0; hop < 4 && len(frontierSrc) > 0; hop++ {
					var nextFrontier []string
					for _, t := range frontierSrc {
						for _, src := range hitSchema.CopyToSourcePaths(t) {
							addField(src)
							if !visitedSrc[src] {
								visitedSrc[src] = true
								nextFrontier = append(nextFrontier, src)
							}
						}
					}
					frontierSrc = nextFrontier
				}
				visitedDst := map[string]bool{clean: true}
				frontierDst := []string{clean}
				for hop := 0; hop < 4 && len(frontierDst) > 0; hop++ {
					var nextFrontier []string
					for _, s := range frontierDst {
						for _, dst := range collectCopyToTargetsForField(hitSchema.RawMapping.Properties, "", s) {
							addField(dst)
							cleanDst := strings.TrimSuffix(dst, ".keyword")
							if !visitedDst[cleanDst] {
								visitedDst[cleanDst] = true
								nextFrontier = append(nextFrontier, cleanDst)
							}
						}
					}
					frontierDst = nextFrontier
				}
			}
			for fn, fb := range hitSchema.Fields {
				if fb.AliasTarget != "" {
					cleanTarget := strings.TrimSuffix(strings.TrimSuffix(fb.AliasTarget, ".keyword"), ".ngram")
					if allowed[fb.AliasTarget] || allowed[cleanTarget] {
						addField(fn)
					}
				}
			}
		}
	}
	return allowed
}

func collectCopyToTargetsForField(props map[string]esast.FieldProperty, prefix, sourceField string) []string {
	var out []string
	for name, prop := range props {
		full := name
		if prefix != "" {
			full = prefix + "." + name
		}
		if full == sourceField {
			out = append(out, prop.CopyToSlice()...)
		}
		if len(prop.Properties) > 0 {
			out = append(out, collectCopyToTargetsForField(prop.Properties, full, sourceField)...)
		}
	}
	return out
}

func fieldMatchesAllowedHighlightSet(queryField string, allowed map[string]bool) bool {
	if len(allowed) == 0 {
		return true
	}
	qf := queryField
	if idx := strings.IndexByte(qf, '^'); idx >= 0 {
		qf = qf[:idx]
	}
	clean := strings.TrimSuffix(strings.TrimSuffix(qf, ".keyword"), ".ngram")
	if allowed[qf] || allowed[clean] {
		return true
	}
	if strings.ContainsAny(clean, "*?") {
		for af := range allowed {
			if matchWildcardPattern(clean, af) {
				return true
			}
		}
	}
	return false
}

func collectTermsFromQueryForFields(q *esast.Query, allowed map[string]bool, out *[]string) {
	if q == nil {
		return
	}
	for field, te := range q.Term {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if s := strings.TrimSpace(fmt.Sprintf("%v", te.Value)); s != "" {
				*out = append(*out, s)
			}
		}
	}
	if q.Terms != nil {
		for f, vals := range q.Terms.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				for _, v := range vals {
					if s := strings.TrimSpace(fmt.Sprintf("%v", v)); s != "" {
						*out = append(*out, s)
					}
				}
			}
		}
	}
	for field, me := range q.Match {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			*out = append(*out, strings.Fields(fmt.Sprintf("%v", me.Query))...)
		}
	}
	for field, pe := range q.MatchPhrase {
		if fieldMatchesAllowedHighlightSet(field, allowed) && pe.Query != "" {
			if pe.Slop > 0 {
				*out = append(*out, strings.Fields(pe.Query)...)
			} else {
				*out = append(*out, pe.Query)
			}
		}
	}
	for field, pe := range q.MatchPhrasePrefix {
		if fieldMatchesAllowedHighlightSet(field, allowed) && pe.Query != "" {
			words := strings.Fields(pe.Query)
			if len(words) > 0 {
				*out = append(*out, words[:len(words)-1]...)
				*out = append(*out, words[len(words)-1]+"*")
			}
		}
	}
	for field, pe := range q.MatchBoolPrefix {
		if fieldMatchesAllowedHighlightSet(field, allowed) && pe.Query != "" {
			words := strings.Fields(pe.Query)
			if len(words) > 0 {
				*out = append(*out, words[:len(words)-1]...)
				*out = append(*out, words[len(words)-1]+"*")
			}
		}
	}
	if q.CombinedFields != nil && q.CombinedFields.Query != nil {
		matched := len(q.CombinedFields.Fields) == 0
		for _, f := range q.CombinedFields.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				matched = true
				break
			}
		}
		if matched {
			*out = append(*out, strings.Fields(fmt.Sprintf("%v", q.CombinedFields.Query))...)
		}
	}
	if q.MultiMatch != nil && q.MultiMatch.Query != nil {
		matched := len(q.MultiMatch.Fields) == 0
		for _, f := range q.MultiMatch.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				matched = true
				break
			}
		}
		if matched {
			qStr := fmt.Sprintf("%v", q.MultiMatch.Query)
			if strings.EqualFold(q.MultiMatch.Type, "phrase") {
				if q.MultiMatch.Slop > 0 {
					*out = append(*out, strings.Fields(qStr)...)
				} else {
					*out = append(*out, qStr)
				}
			} else if strings.EqualFold(q.MultiMatch.Type, "phrase_prefix") || strings.EqualFold(q.MultiMatch.Type, "bool_prefix") {
				words := strings.Fields(qStr)
				if len(words) > 0 {
					*out = append(*out, words[:len(words)-1]...)
					*out = append(*out, words[len(words)-1]+"*")
				}
			} else {
				*out = append(*out, strings.Fields(qStr)...)
			}
		}
	}
	if q.QueryString != nil && q.QueryString.Query != "" {
		defaultMatched := q.QueryString.DefaultField == "" && len(q.QueryString.Fields) == 0
		if q.QueryString.DefaultField != "" && fieldMatchesAllowedHighlightSet(q.QueryString.DefaultField, allowed) {
			defaultMatched = true
		}
		for _, f := range q.QueryString.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				defaultMatched = true
				break
			}
		}
		extractLuceneScopedTermsForHighlight(q.QueryString.Query, defaultMatched, allowed, out)
	}
	if q.SimpleQueryString != nil && q.SimpleQueryString.Query != "" {
		matched := len(q.SimpleQueryString.Fields) == 0
		for _, f := range q.SimpleQueryString.Fields {
			if fieldMatchesAllowedHighlightSet(f, allowed) {
				matched = true
				break
			}
		}
		if matched {
			for _, tok := range strings.Fields(q.SimpleQueryString.Query) {
				if tildeIdx := strings.LastIndexByte(tok, '~'); tildeIdx > 0 {
					allDigits := true
					for j := tildeIdx + 1; j < len(tok); j++ {
						if (tok[j] < '0' || tok[j] > '9') && tok[j] != '.' && tok[j] != ')' && tok[j] != '"' {
							allDigits = false
							break
						}
					}
					if allDigits {
						tok = tok[:tildeIdx]
					}
				}
				tok = strings.Trim(tok, "()\"+-|~")
				if strings.Trim(tok, "*?") != "" {
					*out = append(*out, tok)
				}
			}
		}
	}
	for field, we := range q.Wildcard {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if strings.Trim(we.Value, "*?") != "" {
				*out = append(*out, we.Value)
			}
		}
	}
	for field, pe := range q.Prefix {
		if fieldMatchesAllowedHighlightSet(field, allowed) && pe.Value != "" {
			*out = append(*out, pe.Value+"*")
		}
	}
	for field, ts := range q.TermsSet {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			for _, v := range ts.Terms {
				if s := strings.TrimSpace(fmt.Sprintf("%v", v)); s != "" {
					*out = append(*out, s)
				}
			}
		}
	}
	for field, fe := range q.Fuzzy {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if s := strings.TrimSpace(fmt.Sprintf("%v", fe.Value)); s != "" {
				*out = append(*out, s)
			}
		}
	}
	for field, re := range q.Regexp {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if cleaned := strings.Trim(re.Value, ".*+?^$()[]{}|\\"); cleaned != "" {
				*out = append(*out, cleaned)
			}
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			collectTermsFromQueryForFields(&q.Bool.Must[i], allowed, out)
		}
		for i := range q.Bool.Should {
			collectTermsFromQueryForFields(&q.Bool.Should[i], allowed, out)
		}
		for i := range q.Bool.Filter {
			collectTermsFromQueryForFields(&q.Bool.Filter[i], allowed, out)
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			collectTermsFromQueryForFields(&q.DisMax.Queries[i], allowed, out)
		}
	}
	if q.Boosting != nil {
		collectTermsFromQueryForFields(&q.Boosting.Positive, allowed, out)
	}
	if q.Nested != nil {
		collectTermsFromQueryForFields(&q.Nested.Query, allowed, out)
	}
	if q.FunctionScore != nil && q.FunctionScore.Query != nil {
		collectTermsFromQueryForFields(q.FunctionScore.Query, allowed, out)
	}
	if q.ScriptScore != nil && q.ScriptScore.Query != nil {
		collectTermsFromQueryForFields(q.ScriptScore.Query, allowed, out)
	}
	if q.ConstantScore != nil {
		collectTermsFromQueryForFields(&q.ConstantScore.Filter, allowed, out)
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		collectTermsFromQueryForFields(q.Wrapper.Decoded, allowed, out)
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		collectTermsFromQueryForFields(q.Pinned.Organic, allowed, out)
	}
	for field, st := range q.SpanTerm {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			if s := strings.TrimSpace(fmt.Sprintf("%v", st.Value)); s != "" {
				*out = append(*out, s)
			}
		}
	}
	if q.SpanMulti != nil && q.SpanMulti.Match != nil {
		collectTermsFromQueryForFields(q.SpanMulti.Match, allowed, out)
	}
	if q.SpanNear != nil {
		for i := range q.SpanNear.Clauses {
			collectTermsFromQueryForFields(&q.SpanNear.Clauses[i], allowed, out)
		}
	}
	if q.SpanOr != nil {
		for i := range q.SpanOr.Clauses {
			collectTermsFromQueryForFields(&q.SpanOr.Clauses[i], allowed, out)
		}
	}
	if q.SpanNot != nil && q.SpanNot.Include != nil {
		collectTermsFromQueryForFields(q.SpanNot.Include, allowed, out)
	}
	if q.SpanFirst != nil && q.SpanFirst.Match != nil {
		collectTermsFromQueryForFields(q.SpanFirst.Match, allowed, out)
	}
	if q.SpanContaining != nil {
		if q.SpanContaining.Big != nil {
			collectTermsFromQueryForFields(q.SpanContaining.Big, allowed, out)
		}
		if q.SpanContaining.Little != nil {
			collectTermsFromQueryForFields(q.SpanContaining.Little, allowed, out)
		}
	}
	if q.SpanWithin != nil {
		if q.SpanWithin.Big != nil {
			collectTermsFromQueryForFields(q.SpanWithin.Big, allowed, out)
		}
		if q.SpanWithin.Little != nil {
			collectTermsFromQueryForFields(q.SpanWithin.Little, allowed, out)
		}
	}
	if q.FieldMaskingSpan != nil && q.FieldMaskingSpan.Query != nil {
		if q.FieldMaskingSpan.Field == "" || fieldMatchesAllowedHighlightSet(q.FieldMaskingSpan.Field, allowed) {
			collectTermsFromQueryForFields(q.FieldMaskingSpan.Query, nil, out)
		} else {
			collectTermsFromQueryForFields(q.FieldMaskingSpan.Query, allowed, out)
		}
	}
	for field, rule := range q.Intervals {
		if fieldMatchesAllowedHighlightSet(field, allowed) {
			collectTermsFromIntervalsRule(&rule, out)
		}
	}
}

func collectTermsFromIntervalsRule(rule *esast.IntervalsRule, out *[]string) {
	if rule == nil {
		return
	}
	if rule.Match != nil && rule.Match.Query != "" {
		*out = append(*out, strings.Fields(rule.Match.Query)...)
	}
	if rule.Prefix != nil && rule.Prefix.Prefix != "" {
		*out = append(*out, rule.Prefix.Prefix+"*")
	}
	if rule.Wildcard != nil && strings.Trim(rule.Wildcard.Pattern, "*?") != "" {
		*out = append(*out, rule.Wildcard.Pattern)
	}
	if rule.Fuzzy != nil && rule.Fuzzy.Term != "" {
		*out = append(*out, rule.Fuzzy.Term)
	}
	if rule.AllOf != nil {
		for i := range rule.AllOf.Intervals {
			collectTermsFromIntervalsRule(&rule.AllOf.Intervals[i], out)
		}
	}
	if rule.AnyOf != nil {
		for i := range rule.AnyOf.Intervals {
			collectTermsFromIntervalsRule(&rule.AnyOf.Intervals[i], out)
		}
	}
}

func extractLuceneScopedTermsForHighlight(raw string, defaultMatched bool, allowed map[string]bool, out *[]string) {
	appendCleaned := func(tok string) {
		hadSlop := false
		if tildeIdx := strings.LastIndexByte(tok, '~'); tildeIdx > 0 {
			allDigits := true
			for j := tildeIdx + 1; j < len(tok); j++ {
				if (tok[j] < '0' || tok[j] > '9') && tok[j] != '.' && tok[j] != ')' && tok[j] != '"' {
					allDigits = false
					break
				}
			}
			if allDigits {
				hadSlop = true
				tok = tok[:tildeIdx]
			}
		}
		tok = strings.Trim(tok, "()\"+-!~")
		if strings.Trim(tok, "*?") != "" {
			*out = append(*out, tok)
			if hadSlop && strings.ContainsAny(tok, " \t") {
				for _, w := range strings.Fields(tok) {
					w = strings.Trim(w, "()\"+-!~*?")
					if w != "" {
						*out = append(*out, w)
					}
				}
			}
		}
	}
	n := len(raw)
	i := 0
	var activeGroupField string
	groupDepth := 0
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		if (raw[i] == '+' || raw[i] == '-' || raw[i] == '!') && i+1 < n && raw[i+1] == '(' {
			i++
		}
		if raw[i] == '(' {
			if groupDepth > 0 {
				groupDepth++
			}
			i++
			continue
		}
		if raw[i] == ')' {
			if groupDepth > 0 {
				groupDepth--
				if groupDepth == 0 {
					activeGroupField = ""
				}
			}
			i++
			continue
		}
		start := i
		inQuote := false
		colonIdx := -1
		for i < n {
			ch := raw[i]
			if ch == '\\' && i+1 < n {
				i += 2
				continue
			}
			if ch == '"' {
				inQuote = !inQuote
				i++
				continue
			}
			if !inQuote {
				if ch == ':' && colonIdx < 0 {
					colonIdx = i
					if i+1 < n {
						next := raw[i+1]
						if next == '(' || ((next == '+' || next == '-' || next == '!') && i+2 < n && raw[i+2] == '(') {
							fieldPrefix := strings.TrimLeft(raw[start:colonIdx], "+-!(")
							activeGroupField = fieldPrefix
							groupDepth = 1
							if next == '(' {
								i += 2
							} else {
								i += 3
							}
							start = i
							colonIdx = -1
							break
						}
					}
				}
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == ')' {
					break
				}
			}
			i++
		}
		if start >= i {
			continue
		}
		tok := raw[start:i]
		upper := strings.ToUpper(strings.Trim(tok, "()"))
		if upper == "AND" || upper == "OR" || upper == "NOT" || upper == "TO" {
			continue
		}
		if colonIdx >= start {
			fieldName := strings.TrimLeft(raw[start:colonIdx], "+-!(")
			valPart := raw[colonIdx+1 : i]
			if fieldMatchesAllowedHighlightSet(fieldName, allowed) {
				appendCleaned(valPart)
			}
			continue
		}
		if activeGroupField != "" {
			if fieldMatchesAllowedHighlightSet(activeGroupField, allowed) {
				appendCleaned(tok)
			}
			continue
		}
		if defaultMatched {
			appendCleaned(tok)
		}
	}
}

func runeIdxToByteOffsetR90(s string, targetRune int) int {
	if targetRune <= 0 {
		return 0
	}
	runeCount := 0
	for byteIdx := range s {
		if runeCount == targetRune {
			return byteIdx
		}
		runeCount++
	}
	return len(s)
}

func buildHighlightedFieldSnippetsWithMaxOffset(
	vals []string,
	re *regexp.Regexp,
	preTag, postTag string,
	htmlEscape bool,
	fragSize int,
	numFrags int,
	noMatchSize int,
	maxAnalyzedOffset int,
) []string {
	var out []string
	for _, v := range vals {
		analyzedV := v
		var unanalyzedSuffix string
		if maxAnalyzedOffset >= 0 {
			runes := []rune(v)
			if len(runes) > maxAnalyzedOffset {
				analyzedV = string(runes[:maxAnalyzedOffset])
				unanalyzedSuffix = string(runes[maxAnalyzedOffset:])
			}
		}
		if re == nil || !re.MatchString(analyzedV) {
			continue
		}
		if numFrags == 0 || fragSize <= 0 || utf8.RuneCountInString(v) <= fragSize {
			highlighted, ok := highlightWithCombinedRegexAndEncoder(analyzedV, re, preTag, postTag, htmlEscape)
			if ok {
				if unanalyzedSuffix != "" {
					if htmlEscape {
						highlighted += html.EscapeString(unanalyzedSuffix)
					} else {
						highlighted += unanalyzedSuffix
					}
				}
				out = append(out, highlighted)
			}
			continue
		}
		locs := re.FindAllStringIndex(analyzedV, -1)
		lastEnd := -1
		for _, loc := range locs {
			if loc[0] < lastEnd {
				continue
			}
			// Compute fragment window in UTF-8 runes rather than raw bytes so multibyte
			// text (CJK/emoji/accented) keeps the requested character count.
			matchStartRune := utf8.RuneCountInString(v[:loc[0]])
			matchLenRunes := utf8.RuneCountInString(v[loc[0]:loc[1]])
			halfRunes := (fragSize - matchLenRunes) / 2
			if halfRunes < 0 {
				halfRunes = 0
			}
			startRune := matchStartRune - halfRunes
			if startRune < 0 {
				startRune = 0
			}
			totalRunes := utf8.RuneCountInString(v)
			endRune := startRune + fragSize
			if endRune > totalRunes {
				endRune = totalRunes
				startRune = endRune - fragSize
				if startRune < 0 {
					startRune = 0
				}
			}
			if endRune < matchStartRune+matchLenRunes {
				endRune = matchStartRune + matchLenRunes
			}
			start := runeIdxToByteOffsetR90(v, startRune)
			end := runeIdxToByteOffsetR90(v, endRune)
			if end < loc[1] {
				end = loc[1]
			}
			for start > 0 && !utf8.RuneStart(v[start]) {
				start--
			}
			for end < len(v) && !utf8.RuneStart(v[end]) {
				end++
			}
			var highlighted string
			var ok bool
			if unanalyzedSuffix != "" && end > len(analyzedV) {
				hlPart := v[start:len(analyzedV)]
				tailPart := v[len(analyzedV):end]
				highlighted, ok = highlightWithCombinedRegexAndEncoder(hlPart, re, preTag, postTag, htmlEscape)
				if ok {
					if htmlEscape {
						highlighted += html.EscapeString(tailPart)
					} else {
						highlighted += tailPart
					}
				}
			} else {
				snippet := v[start:end]
				highlighted, ok = highlightWithCombinedRegexAndEncoder(snippet, re, preTag, postTag, htmlEscape)
			}
			if ok {
				out = append(out, highlighted)
				lastEnd = end
				if numFrags > 0 && len(out) >= numFrags {
					return out[:numFrags]
				}
			}
		}
	}
	if numFrags > 0 && len(out) > numFrags {
		out = out[:numFrags]
	}
	if len(out) == 0 && noMatchSize > 0 {
		for _, v := range vals {
			if v == "" {
				continue
			}
			runes := []rune(v)
			if len(runes) > noMatchSize {
				runes = runes[:noMatchSize]
			}
			s := string(runes)
			if htmlEscape {
				s = html.EscapeString(s)
			}
			return []string{s}
		}
	}
	return out
}

const (
	maxHighlightMatchesPerFieldR96 = 4096
	maxHighlightOutputBytesR96     = 4 << 20 // 4 MiB
)

func highlightWithCombinedRegexAndEncoder(text string, re *regexp.Regexp, preTag, postTag string, htmlEscape bool) (string, bool) {
	if !htmlEscape {
		return highlightWithCombinedRegex(text, re, preTag, postTag)
	}
	if re == nil {
		return text, false
	}
	locs := re.FindAllStringIndex(text, maxHighlightMatchesPerFieldR96+1)
	if len(locs) == 0 {
		return text, false
	}
	if len(locs) > maxHighlightMatchesPerFieldR96 {
		locs = locs[:maxHighlightMatchesPerFieldR96]
	}
	var sb strings.Builder
	prev := 0
	for _, loc := range locs {
		if loc[0] > prev {
			chunk := html.EscapeString(text[prev:loc[0]])
			if sb.Len()+len(chunk) > maxHighlightOutputBytesR96 {
				sb.WriteString(chunk[:maxHighlightOutputBytesR96-sb.Len()])
				return sb.String(), true
			}
			sb.WriteString(chunk)
		}
		matchEsc := html.EscapeString(text[loc[0]:loc[1]])
		addLen := len(preTag) + len(matchEsc) + len(postTag)
		if sb.Len()+addLen > maxHighlightOutputBytesR96 {
			rem := text[loc[0]:]
			remEsc := html.EscapeString(rem)
			if sb.Len()+len(remEsc) > maxHighlightOutputBytesR96 {
				sb.WriteString(remEsc[:maxHighlightOutputBytesR96-sb.Len()])
			} else {
				sb.WriteString(remEsc)
			}
			return sb.String(), true
		}
		sb.WriteString(preTag)
		sb.WriteString(matchEsc)
		sb.WriteString(postTag)
		prev = loc[1]
	}
	if prev < len(text) {
		tail := html.EscapeString(text[prev:])
		if sb.Len()+len(tail) > maxHighlightOutputBytesR96 {
			sb.WriteString(tail[:maxHighlightOutputBytesR96-sb.Len()])
		} else {
			sb.WriteString(tail)
		}
	}
	return sb.String(), true
}

func collectAllLeafStringPaths(node any, prefix string, out map[string][]string) {
	switch curr := node.(type) {
	case map[string]any:
		for k, v := range curr {
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			collectAllLeafStringPaths(v, full, out)
		}
	case []any:
		for _, item := range curr {
			collectAllLeafStringPaths(item, prefix, out)
		}
	case string:
		if prefix != "" {
			out[prefix] = append(out[prefix], curr)
		}
	}
}

func collectLeafStringValues(node any) []string {
	switch v := node.(type) {
	case string:
		return []string{v}
	case []any:
		var res []string
		for _, item := range v {
			res = append(res, collectLeafStringValues(item)...)
		}
		return res
	}
	return nil
}

func collectStringValuesAtPath(node any, path []string) []string {
	if node == nil {
		return nil
	}
	for i, head := range path {
		switch curr := node.(type) {
		case map[string]any:
			if i+1 < len(path) {
				if flatVal, exists := curr[strings.Join(path[i:], ".")]; exists {
					if res := collectLeafStringValues(flatVal); len(res) > 0 {
						return res
					}
				}
				return collectStringValuesAtPath(curr[head], path[i+1:])
			}
			return collectLeafStringValues(curr[head])
		case []any:
			var res []string
			for _, item := range curr {
				res = append(res, collectStringValuesAtPath(item, path[i:])...)
			}
			return res
		default:
			return nil
		}
	}
	return collectLeafStringValues(node)
}

func highlightWithCombinedRegex(text string, re *regexp.Regexp, preTag, postTag string) (string, bool) {
	if re == nil {
		return text, false
	}
	locs := re.FindAllStringIndex(text, maxHighlightMatchesPerFieldR96+1)
	if len(locs) == 0 {
		return text, false
	}
	if len(locs) > maxHighlightMatchesPerFieldR96 {
		locs = locs[:maxHighlightMatchesPerFieldR96]
	}
	var sb strings.Builder
	prev := 0
	for _, loc := range locs {
		if loc[0] > prev {
			chunk := text[prev:loc[0]]
			if sb.Len()+len(chunk) > maxHighlightOutputBytesR96 {
				sb.WriteString(chunk[:maxHighlightOutputBytesR96-sb.Len()])
				return sb.String(), true
			}
			sb.WriteString(chunk)
		}
		matchStr := text[loc[0]:loc[1]]
		if sb.Len()+len(preTag)+len(matchStr)+len(postTag) > maxHighlightOutputBytesR96 {
			rem := text[loc[0]:]
			if sb.Len()+len(rem) > maxHighlightOutputBytesR96 {
				sb.WriteString(rem[:maxHighlightOutputBytesR96-sb.Len()])
			} else {
				sb.WriteString(rem)
			}
			return sb.String(), true
		}
		sb.WriteString(preTag)
		sb.WriteString(matchStr)
		sb.WriteString(postTag)
		prev = loc[1]
	}
	if prev < len(text) {
		tail := text[prev:]
		if sb.Len()+len(tail) > maxHighlightOutputBytesR96 {
			sb.WriteString(tail[:maxHighlightOutputBytesR96-sb.Len()])
		} else {
			sb.WriteString(tail)
		}
	}
	return sb.String(), true
}

func extractQueryTerms(q *esast.Query) []string {
	var out []string
	collectTermsFromQuery(q, &out)
	return out
}

func collectTermsFromQuery(q *esast.Query, out *[]string) {
	collectTermsFromQueryForFields(q, nil, out)
}

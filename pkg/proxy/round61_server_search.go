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
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/saferegex"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/spatial"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// ============================================================================
// F18: Highlighter (`max_analyzed_offset`, Empty/Mismatched Tags, `ignore_above`,
// Synthetic Source FVH) & Completion Suggester Runtime
// ============================================================================

// validateHighlightRequestR61Search validates search `highlight` options:
//   - Rejects empty `pre_tags: []` or `post_tags: []` or mismatched `len(pre_tags) != len(post_tags)` (`400 illegal_argument_exception`).
//   - Rejects request `max_analyzed_offset` > `index.highlight.max_analyzed_offset` (`400 illegal_argument_exception`).
//   - Rejects `type: "fvh"` on fields without `term_vector: "with_positions_offsets"` (and synthetic-source multi-value fields without `store: true`).
func validateHighlightRequestR61Search(
	req *esast.SearchRequest,
	schemas []*schema.IndexSchema,
	customSettingsByIdx map[string]map[string]any,
) (int, string, string) {
	if req == nil || req.Highlight == nil {
		return 0, "", ""
	}
	hl := req.Highlight

	// 1. Validate top-level `pre_tags` / `post_tags`
	if status, errT, errR := validateHighlightTagsPairR61Search(hl.PreTags, hl.PostTags, hl.PreTags != nil, hl.PostTags != nil); status != 0 {
		return status, errT, errR
	}

	// Collect minimum `index.highlight.max_analyzed_offset` across target indices (default 1,000,000 in ES).
	minIndexMaxOffset := -1
	for _, sc := range schemas {
		if sc == nil {
			continue
		}
		if lim, ok := resolveIndexHighlightMaxAnalyzedOffsetR61Search(sc.IndexName, customSettingsByIdx); ok {
			if minIndexMaxOffset < 0 || lim < minIndexMaxOffset {
				minIndexMaxOffset = lim
			}
		}
	}
	if minIndexMaxOffset < 0 {
		for _, m := range customSettingsByIdx {
			if lim, ok := parseMaxAnalyzedOffsetFromSettingsMapR61Search(m); ok {
				if minIndexMaxOffset < 0 || lim < minIndexMaxOffset {
					minIndexMaxOffset = lim
				}
			}
		}
	}
	effIndexLimit := 1_000_000
	if minIndexMaxOffset >= 0 {
		effIndexLimit = minIndexMaxOffset
	}

	if hl.MaxAnalyzedOffset != nil {
		if *hl.MaxAnalyzedOffset < 0 {
			return http.StatusBadRequest, "illegal_argument_exception", "[max_analyzed_offset] must be a non-negative integer"
		}
		if *hl.MaxAnalyzedOffset > effIndexLimit {
			return http.StatusBadRequest,
				"illegal_argument_exception",
				fmt.Sprintf("Highlighter's [max_analyzed_offset] of [%d] is higher than the [index.highlight.max_analyzed_offset] index level setting of [%d]", *hl.MaxAnalyzedOffset, effIndexLimit)
		}
	}

	fieldNames := make([]string, 0, len(hl.Fields))
	for fn := range hl.Fields {
		fieldNames = append(fieldNames, fn)
	}
	sort.Strings(fieldNames)

	for _, fn := range fieldNames {
		rawFieldCfg := hl.Fields[fn]
		fSpec := hl.FieldSpec(fn)
		reqFieldMatch := true
		if hl.RequireFieldMatch != nil {
			reqFieldMatch = *hl.RequireFieldMatch
		}
		if fSpec.RequireFieldMatch != nil {
			reqFieldMatch = *fSpec.RequireFieldMatch
		}
		if !reqFieldMatch && len(fSpec.MatchedFields) > 0 {
			return http.StatusBadRequest,
				"illegal_argument_exception",
				"Matched fields are not supported when [require_field_match] is set to [false]"
		}
		hasRawPre, hasRawPost := rawFieldHasPrePostTagsKeysR61Search(rawFieldCfg)
		if status, errT, errR := validateHighlightTagsPairR61Search(fSpec.PreTags, fSpec.PostTags, hasRawPre || fSpec.PreTags != nil, hasRawPost || fSpec.PostTags != nil); status != 0 {
			return status, errT, errR
		}
		if fSpec.MaxAnalyzedOffset != nil {
			if *fSpec.MaxAnalyzedOffset < 0 {
				return http.StatusBadRequest, "illegal_argument_exception", "[max_analyzed_offset] must be a non-negative integer"
			}
			if *fSpec.MaxAnalyzedOffset > effIndexLimit {
				return http.StatusBadRequest,
					"illegal_argument_exception",
					fmt.Sprintf("Highlighter's [max_analyzed_offset] of [%d] is higher than the [index.highlight.max_analyzed_offset] index level setting of [%d]", *fSpec.MaxAnalyzedOffset, effIndexLimit)
			}
		}

		effType := strings.ToLower(strings.TrimSpace(fSpec.Type))
		if effType == "" {
			effType = strings.ToLower(strings.TrimSpace(hl.Type))
		}
		if effType == "fvh" || effType == "fast-vector-highlighter" {
			for _, sc := range schemas {
				if sc == nil {
					continue
				}
				matchedFields := expandHighlightTargetFieldsInSchemaR61Search(sc, fn)
				for _, mf := range matchedFields {
					if !fieldHasTermVectorPositionsOffsetsR61Search(sc, mf, customSettingsByIdx) {
						return http.StatusBadRequest,
							"illegal_argument_exception",
							fmt.Sprintf("the field [%s] should be indexed with term vector with position offsets to be used with fast vector highlighter", mf)
					}
					if sc.SyntheticSource && !fieldIsStoredInSchemaR61Search(sc, mf) && fieldIsMultiValuedInSchemaR61Search(sc, mf) {
						return http.StatusBadRequest,
							"illegal_argument_exception",
							fmt.Sprintf("The fast vector highlighter doesn't support loading multi-valued fields from _source in index [%s] because _source can reorder field values", sc.IndexName)
					}
				}
			}
		}
	}
	return 0, "", ""
}

func validateHighlightTagsPairR61Search(pre, post []string, hasPre, hasPost bool) (int, string, string) {
	if (hasPre && len(pre) == 0) || (hasPost && len(post) == 0) {
		return http.StatusBadRequest,
			"illegal_argument_exception",
			"pre_tags or post_tags must not be empty"
	}
	if len(pre) > 0 && len(post) > 0 && len(pre) != len(post) {
		return http.StatusBadRequest,
			"illegal_argument_exception",
			"Highlighter requires both [pre_tags] and [post_tags] to have the same number of elements"
	}
	return 0, "", ""
}

func rawFieldHasPrePostTagsKeysR61Search(raw any) (bool, bool) {
	m, ok := raw.(map[string]any)
	if !ok || m == nil {
		return false, false
	}
	_, hasPre := m["pre_tags"]
	_, hasPost := m["post_tags"]
	return hasPre, hasPost
}

func resolveIndexHighlightMaxAnalyzedOffsetR61Search(indexName string, customSettingsByIdx map[string]map[string]any) (int, bool) {
	if customSettingsByIdx == nil {
		return 0, false
	}
	return parseMaxAnalyzedOffsetFromSettingsMapR61Search(customSettingsByIdx[indexName])
}

func parseMaxAnalyzedOffsetFromSettingsMapR61Search(m map[string]any) (int, bool) {
	if len(m) == 0 {
		return 0, false
	}
	for _, key := range []string{"index.highlight.max_analyzed_offset", "highlight.max_analyzed_offset"} {
		if v, ok := m[key]; ok && v != nil {
			if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", v))); err == nil {
				return n, true
			}
		}
	}
	if idxMap, ok := m["index"].(map[string]any); ok {
		if v, okV := idxMap["highlight.max_analyzed_offset"]; okV && v != nil {
			if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", v))); err == nil {
				return n, true
			}
		}
		if hlMap, okH := idxMap["highlight"].(map[string]any); okH {
			if v, okV := hlMap["max_analyzed_offset"]; okV && v != nil {
				if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", v))); err == nil {
					return n, true
				}
			}
		}
	}
	if hlMap, ok := m["highlight"].(map[string]any); ok {
		if v, okV := hlMap["max_analyzed_offset"]; okV && v != nil {
			if n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprintf("%v", v))); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func expandHighlightTargetFieldsInSchemaR61Search(sc *schema.IndexSchema, pattern string) []string {
	if sc == nil {
		return nil
	}
	if !strings.ContainsAny(pattern, "*?") {
		if _, ok := sc.Fields[pattern]; ok {
			return []string{pattern}
		}
		if _, ok := lookupRawPropertyWithMultiFieldR61Search(sc, pattern); ok {
			return []string{pattern}
		}
		return nil
	}
	var out []string
	for fn := range sc.Fields {
		if strings.HasSuffix(fn, ".keyword") || strings.HasSuffix(fn, ".ngram") {
			continue
		}
		if matchWildcardPattern(pattern, fn) {
			out = append(out, fn)
		}
	}
	sort.Strings(out)
	return out
}

func fieldHasTermVectorPositionsOffsetsR61Search(
	sc *schema.IndexSchema,
	fieldName string,
	customSettingsByIdx map[string]map[string]any,
) bool {
	if customSettingsByIdx != nil && sc != nil {
		if m := customSettingsByIdx[sc.IndexName]; m != nil {
			for _, k := range []string{"__term_vector." + fieldName, "term_vector." + fieldName} {
				if v, ok := m[k]; ok && strings.EqualFold(strings.TrimSpace(fmt.Sprintf("%v", v)), "with_positions_offsets") {
					return true
				}
			}
		}
	}
	if sc == nil {
		return false
	}
	if fp, ok := lookupRawPropertyWithMultiFieldR61Search(sc, fieldName); ok {
		if tv := extractFieldPropertyTermVectorR61Search(fp); strings.EqualFold(tv, "with_positions_offsets") {
			return true
		}
	}
	if b, ok := sc.Fields[fieldName]; ok && b.Meta != nil {
		if tv := b.Meta["term_vector"]; strings.EqualFold(tv, "with_positions_offsets") {
			return true
		}
		if tv := b.Meta["__term_vector"]; strings.EqualFold(tv, "with_positions_offsets") {
			return true
		}
	}
	return false
}

func extractFieldPropertyTermVectorR61Search(fp esast.FieldProperty) string {
	rv := reflect.ValueOf(fp)
	if f := rv.FieldByName("TermVector"); f.IsValid() && f.Kind() == reflect.String {
		if s := strings.TrimSpace(f.String()); s != "" {
			return s
		}
	}
	if fp.Meta != nil {
		if tv := strings.TrimSpace(fp.Meta["term_vector"]); tv != "" {
			return tv
		}
		if tv := strings.TrimSpace(fp.Meta["__term_vector"]); tv != "" {
			return tv
		}
	}
	return ""
}

func fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(sc *schema.IndexSchema, fieldName string) bool {
	if sc == nil {
		return false
	}
	if fp, ok := lookupRawPropertyWithMultiFieldR61Search(sc, fieldName); ok {
		if optStr, isStr := fp.IndexOptions.(string); isStr && strings.EqualFold(strings.TrimSpace(optStr), "offsets") {
			return true
		}
		if strings.EqualFold(extractFieldPropertyTermVectorR61Search(fp), "with_positions_offsets") {
			return true
		}
	}
	return false
}

func fieldIsStoredInSchemaR61Search(sc *schema.IndexSchema, fieldName string) bool {
	if sc == nil {
		return false
	}
	if fp, ok := lookupRawPropertyWithMultiFieldR61Search(sc, fieldName); ok {
		return fp.Store != nil && *fp.Store
	}
	return false
}

func fieldIsMultiValuedInSchemaR61Search(sc *schema.IndexSchema, fieldName string) bool {
	if sc == nil {
		return false
	}
	if b, ok := sc.Fields[fieldName]; ok && b.IsMultiValued {
		return true
	}
	if fp, ok := lookupRawPropertyWithMultiFieldR61Search(sc, fieldName); ok {
		return fp.MultiValued
	}
	return false
}

// checkHighlightDocMaxAnalyzedOffsetR61Search checks document field lengths against `index.highlight.max_analyzed_offset`
// and request `max_analyzed_offset`, mutating `doc` in-place to filter values exceeding `b.IgnoreAbove` (and reconstructing
// synthetic `_source` when `idxSchema.SyntheticSource` is enabled):
//   - If `indexMaxAnalyzedOffset >= 0` and request `max_analyzed_offset` is NOT set, exceeding `indexMaxAnalyzedOffset`
//     on an analyzed highlighter (`plain`, or `unified` without `index_options: offsets` / `term_vector: with_positions_offsets`)
//     returns `400 illegal_argument_exception`.
//   - If request `max_analyzed_offset` IS set (`<= index limit`), returns `truncLimit = reqMaxOffset` without error.
func checkHighlightDocMaxAnalyzedOffsetR61Search(
	doc map[string]any,
	req *esast.SearchRequest,
	idxSchema *schema.IndexSchema,
	indexMaxAnalyzedOffset int,
) (truncLimit int, status int, errType, errReason string) {
	truncLimit = -1
	if doc == nil || req == nil || req.Highlight == nil {
		return -1, 0, "", ""
	}
	hl := req.Highlight
	if hl.MaxAnalyzedOffset != nil {
		truncLimit = *hl.MaxAnalyzedOffset
	}

	// Reconstruct synthetic `_source` into `doc` if index uses synthetic `_source`
	if idxSchema != nil && idxSchema.SyntheticSource {
		rawBytes, err := json.Marshal(doc)
		if err == nil {
			reconBytes := reconstructHitSyntheticSourceR61Search(rawBytes, idxSchema)
			var reconMap map[string]any
			dec := json.NewDecoder(bytes.NewReader(reconBytes))
			dec.UseNumber()
			if dec.Decode(&reconMap) == nil && reconMap != nil {
				for k := range doc {
					if !strings.HasPrefix(k, "__") {
						delete(doc, k)
					}
				}
				for k, v := range reconMap {
					doc[k] = v
				}
			}
		}
	}

	// Strip values exceeding `b.IgnoreAbove` in-place so `keyword` fields with `ignore_above` are skipped by highlighter (`40_keyword_ignore.yml`).
	if idxSchema != nil {
		for fn, b := range idxSchema.Fields {
			if b.IgnoreAbove > 0 {
				segs := effectiveSourceSegsR61Search(fn, b)
				filterIgnoreAboveInPlace(doc, segs, b.IgnoreAbove)
			}
		}
	}

	fieldKeys := make([]string, 0, len(hl.Fields))
	for fn := range hl.Fields {
		fieldKeys = append(fieldKeys, fn)
	}
	sort.Strings(fieldKeys)

	for _, fn := range fieldKeys {
		fSpec := hl.FieldSpec(fn)
		reqLimit := -1
		if fSpec.MaxAnalyzedOffset != nil {
			reqLimit = *fSpec.MaxAnalyzedOffset
			if truncLimit < 0 || reqLimit < truncLimit {
				truncLimit = reqLimit
			}
		} else if hl.MaxAnalyzedOffset != nil {
			reqLimit = *hl.MaxAnalyzedOffset
		}

		effType := strings.ToLower(strings.TrimSpace(fSpec.Type))
		if effType == "" {
			effType = strings.ToLower(strings.TrimSpace(hl.Type))
		}
		if effType == "" {
			effType = "unified"
		}

		var candidateFields []string
		if strings.ContainsAny(fn, "*?") {
			leaves := make(map[string][]any)
			collectAllLeafScalarPathsExceptFlattenedR61Search(doc, "", idxSchema, leaves)
			for lk := range leaves {
				if matchWildcardPattern(fn, lk) {
					candidateFields = append(candidateFields, lk)
				}
			}
			sort.Strings(candidateFields)
		} else {
			candidateFields = []string{fn}
		}

		for _, cf := range candidateFields {
			if effType == "fvh" || effType == "fast-vector-highlighter" {
				// FVH uses stored term vectors unless `matched_fields` references non-FVH subfields; check synthetic multi-value guard!
				if idxSchema != nil && idxSchema.SyntheticSource && !fieldIsStoredInSchemaR61Search(idxSchema, cf) {
					fvhSegs := effectiveTokenCountSourceSegsR61Search(cf, idxSchema.ResolveField(cf), idxSchema)
					if rawNode, exists := lookupNestedMapPathR61Search(doc, fvhSegs); exists {
						if arr, isArr := rawNode.([]any); isArr && len(arr) > 1 {
							return -1,
								http.StatusBadRequest,
								"illegal_argument_exception",
								fmt.Sprintf("The fast vector highlighter doesn't support loading multi-valued fields from _source in index [%s] because _source can reorder field values", idxSchema.IndexName)
						}
					}
				}
				continue
			}
			if effType == "unified" && fieldHasIndexOffsetsOrTermVectorOffsetsR61Search(idxSchema, cf) && (fSpec.ForceSource == nil || !*fSpec.ForceSource) && (hl.ForceSource == nil || !*hl.ForceSource) {
				// `unified` highlighter reads postings/term_vectors directly without re-analyzing text when offsets were indexed!
				continue
			}

			var b schema.FieldBinding
			if idxSchema != nil {
				b = idxSchema.ResolveField(cf)
			}
			segs := effectiveSourceSegsR61Search(cf, b)
			vals := collectScalarValuesAtPath(doc, segs)
			totalChars := 0
			for i, rv := range vals {
				s := formatRawScalarStringR61Search(rv)
				if b.IgnoreAbove > 0 && utf8.RuneCountInString(s) > b.IgnoreAbove {
					continue
				}
				if i > 0 {
					totalChars++ // multi-value offset separator
				}
				totalChars += utf8.RuneCountInString(s)
			}

			if indexMaxAnalyzedOffset >= 0 && reqLimit < 0 && totalChars > indexMaxAnalyzedOffset {
				docID, _ := doc["__meta_id"].(string)
				if docID == "" {
					docID = "0"
				}
				idxName := "_index"
				if idxSchema != nil && idxSchema.IndexName != "" {
					idxName = idxSchema.IndexName
				}
				return -1,
					http.StatusBadRequest,
					"illegal_argument_exception",
					fmt.Sprintf(
						"The length [%d] of field [%s] of doc [%s]/[%s] exceeds the [index.highlight.max_analyzed_offset] limit [%d]. To avoid this error, set the query parameter [max_analyzed_offset] to a value less than index setting [%d] and this will tolerate long field values by truncating them.",
						totalChars, cf, docID, idxName, indexMaxAnalyzedOffset, indexMaxAnalyzedOffset,
					)
			}
		}
	}
	return truncLimit, 0, "", ""
}

const geohashBase32AlphabetR61Search = "0123456789bcdefghjkmnpqrstuvwxyz"

func encodeGeohashR61Search(lat, lon float64, precision int) string {
	if precision < 1 {
		precision = 1
	}
	if precision > 12 {
		precision = 12
	}
	latMin, latMax := -90.0, 90.0
	lonMin, lonMax := -180.0, 180.0
	var out strings.Builder
	out.Grow(precision)
	isEven := true
	bit := 0
	chIdx := 0
	for out.Len() < precision {
		if isEven {
			mid := (lonMin + lonMax) / 2.0
			if lon >= mid {
				chIdx = (chIdx << 1) | 1
				lonMin = mid
			} else {
				chIdx <<= 1
				lonMax = mid
			}
		} else {
			mid := (latMin + latMax) / 2.0
			if lat >= mid {
				chIdx = (chIdx << 1) | 1
				latMin = mid
			} else {
				chIdx <<= 1
				latMax = mid
			}
		}
		isEven = !isEven
		bit++
		if bit == 5 {
			out.WriteByte(geohashBase32AlphabetR61Search[chIdx])
			bit = 0
			chIdx = 0
		}
	}
	return out.String()
}

func geohashCenterAndEightNeighboursR61Search(hash string) []string {
	latMin, latMax, lonMin, lonMax, ok := spatial.DecodeGeohashBBox(hash)
	if !ok {
		return []string{hash}
	}
	p := len(hash)
	dLat := latMax - latMin
	dLon := lonMax - lonMin
	cLat := (latMin + latMax) / 2.0
	cLon := (lonMin + lonMax) / 2.0

	seen := map[string]bool{hash: true}
	out := []string{hash}
	for dy := -1; dy <= 1; dy++ {
		for dx := -1; dx <= 1; dx++ {
			if dy == 0 && dx == 0 {
				continue
			}
			nLat := cLat + float64(dy)*dLat
			if nLat > 90.0 || nLat < -90.0 {
				continue
			}
			nLon := cLon + float64(dx)*dLon
			if nLon > 180.0 {
				nLon -= 360.0
			} else if nLon < -180.0 {
				nLon += 360.0
			}
			nh := encodeGeohashR61Search(nLat, nLon, p)
			if !seen[nh] {
				seen[nh] = true
				out = append(out, nh)
			}
		}
	}
	return out
}

func parseCompletionGeoPrecisionR61Search(raw any) int {
	if raw == nil {
		return 6
	}
	switch v := raw.(type) {
	case int:
		if v >= 1 && v <= 12 {
			return v
		}
	case int64:
		if v >= 1 && v <= 12 {
			return int(v)
		}
	case float64:
		iv := int(v)
		if iv >= 1 && iv <= 12 {
			return iv
		}
	case json.Number:
		if iv, err := v.Int64(); err == nil && iv >= 1 && iv <= 12 {
			return int(iv)
		}
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		if iv, err := strconv.Atoi(s); err == nil && iv >= 1 && iv <= 12 {
			return iv
		}
		// Distance string (`5km`, `100m`, `1mi`, etc.) -> ES `GeoHashUtils` precision cell length!
		meters, ok := parseDistanceStringToMetersR61Search(s)
		if ok {
			return distanceMetersToGeohashPrecisionR61Search(meters)
		}
	}
	return 6
}

func parseDistanceStringToMetersR61Search(s string) (float64, bool) {
	units := []struct {
		suffix string
		factor float64
	}{
		{"kilometers", 1000.0},
		{"kilometer", 1000.0},
		{"meters", 1.0},
		{"meter", 1.0},
		{"miles", 1609.344},
		{"mile", 1609.344},
		{"yards", 0.9144},
		{"yard", 0.9144},
		{"feet", 0.3048},
		{"foot", 0.3048},
		{"inch", 0.0254},
		{"nmi", 1852.0},
		{"km", 1000.0},
		{"cm", 0.01},
		{"mm", 0.001},
		{"mi", 1609.344},
		{"yd", 0.9144},
		{"ft", 0.3048},
		{"in", 0.0254},
		{"m", 1.0},
	}
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			numPart := strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			if fv, err := strconv.ParseFloat(numPart, 64); err == nil && fv > 0 {
				return fv * u.factor, true
			}
		}
	}
	return 0, false
}

func distanceMetersToGeohashPrecisionR61Search(meters float64) int {
	// Standard Lucene/ES geohash cell width thresholds (meters at equator):
	thresholds := []struct {
		maxMeters float64
		prec      int
	}{
		{0.037, 12},
		{0.149, 11},
		{1.19, 10},
		{4.77, 9},
		{38.2, 8},
		{152.9, 7},
		{1223.0, 6},
		{4892.0, 5},
		{39136.0, 4},
		{156544.0, 3},
		{1252355.0, 2},
	}
	for _, t := range thresholds {
		if meters <= t.maxMeters {
			return t.prec
		}
	}
	return 1
}

func parseCompletionGeoContextHashR61Search(raw any, precision int) (string, bool) {
	if s, ok := raw.(string); ok {
		st := strings.TrimSpace(s)
		// Could be a raw geohash like `"u09tun"` (no comma/space/WKT) or `"lat,lon"`!
		if st != "" && !strings.ContainsAny(st, ", ()") {
			if _, _, _, _, validHash := spatial.DecodeGeohashBBox(st); validHash {
				if len(st) > precision {
					return strings.ToLower(st[:precision]), true
				}
				return strings.ToLower(st), true
			}
		}
	}
	lat, lon, err := esast.ParseGeoPoint(raw)
	if err != nil {
		return "", false
	}
	return encodeGeohashR61Search(lat, lon, precision), true
}

type completionDocEntryR61Search struct {
	inputs   []string
	weight   float64
	contexts map[string][]any
}

func extractCompletionEntriesFromDocR61Search(doc map[string]any, segs []string) []completionDocEntryR61Search {
	rawNode, exists := lookupNestedMapPathR61Search(doc, segs)
	if !exists || rawNode == nil {
		return nil
	}
	var out []completionDocEntryR61Search
	var parseNode func(n any)
	parseNode = func(n any) {
		switch tv := n.(type) {
		case string:
			if tv != "" {
				out = append(out, completionDocEntryR61Search{inputs: []string{tv}, weight: 1.0})
			}
		case []any:
			// Check if slice of strings vs slice of completion objects
			allStrings := true
			var strs []string
			for _, elem := range tv {
				if s, ok := elem.(string); ok {
					if s != "" {
						strs = append(strs, s)
					}
				} else {
					allStrings = false
				}
			}
			if allStrings && len(strs) > 0 {
				out = append(out, completionDocEntryR61Search{inputs: strs, weight: 1.0})
				return
			}
			for _, elem := range tv {
				parseNode(elem)
			}
		case map[string]any:
			rawInput, hasIn := tv["input"]
			if !hasIn || rawInput == nil {
				return
			}
			var inputs []string
			switch iv := rawInput.(type) {
			case string:
				if iv != "" {
					inputs = []string{iv}
				}
			case []any:
				for _, item := range iv {
					if s, ok := item.(string); ok && s != "" {
						inputs = append(inputs, s)
					}
				}
			case []string:
				for _, s := range iv {
					if s != "" {
						inputs = append(inputs, s)
					}
				}
			}
			if len(inputs) == 0 {
				return
			}
			weight := 1.0
			if rawW, hasW := tv["weight"]; hasW && rawW != nil {
				if fv, okF := parseFiniteFloatFromAnyR61Search(rawW, true); okF && fv >= 0 {
					weight = fv
				}
			}
			var ctxs map[string][]any
			if rawC, hasC := tv["contexts"].(map[string]any); hasC && len(rawC) > 0 {
				ctxs = make(map[string][]any, len(rawC))
				for ck, cv := range rawC {
					if arr, isArr := cv.([]any); isArr {
						// Distinguish `[lon, lat]` single geo coordinate pair from array of contexts!
						if len(arr) == 2 {
							_, ok0 := parseFiniteFloatFromAnyR61Search(arr[0], false)
							_, ok1 := parseFiniteFloatFromAnyR61Search(arr[1], false)
							if ok0 && ok1 {
								ctxs[ck] = []any{arr}
								continue
							}
						}
						ctxs[ck] = arr
					} else if cv != nil {
						ctxs[ck] = []any{cv}
					}
				}
			}
			out = append(out, completionDocEntryR61Search{
				inputs:   inputs,
				weight:   weight,
				contexts: ctxs,
			})
		}
	}
	parseNode(rawNode)
	return out
}

func resolveDocCompletionContextValuesR61Search(
	doc map[string]any,
	entry completionDocEntryR61Search,
	ctxDefs []esast.CompletionContextDef,
) map[string][]string {
	if len(ctxDefs) == 0 {
		return nil
	}
	out := make(map[string][]string, len(ctxDefs))
	for _, def := range ctxDefs {
		var rawItems []any
		if entry.contexts != nil && len(entry.contexts[def.Name]) > 0 {
			rawItems = entry.contexts[def.Name]
		} else if strings.TrimSpace(def.Path) != "" {
			if pathNode, exists := lookupNestedMapPathR61Search(doc, strings.Split(def.Path, ".")); exists && pathNode != nil {
				if arr, isArr := pathNode.([]any); isArr {
					if strings.EqualFold(def.Type, "geo") && len(arr) == 2 {
						_, ok0 := parseFiniteFloatFromAnyR61Search(arr[0], false)
						_, ok1 := parseFiniteFloatFromAnyR61Search(arr[1], false)
						if ok0 && ok1 {
							rawItems = []any{arr}
						} else {
							rawItems = arr
						}
					} else {
						rawItems = arr
					}
				} else {
					rawItems = []any{pathNode}
				}
			}
		}
		if len(rawItems) == 0 && def.Default != nil {
			if arr, isArr := def.Default.([]any); isArr {
				rawItems = arr
			} else {
				rawItems = []any{def.Default}
			}
		}
		if len(rawItems) == 0 {
			continue
		}

		if strings.EqualFold(def.Type, "geo") {
			var defPrec int
			if def.Precision != nil {
				// Index-time `precision` can be an array like `[1, "5km"]` or a single precision
				if pArr, isPArr := def.Precision.([]any); isPArr && len(pArr) > 0 {
					maxP := 1
					for _, elem := range pArr {
						if p := parseCompletionGeoPrecisionR61Search(elem); p > maxP {
							maxP = p
						}
					}
					defPrec = maxP
				} else {
					defPrec = parseCompletionGeoPrecisionR61Search(def.Precision)
				}
			} else {
				defPrec = 12
			}
			for _, item := range rawItems {
				if gh, ok := parseCompletionGeoContextHashR61Search(item, defPrec); ok {
					out[def.Name] = append(out[def.Name], gh)
				}
			}
		} else {
			for _, item := range rawItems {
				if item != nil {
					out[def.Name] = append(out[def.Name], formatRawScalarStringR61Search(item))
				}
			}
		}
	}
	return out
}

func evaluateCompletionContextsBoostR61Search(
	docCtxs map[string][]string,
	ctxDefs []esast.CompletionContextDef,
	queryCtxs map[string][]esast.CompletionQueryContext,
) (matched bool, totalBoost float64, outCtxMap map[string]any, status int, errType, errReason string) {
	if len(ctxDefs) == 0 {
		if len(queryCtxs) > 0 {
			return false, 0, nil, http.StatusBadRequest,
				"illegal_argument_exception",
				"Completion field has no context mappings defined, cannot execute context query"
		}
		return true, 1.0, nil, 0, "", ""
	}

	defByName := make(map[string]esast.CompletionContextDef, len(ctxDefs))
	for _, d := range ctxDefs {
		defByName[d.Name] = d
	}
	for qName := range queryCtxs {
		if _, ok := defByName[qName]; !ok {
			return false, 0, nil, http.StatusBadRequest,
				"illegal_argument_exception",
				fmt.Sprintf("Unknown context [%s] in completion suggester", qName)
		}
	}

	// Mandatory context check (`30_context.yml:360-397`):
	// In ES ContextSuggest, at least one defined context must have non-empty query clauses!
	hasAnyQueryClause := false
	for _, list := range queryCtxs {
		if len(list) > 0 {
			hasAnyQueryClause = true
			break
		}
	}
	if !hasAnyQueryClause {
		return false, 0, nil, http.StatusBadRequest,
			"illegal_argument_exception",
			"Missing mandatory contexts in context query"
	}

	// In ES Completion Suggester, contextclauses across queryCtxs act as weighted OR boosts across clauses
	// (matching any queried context clause, summing/taking max boost per ES ContextQuery!).
	// Wait: let's check `30_context.yml`! In ES `ContextQuery`, multiple contexts in `contexts: { place_type: [...], location: [...] }`:
	// Each clause in `contexts` adds `weight * clause.Boost` when matched; let's check whether multiple context categories are OR'd or AND'd!
	// In ES `ContextQuery.java`: all clauses across all context names are added as `SHOULD` clauses in a `BooleanContextQuery`!
	// Specifically, a suggestion matches if AT LEAST ONE clause in `queryCtxs` matches, and its context boost is the MAX (or SUM? Wait: in FST Completion Suggester, each `(input, contextToken)` path in the FST has score `entry.weight * clause.boost`, and the top path per document/suggestion wins = `MAX` over matched `(context, clause)` paths!).
	bestBoost := -1.0
	matchedCtxOut := make(map[string][]string)

	for ctxName, qList := range queryCtxs {
		def := defByName[ctxName]
		docVals := docCtxs[ctxName]
		if len(docVals) == 0 {
			continue
		}
		isGeo := strings.EqualFold(def.Type, "geo")
		for _, qc := range qList {
			b := qc.Boost
			if b == 0 {
				b = 1.0
			}
			if !isGeo {
				qCat := formatRawScalarStringR61Search(qc.Context)
				for _, dv := range docVals {
					okMatch := false
					if qc.Prefix {
						okMatch = strings.HasPrefix(dv, qCat)
					} else {
						okMatch = dv == qCat
					}
					if okMatch {
						if b > bestBoost {
							bestBoost = b
						}
						matchedCtxOut[ctxName] = appendUniqueStringR61Search(matchedCtxOut[ctxName], dv)
					}
				}
			} else {
				// Geo context: check `qc.Precision` (defaulting to `def.Precision` or 6) AND `qc.Neighbours` precisions!
				basePrec := 6
				if qc.Precision != nil {
					basePrec = parseCompletionGeoPrecisionR61Search(qc.Precision)
				} else if def.Precision != nil {
					if pArr, isArr := def.Precision.([]any); isArr && len(pArr) > 0 {
						basePrec = parseCompletionGeoPrecisionR61Search(pArr[0])
					} else {
						basePrec = parseCompletionGeoPrecisionR61Search(def.Precision)
					}
				}
				qHash, okGH := parseCompletionGeoContextHashR61Search(qc.Context, basePrec)
				if !okGH {
					return false, 0, nil, http.StatusBadRequest,
						"illegal_argument_exception",
						fmt.Sprintf("Failed to parse geo context in [%s]", ctxName)
				}
				candHashes := map[string]bool{qHash: true}
				for _, nbRaw := range qc.Neighbours {
					nbPrec := parseCompletionGeoPrecisionR61Search(nbRaw)
					nbCenter, okNB := parseCompletionGeoContextHashR61Search(qc.Context, nbPrec)
					if okNB {
						for _, adj := range geohashCenterAndEightNeighboursR61Search(nbCenter) {
							candHashes[adj] = true
						}
					}
				}
				for _, dv := range docVals {
					for ch := range candHashes {
						// Prefix-compatible geohash match (`dv` is cell at index precision, `ch` is cell at query precision)
						minLen := len(ch)
						if len(dv) < minLen {
							minLen = len(dv)
						}
						if minLen > 0 && strings.HasPrefix(dv, ch[:minLen]) && len(dv) >= len(ch) {
							if b > bestBoost {
								bestBoost = b
							}
							matchedCtxOut[ctxName] = appendUniqueStringR61Search(matchedCtxOut[ctxName], dv[:len(ch)])
						} else if minLen > 0 && dv == ch {
							if b > bestBoost {
								bestBoost = b
							}
							matchedCtxOut[ctxName] = appendUniqueStringR61Search(matchedCtxOut[ctxName], dv)
						}
					}
				}
			}
		}
	}

	if bestBoost < 0 {
		return false, 0, nil, 0, "", ""
	}
	outMap := make(map[string]any, len(matchedCtxOut))
	for k, vals := range matchedCtxOut {
		sort.Strings(vals)
		arr := make([]any, len(vals))
		for i, s := range vals {
			arr[i] = s
		}
		outMap[k] = arr
	}
	return true, bestBoost, outMap, 0, "", ""
}

func appendUniqueStringR61Search(slice []string, s string) []string {
	for _, existing := range slice {
		if existing == s {
			return slice
		}
	}
	return append(slice, s)
}

func normalizeCompletionStringR61Search(s, analyzer string) string {
	an := strings.ToLower(strings.TrimSpace(analyzer))
	if an == "whitespace" || an == "keyword" {
		return s
	}
	// Default `simple` / `standard` completion analyzer lowercases and collapses non-letter/digit runs or trims leading spaces
	toks := transpiler.TokenizeByAnalyzer(s, analyzer)
	if len(toks) == 0 {
		return strings.ToLower(strings.TrimSpace(s))
	}
	return strings.Join(toks, " ")
}

func damerauLevenshteinDistanceR61Search(a, b []rune, transpositions bool) int {
	la, lb := len(a), len(b)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	dp := make([][]int, la+1)
	for i := range dp {
		dp[i] = make([]int, lb+1)
		dp[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		dp[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 0
			if a[i-1] != b[j-1] {
				cost = 1
			}
			best := dp[i-1][j] + 1
			if ins := dp[i][j-1] + 1; ins < best {
				best = ins
			}
			if sub := dp[i-1][j-1] + cost; sub < best {
				best = sub
			}
			if transpositions && i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				if tr := dp[i-2][j-2] + cost; tr < best {
					best = tr
				}
			}
			dp[i][j] = best
		}
	}
	return dp[la][lb]
}

func matchesCompletionPrefixOrFuzzyR61Search(normInput, normPrefix string, fuzzyCfg map[string]any) bool {
	if normPrefix == "" {
		return true
	}
	if strings.HasPrefix(normInput, normPrefix) {
		return true
	}
	if fuzzyCfg == nil {
		return false
	}
	pRunes := []rune(normPrefix)
	inRunes := []rune(normInput)

	minLen := 3
	if v, ok := toFloat64(fuzzyCfg["min_length"]); ok && int(v) >= 0 {
		minLen = int(v)
	}
	prefixLen := 1
	if v, ok := toFloat64(fuzzyCfg["prefix_length"]); ok && int(v) >= 0 {
		prefixLen = int(v)
	}
	transpositions := true
	if b, ok := fuzzyCfg["transpositions"].(bool); ok {
		transpositions = b
	}
	if len(pRunes) < minLen {
		return false
	}
	if prefixLen > 0 {
		if len(inRunes) < prefixLen || len(pRunes) < prefixLen {
			return false
		}
		for i := 0; i < prefixLen; i++ {
			if inRunes[i] != pRunes[i] {
				return false
			}
		}
	}
	maxEdits := resolveCompletionFuzzyEditsR61Search(fuzzyCfg["fuzziness"], len(pRunes))
	if maxEdits <= 0 {
		return false
	}
	minCandLen := len(pRunes) - maxEdits
	if minCandLen < prefixLen {
		minCandLen = prefixLen
	}
	if minCandLen < 1 {
		minCandLen = 1
	}
	maxCandLen := len(pRunes) + maxEdits
	if maxCandLen > len(inRunes) {
		maxCandLen = len(inRunes)
	}
	for k := minCandLen; k <= maxCandLen; k++ {
		if damerauLevenshteinDistanceR61Search(pRunes, inRunes[:k], transpositions) <= maxEdits {
			return true
		}
	}
	return false
}

func resolveCompletionFuzzyEditsR61Search(raw any, runeLen int) int {
	if raw == nil {
		if runeLen <= 2 {
			return 0
		}
		if runeLen <= 5 {
			return 1
		}
		return 2
	}
	switch v := raw.(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		s := strings.ToUpper(strings.TrimSpace(v))
		switch s {
		case "0":
			return 0
		case "1":
			return 1
		case "2":
			return 2
		default: // AUTO or AUTO:low,high
			low, high := 3, 6
			if strings.HasPrefix(s, "AUTO:") {
				parts := strings.Split(strings.TrimPrefix(s, "AUTO:"), ",")
				if len(parts) == 2 {
					if l, errL := strconv.Atoi(strings.TrimSpace(parts[0])); errL == nil {
						low = l
					}
					if h, errH := strconv.Atoi(strings.TrimSpace(parts[1])); errH == nil {
						high = h
					}
				}
			}
			if runeLen < low {
				return 0
			}
			if runeLen < high {
				return 1
			}
			return 2
		}
	}
	return 1
}

// evaluateCompletionSuggestSpecR61Search executes full ES `completion` suggester runtime evaluation:
//   - Honors `b.SourceJSONPath` and document completion values as `"str"`, `["s1", "s2"]`, or `{input, weight, contexts}`.
//   - Enforces mandatory `b.Contexts` (`400 illegal_argument_exception` when field defines contexts and query omits them).
//   - Evaluates `category` & `geo` contexts (geohash/lat-lon precision + 8-cell `neighbours` adjacency) + `boost`.
//   - Supports `fuzzy` prefix edit distance, `regex` mode, and `skip_duplicates: true`.
func evaluateCompletionSuggestSpecR61Search(
	s *Server,
	ctx context.Context,
	targets []string,
	globalText string,
	sugSpec esast.SuggestSpec,
) ([]map[string]any, int, string, string) {
	return evaluateCompletionSuggestSpecWithAliasesR61Search(s, ctx, targets, nil, globalText, sugSpec)
}

func evaluateCompletionSuggestSpecWithAliasesR61Search(
	s *Server,
	ctx context.Context,
	targets []string,
	aliasFilters map[string]*esast.Query,
	globalText string,
	sugSpec esast.SuggestSpec,
) ([]map[string]any, int, string, string) {
	if sugSpec.Completion == nil {
		return nil, 0, "", ""
	}
	cs := sugSpec.Completion
	size := cs.Size
	if size <= 0 {
		size = 5
	}
	skipDuplicates := cs.SkipDuplicates || (cs.SkipDuplicatesPtr != nil && *cs.SkipDuplicatesPtr)

	isRegexMode := sugSpec.Regex != "" || cs.Regex != nil
	rawInputQuery := sugSpec.Prefix
	if rawInputQuery == "" && cs.Prefix != "" {
		rawInputQuery = cs.Prefix
	}
	if rawInputQuery == "" && sugSpec.Text != "" {
		rawInputQuery = sugSpec.Text
	}
	if rawInputQuery == "" {
		rawInputQuery = globalText
	}
	if isRegexMode && sugSpec.Regex != "" {
		rawInputQuery = sugSpec.Regex
	}

	var compiledRegex *regexp.Regexp
	if isRegexMode {
		var rErr error
		compiledRegex, rErr = saferegex.Compile("^(?:" + rawInputQuery + ")")
		if rErr != nil {
			return nil, http.StatusBadRequest, "illegal_argument_exception", fmt.Sprintf("invalid completion regex [%s]: %v", rawInputQuery, rErr)
		}
	}

	type scoredCompletionOptR61Search struct {
		text      string
		score     float64
		index     string
		id        string
		routing   string
		sourceMap map[string]any
		contexts  map[string]any
	}

	var compHTTPReq *http.Request
	if s != nil {
		if m := searchExecMetaFromCtxR61Search(ctx); m != nil && m.httpReq != nil {
			compHTTPReq = m.httpReq
		} else {
			compHTTPReq = httpRequestFromContextR69(ctx)
		}
	}
	var compFLSRules map[string]flsRuleR68
	if s != nil {
		if s.hasAuthConfiguredR68() && compHTTPReq == nil {
			return nil, 0, "", ""
		}
		compFLSRules = s.resolveFLSRulesForRequestR70(compHTTPReq, targets)
	}

	var candidates []scoredCompletionOptR61Search

	for _, indexName := range targets {
		if s == nil {
			continue
		}
		if compRule, hasCompRule := compFLSRules[indexName]; hasCompRule && !flsRuleAllowsFieldR74(cs.Field, compRule) {
			continue
		}
		idxSchema := s.getOrCompileReadOnlySchema(ctx, indexName)
		if idxSchema == nil {
			continue
		}
		b := idxSchema.ResolveField(cs.Field)
		if b.ESType != "" && !strings.EqualFold(b.ESType, "completion") && !strings.EqualFold(b.ESType, "text") && !strings.EqualFold(b.ESType, "keyword") && !strings.EqualFold(b.ESType, "search_as_you_type") {
			return nil, http.StatusBadRequest,
				"illegal_argument_exception",
				fmt.Sprintf("Field [%s] is not a completion suggest field (mapped as [%s])", cs.Field, b.ESType)
		}

		// Validate mandatory contexts even if index currently has 0 docs!
		if len(b.Contexts) > 0 {
			hasDefault := true
			for _, cd := range b.Contexts {
				if cd.Default == nil {
					hasDefault = false
					break
				}
			}
			hasProvided := false
			for _, ql := range cs.Contexts {
				if len(ql) > 0 {
					hasProvided = true
					break
				}
			}
			if !hasDefault && !hasProvided {
				return nil, http.StatusBadRequest,
					"illegal_argument_exception",
					"Missing mandatory contexts in context query"
			}
			defSet := make(map[string]bool, len(b.Contexts))
			for _, cd := range b.Contexts {
				defSet[cd.Name] = true
			}
			for qk := range cs.Contexts {
				if !defSet[qk] {
					return nil, http.StatusBadRequest,
						"illegal_argument_exception",
						fmt.Sprintf("Unknown context [%s] in completion suggester", qk)
				}
			}
		} else if len(cs.Contexts) > 0 {
			return nil, http.StatusBadRequest,
				"illegal_argument_exception",
				fmt.Sprintf("Completion field [%s] has no context mappings defined", cs.Field)
		}

		if s.backend == nil {
			continue
		}
		if s.coalescer != nil && idxSchema.DorisTable != "" {
			_ = s.coalescer.FlushTable(ctx, idxSchema.DorisTable)
		}

		fetchSize := 10000
		var af *esast.Query
		if aliasFilters != nil {
			af = aliasFilters[indexName]
		}
		var sqlQuery *esast.Query
		if af != nil && !queryHasRuntimeScript(af) {
			sqlQuery = af
		}
		tr := transpiler.NewTranspiler(idxSchema, s.transpileOpts)
		plan, err := tr.BuildSearchPlan(&esast.SearchRequest{Size: &fetchSize, Query: sqlQuery})
		if err != nil || plan.HitsSQL == "" {
			continue
		}
		rows, err := s.backend.QueryHits(ctx, plan.HitsSQL)
		if err != nil {
			continue
		}

		effAnalyzer := cs.Analyzer
		if effAnalyzer == "" {
			if b.SearchAnalyzer != "" {
				effAnalyzer = b.SearchAnalyzer
			} else if b.Analyzer != "" {
				effAnalyzer = b.Analyzer
			} else {
				effAnalyzer = "simple"
			}
		}
		idxAnalyzer := effAnalyzer
		if b.Analyzer != "" && cs.Analyzer == "" {
			idxAnalyzer = b.Analyzer
		}
		var anCfg *analysis.IndexAnalysisConfig
		var anOpts analysis.Options
		if s != nil && indexName != "" && !strings.EqualFold(effAnalyzer, "keyword") {
			anCfg, anOpts = s.buildIndexAnalysisConfigR62Admin(indexName)
		}
		completionForms := func(raw, an string) []string {
			if anCfg != nil && an != "" && !strings.EqualFold(an, "keyword") {
				if graph, errA := analysis.AnalyzeForQuery(raw, an, anCfg, anOpts); errA == nil && !graph.IsEmpty() {
					var analyzed []string
					for _, p := range graph.PhrasePaths(64) {
						if joined := strings.Join(p, " "); joined != "" {
							analyzed = appendUniqueStringR61Search(analyzed, joined)
						}
					}
					if len(analyzed) > 0 {
						return analyzed
					}
				}
			}
			return []string{normalizeCompletionStringR61Search(raw, an)}
		}
		queryPrefixes := completionForms(rawInputQuery, effAnalyzer)
		segs := effectiveSourceSegsR61Search(cs.Field, b)

		for _, hr := range rows {
			var doc map[string]any
			srcBytes := hr.EffectiveSource()
			if len(srcBytes) == 0 {
				continue
			}
			dec := json.NewDecoder(bytes.NewReader(srcBytes))
			dec.UseNumber()
			if dec.Decode(&doc) != nil || doc == nil {
				continue
			}
			if af != nil {
				doc["__meta_id"] = hr.ID
				matchedAF := evalBranchMatchesDoc(idxSchema, doc, af)
				if matchedAF && queryHasRuntimeScript(af) {
					matchedAF = evalQueryScriptFilterOnDocWithSchema(idxSchema, doc, af)
				}
				delete(doc, "__meta_id")
				if !matchedAF {
					continue
				}
			}
			if len(compFLSRules) > 0 {
				doc = redactDocMapForFLSR70(doc, indexName, targets, compFLSRules)
			}

			entries := extractCompletionEntriesFromDocR61Search(doc, segs)
			if len(entries) == 0 {
				continue
			}

			for _, entry := range entries {
				ctxBoost := 1.0
				var matchedCtxMap map[string]any
				if len(b.Contexts) > 0 {
					docCtxVals := resolveDocCompletionContextValuesR61Search(doc, entry, b.Contexts)
					okCtx, cb, cm, st, errT, errR := evaluateCompletionContextsBoostR61Search(docCtxVals, b.Contexts, cs.Contexts)
					if st != 0 {
						return nil, st, errT, errR
					}
					if !okCtx {
						continue
					}
					ctxBoost = cb
					matchedCtxMap = cm
				}

				// Within one entry, find best matching input string (`entry.inputs`)
				for _, inp := range entry.inputs {
					matchedInput := false
					inpForms := completionForms(inp, idxAnalyzer)
					if isRegexMode {
						if compiledRegex.MatchString(inp) {
							matchedInput = true
						} else {
							for _, nf := range inpForms {
								if compiledRegex.MatchString(nf) {
									matchedInput = true
									break
								}
							}
						}
					} else {
						for _, nf := range inpForms {
							for _, qp := range queryPrefixes {
								if matchesCompletionPrefixOrFuzzyR61Search(nf, qp, cs.Fuzzy) {
									matchedInput = true
									break
								}
							}
							if matchedInput {
								break
							}
						}
					}
					if !matchedInput {
						continue
					}

					routing := hr.Routing
					if routing == "" {
						routing = s.getDocRouting(indexName, hr.ID)
					}
					var srcOut map[string]any
					if !idxSchema.SourceDisabled() {
						if idxSchema.SyntheticSource {
							synBytes := reconstructHitSyntheticSourceR61Search(srcBytes, idxSchema)
							_ = json.Unmarshal(synBytes, &srcOut)
						} else {
							srcOut = deepCloneDocMap(doc)
						}
					}
					candidates = append(candidates, scoredCompletionOptR61Search{
						text:      inp,
						score:     entry.weight * ctxBoost,
						index:     indexName,
						id:        hr.ID,
						routing:   routing,
						sourceMap: srcOut,
						contexts:  matchedCtxMap,
					})
				}
			}
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		if candidates[i].text != candidates[j].text {
			return candidates[i].text < candidates[j].text
		}
		return candidates[i].id < candidates[j].id
	})

	options := make([]map[string]any, 0, size)
	seenTexts := make(map[string]bool)
	seenDocText := make(map[string]bool)

	for _, cand := range candidates {
		if len(options) >= size {
			break
		}
		if skipDuplicates {
			if seenTexts[cand.text] {
				continue
			}
			seenTexts[cand.text] = true
		} else {
			dk := cand.index + "\x00" + cand.id + "\x00" + cand.text
			if seenDocText[dk] {
				continue
			}
			seenDocText[dk] = true
		}
		opt := map[string]any{
			"text":   cand.text,
			"_index": cand.index,
			"_id":    cand.id,
			"_score": cand.score,
		}
		if s != nil && !s.transpileOpts.ES8Compat {
			docType := "_doc"
			if sc := s.getOrCompileReadOnlySchema(ctx, cand.index); sc != nil && sc.LegacyTypeName != "" {
				docType = sc.LegacyTypeName
			}
			opt["_type"] = docType
		}
		if cand.routing != "" {
			opt["_routing"] = cand.routing
		}
		if cand.sourceMap != nil {
			opt["_source"] = cand.sourceMap
		}
		if len(cand.contexts) > 0 {
			opt["contexts"] = cand.contexts
		}
		options = append(options, opt)
	}

	outText := rawInputQuery
	return []map[string]any{
		{
			"text":    outText,
			"offset":  0,
			"length":  utf8.RuneCountInString(outText),
			"options": options,
		},
	}, 0, "", ""
}

// ============================================================================
// F19: Collapse, PIT, Profile, `?include_named_queries_score=true`, Percolator & `rank_eval`
// ============================================================================

// validatePITWithIndexPathR61Search enforces ES's PIT path rule (`350_point_in_time.yml`):
// `[pit] cannot be used with index or indices in the request path`.
func validatePITWithIndexPathR61Search(rawPathIndex string, req *esast.SearchRequest) (int, string, string) {
	if req != nil && req.PIT != nil && strings.TrimSpace(rawPathIndex) != "" {
		return http.StatusBadRequest,
			"illegal_argument_exception",
			"[pit] cannot be used with index or indices in the request path"
	}
	return 0, "", ""
}

// ensurePITShardDocTieBreakerR61Search appends the implicit `_shard_doc: asc` tie-breaker
// when `req.PIT != nil` and `_shard_doc` is not already present in `req.Sort`.
func ensurePITShardDocTieBreakerR61Search(req *esast.SearchRequest) {
	if req == nil || req.PIT == nil {
		return
	}
	for i := range req.Sort {
		if req.Sort[i].Entry.Field == "_shard_doc" || req.Sort[i].Entry.Field == "_id" {
			if req.Sort[i].Entry.Order == "" {
				req.Sort[i].Entry.Order = "asc"
			}
			return
		}
	}
	if len(req.Sort) == 0 && len(req.SearchAfter) != 1 {
		req.Sort = append(req.Sort, esast.SortSpec{
			Entry: esast.SortEntry{Field: "_score", Order: "desc"},
		})
	}
	req.Sort = append(req.Sort, esast.SortSpec{
		Entry: esast.SortEntry{Field: "_shard_doc", Order: "asc"},
	})
}

// expandCollapseInnerHitsAndSecondLevelR61Search builds the `inner_hits` map for a collapsed hit `h`
// over its matching `groupHits`, supporting `collapse.inner_hits` as either a single object or an array
// of `InnerHitsSpec`s, including 2nd-level `collapse` inside each `inner_hits` entry.
func expandCollapseInnerHitsAndSecondLevelR61Search(
	h HitRow,
	groupHits []HitRow,
	collapse *esast.CollapseSpec,
	idxSchema *schema.IndexSchema,
	s *Server,
) map[string]any {
	if collapse == nil || len(collapse.InnerHits) == 0 {
		return nil
	}
	out := make(map[string]any, len(collapse.InnerHits))
	defaultIdx := h.Index
	if defaultIdx == "" && idxSchema != nil {
		defaultIdx = idxSchema.IndexName
	}

	for _, ihSpec := range collapse.InnerHits {
		ihName := strings.TrimSpace(ihSpec.Name)
		if ihName == "" {
			ihName = collapse.Field
		}

		sortedGroup := append([]HitRow(nil), groupHits...)
		activeSort := ihSpec.Sort
		if len(sortedGroup) > 1 {
			sort.SliceStable(sortedGroup, func(i, j int) bool {
				sI := sortedGroup[i].Schema
				if sI == nil {
					sI = idxSchema
				}
				sJ := sortedGroup[j].Schema
				if sJ == nil {
					sJ = idxSchema
				}
				if len(activeSort) > 0 {
					if cmp := compareHitRowsBySortWithSchemas(sortedGroup[i], sortedGroup[j], activeSort, sI, sJ); cmp != 0 {
						return cmp < 0
					}
					if !sortSpecsUseScore(activeSort) {
						if sortedGroup[i].HasSeqNo && sortedGroup[j].HasSeqNo && sortedGroup[i].SeqNo != sortedGroup[j].SeqNo {
							return sortedGroup[i].SeqNo < sortedGroup[j].SeqNo
						}
						return sortedGroup[i].ID < sortedGroup[j].ID
					}
				}
				if sortedGroup[i].Score != sortedGroup[j].Score {
					return sortedGroup[i].Score > sortedGroup[j].Score
				}
				return sortedGroup[i].ID < sortedGroup[j].ID
			})
		}

		totalGroup := int64(len(sortedGroup))
		var maxGroupScore float64
		for _, gh := range sortedGroup {
			if gh.Score > maxGroupScore {
				maxGroupScore = gh.Score
			}
		}

		// Second-level collapsing (`ihSpec.Collapse`)
		subCollapseField := ""
		if ihSpec.Collapse != nil {
			subCollapseField = strings.TrimSpace(ihSpec.Collapse.Field)
		}
		subCollapseValByDoc := make(map[string]any)
		if subCollapseField != "" && len(sortedGroup) > 0 {
			deduped := make([]HitRow, 0, len(sortedGroup))
			seenSubKey := make(map[string]struct{}, len(sortedGroup))
			for _, cand := range sortedGroup {
				cSchema := cand.Schema
				if cSchema == nil {
					cSchema = idxSchema
				}
				vals := collectCollapseCandidateValues(cand, subCollapseField, cSchema)
				for _, v := range vals {
					if v == nil {
						continue
					}
					sk := normalizeCollapseGroupKey(v, subCollapseField, idxSchema, cSchema)
					if sk == "" {
						continue
					}
					if _, exists := seenSubKey[sk]; !exists {
						seenSubKey[sk] = struct{}{}
						subCollapseValByDoc[cand.Index+"\x00"+cand.ID] = v
						deduped = append(deduped, cand)
						break
					}
				}
			}
			sortedGroup = deduped
		}

		from := ihSpec.From
		if from < 0 {
			from = 0
		}
		size := ihSpec.EffectiveSize()
		var paged []HitRow
		if from < len(sortedGroup) {
			end := from + size
			if end > len(sortedGroup) {
				end = len(sortedGroup)
			}
			paged = sortedGroup[from:end]
		}

		trackScores := ihSpec.TrackScores != nil && *ihSpec.TrackScores
		nullifyScore := len(activeSort) > 0 && !sortSpecsUseScore(activeSort) && !trackScores

		formattedHits := make([]map[string]any, 0, len(paged))
		for _, gh := range paged {
			gIdx := gh.Index
			if gIdx == "" {
				gIdx = defaultIdx
			}
			gSchema := gh.Schema
			if gSchema == nil {
				gSchema = idxSchema
			}
			var ghScore any = gh.Score
			if nullifyScore {
				ghScore = nil
			}
			ghMap := map[string]any{
				"_index": gIdx,
				"_id":    gh.ID,
				"_score": ghScore,
			}
			if s == nil || !s.isES8Mode(nil) {
				ghMap["_type"] = "_doc"
			}
			routing := gh.Routing
			if routing == "" && s != nil && gIdx != "" {
				routing = s.getDocRouting(gIdx, gh.ID)
			}
			if routing != "" {
				ghMap["_routing"] = routing
			}
			if ihSpec.Version {
				ver := gh.Version
				if ver <= 0 {
					ver = 1
				}
				ghMap["_version"] = ver
			}
			if ihSpec.SeqNoPrimaryTerm {
				seqNo := gh.SeqNo
				if !gh.HasSeqNo {
					if gh.Version > 0 {
						seqNo = gh.Version - 1
					} else {
						seqNo = 0
					}
				}
				ghMap["_seq_no"] = seqNo
				ghMap["_primary_term"] = int64(1)
			}

			if (ihSpec.Source == nil || !ihSpec.Source.Disabled) && (!ihSpec.HasStoredFieldsNone() || ihSpec.Source != nil) {
				if filteredSrc, ok := filterDocumentSourceRound59(gh.EffectiveSource(), gSchema, ihSpec.Source); ok {
					ghMap["_source"] = filteredSrc
				}
			}
			if len(activeSort) > 0 {
				ghMap["sort"] = extractHitSortValues(gh, activeSort, gSchema)
			}

			fieldsCombined := make(map[string][]any)
			if len(ihSpec.Fields) > 0 || len(ihSpec.DocvalueFields) > 0 {
				subReq := &esast.SearchRequest{
					Fields:         ihSpec.Fields,
					DocvalueFields: ihSpec.DocvalueFields,
					StoredFields:   ihSpec.StoredFields,
				}
				if fm, st, _, _ := extractUnifiedFieldsR61Search(gh, gIdx, subReq, gSchema, nil); st == 0 && len(fm) > 0 {
					for fk, fv := range fm {
						fieldsCombined[fk] = fv
					}
				}
			}
			if ihSpec.StoredFields != nil {
				if sfMap, _, _ := extractStoredFieldsOnlyR61Search(gh, gIdx, ihSpec.StoredFields, gSchema); len(sfMap) > 0 {
					for fk, fv := range sfMap {
						fieldsCombined[fk] = fv
					}
				}
			}
			if subCollapseField != "" {
				subVal, hasSub := subCollapseValByDoc[gh.Index+"\x00"+gh.ID]
				if !hasSub {
					subSort := []esast.SortSpec{{Entry: esast.SortEntry{Field: subCollapseField}}}
					if sVals := extractHitSortValues(gh, subSort, gSchema); len(sVals) > 0 && sVals[0] != nil {
						subVal = sVals[0]
						hasSub = true
					}
				}
				if hasSub && subVal != nil {
					if _, exists := fieldsCombined[subCollapseField]; !exists {
						fieldsCombined[subCollapseField] = []any{subVal}
					}
				}
			}
			if len(ihSpec.ScriptFields) > 0 {
				if sfm := evalHitScriptFields(gh, ihSpec.ScriptFields, gSchema); len(sfm) > 0 {
					for fk, fv := range sfm {
						fieldsCombined[fk] = fv
					}
				}
			}
			if len(fieldsCombined) > 0 {
				ghMap["fields"] = fieldsCombined
			}
			if ihSpec.Highlight != nil && len(ihSpec.Highlight.Fields) > 0 {
				if hl := buildHighlightMapWithSchema(gh.EffectiveSource(), &esast.SearchRequest{Query: gh.Query, Highlight: ihSpec.Highlight}, gSchema); len(hl) > 0 {
					ghMap["highlight"] = hl
				}
			}
			formattedHits = append(formattedHits, ghMap)
		}

		var maxScoreAny any = maxGroupScore
		if nullifyScore || totalGroup == 0 {
			maxScoreAny = nil
		}
		out[ihName] = map[string]any{
			"hits": map[string]any{
				"total":     map[string]any{"value": totalGroup, "relation": "eq"},
				"max_score": maxScoreAny,
				"hits":      formattedHits,
			},
		}
	}
	return out
}

// buildSearchProfilePayloadR61Search builds an ES-conformant `profile` payload (`370_profile.yml`):
//   - `shards: [{id, node_id, shard_id, index, cluster, searches: [{query, rewrite_time, collector}], aggregations, fetch, dfs}]`
func buildSearchProfilePayloadR61Search(indexName string, req *esast.SearchRequest, tookNs int64) map[string]any {
	if strings.TrimSpace(indexName) == "" {
		indexName = "_index"
	}
	if tookNs <= 0 {
		tookNs = 1000
	}
	nodeID := "dOrIsPrOxYnOdE00000001" // 22-char base64url node ID matching ES `^[A-Za-z0-9_-]{22}$`
	shardIDStr := fmt.Sprintf("[%s][%s][0]", nodeID, indexName)

	queryTime := max(int64(100), tookNs/2)
	rewriteTime := max(int64(10), tookNs/10)
	collectorTime := max(int64(50), tookNs/4)
	fetchTime := max(int64(50), tookNs/5)

	queryType, queryDesc := describeProfileQueryNodeR61Search(req)
	queryProfile := map[string]any{
		"type":          queryType,
		"description":   queryDesc,
		"time_in_nanos": queryTime,
		"breakdown": map[string]any{
			"score":                           queryTime / 4,
			"score_count":                     int64(1),
			"build_scorer":                    queryTime / 4,
			"build_scorer_count":              int64(1),
			"match":                           int64(0),
			"match_count":                     int64(0),
			"create_weight":                   queryTime / 4,
			"create_weight_count":             int64(1),
			"next_doc":                        queryTime / 8,
			"next_doc_count":                  int64(1),
			"advance":                         int64(0),
			"advance_count":                   int64(0),
			"compute_max_score":               int64(0),
			"compute_max_score_count":         int64(0),
			"set_min_competitive_score":       int64(0),
			"set_min_competitive_score_count": int64(0),
			"shallow_advance":                 int64(0),
			"shallow_advance_count":           int64(0),
		},
		"children": []map[string]any{},
	}

	collectorName := "SimpleTopScoreDocCollector"
	collectorReason := "search_top_hits"
	if req != nil && req.Size != nil && *req.Size == 0 {
		collectorName = "TotalHitCountCollector"
		collectorReason = "search_count"
	}

	aggProfiles := make([]map[string]any, 0)
	if req != nil {
		aggs := req.EffectiveAggs()
		aggNames := make([]string, 0, len(aggs))
		for k := range aggs {
			aggNames = append(aggNames, k)
		}
		sort.Strings(aggNames)
		for _, an := range aggNames {
			spec := aggs[an]
			aggProfiles = append(aggProfiles, map[string]any{
				"type":          profileAggFactoryTypeR61Search(spec),
				"description":   an,
				"time_in_nanos": max(int64(50), tookNs/8),
				"breakdown": map[string]any{
					"reduce":                     int64(10),
					"reduce_count":               int64(1),
					"build_aggregation":          int64(10),
					"build_aggregation_count":    int64(1),
					"build_leaf_collector":       int64(10),
					"build_leaf_collector_count": int64(1),
					"post_collection":            int64(5),
					"post_collection_count":      int64(1),
					"initialize":                 int64(5),
					"initialize_count":           int64(1),
					"collect":                    int64(10),
					"collect_count":              int64(1),
				},
				"children": []map[string]any{},
			})
		}
	}

	storedFieldsDebug := []string{"_id", "_routing", "_source"}
	hasStoredNone := req != nil && req.HasStoredFieldsNone()
	if hasStoredNone {
		storedFieldsDebug = []string{}
	} else if req != nil && req.StoredFields != nil {
		sf := esast.StoredFieldsSlice(req.StoredFields)
		storedFieldsDebug = append([]string{"_id"}, sf...)
	}

	fetchProfile := map[string]any{
		"type":          "fetch",
		"description":   "",
		"time_in_nanos": fetchTime,
		"breakdown": map[string]any{
			"load_stored_fields":       max(int64(1), fetchTime/2),
			"load_stored_fields_count": int64(1),
			"next_reader":              max(int64(1), fetchTime/4),
			"next_reader_count":        int64(1),
			"process":                  max(int64(1), fetchTime/4),
			"process_count":            int64(1),
		},
		"debug": map[string]any{
			"stored_fields": storedFieldsDebug,
		},
	}
	if !hasStoredNone {
		childPhases := []map[string]any{
			{
				"type":          "FetchFieldsPhase",
				"description":   "",
				"time_in_nanos": max(int64(1), fetchTime/4),
				"breakdown": map[string]any{
					"process":           max(int64(1), fetchTime/4),
					"process_count":     int64(1),
					"next_reader":       int64(1),
					"next_reader_count": int64(1),
				},
			},
		}
		if req == nil || req.Source == nil || !req.Source.Disabled {
			childPhases = append(childPhases, map[string]any{
				"type":          "FetchSourcePhase",
				"description":   "",
				"time_in_nanos": max(int64(1), fetchTime/3),
				"breakdown": map[string]any{
					"process":           max(int64(1), fetchTime/3),
					"process_count":     int64(1),
					"next_reader":       int64(1),
					"next_reader_count": int64(1),
				},
				"debug": map[string]any{
					"fast_path": int64(1),
				},
			})
		}
		if searchReqHasInnerHitsR62Search(req) {
			childPhases = append(childPhases, map[string]any{
				"type":          "InnerHitsPhase",
				"description":   "",
				"time_in_nanos": max(int64(1), fetchTime/4),
				"breakdown": map[string]any{
					"process":           max(int64(1), fetchTime/4),
					"process_count":     int64(1),
					"next_reader":       int64(1),
					"next_reader_count": int64(1),
				},
			})
		}
		childPhases = append(childPhases, map[string]any{
			"type":          "StoredFieldsPhase",
			"description":   "",
			"time_in_nanos": max(int64(1), fetchTime/4),
			"breakdown": map[string]any{
				"process":           max(int64(1), fetchTime/4),
				"process_count":     int64(1),
				"next_reader":       int64(1),
				"next_reader_count": int64(1),
			},
		})
		fetchProfile["children"] = childPhases
	}

	shardEntry := map[string]any{
		"id":       shardIDStr,
		"node_id":  nodeID,
		"shard_id": 0,
		"index":    indexName,
		"cluster":  "docker-cluster",
		"searches": []map[string]any{
			{
				"query":        []map[string]any{queryProfile},
				"rewrite_time": rewriteTime,
				"collector": []map[string]any{
					{
						"name":          collectorName,
						"reason":        collectorReason,
						"time_in_nanos": collectorTime,
					},
				},
			},
		},
		"aggregations": aggProfiles,
		"fetch":        fetchProfile,
	}

	if req != nil && len(req.KNN) > 0 {
		knnProfiles := make([]map[string]any, 0, len(req.KNN))
		for _, kq := range req.KNN {
			effCand := kq.NumCandidates
			if effCand <= 0 {
				effCand = max(1, kq.K)
			}
			knnProfiles = append(knnProfiles, map[string]any{
				"vector_operations_count": int64(1),
				"query": []map[string]any{
					{
						"type":          "DocAndScoreQuery",
						"description":   fmt.Sprintf("DocAndScore[%d]", effCand),
						"time_in_nanos": max(int64(50), tookNs/6),
						"breakdown": map[string]any{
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
						},
						"children": []map[string]any{},
					},
				},
				"rewrite_time": int64(20),
				"collector": []map[string]any{
					{
						"name":          "SimpleTopScoreDocCollector",
						"reason":        "search_top_hits",
						"time_in_nanos": int64(20),
					},
				},
			})
		}
		shardEntry["dfs"] = map[string]any{
			"knn": knnProfiles,
		}
	}

	return map[string]any{
		"shards": []map[string]any{shardEntry},
	}
}

func describeProfileQueryNodeR61Search(req *esast.SearchRequest) (string, string) {
	if req == nil || req.Query == nil || req.Query.MatchAll != nil {
		return "MatchAllDocsQuery", "*:*"
	}
	q := req.Query
	switch {
	case q.MatchNone != nil:
		return "MatchNoDocsQuery", "MatchNoDocsQuery(\"\")"
	case len(q.Term) > 0:
		for f, te := range q.Term {
			return "TermQuery", fmt.Sprintf("%s:%v", f, te.Value)
		}
	case len(q.Match) > 0:
		for f, me := range q.Match {
			return "BooleanQuery", fmt.Sprintf("%s:%v", f, me.Query)
		}
	case q.Bool != nil:
		return "BooleanQuery", "BooleanQuery"
	case q.ConstantScore != nil:
		return "ConstantScoreQuery", "ConstantScore"
	case len(q.Range) > 0:
		for f := range q.Range {
			return "IndexOrDocValuesQuery", fmt.Sprintf("%s:[* TO *]", f)
		}
	case len(q.Intervals) > 0:
		for f := range q.Intervals {
			return "IntervalQuery", fmt.Sprintf("IntervalQuery(%s)", f)
		}
	case q.KNN != nil:
		return "KnnVectorQuery", fmt.Sprintf("KnnVectorQuery:%s", q.KNN.Field)
	}
	return "Query", "Query"
}

func profileAggFactoryTypeR61Search(spec esast.AggSpec) string {
	switch {
	case spec.Terms != nil:
		return "StringTermsAggregator"
	case spec.Histogram != nil:
		return "HistogramAggregator"
	case spec.DateHistogram != nil:
		return "DateHistogramAggregator"
	case spec.Avg != nil:
		return "AvgAggregator"
	case spec.Sum != nil:
		return "SumAggregator"
	case spec.Min != nil:
		return "MinAggregator"
	case spec.Max != nil:
		return "MaxAggregator"
	case spec.Cardinality != nil:
		return "CardinalityAggregator"
	case spec.Percentiles != nil:
		return "PercentilesAggregator"
	case spec.Boxplot != nil:
		return "BoxplotAggregator"
	default:
		return "Aggregator"
	}
}

func collectNamedQueryScoresR61Search(
	curSchema *schema.IndexSchema,
	curDoc map[string]any,
	cur *esast.Query,
	inScoring bool,
	out map[string]float64,
) {
	if cur == nil || out == nil {
		return
	}
	matched := false
	var clauseScore float64
	if queryNeedsIntervalsEvalR61Search(cur) {
		m, sc, err := evalIntervalsCompoundQueryR61Search(curSchema, curDoc, cur, true, inScoring)
		matched = err == nil && m
		clauseScore = sc
	} else if cur.KNN != nil {
		kq := cur.KNN
		var b schema.FieldBinding
		if curSchema != nil {
			b = curSchema.ResolveField(kq.Field)
		}
		vecMetric := b.VectorMetric
		vecElemType := b.VectorElementType
		vecDims := b.VectorDims
		if (vecMetric == "" || vecElemType == "" || vecDims == 0) && curSchema != nil {
			if fp, okRaw := lookupRawPropertyWithMultiFieldR61Search(curSchema, kq.Field); okRaw {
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
		filterOK := true
		for i := range kq.Filter {
			if !evalBranchMatchesDoc(curSchema, curDoc, &kq.Filter[i]) {
				filterOK = false
				break
			}
		}
		if filterOK {
			sc, okK, _ := transpiler.EvaluateNestedKNNParentScore([]map[string]any{curDoc}, kq.Field, qVec, vecMetric, vecElemType, kq.Similarity, boost)
			matched = okK
			clauseScore = sc
		}
	} else {
		matched = evalBranchMatchesDoc(curSchema, curDoc, cur)
		if matched && inScoring {
			if queryHasRuntimeScript(cur) || queryHasNestedScoring(cur) || cur.FunctionScore != nil || cur.ScriptScore != nil {
				clauseScore = evalQueryScriptScoreOnDocWithSchema(curSchema, curDoc, cur, 1.0)
			} else {
				clauseScore = scoreNonScriptClauseOnDoc(curSchema, curDoc, cur)
			}
		}
	}
	if !matched {
		return
	}

	clauseName := extractDirectQueryClauseName(cur)
	if clauseName == "" && cur.KNN != nil {
		clauseName = strings.TrimSpace(cur.KNN.Name)
	}
	if clauseName != "" {
		sc := clauseScore
		if !inScoring {
			sc = 0.0
		}
		if prev, exists := out[clauseName]; !exists || sc > prev {
			out[clauseName] = sc
		}
	}

	if cur.Bool != nil {
		for i := range cur.Bool.Must {
			collectNamedQueryScoresR61Search(curSchema, curDoc, &cur.Bool.Must[i], inScoring, out)
		}
		for i := range cur.Bool.Should {
			collectNamedQueryScoresR61Search(curSchema, curDoc, &cur.Bool.Should[i], inScoring, out)
		}
		for i := range cur.Bool.Filter {
			collectNamedQueryScoresR61Search(curSchema, curDoc, &cur.Bool.Filter[i], false, out)
		}
	}
	if cur.ConstantScore != nil {
		collectNamedQueryScoresR61Search(curSchema, curDoc, &cur.ConstantScore.Filter, false, out)
	}
	if cur.Boosting != nil {
		collectNamedQueryScoresR61Search(curSchema, curDoc, &cur.Boosting.Positive, inScoring, out)
	}
	if cur.DisMax != nil {
		for i := range cur.DisMax.Queries {
			collectNamedQueryScoresR61Search(curSchema, curDoc, &cur.DisMax.Queries[i], inScoring, out)
		}
	}
	if cur.FunctionScore != nil {
		if cur.FunctionScore.Query != nil {
			collectNamedQueryScoresR61Search(curSchema, curDoc, cur.FunctionScore.Query, inScoring, out)
		}
		for i := range cur.FunctionScore.Functions {
			if cur.FunctionScore.Functions[i].Filter != nil {
				collectNamedQueryScoresR61Search(curSchema, curDoc, cur.FunctionScore.Functions[i].Filter, false, out)
			}
		}
	}
	if cur.ScriptScore != nil && cur.ScriptScore.Query != nil {
		collectNamedQueryScoresR61Search(curSchema, curDoc, cur.ScriptScore.Query, inScoring, out)
	}
	if cur.Nested != nil {
		pathSegs := strings.Split(cur.Nested.Path, ".")
		nestedSchema := deriveNestedEvalSchema(curSchema, cur.Nested.Path)
		childScoring := inScoring && !strings.EqualFold(cur.Nested.ScoreMode, "none")
		for _, cand := range extractNestedElementsAtPath(curDoc, pathSegs) {
			elemDoc := buildSingleNestedElementDoc(pathSegs, cand.obj)
			collectNamedQueryScoresR61Search(nestedSchema, elemDoc, &cur.Nested.Query, childScoring, out)
		}
	}
	if cur.Wrapper != nil && cur.Wrapper.Decoded != nil {
		collectNamedQueryScoresR61Search(curSchema, curDoc, cur.Wrapper.Decoded, inScoring, out)
	}
	if cur.Pinned != nil && cur.Pinned.Organic != nil {
		collectNamedQueryScoresR61Search(curSchema, curDoc, cur.Pinned.Organic, inScoring, out)
	}
	if cur.KNN != nil {
		for i := range cur.KNN.Filter {
			collectNamedQueryScoresR61Search(curSchema, curDoc, &cur.KNN.Filter[i], false, out)
		}
	}
}

// evalMultiDocPercolateR61Search evaluates `percolate.documents` (or single `percolate.document`) against a stored
// percolator query document `queryDoc`, returning matched `_percolator_document_slot` indices and per-slot scores.
func evalMultiDocPercolateR61Search(
	idxSchema *schema.IndexSchema,
	queryDoc map[string]any,
	perc *esast.PercolateQuery,
) (matched bool, bestScore float64, slots []int, slotScores map[int]float64) {
	return evalMultiDocPercolateWithServerR77(nil, idxSchema, queryDoc, perc)
}

func evalMultiDocPercolateWithServerR77(
	srv *Server,
	idxSchema *schema.IndexSchema,
	queryDoc map[string]any,
	perc *esast.PercolateQuery,
) (matched bool, bestScore float64, slots []int, slotScores map[int]float64) {
	if perc == nil || queryDoc == nil {
		return false, 0, nil, nil
	}
	field := strings.TrimSpace(perc.Field)
	if field == "" {
		field = "query"
	}
	rawQueryObj, exists := getIngestPath(queryDoc, field)
	if !exists || rawQueryObj == nil {
		return false, 0, nil, nil
	}

	var storedQuery esast.Query
	switch v := rawQueryObj.(type) {
	case map[string]any:
		b, err := json.Marshal(v)
		if err != nil {
			return false, 0, nil, nil
		}
		if err := json.Unmarshal(b, &storedQuery); err != nil {
			return false, 0, nil, nil
		}
	case string:
		if err := json.Unmarshal([]byte(v), &storedQuery); err != nil {
			return false, 0, nil, nil
		}
	default:
		return false, 0, nil, nil
	}

	if srv == nil {
		activeStoredScriptsServerMu.RLock()
		srv = activeStoredScriptsServer
		activeStoredScriptsServerMu.RUnlock()
	}
	if srv != nil {
		srv.resolveStoredScriptsInQuery(&storedQuery)
	}

	var docsToTest []map[string]any
	if len(perc.Documents) > 0 {
		docsToTest = perc.Documents
	} else if perc.Document != nil {
		docsToTest = []map[string]any{perc.Document}
	}
	if len(docsToTest) == 0 {
		return false, 0, nil, nil
	}

	boost := 1.0
	if perc.Boost != nil {
		boost = *perc.Boost
	}

	slotScores = make(map[int]float64)
	for slotIdx, candDoc := range docsToTest {
		if candDoc == nil {
			continue
		}
		var slotMatched bool
		var sc float64
		if queryNeedsIntervalsEvalR61Search(&storedQuery) {
			m, sVal, err := evalAndScoreIntervalsQueryOnDocWithServerR77(srv, idxSchema, candDoc, &storedQuery, true)
			slotMatched = err == nil && m
			sc = sVal
		} else if evalBranchMatchesDocWithServerR77(srv, idxSchema, candDoc, &storedQuery) {
			slotMatched = true
			sc = scoreNonScriptClauseOnDoc(idxSchema, candDoc, &storedQuery)
			if queryHasRuntimeScript(&storedQuery) || queryHasNestedScoring(&storedQuery) || storedQuery.FunctionScore != nil || storedQuery.ScriptScore != nil {
				sc = evalQueryScriptScoreOnDocWithSchema(idxSchema, candDoc, &storedQuery, sc)
			}
		}
		if !slotMatched {
			continue
		}
		if sc == 0 && storedQuery.ConstantScore == nil && boost != 0 {
			sc = 1.0
		}
		boosted := sc * boost
		slots = append(slots, slotIdx)
		slotScores[slotIdx] = boosted
		if !matched || boosted > bestScore {
			bestScore = boosted
			matched = true
		}
	}

	if !matched {
		return false, 0, nil, nil
	}
	return true, bestScore, slots, slotScores
}

// computeRankEvalMetricR61Search computes ES `_rank_eval` metrics (`precision`, `recall`, `mean_reciprocal_rank`,
// `dcg` / normalized `dcg` using ALL positive ratings in `ratings` sorted descending for `IDCG@k`, and
// `expected_reciprocal_rank` `ERR`).
func computeRankEvalMetricR61Search(
	metricName string,
	metricCfg map[string]any,
	hitIDs []string,
	ratings map[string]float64,
) (float64, map[string]any, error) {
	mName := strings.ToLower(strings.TrimSpace(metricName))
	if metricCfg == nil {
		metricCfg = map[string]any{}
	}

	k := 10
	if rawK, ok := metricCfg["k"]; ok && rawK != nil {
		kf, okF := parseFiniteFloatFromAnyR61Search(rawK, true)
		if !okF || kf != math.Trunc(kf) || int(kf) < 1 {
			return 0, nil, fmt.Errorf("illegal_argument_exception: [k] must be a positive integer, got [%v]", rawK)
		}
		k = int(kf)
	}

	relThreshold := 1.0
	if rawRT, ok := metricCfg["relevant_rating_threshold"]; ok && rawRT != nil {
		rtf, okF := parseFiniteFloatFromAnyR61Search(rawRT, true)
		if !okF || rtf < 0 {
			return 0, nil, fmt.Errorf("illegal_argument_exception: [relevant_rating_threshold] must be >= 0, got [%v]", rawRT)
		}
		relThreshold = rtf
	}

	ignoreUnlabeled := false
	if rawIU, ok := metricCfg["ignore_unlabeled"]; ok && rawIU != nil {
		if b, okB := parseStrictESBoolR61Search(rawIU); okB {
			ignoreUnlabeled = b
		}
	}

	window := hitIDs
	if len(window) > k {
		window = window[:k]
	}

	switch mName {
	case "precision":
		var relRetrieved, evaluated int
		for _, id := range window {
			r, rated := ratings[id]
			if !rated && ignoreUnlabeled {
				continue
			}
			evaluated++
			if rated && r >= relThreshold {
				relRetrieved++
			}
		}
		var score float64
		if evaluated > 0 {
			score = float64(relRetrieved) / float64(evaluated)
		}
		return score, map[string]any{
			"relevant_docs_retrieved": relRetrieved,
			"docs_retrieved":          evaluated,
		}, nil

	case "recall":
		totalRel := 0
		for _, r := range ratings {
			if r >= relThreshold {
				totalRel++
			}
		}
		relRetrieved := 0
		for _, id := range window {
			if r, rated := ratings[id]; rated && r >= relThreshold {
				relRetrieved++
			}
		}
		var score float64
		if totalRel > 0 {
			score = float64(relRetrieved) / float64(totalRel)
		}
		return score, map[string]any{
			"relevant_docs_retrieved": relRetrieved,
			"relevant_docs":           totalRel,
		}, nil

	case "mean_reciprocal_rank", "mrr":
		var score float64
		firstRelRank := -1
		for idx, id := range window {
			if r, rated := ratings[id]; rated && r >= relThreshold {
				score = 1.0 / float64(idx+1)
				firstRelRank = idx + 1
				break
			}
		}
		details := map[string]any{}
		if firstRelRank > 0 {
			details["first_relevant"] = firstRelRank
		}
		return score, details, nil

	case "dcg", "ndcg":
		normalize := mName == "ndcg"
		if rawNorm, ok := metricCfg["normalize"]; ok && rawNorm != nil {
			if b, okB := parseStrictESBoolR61Search(rawNorm); okB {
				normalize = b
			}
		}
		var dcg float64
		for idx, id := range window {
			r := ratings[id]
			if r > 0 {
				dcg += (math.Pow(2.0, r) - 1.0) / math.Log2(float64(idx+2))
			}
		}
		if !normalize {
			return dcg, map[string]any{"dcg": dcg}, nil
		}
		// Compute full-ideal `IDCG@k` from ALL positive ratings in `ratings` sorted descending (NOT just retrieved hits!).
		allPositive := make([]float64, 0, len(ratings))
		for _, r := range ratings {
			if r > 0 {
				allPositive = append(allPositive, r)
			}
		}
		sort.Slice(allPositive, func(i, j int) bool { return allPositive[i] > allPositive[j] })
		idealLen := min(k, len(allPositive))
		var idcg float64
		for i := 0; i < idealLen; i++ {
			idcg += (math.Pow(2.0, allPositive[i]) - 1.0) / math.Log2(float64(i+2))
		}
		var ndcg float64
		if idcg > 0 {
			ndcg = dcg / idcg
		}
		return ndcg, map[string]any{
			"dcg":      dcg,
			"idealDcg": idcg,
		}, nil

	case "expected_reciprocal_rank", "err":
		maxRel := 3.0
		hasMaxRel := false
		for _, key := range []string{"maximum_relevance", "max_relevance_grade"} {
			if rawMR, ok := metricCfg[key]; ok && rawMR != nil {
				mrf, okF := parseFiniteFloatFromAnyR61Search(rawMR, true)
				if !okF || mrf <= 0 {
					return 0, nil, fmt.Errorf("illegal_argument_exception: [%s] must be > 0, got [%v]", key, rawMR)
				}
				maxRel = mrf
				hasMaxRel = true
				break
			}
		}
		if !hasMaxRel {
			return 0, nil, fmt.Errorf("parsing_exception: [expected_reciprocal_rank] requires [maximum_relevance]")
		}
		denom := math.Pow(2.0, maxRel)
		pContinue := 1.0
		var errScore float64
		for idx, id := range window {
			g := ratings[id]
			if g < 0 {
				g = 0
			}
			if g > maxRel {
				return 0, nil, fmt.Errorf("illegal_argument_exception: rating [%v] exceeds maximum_relevance [%v]", g, maxRel)
			}
			rStop := (math.Pow(2.0, g) - 1.0) / denom
			pStopAtRank := pContinue * rStop
			errScore += pStopAtRank / float64(idx+1)
			pContinue *= (1.0 - rStop)
		}
		return errScore, map[string]any{"err": errScore}, nil

	default:
		return 0, nil, fmt.Errorf("parsing_exception: unknown rank_eval metric [%s]", metricName)
	}
}

// ============================================================================
// F24, F25, F26, F28: Search `script_fields`, `script_score` & `PerFieldSimilarity` `_explain`
// ============================================================================

// evalSearchScriptFieldsR61Search evaluates `req.ScriptFields` across `hits` using
// `PrepareDocForRuntimeScriptRound61(idxSchema, docMap, isES8)` and returns ES's HTTP 400
// `search_phase_execution_exception` envelope via `FormatScriptFieldsPhaseErrorRound61` on compile/runtime failure
// whenever `ignore_failure` is not `true`.
func evalSearchScriptFieldsR61Search(
	s *Server,
	r *http.Request,
	hits []HitRow,
	schemasByIdx map[string]*schema.IndexSchema,
	req *esast.SearchRequest,
) (map[int]map[string]any, int, map[string]any) {
	if req == nil || len(req.ScriptFields) == 0 {
		return nil, 0, nil
	}
	isES8 := s == nil || s.isES8Mode(r)

	sfNames := make([]string, 0, len(req.ScriptFields))
	for k := range req.ScriptFields {
		sfNames = append(sfNames, k)
	}
	sort.Strings(sfNames)

	defaultIdxName := "_index"
	for idxName := range schemasByIdx {
		if idxName != "" {
			defaultIdxName = idxName
			break
		}
	}

	type parsedScriptFieldEntryR61Search struct {
		name          string
		source        string
		params        map[string]any
		ignoreFailure bool
	}
	parsedEntries := make([]parsedScriptFieldEntryR61Search, 0, len(sfNames))

	for _, sfName := range sfNames {
		entryMap, ok := req.ScriptFields[sfName].(map[string]any)
		if !ok || entryMap == nil {
			continue
		}
		ignoreFail := false
		if igRaw, hasIG := entryMap["ignore_failure"]; hasIG && igRaw != nil {
			if b, okB := parseStrictESBoolR61Search(igRaw); okB {
				ignoreFail = b
			}
		}
		scriptVal := entryMap["script"]
		src, params := extractScriptSourceAndParams(scriptVal)
		if src == "" {
			if storedID, hasID := extractStoredScriptIDRound61(scriptVal); hasID && s != nil {
				if storedObj, found := s.lookupStoredScript(storedID); found {
					src, _ = storedObj["source"].(string)
				} else if !ignoreFail {
					st, payload := FormatScriptFieldsPhaseErrorRound61(defaultIdxName, sfName, storedID, fmt.Errorf("resource_not_found_exception: Unable to findExecutable script [%s]", storedID))
					return nil, st, payload
				}
			}
		}
		// Compile-validate upfront even when `len(hits) == 0`!
		if src != "" {
			if compErr := painless.CompileValidate(src); compErr != nil {
				if !ignoreFail {
					st, payload := FormatScriptFieldsPhaseErrorRound61(defaultIdxName, sfName, src, compErr)
					return nil, st, payload
				}
				continue
			}
		}
		parsedEntries = append(parsedEntries, parsedScriptFieldEntryR61Search{
			name:          sfName,
			source:        src,
			params:        params,
			ignoreFailure: ignoreFail,
		})
	}

	if len(hits) == 0 || len(parsedEntries) == 0 {
		return nil, 0, nil
	}

	extraTargets := make([]string, 0, len(schemasByIdx)+1)
	for k := range schemasByIdx {
		extraTargets = append(extraTargets, k)
	}
	flsRules, flsTargets := resolveFLSRulesForHitsR70(s, r, hits, extraTargets)

	outByHit := make(map[int]map[string]any, len(hits))
	for hitPos, h := range hits {
		hitIdx := h.Index
		if hitIdx == "" {
			hitIdx = defaultIdxName
		}
		var idxSchema *schema.IndexSchema
		if schemasByIdx != nil {
			idxSchema = schemasByIdx[hitIdx]
		}
		if idxSchema == nil {
			idxSchema = h.Schema
		}

		var docMap map[string]any
		srcBytes := h.EffectiveSource()
		if len(srcBytes) > 0 {
			dec := json.NewDecoder(bytes.NewReader(srcBytes))
			dec.UseNumber()
			_ = dec.Decode(&docMap)
		}
		if docMap == nil {
			docMap = map[string]any{}
		}
		if len(flsRules) > 0 {
			docMap = redactDocMapForFLSR70(docMap, hitIdx, flsTargets, flsRules)
		}
		if h.ID != "" {
			docMap["__meta_id"] = h.ID
		}
		if hitIdx != "" {
			docMap["__meta_index"] = hitIdx
		}
		ver := h.Version
		if ver <= 0 {
			ver = 1
		}
		docMap["__meta_version"] = ver
		if h.HasSeqNo {
			docMap["__meta_seq_no"] = h.SeqNo
		}
		if s != nil {
			s.populateMissingTokenCountValuesFromBackendR63(idxSchema, h.ID, docMap)
		}

		for _, entry := range parsedEntries {
			if entry.source == "" {
				continue
			}
			isolatedDoc := deepCloneDocMap(docMap)
			prepared := PrepareDocForRuntimeScriptRound61(idxSchema, isolatedDoc, isES8)
			evalParams := make(map[string]any, len(entry.params)+2)
			for k, v := range entry.params {
				evalParams[k] = v
			}
			evalParams["_score"] = h.Score
			if docMap != nil {
				srcCopy := deepCloneDocMap(docMap)
				delete(srcCopy, "__meta_id")
				delete(srcCopy, "__meta_index")
				delete(srcCopy, "__meta_version")
				delete(srcCopy, "__meta_seq_no")
				evalParams["_source"] = srcCopy
			}

			val, err := painless.Eval(prepared, entry.source, evalParams)
			if err != nil {
				if entry.ignoreFailure {
					continue
				}
				st, payload := FormatScriptFieldsPhaseErrorRound61(hitIdx, entry.name, entry.source, err)
				return nil, st, payload
			}
			if cycErr := painless.ValidateAcyclicValue(val); cycErr != nil {
				if entry.ignoreFailure {
					continue
				}
				st, payload := FormatScriptFieldsPhaseErrorRound61(hitIdx, entry.name, entry.source, cycErr)
				return nil, st, payload
			}
			if val == nil {
				continue
			}
			if outByHit[hitPos] == nil {
				outByHit[hitPos] = make(map[string]any)
			}
			if arr, isArr := val.([]any); isArr {
				outByHit[hitPos][entry.name] = arr
			} else {
				outByHit[hitPos][entry.name] = []any{val}
			}
		}
	}

	if len(outByHit) == 0 {
		return nil, 0, nil
	}
	return outByHit, 0, nil
}

// evalAndValidateSearchScriptScoreR61Search evaluates `script_score` and `function_score` `script_score`
// using `PrepareDocForRuntimeScriptRound61`:
//   - Multiplies `q.ScriptScore.Boost` ONLY ONCE.
//   - Enforces `ValidateNonNegativeScriptScoreRound61` on script output.
//   - Formats compile, runtime, and negative/NaN score errors via `FormatScriptScorePhaseErrorRound61`.
func evalAndValidateSearchScriptScoreR61Search(
	idxSchema *schema.IndexSchema,
	doc map[string]any,
	q *esast.Query,
	baseScore float64,
	isES8 bool,
) (score float64, matched bool, status int, errPayload map[string]any) {
	return evalAndValidateSearchScriptScoreWithServerR77(nil, idxSchema, doc, q, baseScore, isES8)
}

func evalAndValidateSearchScriptScoreWithServerR77(
	srv *Server,
	idxSchema *schema.IndexSchema,
	doc map[string]any,
	q *esast.Query,
	baseScore float64,
	isES8 bool,
) (score float64, matched bool, status int, errPayload map[string]any) {
	if q == nil {
		return baseScore, true, 0, nil
	}
	idxName := "_index"
	if idxSchema != nil && idxSchema.IndexName != "" {
		idxName = idxSchema.IndexName
	}

	// 1. Direct `script_score` query
	if q.ScriptScore != nil && q.ScriptScore.Script != nil {
		src, params := extractScriptSourceAndParams(q.ScriptScore.Script)
		if src == "" {
			if storedID, hasID := extractStoredScriptIDRound61(q.ScriptScore.Script); hasID {
				effSrv := srv
				if effSrv == nil {
					activeStoredScriptsServerMu.RLock()
					effSrv = activeStoredScriptsServer
					activeStoredScriptsServerMu.RUnlock()
				}
				if effSrv != nil {
					if storedObj, ok := effSrv.lookupStoredScript(storedID); ok {
						src, _ = storedObj["source"].(string)
					}
				}
			}
		}
		if src != "" {
			if compErr := painless.CompileValidate(src); compErr != nil {
				st, payload := FormatScriptScorePhaseErrorRound61(idxName, src, compErr)
				return 0, false, st, payload
			}
		}

		subBase := baseScore
		if q.ScriptScore.Query != nil {
			if queryNeedsIntervalsEvalR61Search(q.ScriptScore.Query) {
				m, iScore, iErr := evalAndScoreIntervalsQueryOnDocWithServerR77(srv, idxSchema, doc, q.ScriptScore.Query, isES8)
				if iErr != nil || !m {
					return 0, false, 0, nil
				}
				subBase = iScore
			} else {
				if !evalBranchMatchesDocWithServerR77(srv, idxSchema, doc, q.ScriptScore.Query) {
					return 0, false, 0, nil
				}
				if q.ScriptScore.Query.ScriptScore != nil || q.ScriptScore.Query.FunctionScore != nil {
					innerSc, innerM, st, payload := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, doc, q.ScriptScore.Query, subBase, isES8)
					if st != 0 {
						return 0, false, st, payload
					}
					if !innerM {
						return 0, false, 0, nil
					}
					subBase = innerSc
				} else {
					subBase = scoreNonScriptClauseOnDoc(idxSchema, doc, q.ScriptScore.Query)
				}
			}
		}

		prepared := PrepareDocForRuntimeScriptRound61(idxSchema, doc, isES8)
		evalParams := make(map[string]any, len(params)+1)
		for k, v := range params {
			evalParams[k] = v
		}
		evalParams["_score"] = subBase

		fv, okNum, err := painless.EvalNumber(prepared, src, evalParams)
		if err != nil {
			st, payload := FormatScriptScorePhaseErrorRound61(idxName, src, err)
			return 0, false, st, payload
		}
		if !okNum {
			st, payload := FormatScriptScorePhaseErrorRound61(idxName, src, fmt.Errorf("class_cast_exception: script_score script must return a numeric value"))
			return 0, false, st, payload
		}
		if valErr := ValidateNonNegativeScriptScoreRound61(fv); valErr != nil {
			st, payload := FormatScriptScorePhaseErrorRound61(idxName, src, valErr)
			return 0, false, st, payload
		}

		// Multiply `q.ScriptScore.Boost` ONLY ONCE!
		finalScore := fv
		if q.ScriptScore.Boost != nil {
			finalScore = fv * (*q.ScriptScore.Boost)
		}
		if q.ScriptScore.MinScore != nil && finalScore < *q.ScriptScore.MinScore {
			return 0, false, 0, nil
		}
		return finalScore, true, 0, nil
	}

	// 2. `function_score` query containing `script_score` or `functions[i].script_score`
	if q.FunctionScore != nil {
		subBase := baseScore
		if q.FunctionScore.Query != nil {
			if queryNeedsIntervalsEvalR61Search(q.FunctionScore.Query) {
				m, iScore, iErr := evalAndScoreIntervalsQueryOnDocWithServerR77(srv, idxSchema, doc, q.FunctionScore.Query, isES8)
				if iErr != nil || !m {
					return 0, false, 0, nil
				}
				subBase = iScore
			} else {
				if !evalBranchMatchesDocWithServerR77(srv, idxSchema, doc, q.FunctionScore.Query) {
					return 0, false, 0, nil
				}
				if q.FunctionScore.Query.ScriptScore != nil || q.FunctionScore.Query.FunctionScore != nil {
					innerSc, innerM, st, payload := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, doc, q.FunctionScore.Query, subBase, isES8)
					if st != 0 {
						return 0, false, st, payload
					}
					if !innerM {
						return 0, false, 0, nil
					}
					subBase = innerSc
				} else if subBase == 1.0 {
					subBase = scoreNonScriptClauseOnDoc(idxSchema, doc, q.FunctionScore.Query)
				}
			}
		}

		prepared := PrepareDocForRuntimeScriptRound61(idxSchema, doc, isES8)
		evalFnScript := func(rawScript any) (float64, int, map[string]any) {
			src, params := extractScriptSourceAndParams(rawScript)
			if src == "" {
				if storedID, hasID := extractStoredScriptIDRound61(rawScript); hasID {
					effSrv := srv
					if effSrv == nil {
						activeStoredScriptsServerMu.RLock()
						effSrv = activeStoredScriptsServer
						activeStoredScriptsServerMu.RUnlock()
					}
					if effSrv != nil {
						if storedObj, ok := effSrv.lookupStoredScript(storedID); ok {
							src, _ = storedObj["source"].(string)
						}
					}
				}
			}
			if compErr := painless.CompileValidate(src); compErr != nil {
				st, payload := FormatScriptScorePhaseErrorRound61(idxName, src, compErr)
				return 0, st, payload
			}
			evalParams := make(map[string]any, len(params)+1)
			for k, v := range params {
				evalParams[k] = v
			}
			evalParams["_score"] = subBase
			fv, okNum, err := painless.EvalNumber(prepared, src, evalParams)
			if err != nil {
				st, payload := FormatScriptScorePhaseErrorRound61(idxName, src, err)
				return 0, st, payload
			}
			if !okNum {
				st, payload := FormatScriptScorePhaseErrorRound61(idxName, src, fmt.Errorf("class_cast_exception: script_score script must return a numeric value"))
				return 0, st, payload
			}
			if valErr := ValidateNonNegativeScriptScoreRound61(fv); valErr != nil {
				st, payload := FormatScriptScorePhaseErrorRound61(idxName, src, valErr)
				return 0, st, payload
			}
			return fv, 0, nil
		}

		var fnScores []float64
		if q.FunctionScore.ScriptScore != nil && q.FunctionScore.ScriptScore.Script != nil {
			fv, st, payload := evalFnScript(q.FunctionScore.ScriptScore.Script)
			if st != 0 {
				return 0, false, st, payload
			}
			if q.FunctionScore.Weight != nil {
				fv *= *q.FunctionScore.Weight
			}
			fnScores = append(fnScores, fv)
		} else if q.FunctionScore.FieldValueFactor != nil {
			if fv, ok := evalFieldValueFactorOnDoc(idxSchema, doc, q.FunctionScore.FieldValueFactor); ok {
				if q.FunctionScore.Weight != nil {
					fv *= *q.FunctionScore.Weight
				}
				fnScores = append(fnScores, fv)
			}
		} else if q.FunctionScore.RandomScore != nil {
			fv := evalRandomScoreOnDoc(doc, q.FunctionScore.RandomScore)
			if q.FunctionScore.Weight != nil {
				fv *= *q.FunctionScore.Weight
			}
			fnScores = append(fnScores, fv)
		} else if len(q.FunctionScore.Functions) == 0 && q.FunctionScore.Weight != nil {
			fnScores = append(fnScores, *q.FunctionScore.Weight)
		}

		for _, fn := range q.FunctionScore.Functions {
			if fn.Filter != nil && !evalBranchMatchesDocWithServerR77(srv, idxSchema, doc, fn.Filter) {
				continue
			}
			hasVal := false
			val := 1.0
			if fn.ScriptScore != nil && fn.ScriptScore.Script != nil {
				fv, st, payload := evalFnScript(fn.ScriptScore.Script)
				if st != 0 {
					return 0, false, st, payload
				}
				val = fv
				hasVal = true
			} else if fn.FieldValueFactor != nil {
				if fv, ok := evalFieldValueFactorOnDoc(idxSchema, doc, fn.FieldValueFactor); ok {
					val = fv
					hasVal = true
				}
			} else if fn.RandomScore != nil {
				val = evalRandomScoreOnDoc(doc, fn.RandomScore)
				hasVal = true
			}
			if fn.Weight != nil {
				if hasVal {
					val *= *fn.Weight
				} else {
					val = *fn.Weight
					hasVal = true
				}
			}
			if hasVal {
				fnScores = append(fnScores, val)
				if strings.EqualFold(q.FunctionScore.ScoreMode, "first") {
					break
				}
			}
		}

		combined := 1.0
		if len(fnScores) > 0 {
			combined = combineFunctionScoreValues(fnScores, q.FunctionScore.ScoreMode)
		}
		if q.FunctionScore.MaxBoost != nil && combined > *q.FunctionScore.MaxBoost {
			combined = *q.FunctionScore.MaxBoost
		}
		res := applyFunctionScoreBoostMode(subBase, combined, q.FunctionScore.BoostMode)
		if q.FunctionScore.Boost != nil {
			res *= *q.FunctionScore.Boost
		}
		if q.FunctionScore.MinScore != nil && res < *q.FunctionScore.MinScore {
			return 0, false, 0, nil
		}
		return res, true, 0, nil
	}

	// 3. Compound `bool` / `boosting` / `dis_max` / `constant_score` containing nested `script_score`
	if q.Bool != nil {
		for i := range q.Bool.MustNot {
			_, m, st, payload := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, doc, &q.Bool.MustNot[i], 1.0, isES8)
			if st != 0 {
				return 0, false, st, payload
			}
			if m {
				return 0, false, 0, nil
			}
		}
		for i := range q.Bool.Filter {
			_, m, st, payload := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, doc, &q.Bool.Filter[i], 0.0, isES8)
			if st != 0 {
				return 0, false, st, payload
			}
			if !m {
				return 0, false, 0, nil
			}
		}
		var total float64
		hasScored := false
		for i := range q.Bool.Must {
			sc, m, st, payload := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, doc, &q.Bool.Must[i], 1.0, isES8)
			if st != 0 {
				return 0, false, st, payload
			}
			if !m {
				return 0, false, 0, nil
			}
			total += sc
			hasScored = true
		}
		matchedShould := 0
		for i := range q.Bool.Should {
			sc, m, st, payload := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, doc, &q.Bool.Should[i], 1.0, isES8)
			if st != 0 {
				return 0, false, st, payload
			}
			if m {
				matchedShould++
				total += sc
				hasScored = true
			}
		}
		if matchedShould < resolveBoolMinShouldMatchR61Search(q.Bool, len(q.Bool.Should)) {
			return 0, false, 0, nil
		}
		boost := 1.0
		if q.Bool.Boost != nil {
			boost = *q.Bool.Boost
		}
		if !hasScored {
			return boost, true, 0, nil
		}
		return total * boost, true, 0, nil
	}

	if q.ConstantScore != nil {
		_, m, st, payload := evalAndValidateSearchScriptScoreWithServerR77(srv, idxSchema, doc, &q.ConstantScore.Filter, 0.0, isES8)
		if st != 0 || !m {
			return 0, false, st, payload
		}
		boost := 1.0
		if q.ConstantScore.Boost != nil {
			boost = *q.ConstantScore.Boost
		}
		return boost, true, 0, nil
	}

	if !evalBranchMatchesDoc(idxSchema, doc, q) {
		return 0, false, 0, nil
	}
	sc := scoreNonScriptClauseOnDoc(idxSchema, doc, q)
	return sc, true, 0, nil
}

// formatTermWeightExplainDescriptionR61Search formats Elasticsearch's Lucene `PerFieldSimilarity`
// term weight explanation description (`lang_mustache/30_search_template.yml:131`).
func formatTermWeightExplainDescriptionR61Search(field, term string, docNum int) string {
	return "weight(" + field + ":" + term + " in " + strconv.Itoa(docNum) + ") [PerFieldSimilarity], result of:"
}

// buildScriptScoreExplainTreeR61Search integrates `BuildScriptScoreExplainNodeRound61` with
// `evalAndValidateSearchScriptScoreR61Search` to produce an ES-conformant `_explain` node for `script_score`.
func buildScriptScoreExplainTreeR61Search(
	idxSchema *schema.IndexSchema,
	doc map[string]any,
	q *esast.Query,
	baseScore float64,
	subQueryExplain map[string]any,
	isES8 bool,
) (map[string]any, int, map[string]any) {
	sc, matched, st, errPayload := evalAndValidateSearchScriptScoreR61Search(idxSchema, doc, q, baseScore, isES8)
	if st != 0 {
		return nil, st, errPayload
	}
	if !matched {
		return map[string]any{
			"value":       0.0,
			"description": "no match on required clause",
			"details":     []map[string]any{},
		}, 0, nil
	}
	var src string
	var params map[string]any
	boost := 1.0
	if q != nil && q.ScriptScore != nil {
		src, params = extractScriptSourceAndParams(q.ScriptScore.Script)
		if q.ScriptScore.Boost != nil {
			boost = *q.ScriptScore.Boost
		}
	}
	unboosted := sc
	if boost != 0 && boost != 1.0 {
		unboosted = sc / boost
	}
	innerNode := BuildScriptScoreExplainNodeRound61(unboosted, src, params, subQueryExplain)
	if boost != 1.0 {
		return map[string]any{
			"value":       sc,
			"description": fmt.Sprintf("script score function, computed with script:\"%s\"", src),
			"details": []map[string]any{
				{
					"value":       boost,
					"description": "boost",
					"details":     []map[string]any{},
				},
				innerNode,
			},
		}, 0, nil
	}
	return innerNode, 0, nil
}

func splitESExceptionErrorR61Search(err error, defaultType string) (string, string) {
	if err == nil {
		return "", ""
	}
	msg := strings.TrimSpace(err.Error())
	if idx := strings.Index(msg, ": "); idx > 0 {
		prefix := strings.TrimSpace(msg[:idx])
		isSnake := true
		for i := 0; i < len(prefix); i++ {
			r := rune(prefix[i])
			if !unicode.IsLower(r) && !unicode.IsDigit(r) && r != '_' {
				isSnake = false
				break
			}
		}
		if isSnake && (strings.HasSuffix(prefix, "_exception") || strings.HasSuffix(prefix, "_error")) {
			return prefix, strings.TrimSpace(msg[idx+2:])
		}
	}
	return defaultType, msg
}

// ============================================================================
// Wave-3 Search Execution Context & Integration Bridge Helpers
// ============================================================================

type searchExecCtxKeyR61Search struct{}

type searchExecMetaR61Search struct {
	httpReq                  *http.Request
	isES8                    bool
	forceSyntheticSource     bool
	includeNamedQueriesScore bool
	skipTargetRBAC           bool
	allowRawCacheJSON        bool
	precomputedAuthDigest    string
	cachedRawJSON            []byte
	rawBody                  []byte
	errPayload               map[string]any
}

func withSearchExecMetaR61Search(ctx context.Context, meta *searchExecMetaR61Search) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, searchExecCtxKeyR61Search{}, meta)
}

func searchExecMetaFromCtxR61Search(ctx context.Context) *searchExecMetaR61Search {
	if ctx == nil {
		return nil
	}
	m, _ := ctx.Value(searchExecCtxKeyR61Search{}).(*searchExecMetaR61Search)
	return m
}

func resolveRuntimeScriptES8ModeR61Search(idxSchema *schema.IndexSchema, doc map[string]any) bool {
	if doc != nil {
		if b, ok := doc["__es8_mode"].(bool); ok {
			return b
		}
	}
	if idxSchema != nil {
		return idxSchema.ES8Mode
	}
	return true
}

func queryContainsScriptScoreR61Search(q *esast.Query) bool {
	if q == nil {
		return false
	}
	if q.ScriptScore != nil && q.ScriptScore.Script != nil {
		return true
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.ScriptScore != nil && q.FunctionScore.ScriptScore.Script != nil {
			return true
		}
		for i := range q.FunctionScore.Functions {
			if q.FunctionScore.Functions[i].ScriptScore != nil && q.FunctionScore.Functions[i].ScriptScore.Script != nil {
				return true
			}
			if queryContainsScriptScoreR61Search(q.FunctionScore.Functions[i].Filter) {
				return true
			}
		}
		if queryContainsScriptScoreR61Search(q.FunctionScore.Query) {
			return true
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if queryContainsScriptScoreR61Search(&q.Bool.Must[i]) {
				return true
			}
		}
		for i := range q.Bool.Should {
			if queryContainsScriptScoreR61Search(&q.Bool.Should[i]) {
				return true
			}
		}
		for i := range q.Bool.Filter {
			if queryContainsScriptScoreR61Search(&q.Bool.Filter[i]) {
				return true
			}
		}
		for i := range q.Bool.MustNot {
			if queryContainsScriptScoreR61Search(&q.Bool.MustNot[i]) {
				return true
			}
		}
	}
	if q.ConstantScore != nil && queryContainsScriptScoreR61Search(&q.ConstantScore.Filter) {
		return true
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if queryContainsScriptScoreR61Search(&q.DisMax.Queries[i]) {
				return true
			}
		}
	}
	if q.Boosting != nil {
		if queryContainsScriptScoreR61Search(&q.Boosting.Positive) || queryContainsScriptScoreR61Search(&q.Boosting.Negative) {
			return true
		}
	}
	if q.Nested != nil && queryContainsScriptScoreR61Search(&q.Nested.Query) {
		return true
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil && queryContainsScriptScoreR61Search(q.Wrapper.Decoded) {
		return true
	}
	if q.Pinned != nil && q.Pinned.Organic != nil && queryContainsScriptScoreR61Search(q.Pinned.Organic) {
		return true
	}
	return false
}

func compileValidateQueryScriptScoreR61Search(defaultIdx string, q *esast.Query) (int, map[string]any) {
	if q == nil {
		return 0, nil
	}
	if defaultIdx == "" {
		defaultIdx = "_index"
	}
	checkRaw := func(rawScript any) (int, map[string]any) {
		src, ok := extractPainlessSourceIfApplicableRound60(rawScript)
		if !ok || src == "" {
			return 0, nil
		}
		if err := painless.CompileValidate(src); err != nil {
			return FormatScriptScorePhaseErrorRound61(defaultIdx, src, err)
		}
		return 0, nil
	}
	if q.ScriptScore != nil {
		if st, p := checkRaw(q.ScriptScore.Script); st != 0 {
			return st, p
		}
		if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, q.ScriptScore.Query); st != 0 {
			return st, p
		}
	}
	if q.FunctionScore != nil {
		if q.FunctionScore.ScriptScore != nil {
			if st, p := checkRaw(q.FunctionScore.ScriptScore.Script); st != 0 {
				return st, p
			}
		}
		for i := range q.FunctionScore.Functions {
			fn := &q.FunctionScore.Functions[i]
			if fn.ScriptScore != nil {
				if st, p := checkRaw(fn.ScriptScore.Script); st != 0 {
					return st, p
				}
			}
			if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, fn.Filter); st != 0 {
				return st, p
			}
		}
		if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, q.FunctionScore.Query); st != 0 {
			return st, p
		}
	}
	if q.Bool != nil {
		for i := range q.Bool.Must {
			if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, &q.Bool.Must[i]); st != 0 {
				return st, p
			}
		}
		for i := range q.Bool.Filter {
			if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, &q.Bool.Filter[i]); st != 0 {
				return st, p
			}
		}
		for i := range q.Bool.Should {
			if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, &q.Bool.Should[i]); st != 0 {
				return st, p
			}
		}
		for i := range q.Bool.MustNot {
			if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, &q.Bool.MustNot[i]); st != 0 {
				return st, p
			}
		}
	}
	if q.ConstantScore != nil {
		if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, &q.ConstantScore.Filter); st != 0 {
			return st, p
		}
	}
	if q.Boosting != nil {
		if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, &q.Boosting.Positive); st != 0 {
			return st, p
		}
		if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, &q.Boosting.Negative); st != 0 {
			return st, p
		}
	}
	if q.DisMax != nil {
		for i := range q.DisMax.Queries {
			if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, &q.DisMax.Queries[i]); st != 0 {
				return st, p
			}
		}
	}
	if q.Nested != nil {
		if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, &q.Nested.Query); st != 0 {
			return st, p
		}
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, q.Wrapper.Decoded); st != 0 {
			return st, p
		}
	}
	if q.Pinned != nil && q.Pinned.Organic != nil {
		if st, p := compileValidateQueryScriptScoreR61Search(defaultIdx, q.Pinned.Organic); st != 0 {
			return st, p
		}
	}
	return 0, nil
}

func extractSingleTermOrMatchForExplainR61Search(q *esast.Query) (string, string, bool) {
	if q == nil {
		return "", "", false
	}
	if len(q.Term) == 1 {
		for f, te := range q.Term {
			return f, fmt.Sprintf("%v", te.Value), true
		}
	}
	if len(q.Match) == 1 {
		for f, me := range q.Match {
			s := strings.TrimSpace(fmt.Sprintf("%v", me.Query))
			if fields := strings.Fields(s); len(fields) == 1 {
				return f, fields[0], true
			}
			return f, s, true
		}
	}
	if q.Bool != nil && len(q.Bool.Filter) == 0 && len(q.Bool.MustNot) == 0 {
		if len(q.Bool.Must) == 1 && len(q.Bool.Should) == 0 {
			return extractSingleTermOrMatchForExplainR61Search(&q.Bool.Must[0])
		}
		if len(q.Bool.Should) == 1 && len(q.Bool.Must) == 0 {
			return extractSingleTermOrMatchForExplainR61Search(&q.Bool.Should[0])
		}
	}
	if q.Wrapper != nil && q.Wrapper.Decoded != nil {
		return extractSingleTermOrMatchForExplainR61Search(q.Wrapper.Decoded)
	}
	return "", "", false
}

func collectAllMatchedQueriesWithScoresR61Search(
	idxSchema *schema.IndexSchema,
	doc map[string]any,
	req *esast.SearchRequest,
	hitScore float64,
) map[string]float64 {
	if req == nil {
		return nil
	}
	scores := make(map[string]float64)
	if req.Query != nil {
		collectNamedQueryScoresR61Search(idxSchema, doc, req.Query, true, scores)
	}
	if req.PostFilter != nil {
		collectNamedQueryScoresR61Search(idxSchema, doc, req.PostFilter, false, scores)
	}
	for i := range req.KNN {
		kq := &req.KNN[i]
		if kq.Name != "" {
			if _, exists := scores[kq.Name]; !exists {
				scores[kq.Name] = hitScore
			}
		}
		for j := range kq.Filter {
			collectNamedQueryScoresR61Search(idxSchema, doc, &kq.Filter[j], false, scores)
		}
	}
	if len(scores) == 0 {
		return nil
	}
	return scores
}

func aggsTreeHasQuantileAggR61Search(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.Percentiles != nil || spec.PercentileRanks != nil || spec.Boxplot != nil || spec.MedianAbsoluteDeviation != nil {
			return true
		}
		if aggsTreeHasQuantileAggR61Search(spec.SubAggs()) {
			return true
		}
	}
	return false
}

func aggsMapHasBucketPrunerR61Search(aggs map[string]esast.AggSpec) bool {
	for _, spec := range aggs {
		if spec.BucketSelector != nil || spec.BucketSort != nil {
			return true
		}
	}
	return false
}

func reEvaluatePipelineAggsTreeR61Search(aggs map[string]esast.AggSpec, aggsOut map[string]any) error {
	return reEvaluatePipelineAggsTreeInnerR61Search(aggs, aggsOut, false)
}

func reEvaluatePipelineAggsTreeInnerR61Search(aggs map[string]esast.AggSpec, aggsOut map[string]any, isMultiBucketChild bool) error {
	if len(aggs) == 0 || len(aggsOut) == 0 {
		return nil
	}
	hasQuantiles := aggsTreeHasQuantileAggR61Search(aggs)
	for aggName, spec := range aggs {
		subAggs := spec.SubAggs()
		if len(subAggs) == 0 {
			continue
		}
		subMap, ok := aggsOut[aggName].(map[string]any)
		if !ok {
			continue
		}
		canReEvalSub := hasQuantiles && !aggsMapHasBucketPrunerR61Search(subAggs)
		switch rawB := subMap["buckets"].(type) {
		case []map[string]any:
			for _, b := range rawB {
				if err := reEvaluatePipelineAggsTreeInnerR61Search(subAggs, b, true); err != nil {
					return err
				}
			}
			for subName, ss := range subAggs {
				if ss.MovingFn != nil {
					if err := validateMovingFnBucketsR61Search(rawB, subName, ss.MovingFn, canReEvalSub); err != nil {
						return err
					}
				}
			}
			if canReEvalSub {
				rawB = evaluateChildPipelineAggs(rawB, subAggs)
				subMap["buckets"] = rawB
			}
			if aggsHaveKeepValuesScriptPipelineR63(subAggs) {
				updatedB, kvErr := validateAndApplyKeepValuesScriptPipelinesR63(rawB, subAggs)
				if kvErr != nil {
					return kvErr
				}
				subMap["buckets"] = updatedB
			}
		case []any:
			conv := make([]map[string]any, 0, len(rawB))
			for _, item := range rawB {
				if m, okM := item.(map[string]any); okM {
					if err := reEvaluatePipelineAggsTreeInnerR61Search(subAggs, m, true); err != nil {
						return err
					}
					conv = append(conv, m)
				}
			}
			for subName, ss := range subAggs {
				if ss.MovingFn != nil {
					if err := validateMovingFnBucketsR61Search(conv, subName, ss.MovingFn, canReEvalSub); err != nil {
						return err
					}
				}
			}
			if canReEvalSub {
				conv = evaluateChildPipelineAggs(conv, subAggs)
				subMap["buckets"] = conv
			}
			if aggsHaveKeepValuesScriptPipelineR63(subAggs) {
				updatedConv, kvErr := validateAndApplyKeepValuesScriptPipelinesR63(conv, subAggs)
				if kvErr != nil {
					return kvErr
				}
				subMap["buckets"] = updatedConv
			}
		case map[string]any:
			for _, item := range rawB {
				if m, okM := item.(map[string]any); okM {
					if err := reEvaluatePipelineAggsTreeInnerR61Search(subAggs, m, true); err != nil {
						return err
					}
				}
			}
		default:
			if err := reEvaluatePipelineAggsTreeInnerR61Search(subAggs, subMap, false); err != nil {
				return err
			}
		}
	}
	if hasQuantiles {
		evaluateSiblingPipelineAggs(aggs, aggsOut)
		if !isMultiBucketChild && !aggsMapHasBucketPrunerR61Search(aggs) {
			_ = evaluateChildPipelineAggs([]map[string]any{aggsOut}, aggs)
		}
		attachAllAggMetasRound60(aggsOut, aggs)
	}
	return nil
}

func validateMovingFnBucketsR61Search(buckets []map[string]any, subName string, maSpec *esast.MovingAvgAggSpec, updateOut bool) error {
	if maSpec == nil || len(buckets) == 0 {
		return nil
	}
	pathStr := maSpec.EffectivePath()
	insertZeros := strings.EqualFold(maSpec.GapPolicy, "insert_zeros")
	win := maSpec.EffectiveWindow()
	var history []float64
	for _, b := range buckets {
		curr, ok := extractBucketMetricByPath(b, pathStr)
		if !ok {
			if insertZeros {
				curr = 0
			} else {
				continue
			}
		}
		history = append(history, curr)
		endIdx := len(history) - 2
		if maSpec.Shift != nil {
			endIdx = len(history) - 2 + *maSpec.Shift
		}
		var slice []float64
		if endIdx >= 0 {
			if endIdx >= len(history) {
				endIdx = len(history) - 1
			}
			start := 0
			if endIdx+1 > win {
				start = endIdx + 1 - win
			}
			slice = history[start : endIdx+1]
		}
		valAny, err := evalMovingFnWindowR61Search(slice, maSpec)
		if err != nil {
			return err
		}
		if updateOut {
			if fv, hasVal := toFloat64(valAny); valAny != nil && hasVal {
				b[subName] = makePipelineMetricObj(fv, maSpec.Format)
			} else {
				b[subName] = map[string]any{"value": nil}
			}
		}
	}
	return nil
}

func applyNestedTopHitsInAggsTreeR61Search(
	reqQuery *esast.Query,
	aggs map[string]esast.AggSpec,
	aggsOut map[string]any,
	parentHits []HitRow,
	idxSchema *schema.IndexSchema,
) {
	if len(aggs) == 0 || len(aggsOut) == 0 {
		return
	}
	for aggName, spec := range aggs {
		aggMap, ok := aggsOut[aggName].(map[string]any)
		if !ok || aggMap == nil {
			continue
		}
		subAggs := spec.SubAggs()
		if spec.Nested != nil && spec.Nested.Path != "" {
			for subName, ss := range subAggs {
				if ss.TopHits != nil {
					aggMap[subName] = evaluateNestedTopHitsAggR61Search(spec.Nested.Path, parentHits, reqQuery, ss.TopHits, idxSchema)
				}
			}
		}
		if len(subAggs) > 0 && rawBucketsNilOrSingleR61Search(aggMap) {
			applyNestedTopHitsInAggsTreeR61Search(reqQuery, subAggs, aggMap, parentHits, idxSchema)
		}
	}
}

func rawBucketsNilOrSingleR61Search(aggMap map[string]any) bool {
	if aggMap == nil {
		return false
	}
	_, hasBuckets := aggMap["buckets"]
	return !hasBuckets
}

func isUnderEnabledFalseInSchemaR64(idxSchema *schema.IndexSchema, fieldPath string) bool {
	if idxSchema == nil || fieldPath == "" {
		return false
	}
	parts := strings.Split(fieldPath, ".")
	for i := 1; i <= len(parts); i++ {
		pref := strings.Join(parts[:i], ".")
		if fb, ok := idxSchema.Fields[pref]; ok && fb.EnabledFalse {
			return true
		}
		if fp, okRaw := lookupRawPropertyWithMultiFieldR61Search(idxSchema, pref); okRaw && fp.Enabled != nil && !*fp.Enabled {
			return true
		}
	}
	return false
}

func emitFlattenedEnabledFalseFieldR64(
	prefix string,
	rawPattern string,
	val any,
	matchedAny map[string]bool,
	out map[string][]any,
) {
	leaves := make(map[string][]any)
	var walk func(node any, curPath string)
	walk = func(node any, curPath string) {
		switch tv := node.(type) {
		case map[string]any:
			for k, v := range tv {
				nextPath := k
				if curPath != "" {
					nextPath = curPath + "." + k
				}
				walk(v, nextPath)
			}
		case []any:
			for _, item := range tv {
				walk(item, curPath)
			}
		case nil:
		default:
			if curPath != "" {
				leaves[curPath] = append(leaves[curPath], tv)
			}
		}
	}
	walk(val, prefix)

	scalarRank := func(v any) (int, float64, string) {
		switch tv := v.(type) {
		case json.Number:
			if f, err := tv.Float64(); err == nil {
				return 0, f, tv.String()
			}
		case int:
			return 0, float64(tv), strconv.Itoa(tv)
		case int64:
			return 0, float64(tv), strconv.FormatInt(tv, 10)
		case uint64:
			return 0, float64(tv), strconv.FormatUint(tv, 10)
		case float64:
			return 0, tv, strconv.FormatFloat(tv, 'g', -1, 64)
		case bool:
			if tv {
				return 1, 1, "true"
			}
			return 1, 0, "false"
		case string:
			return 2, 0, tv
		}
		return 3, 0, fmt.Sprintf("%v", v)
	}

	keys := make([]string, 0, len(leaves))
	for k := range leaves {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !matchWildcardPattern(rawPattern, k) {
			continue
		}
		vals := leaves[k]
		sort.SliceStable(vals, func(i, j int) bool {
			ri, fi, si := scalarRank(vals[i])
			rj, fj, sj := scalarRank(vals[j])
			if ri != rj {
				return ri < rj
			}
			if ri == 0 && fi != fj {
				return fi < fj
			}
			return si < sj
		})
		matchedAny[k] = true
		out[k] = vals
	}
}

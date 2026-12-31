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

package esast

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Query represents a polymorphic node in the Elasticsearch Query DSL AST.
type Query struct {
	MatchAll          map[string]any              `json:"match_all,omitempty"`
	MatchNone         map[string]any              `json:"match_none,omitempty"`
	Bool              *BoolQuery                  `json:"bool,omitempty"`
	DisMax            *DisMaxQuery                `json:"dis_max,omitempty"`
	Boosting          *BoostingQuery              `json:"boosting,omitempty"`
	Term              map[string]TermEntry        `json:"term,omitempty"`
	Terms             *TermsQuery                 `json:"terms,omitempty"`
	TermsSet          map[string]TermsSetEntry    `json:"terms_set,omitempty"`
	Ids               *IdsQuery                   `json:"ids,omitempty"`
	Range             map[string]RangeCond        `json:"range,omitempty"`
	Exists            *ExistsQuery                `json:"exists,omitempty"`
	Prefix            map[string]PrefixEntry      `json:"prefix,omitempty"`
	Wildcard          map[string]WildcardEntry    `json:"wildcard,omitempty"`
	Regexp            map[string]RegexpEntry      `json:"regexp,omitempty"`
	Fuzzy             map[string]FuzzyEntry       `json:"fuzzy,omitempty"`
	Match             map[string]MatchEntry       `json:"match,omitempty"`
	MatchPhrase       map[string]PhraseEntry      `json:"match_phrase,omitempty"`
	MatchPhrasePrefix map[string]PhraseEntry      `json:"match_phrase_prefix,omitempty"`
	MatchBoolPrefix   map[string]PhraseEntry      `json:"match_bool_prefix,omitempty"`
	Common            map[string]CommonTermsEntry `json:"common,omitempty"`
	MultiMatch        *MultiMatchQuery            `json:"multi_match,omitempty"`
	CombinedFields    *CombinedFieldsQuery        `json:"combined_fields,omitempty"`
	QueryString       *QueryStringQuery           `json:"query_string,omitempty"`
	SimpleQueryString *QueryStringQuery           `json:"simple_query_string,omitempty"`
	Nested            *NestedQuery                `json:"nested,omitempty"`
	ConstantScore     *ConstantScoreQuery         `json:"constant_score,omitempty"`
	FunctionScore     *FunctionScoreQuery         `json:"function_score,omitempty"`
	ScriptScore       *ScriptScoreQuery           `json:"script_score,omitempty"`
	Script            *ScriptQuery                `json:"script,omitempty"`
	KNN               *KNNQuery                   `json:"knn,omitempty"`
	GeoDistance       *GeoDistanceQuery           `json:"geo_distance,omitempty"`
	GeoBoundingBox    *GeoBoundingBoxQuery        `json:"geo_bounding_box,omitempty"`
	GeoPolygon        *GeoPolygonQuery            `json:"geo_polygon,omitempty"`
	GeoShape          *GeoShapeQuery              `json:"geo_shape,omitempty"`
	GeoGrid           *GeoGridQuery               `json:"geo_grid,omitempty"`
	Wrapper           *WrapperQuery               `json:"wrapper,omitempty"`
	Pinned            *PinnedQuery                `json:"pinned,omitempty"`
	MoreLikeThis      *MoreLikeThisQuery          `json:"more_like_this,omitempty"`
	Intervals         map[string]IntervalsRule    `json:"intervals,omitempty"`
	SpanTerm          map[string]TermEntry        `json:"span_term,omitempty"`
	SpanNear          *SpanNearQuery              `json:"span_near,omitempty"`
	SpanOr            *SpanOrQuery                `json:"span_or,omitempty"`
	SpanNot           *SpanNotQuery               `json:"span_not,omitempty"`
	SpanFirst         *SpanFirstQuery             `json:"span_first,omitempty"`
	SpanMulti         *SpanMultiQuery             `json:"span_multi,omitempty"`
	SpanContaining    *SpanPairQuery              `json:"span_containing,omitempty"`
	SpanWithin        *SpanPairQuery              `json:"span_within,omitempty"`
	FieldMaskingSpan  *FieldMaskingSpanQuery      `json:"field_masking_span,omitempty"`
	RankFeature       *RankFeatureQuery           `json:"rank_feature,omitempty"`
	DistanceFeature   *DistanceFeatureQuery       `json:"distance_feature,omitempty"`
	HasChild          *HasChildQuery              `json:"has_child,omitempty"`
	HasParent         *HasParentQuery             `json:"has_parent,omitempty"`
	ParentID          *ParentIDQuery              `json:"parent_id,omitempty"`
	Percolate         *PercolateQuery             `json:"percolate,omitempty"`
	Rule              *RuleQuerySpec              `json:"rule,omitempty"`
	SparseVector      *SparseVectorQuerySpec      `json:"sparse_vector,omitempty"`
	Hybrid            *HybridQuerySpec            `json:"hybrid,omitempty"`
	Type              *TypeQuerySpec              `json:"type,omitempty"`
	Name              string                      `json:"_name,omitempty"`
}

// HybridQuerySpec models the OpenSearch 2.x/3.x `hybrid` multi-clause query.
type HybridQuerySpec struct {
	Queries         QuerySlice `json:"queries,omitempty"`
	PaginationDepth *int       `json:"pagination_depth,omitempty"`
	Filter          *Query     `json:"filter,omitempty"`
	Boost           *float64   `json:"boost,omitempty"`
	Name            string     `json:"_name,omitempty"`
}

// TypeQuerySpec models the legacy ES `type` query (`{"type": {"value": "_doc"}}`).
type TypeQuerySpec struct {
	Value string   `json:"value,omitempty"`
	Boost *float64 `json:"boost,omitempty"`
	Name  string   `json:"_name,omitempty"`
}

func (tq *TypeQuerySpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return fmt.Errorf("parsing_exception: [type] query must be an object: %w", err)
	}
	for k := range rawMap {
		switch k {
		case "value", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [type] unknown field [%s]", k)
		}
	}
	if rawBoost, ok := rawMap["boost"]; ok {
		b, err := parseOptionalNonNegativeBoost(rawBoost)
		if err != nil {
			return err
		}
		tq.Boost = b
	}
	if rawVal, ok := rawMap["value"]; ok {
		if err := json.Unmarshal(rawVal, &tq.Value); err != nil {
			return fmt.Errorf("parsing_exception: [type] invalid [value]: %w", err)
		}
	}
	if rawName, ok := rawMap["_name"]; ok {
		_ = json.Unmarshal(rawName, &tq.Name)
	}
	return nil
}

// RuleQuerySpec models an ES `rule` / `rule_query` query.
type RuleQuerySpec struct {
	Organic       *Query         `json:"organic,omitempty"`
	RulesetIDs    []string       `json:"ruleset_ids,omitempty"`
	RulesetID     string         `json:"ruleset_id,omitempty"`
	MatchCriteria map[string]any `json:"match_criteria,omitempty"`
	Boost         *float64       `json:"boost,omitempty"`
	Name          string         `json:"_name,omitempty"`
}

func (rq *RuleQuerySpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "organic", "ruleset_ids", "ruleset_id", "match_criteria", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [rule] unknown field [%s]", k)
		}
	}
	_, hasSingle := rawMap["ruleset_id"]
	_, hasMulti := rawMap["ruleset_ids"]
	if hasSingle && hasMulti {
		return fmt.Errorf("parsing_exception: ruleset information not provided correctly: cannot specify both [ruleset_id] and [ruleset_ids]")
	}
	type plain RuleQuerySpec
	var raw struct {
		plain
		RulesetIDs json.RawMessage `json:"ruleset_ids"`
		Boost      json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if hasMulti {
		var singleID string
		var listIDs []string
		if json.Unmarshal(raw.RulesetIDs, &singleID) == nil {
			listIDs = []string{singleID}
		} else if err := json.Unmarshal(raw.RulesetIDs, &listIDs); err != nil {
			return fmt.Errorf("parsing_exception: [rule] [ruleset_ids] must be a string or array of strings: %w", err)
		}
		if len(listIDs) == 0 {
			return fmt.Errorf("parsing_exception: ruleset information not provided correctly: [ruleset_ids] must not be empty")
		}
		if len(listIDs) > 10 {
			return fmt.Errorf("parsing_exception: rulesetIds must not contain more than 10 rulesets")
		}
		for _, id := range listIDs {
			if strings.TrimSpace(id) == "" {
				return fmt.Errorf("parsing_exception: [rule] [ruleset_ids] cannot contain empty or blank strings")
			}
		}
		raw.plain.RulesetIDs = listIDs
	} else if strings.TrimSpace(raw.RulesetID) == "" {
		return fmt.Errorf("parsing_exception: ruleset information not provided correctly: [rule] requires [ruleset_ids] or [ruleset_id]")
	}
	if len(raw.MatchCriteria) == 0 {
		return fmt.Errorf("parsing_exception: [rule] requires non-empty [match_criteria]")
	}
	if raw.Organic == nil {
		return fmt.Errorf("parsing_exception: [rule] requires [organic] query")
	}
	*rq = RuleQuerySpec(raw.plain)
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		rq.Boost = b
	}
	return nil
}

// SparseVectorQuerySpec models an ES `sparse_vector`, `text_expansion`, or `weighted_tokens` query.
type SparseVectorQuerySpec struct {
	Field         string             `json:"field"`
	InferenceID   string             `json:"inference_id,omitempty"`
	ModelID       string             `json:"model_id,omitempty"`
	Query         string             `json:"query,omitempty"`
	QueryText     string             `json:"query_text,omitempty"`
	ModelText     string             `json:"model_text,omitempty"`
	QueryVector   map[string]float64 `json:"query_vector,omitempty"`
	Tokens        map[string]float64 `json:"tokens,omitempty"`
	Prune         *bool              `json:"prune,omitempty"`
	PruningConfig map[string]any     `json:"pruning_config,omitempty"`
	Filter        *Query             `json:"filter,omitempty"`
	Boost         *float64           `json:"boost,omitempty"`
	Name          string             `json:"_name,omitempty"`
	QueryKind     string             `json:"-"`
}

func (sv *SparseVectorQuerySpec) EffectiveTokens() map[string]float64 {
	if sv == nil {
		return nil
	}
	if len(sv.QueryVector) > 0 {
		return sv.QueryVector
	}
	return sv.Tokens
}

func (sv *SparseVectorQuerySpec) EffectiveQueryText() string {
	if sv == nil {
		return ""
	}
	if strings.TrimSpace(sv.Query) != "" {
		return sv.Query
	}
	if strings.TrimSpace(sv.QueryText) != "" {
		return sv.QueryText
	}
	return sv.ModelText
}

func (sv *SparseVectorQuerySpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	knownFlatKeys := map[string]bool{
		"field": true, "inference_id": true, "model_id": true,
		"query": true, "query_text": true, "model_text": true,
		"query_vector": true, "tokens": true, "query_tokens": true,
		"prune": true, "pruning_config": true, "max_token_score": true,
		"filter": true, "boost": true, "_name": true,
	}
	// Support field-keyed wrapper syntax used by `text_expansion` / `weighted_tokens`: `{"ml.tokens": {"model_id": "...", "model_text": "..."}}`
	if _, hasField := rawMap["field"]; !hasField && len(rawMap) == 1 {
		for k, v := range rawMap {
			if !knownFlatKeys[k] {
				vTrim := bytes.TrimSpace(v)
				if len(vTrim) > 0 && vTrim[0] == '{' {
					var innerMap map[string]json.RawMessage
					if err := json.Unmarshal(vTrim, &innerMap); err != nil {
						return err
					}
					fieldBytes, _ := json.Marshal(k)
					innerMap["field"] = fieldBytes
					reBytes, _ := json.Marshal(innerMap)
					trimmed = reBytes
					rawMap = innerMap
				}
			}
		}
	}
	for k := range rawMap {
		if !knownFlatKeys[k] {
			return fmt.Errorf("parsing_exception: [sparse_vector] unknown field [%s]", k)
		}
	}
	type plain struct {
		Field         string             `json:"field"`
		InferenceID   string             `json:"inference_id,omitempty"`
		ModelID       string             `json:"model_id,omitempty"`
		Query         string             `json:"query,omitempty"`
		QueryText     string             `json:"query_text,omitempty"`
		ModelText     string             `json:"model_text,omitempty"`
		QueryVector   map[string]float64 `json:"query_vector,omitempty"`
		Prune         *bool              `json:"prune,omitempty"`
		PruningConfig map[string]any     `json:"pruning_config,omitempty"`
		Filter        *Query             `json:"filter,omitempty"`
		Boost         *float64           `json:"boost,omitempty"`
		Name          string             `json:"_name,omitempty"`
	}
	var raw struct {
		plain
		Tokens        json.RawMessage `json:"tokens"`
		QueryTokens   json.RawMessage `json:"query_tokens"`
		Prune         any             `json:"prune"`
		PruningConfig map[string]any  `json:"pruning_config"`
		Boost         json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := SparseVectorQuerySpec{
		Field:         raw.Field,
		InferenceID:   raw.InferenceID,
		ModelID:       raw.ModelID,
		Query:         raw.Query,
		QueryText:     raw.QueryText,
		ModelText:     raw.ModelText,
		QueryVector:   raw.QueryVector,
		PruningConfig: raw.PruningConfig,
		Filter:        raw.Filter,
		Name:          raw.Name,
	}
	tokRaw := raw.Tokens
	if len(bytes.TrimSpace(tokRaw)) == 0 || bytes.Equal(bytes.TrimSpace(tokRaw), []byte("null")) {
		tokRaw = raw.QueryTokens
	}
	if tokTrim := bytes.TrimSpace(tokRaw); len(tokTrim) > 0 && !bytes.Equal(tokTrim, []byte("null")) {
		if tokTrim[0] == '[' {
			var tokList []map[string]float64
			if err := json.Unmarshal(tokTrim, &tokList); err != nil {
				return fmt.Errorf("parsing_exception: [weighted_tokens] invalid [tokens] array: %w", err)
			}
			merged := make(map[string]float64, len(tokList))
			for _, item := range tokList {
				for k, w := range item {
					merged[k] = w
				}
			}
			p.Tokens = merged
		} else {
			var tokMap map[string]float64
			if err := json.Unmarshal(tokTrim, &tokMap); err != nil {
				return fmt.Errorf("parsing_exception: [sparse_vector] invalid [tokens] map: %w", err)
			}
			p.Tokens = tokMap
		}
	}
	if strings.TrimSpace(p.Field) == "" {
		return fmt.Errorf("parsing_exception: [sparse_vector] requires [field]")
	}
	hasText := strings.TrimSpace(p.Query) != "" || strings.TrimSpace(p.QueryText) != "" || strings.TrimSpace(p.ModelText) != ""
	hasInf := strings.TrimSpace(p.InferenceID) != "" || strings.TrimSpace(p.ModelID) != ""
	hasVec := len(p.QueryVector) > 0 || len(p.Tokens) > 0
	if !hasText && !hasVec {
		return fmt.Errorf("parsing_exception: [sparse_vector] requires one of [query_vector] or [inference_id]")
	}
	if (hasText || hasInf) && hasVec {
		return fmt.Errorf("parsing_exception: [sparse_vector] requires one of [query_vector] or [inference_id]")
	}
	if hasText && !hasInf {
		return fmt.Errorf("parsing_exception: [sparse_vector] with query text requires [inference_id] or [model_id]")
	}
	for _, w := range p.QueryVector {
		if math.IsNaN(w) || math.IsInf(w, 0) {
			return fmt.Errorf("illegal_argument_exception: [sparse_vector] [query_vector] weights must be finite")
		}
	}
	for _, w := range p.Tokens {
		if math.IsNaN(w) || math.IsInf(w, 0) {
			return fmt.Errorf("illegal_argument_exception: [sparse_vector] [tokens] weights must be finite")
		}
	}
	if raw.Prune != nil {
		b, err := parseFlexibleBool(raw.Prune)
		if err != nil {
			return fmt.Errorf("parsing_exception: [sparse_vector] [prune] %w", err)
		}
		p.Prune = &b
	}
	for k, v := range raw.PruningConfig {
		switch k {
		case "tokens_freq_ratio_threshold":
			f, ok := parseBoundFloat(v)
			if !ok || f < 1 {
				return fmt.Errorf("illegal_argument_exception: [sparse_vector.pruning_config] [tokens_freq_ratio_threshold] must be >= 1")
			}
		case "tokens_weight_threshold":
			f, ok := parseBoundFloat(v)
			if !ok || f < 0 {
				return fmt.Errorf("illegal_argument_exception: [sparse_vector.pruning_config] [tokens_weight_threshold] must be >= 0")
			}
		case "only_score_pruned_tokens":
			if _, err := parseFlexibleBool(v); err != nil {
				return fmt.Errorf("parsing_exception: [sparse_vector.pruning_config] [only_score_pruned_tokens] %w", err)
			}
		default:
			return fmt.Errorf("parsing_exception: [sparse_vector.pruning_config] unknown field [%s]", k)
		}
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		p.Boost = b
	}
	*sv = SparseVectorQuerySpec(p)
	return nil
}

var knownQueryClauses = map[string]bool{
	"match_all":           true,
	"match_none":          true,
	"bool":                true,
	"dis_max":             true,
	"boosting":            true,
	"term":                true,
	"terms":               true,
	"terms_set":           true,
	"ids":                 true,
	"range":               true,
	"exists":              true,
	"prefix":              true,
	"wildcard":            true,
	"regexp":              true,
	"fuzzy":               true,
	"match":               true,
	"match_phrase":        true,
	"match_phrase_prefix": true,
	"match_bool_prefix":   true,
	"common":              true,
	"multi_match":         true,
	"combined_fields":     true,
	"query_string":        true,
	"simple_query_string": true,
	"nested":              true,
	"constant_score":      true,
	"function_score":      true,
	"script_score":        true,
	"script":              true,
	"knn":                 true,
	"geo_distance":        true,
	"geo_bounding_box":    true,
	"geo_polygon":         true,
	"geo_shape":           true,
	"geo_grid":            true,
	"wrapper":             true,
	"pinned":              true,
	"more_like_this":      true,
	"intervals":           true,
	"span_term":           true,
	"span_near":           true,
	"span_or":             true,
	"span_not":            true,
	"span_first":          true,
	"span_multi":          true,
	"span_containing":     true,
	"span_within":         true,
	"field_masking_span":  true,
	"rank_feature":        true,
	"distance_feature":    true,
	"has_child":           true,
	"has_parent":          true,
	"parent_id":           true,
	"percolate":           true,
	"rule":                true,
	"rule_query":          true,
	"sparse_vector":       true,
	"text_expansion":      true,
	"weighted_tokens":     true,
	"neural":              true,
	"neural_sparse":       true,
	"hybrid":              true,
	"type":                true,
	"_name":               true,
	"boost":               true,
}

func parseFlexibleBool(v any) (bool, error) {
	switch val := v.(type) {
	case nil:
		return false, nil
	case bool:
		return val, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "true", "1":
			return true, nil
		case "false", "0", "":
			return false, nil
		default:
			return false, fmt.Errorf("parsing_exception: invalid boolean value [%s]", val)
		}
	default:
		return false, fmt.Errorf("parsing_exception: invalid boolean value [%v]", val)
	}
}

func parseOptionalNonNegativeBoost(raw json.RawMessage) (*float64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var b float64
	parsed := false
	if json.Unmarshal(trimmed, &b) == nil {
		parsed = true
	} else if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			if fv, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
				b = fv
				parsed = true
			}
		}
	}
	if !parsed || math.IsNaN(b) || math.IsInf(b, 0) || b < 0 {
		return nil, fmt.Errorf("parsing_exception: [boost] must be a non-negative number, got %s", string(trimmed))
	}
	return &b, nil
}

func stripNamedQueryAndMapBoost(rawClause json.RawMessage, requireMultipleKeysForBoost bool) (json.RawMessage, *float64, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(rawClause, &m); err != nil {
		return rawClause, nil, nil
	}
	modified := false
	if rawName, hasName := m["_name"]; hasName && len(m) > 1 {
		tn := bytes.TrimSpace(rawName)
		if len(tn) > 0 && tn[0] == '"' {
			delete(m, "_name")
			modified = true
		}
	}
	var mapBoost *float64
	if rawBoost, hasBoost := m["boost"]; hasBoost && (!requireMultipleKeysForBoost || len(m) > 1) {
		tb := bytes.TrimSpace(rawBoost)
		isFieldObject := len(tb) > 0 && tb[0] == '{'
		if !isFieldObject {
			b, err := parseOptionalNonNegativeBoost(rawBoost)
			if err != nil {
				if !requireMultipleKeysForBoost || !strings.HasPrefix(string(tb), `"`) {
					return rawClause, nil, err
				}
				var strVal string
				if json.Unmarshal(tb, &strVal) == nil {
					if fv, pErr := strconv.ParseFloat(strings.TrimSpace(strVal), 64); pErr == nil && fv < 0 {
						return rawClause, nil, err
					}
				}
			} else if b != nil {
				mapBoost = b
				delete(m, "boost")
				modified = true
			}
		}
	}
	if !modified {
		return rawClause, nil, nil
	}
	cleaned, _ := json.Marshal(m)
	return cleaned, mapBoost, nil
}

func extractQueryNameFromRaw(raw map[string]json.RawMessage) string {
	if rawName, ok := raw["_name"]; ok {
		var s string
		if err := json.Unmarshal(bytes.TrimSpace(rawName), &s); err == nil && s != "" {
			return s
		}
	}
	for k, rawClause := range raw {
		if k == "_name" || k == "boost" {
			continue
		}
		tc := bytes.TrimSpace(rawClause)
		if len(tc) == 0 || tc[0] != '{' {
			continue
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(tc, &m); err != nil {
			continue
		}
		if rawName, ok := m["_name"]; ok {
			var s string
			if err := json.Unmarshal(bytes.TrimSpace(rawName), &s); err == nil && s != "" {
				return s
			}
		}
		for fk, fv := range m {
			if fk == "_name" || fk == "boost" {
				continue
			}
			tfv := bytes.TrimSpace(fv)
			if len(tfv) == 0 || tfv[0] != '{' {
				continue
			}
			var innerMap map[string]json.RawMessage
			if err := json.Unmarshal(tfv, &innerMap); err != nil {
				continue
			}
			if rawName, ok := innerMap["_name"]; ok {
				var s string
				if err := json.Unmarshal(bytes.TrimSpace(rawName), &s); err == nil && s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func (q *Query) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	extractedName := extractQueryNameFromRaw(raw)
	clauseCount := 0
	for k := range raw {
		if !knownQueryClauses[k] {
			return fmt.Errorf("parsing_exception: unknown query clause [%s]", k)
		}
		if k != "_name" && k != "boost" {
			clauseCount++
		}
	}
	if clauseCount > 1 {
		return fmt.Errorf("parsing_exception: query malformed, must not start with multiple query clauses")
	}
	if rawTopBoost, ok := raw["boost"]; ok {
		if _, err := parseOptionalNonNegativeBoost(rawTopBoost); err != nil {
			return err
		}
	}
	mapBoosts := make(map[string]*float64)
	rawModified := false
	for _, clauseKey := range []string{
		"range", "terms_set", "intervals",
		"term", "span_term", "prefix", "wildcard", "regexp", "fuzzy",
		"match", "match_phrase", "match_phrase_prefix", "match_bool_prefix", "common",
	} {
		if rawClause, ok := raw[clauseKey]; ok {
			reqMulti := clauseKey != "range" && clauseKey != "terms_set" && clauseKey != "intervals"
			cleaned, mb, err := stripNamedQueryAndMapBoost(rawClause, reqMulti)
			if err != nil {
				return err
			}
			if !bytes.Equal(cleaned, rawClause) {
				raw[clauseKey] = cleaned
				rawModified = true
			}
			if mb != nil {
				mapBoosts[clauseKey] = mb
			}
		}
	}
	if rawRuleQ, ok := raw["rule_query"]; ok {
		raw["rule"] = rawRuleQ
		delete(raw, "rule_query")
		rawModified = true
	}
	if rawMBP, ok := raw["match_bool_prefix"]; ok {
		if err := validateMatchBoolPrefixRaw(rawMBP); err != nil {
			return err
		}
	}
	svKind := ""
	if _, hasSV := raw["sparse_vector"]; hasSV {
		svKind = "sparse_vector"
	}
	for _, svAlias := range []string{"text_expansion", "weighted_tokens", "neural_sparse"} {
		if rawSV, ok := raw[svAlias]; ok {
			svKind = svAlias
			raw["sparse_vector"] = rawSV
			delete(raw, svAlias)
			rawModified = true
		}
	}
	if rawNeural, ok := raw["neural"]; ok {
		var byField map[string]map[string]any
		if json.Unmarshal(rawNeural, &byField) == nil && len(byField) > 0 {
			for field, spec := range byField {
				if spec == nil {
					continue
				}
				knnSpec := make(map[string]any, len(spec))
				for k, v := range spec {
					switch k {
					case "query_text", "model_id":
					default:
						knnSpec[k] = v
					}
				}
				if _, hasVec := knnSpec["vector"]; !hasVec {
					if _, hasQV := knnSpec["query_vector"]; !hasQV {
						if _, hasQVB := knnSpec["query_vector_builder"]; !hasQVB {
							qt, _ := spec["query_text"].(string)
							mid, _ := spec["model_id"].(string)
							if qt != "" || mid != "" {
								knnSpec["query_vector_builder"] = map[string]any{
									"text_embedding": map[string]any{
										"model_id":   mid,
										"model_text": qt,
									},
								}
							}
						}
					}
				}
				if knnBytes, err := json.Marshal(map[string]any{field: knnSpec}); err == nil {
					raw["knn"] = knnBytes
					delete(raw, "neural")
					rawModified = true
				}
				break
			}
		}
	}
	if rawModified {
		if reMarshaled, err := json.Marshal(raw); err == nil {
			trimmed = reMarshaled
		}
	}
	type queryAlias Query
	var alias queryAlias
	if err := json.Unmarshal(trimmed, &alias); err != nil {
		return err
	}
	if alias.SparseVector != nil && svKind != "" {
		alias.SparseVector.QueryKind = svKind
	}
	if alias.Hybrid != nil {
		if len(alias.Hybrid.Queries) == 0 {
			return fmt.Errorf("parsing_exception: [hybrid] query requires non-empty [queries]")
		}
		if alias.Hybrid.PaginationDepth != nil && *alias.Hybrid.PaginationDepth <= 0 {
			return fmt.Errorf("illegal_argument_exception: [hybrid] query [pagination_depth] must be > 0")
		}
	}
	if alias.MatchAll != nil {
		if rawMB, ok := alias.MatchAll["boost"]; ok && rawMB != nil {
			mbBytes, _ := json.Marshal(rawMB)
			if _, err := parseOptionalNonNegativeBoost(mbBytes); err != nil {
				return err
			}
		}
	}
	for _, ptrBoost := range []*float64{
		func() *float64 {
			if alias.Bool != nil {
				return alias.Bool.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.Hybrid != nil {
				return alias.Hybrid.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.DisMax != nil {
				return alias.DisMax.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.Boosting != nil {
				return alias.Boosting.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.Ids != nil {
				return alias.Ids.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.Exists != nil {
				return alias.Exists.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.MultiMatch != nil {
				return alias.MultiMatch.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.CombinedFields != nil {
				return alias.CombinedFields.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.QueryString != nil {
				return alias.QueryString.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.SimpleQueryString != nil {
				return alias.SimpleQueryString.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.Nested != nil {
				return alias.Nested.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.ConstantScore != nil {
				return alias.ConstantScore.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.FunctionScore != nil {
				return alias.FunctionScore.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.ScriptScore != nil {
				return alias.ScriptScore.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.Script != nil {
				return alias.Script.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.SpanNear != nil {
				return alias.SpanNear.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.SpanOr != nil {
				return alias.SpanOr.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.SpanNot != nil {
				return alias.SpanNot.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.SpanFirst != nil {
				return alias.SpanFirst.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.SpanMulti != nil {
				return alias.SpanMulti.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.SpanContaining != nil {
				return alias.SpanContaining.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.SpanWithin != nil {
				return alias.SpanWithin.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.FieldMaskingSpan != nil {
				return alias.FieldMaskingSpan.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.GeoDistance != nil {
				return alias.GeoDistance.Boost
			}
			return nil
		}(),
		func() *float64 {
			if alias.GeoGrid != nil {
				return alias.GeoGrid.Boost
			}
			return nil
		}(),
	} {
		if ptrBoost != nil && (*ptrBoost < 0 || math.IsNaN(*ptrBoost) || math.IsInf(*ptrBoost, 0)) {
			return fmt.Errorf("parsing_exception: [boost] must be a non-negative number")
		}
	}
	if b := mapBoosts["range"]; b != nil {
		for k, rc := range alias.Range {
			if rc.Boost == nil {
				v := *b
				rc.Boost = &v
				alias.Range[k] = rc
			}
		}
	}
	if b := mapBoosts["terms_set"]; b != nil {
		for k, ts := range alias.TermsSet {
			if ts.Boost == nil {
				v := *b
				ts.Boost = &v
				alias.TermsSet[k] = ts
			}
		}
	}
	if b := mapBoosts["term"]; b != nil {
		for k, te := range alias.Term {
			if !te.HasBoost {
				te.Boost = *b
				te.HasBoost = true
				alias.Term[k] = te
			}
		}
	}
	if b := mapBoosts["span_term"]; b != nil {
		for k, te := range alias.SpanTerm {
			if !te.HasBoost {
				te.Boost = *b
				te.HasBoost = true
				alias.SpanTerm[k] = te
			}
		}
	}
	if b := mapBoosts["intervals"]; b != nil {
		for k, ir := range alias.Intervals {
			if ir.Boost == nil {
				v := *b
				ir.Boost = &v
				alias.Intervals[k] = ir
			}
		}
	}
	if b := mapBoosts["prefix"]; b != nil {
		for k, pe := range alias.Prefix {
			if !pe.HasBoost {
				pe.Boost = *b
				pe.HasBoost = true
				alias.Prefix[k] = pe
			}
		}
	}
	if b := mapBoosts["wildcard"]; b != nil {
		for k, we := range alias.Wildcard {
			if !we.HasBoost {
				we.Boost = *b
				we.HasBoost = true
				alias.Wildcard[k] = we
			}
		}
	}
	if b := mapBoosts["regexp"]; b != nil {
		for k, re := range alias.Regexp {
			if !re.HasBoost {
				re.Boost = *b
				re.HasBoost = true
				alias.Regexp[k] = re
			}
		}
	}
	if b := mapBoosts["fuzzy"]; b != nil {
		for k, fe := range alias.Fuzzy {
			if !fe.HasBoost {
				fe.Boost = *b
				fe.HasBoost = true
				alias.Fuzzy[k] = fe
			}
		}
	}
	if b := mapBoosts["match"]; b != nil {
		for k, me := range alias.Match {
			if !me.HasBoost {
				me.Boost = *b
				me.HasBoost = true
				alias.Match[k] = me
			}
		}
	}
	if b := mapBoosts["match_phrase"]; b != nil {
		for k, pe := range alias.MatchPhrase {
			if !pe.HasBoost {
				pe.Boost = *b
				pe.HasBoost = true
				alias.MatchPhrase[k] = pe
			}
		}
	}
	if b := mapBoosts["match_phrase_prefix"]; b != nil {
		for k, pe := range alias.MatchPhrasePrefix {
			if !pe.HasBoost {
				pe.Boost = *b
				pe.HasBoost = true
				alias.MatchPhrasePrefix[k] = pe
			}
		}
	}
	if b := mapBoosts["match_bool_prefix"]; b != nil {
		for k, pe := range alias.MatchBoolPrefix {
			if !pe.HasBoost {
				pe.Boost = *b
				pe.HasBoost = true
				alias.MatchBoolPrefix[k] = pe
			}
		}
	}
	if b := mapBoosts["common"]; b != nil {
		for k, ce := range alias.Common {
			if !ce.HasBoost {
				ce.Boost = *b
				ce.HasBoost = true
				alias.Common[k] = ce
			}
		}
	}
	for _, check := range []struct {
		key string
		cnt int
	}{
		{"term", len(alias.Term)},
		{"range", len(alias.Range)},
		{"match", len(alias.Match)},
		{"prefix", len(alias.Prefix)},
		{"wildcard", len(alias.Wildcard)},
		{"regexp", len(alias.Regexp)},
		{"fuzzy", len(alias.Fuzzy)},
		{"match_phrase", len(alias.MatchPhrase)},
		{"match_phrase_prefix", len(alias.MatchPhrasePrefix)},
		{"match_bool_prefix", len(alias.MatchBoolPrefix)},
		{"common", len(alias.Common)},
		{"terms_set", len(alias.TermsSet)},
		{"span_term", len(alias.SpanTerm)},
		{"intervals", len(alias.Intervals)},
	} {
		if _, ok := raw[check.key]; ok && check.cnt == 0 {
			return fmt.Errorf("parsing_exception: [%s] query must specify at least one field", check.key)
		}
	}
	if alias.Name == "" && extractedName != "" {
		alias.Name = extractedName
	}
	if alias.Name == "" && alias.Percolate != nil && alias.Percolate.Name != "" {
		alias.Name = alias.Percolate.Name
	}
	if alias.Name == "" && alias.Boosting != nil && alias.Boosting.Name != "" {
		alias.Name = alias.Boosting.Name
	}
	if alias.Name == "" && alias.Wrapper != nil && alias.Wrapper.Decoded != nil && alias.Wrapper.Decoded.Name != "" {
		alias.Name = alias.Wrapper.Decoded.Name
	}
	if alias.Name == "" && alias.Rule != nil && alias.Rule.Name != "" {
		alias.Name = alias.Rule.Name
	}
	if alias.Name == "" && alias.SparseVector != nil && alias.SparseVector.Name != "" {
		alias.Name = alias.SparseVector.Name
	}
	if alias.Name == "" && alias.Type != nil && alias.Type.Name != "" {
		alias.Name = alias.Type.Name
	}
	if alias.Name == "" && alias.GeoGrid != nil && alias.GeoGrid.Name != "" {
		alias.Name = alias.GeoGrid.Name
	}
	*q = Query(alias)
	return nil
}

// DisMaxQuery represents an ES `dis_max` query (`queries`, `tie_breaker`, `boost`).
type DisMaxQuery struct {
	Queries    QuerySlice `json:"queries,omitempty"`
	TieBreaker float64    `json:"tie_breaker,omitempty"`
	Boost      *float64   `json:"boost,omitempty"`
	Name       string     `json:"_name,omitempty"`
}

func (dmq *DisMaxQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "queries", "tie_breaker", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [dis_max] unknown field [%s]", k)
		}
	}
	var raw struct {
		Queries    QuerySlice      `json:"queries"`
		TieBreaker json.RawMessage `json:"tie_breaker"`
		Boost      json.RawMessage `json:"boost"`
		Name       string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if len(raw.Queries) == 0 {
		return fmt.Errorf("parsing_exception: [dis_max] requires non-empty [queries]")
	}
	dmq.Queries = raw.Queries
	dmq.Name = raw.Name
	if len(raw.TieBreaker) > 0 {
		tbTrim := bytes.TrimSpace(raw.TieBreaker)
		if !bytes.Equal(tbTrim, []byte("null")) {
			var tb float64
			parsed := false
			if json.Unmarshal(tbTrim, &tb) == nil {
				parsed = true
			} else if len(tbTrim) > 0 && tbTrim[0] == '"' {
				var s string
				if json.Unmarshal(tbTrim, &s) == nil {
					if fv, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
						tb = fv
						parsed = true
					}
				}
			}
			if !parsed || math.IsNaN(tb) || math.IsInf(tb, 0) || tb < 0 || tb > 1.0 {
				return fmt.Errorf("parsing_exception: [dis_max] tie_breaker must be in [0.0, 1.0]")
			}
			dmq.TieBreaker = tb
		}
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		dmq.Boost = b
	}
	return nil
}

// GeoDistanceQuery models an Elasticsearch `geo_distance` query.
type GeoDistanceQuery struct {
	Field            string   `json:"-"`
	Lat              float64  `json:"-"`
	Lon              float64  `json:"-"`
	Distance         string   `json:"distance"`
	DistanceMeters   float64  `json:"-"`
	DistanceType     string   `json:"distance_type,omitempty"`
	ValidationMethod string   `json:"validation_method,omitempty"`
	IgnoreUnmapped   bool     `json:"ignore_unmapped,omitempty"`
	Boost            *float64 `json:"boost,omitempty"`
	Name             string   `json:"_name,omitempty"`
}

func (gd GeoDistanceQuery) MarshalJSON() ([]byte, error) {
	m := map[string]any{
		"distance": gd.Distance,
	}
	if gd.Field != "" {
		m[gd.Field] = map[string]float64{"lat": gd.Lat, "lon": gd.Lon}
	}
	if gd.DistanceType != "" {
		m["distance_type"] = gd.DistanceType
	}
	if gd.ValidationMethod != "" {
		m["validation_method"] = gd.ValidationMethod
	}
	if gd.IgnoreUnmapped {
		m["ignore_unmapped"] = true
	}
	if gd.Boost != nil {
		m["boost"] = *gd.Boost
	}
	if gd.Name != "" {
		m["_name"] = gd.Name
	}
	return json.Marshal(m)
}

func (gd *GeoDistanceQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	rawDist, hasDist := rawMap["distance"]
	if !hasDist {
		return fmt.Errorf("parsing_exception: [geo_distance] requires [distance]")
	}
	var distAny any
	dec := json.NewDecoder(bytes.NewReader(rawDist))
	dec.UseNumber()
	if err := dec.Decode(&distAny); err != nil {
		return fmt.Errorf("parsing_exception: [geo_distance] invalid [distance]: %w", err)
	}
	if rawUnit, hasUnit := rawMap["unit"]; hasUnit {
		var unitStr string
		if err := json.Unmarshal(rawUnit, &unitStr); err != nil {
			return fmt.Errorf("parsing_exception: [geo_distance] invalid [unit]: %w", err)
		}
		unitStr = strings.TrimSpace(unitStr)
		if _, ok := GeoDistanceUnitMultiplier(unitStr); !ok {
			return fmt.Errorf("parsing_exception: [geo_distance] unknown distance unit [%s]", unitStr)
		}
		distAny = fmt.Sprintf("%v%s", distAny, unitStr)
	}
	distStr, distMeters, err := ParseGeoDistanceMeters(distAny)
	if err != nil {
		return err
	}
	gd.Distance = distStr
	gd.DistanceMeters = distMeters

	if rawDT, ok := rawMap["distance_type"]; ok {
		var dt string
		if err := json.Unmarshal(rawDT, &dt); err != nil {
			return fmt.Errorf("parsing_exception: [geo_distance] invalid [distance_type]")
		}
		switch strings.ToLower(strings.TrimSpace(dt)) {
		case "arc", "plane":
			gd.DistanceType = strings.ToLower(strings.TrimSpace(dt))
		default:
			return fmt.Errorf("parsing_exception: [geo_distance] invalid distance_type [%s]", dt)
		}
	}
	if rawVM, ok := rawMap["validation_method"]; ok {
		var vm string
		if err := json.Unmarshal(rawVM, &vm); err != nil {
			return fmt.Errorf("parsing_exception: [geo_distance] invalid [validation_method]")
		}
		switch strings.ToUpper(strings.TrimSpace(vm)) {
		case "STRICT", "IGNORE_MALFORMED", "COERCE":
			gd.ValidationMethod = strings.ToUpper(strings.TrimSpace(vm))
		default:
			return fmt.Errorf("parsing_exception: [geo_distance] invalid validation_method [%s]", vm)
		}
	}
	if rawBoost, ok := rawMap["boost"]; ok {
		b, err := parseOptionalNonNegativeBoost(rawBoost)
		if err != nil {
			return err
		}
		gd.Boost = b
	}
	if rawName, ok := rawMap["_name"]; ok {
		var n string
		if err := json.Unmarshal(rawName, &n); err != nil {
			return fmt.Errorf("parsing_exception: [geo_distance] invalid [_name]")
		}
		gd.Name = n
	}
	if rawIU, ok := rawMap["ignore_unmapped"]; ok {
		var iu any
		if err := json.Unmarshal(rawIU, &iu); err != nil {
			return fmt.Errorf("parsing_exception: [geo_distance] invalid [ignore_unmapped]")
		}
		b, err := parseFlexibleBool(iu)
		if err != nil {
			return err
		}
		gd.IgnoreUnmapped = b
	}
	var fieldKeys []string
	for k := range rawMap {
		switch k {
		case "distance", "unit", "distance_type", "validation_method", "boost", "_name", "ignore_unmapped":
		default:
			fieldKeys = append(fieldKeys, k)
		}
	}
	if len(fieldKeys) != 1 {
		return fmt.Errorf("parsing_exception: [geo_distance] must specify exactly one field, got %d", len(fieldKeys))
	}
	gd.Field = fieldKeys[0]
	lat, lon, err := ParseGeoPoint(rawMap[gd.Field])
	if err != nil {
		return err
	}
	lat, lon, err = validateAndNormalizeGeoPoint(lat, lon, gd.ValidationMethod)
	if err != nil {
		return err
	}
	gd.Lat = lat
	gd.Lon = lon
	return nil
}

// GeoBoundingBoxQuery models an Elasticsearch `geo_bounding_box` query.
type GeoBoundingBoxQuery struct {
	Field            string   `json:"-"`
	Top              float64  `json:"-"`
	Left             float64  `json:"-"`
	Bottom           float64  `json:"-"`
	Right            float64  `json:"-"`
	ValidationMethod string   `json:"validation_method,omitempty"`
	IgnoreUnmapped   bool     `json:"ignore_unmapped,omitempty"`
	Type             string   `json:"type,omitempty"`
	Boost            *float64 `json:"boost,omitempty"`
	Name             string   `json:"_name,omitempty"`
}

func (gb GeoBoundingBoxQuery) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	if gb.Field != "" {
		m[gb.Field] = map[string]any{
			"top_left":     map[string]float64{"lat": gb.Top, "lon": gb.Left},
			"bottom_right": map[string]float64{"lat": gb.Bottom, "lon": gb.Right},
		}
	}
	if gb.ValidationMethod != "" {
		m["validation_method"] = gb.ValidationMethod
	}
	if gb.IgnoreUnmapped {
		m["ignore_unmapped"] = true
	}
	if gb.Type != "" {
		m["type"] = gb.Type
	}
	if gb.Boost != nil {
		m["boost"] = *gb.Boost
	}
	if gb.Name != "" {
		m["_name"] = gb.Name
	}
	return json.Marshal(m)
}

func (gb *GeoBoundingBoxQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	if rawVM, ok := rawMap["validation_method"]; ok {
		var vm string
		if err := json.Unmarshal(rawVM, &vm); err != nil {
			return fmt.Errorf("parsing_exception: [geo_bounding_box] invalid [validation_method]")
		}
		switch strings.ToUpper(strings.TrimSpace(vm)) {
		case "STRICT", "IGNORE_MALFORMED", "COERCE":
			gb.ValidationMethod = strings.ToUpper(strings.TrimSpace(vm))
		default:
			return fmt.Errorf("parsing_exception: [geo_bounding_box] invalid validation_method [%s]", vm)
		}
	}
	if rawType, ok := rawMap["type"]; ok {
		tTrim := bytes.TrimSpace(rawType)
		if len(tTrim) == 0 || tTrim[0] != '{' {
			var tStr string
			if err := json.Unmarshal(rawType, &tStr); err != nil {
				return fmt.Errorf("parsing_exception: [geo_bounding_box] invalid [type]")
			}
			switch strings.ToLower(strings.TrimSpace(tStr)) {
			case "memory", "indexed":
				gb.Type = strings.ToLower(strings.TrimSpace(tStr))
			default:
				return fmt.Errorf("parsing_exception: [geo_bounding_box] invalid type [%s]", tStr)
			}
		}
	}
	if rawBoost, ok := rawMap["boost"]; ok {
		b, err := parseOptionalNonNegativeBoost(rawBoost)
		if err != nil {
			return err
		}
		gb.Boost = b
	}
	if rawName, ok := rawMap["_name"]; ok {
		var n string
		if err := json.Unmarshal(rawName, &n); err != nil {
			return fmt.Errorf("parsing_exception: [geo_bounding_box] invalid [_name]")
		}
		gb.Name = n
	}
	if rawIU, ok := rawMap["ignore_unmapped"]; ok {
		var iu any
		if err := json.Unmarshal(rawIU, &iu); err != nil {
			return fmt.Errorf("parsing_exception: [geo_bounding_box] invalid [ignore_unmapped]")
		}
		b, err := parseFlexibleBool(iu)
		if err != nil {
			return err
		}
		gb.IgnoreUnmapped = b
	}
	var fieldKeys []string
	for k, v := range rawMap {
		switch k {
		case "validation_method", "boost", "_name", "ignore_unmapped":
		case "type":
			vTrim := bytes.TrimSpace(v)
			if len(vTrim) > 0 && vTrim[0] == '{' {
				fieldKeys = append(fieldKeys, k)
			}
		default:
			fieldKeys = append(fieldKeys, k)
		}
	}
	if len(fieldKeys) != 1 {
		return fmt.Errorf("parsing_exception: [geo_bounding_box] must specify exactly one field, got %d", len(fieldKeys))
	}
	gb.Field = fieldKeys[0]
	var boxMap map[string]json.RawMessage
	if err := json.Unmarshal(rawMap[gb.Field], &boxMap); err != nil || len(boxMap) == 0 {
		return fmt.Errorf("parsing_exception: [geo_bounding_box] field [%s] must be a bounding box object", gb.Field)
	}
	var top, left, bottom, right float64
	if rawWKT, hasWKT := boxMap["wkt"]; hasWKT {
		if len(boxMap) != 1 {
			return fmt.Errorf("parsing_exception: [geo_bounding_box] [wkt] cannot be combined with other bounds")
		}
		var wktStr string
		if err := json.Unmarshal(rawWKT, &wktStr); err != nil {
			return fmt.Errorf("parsing_exception: [geo_bounding_box] invalid [wkt]")
		}
		l, r, tVal, bVal, err := parseGeoWKTBBox(wktStr)
		if err != nil {
			return err
		}
		left, right, top, bottom = l, r, tVal, bVal
	} else if rawTL, hasTL := boxMap["top_left"]; hasTL {
		rawBR, hasBR := boxMap["bottom_right"]
		if !hasBR || len(boxMap) != 2 {
			return fmt.Errorf("parsing_exception: [geo_bounding_box] [top_left] requires [bottom_right] and no extra keys")
		}
		tVal, lVal, err := ParseGeoPoint(rawTL)
		if err != nil {
			return err
		}
		bVal, rVal, err := ParseGeoPoint(rawBR)
		if err != nil {
			return err
		}
		top, left, bottom, right = tVal, lVal, bVal, rVal
	} else if rawTR, hasTR := boxMap["top_right"]; hasTR {
		rawBL, hasBL := boxMap["bottom_left"]
		if !hasBL || len(boxMap) != 2 {
			return fmt.Errorf("parsing_exception: [geo_bounding_box] [top_right] requires [bottom_left] and no extra keys")
		}
		tVal, rVal, err := ParseGeoPoint(rawTR)
		if err != nil {
			return err
		}
		bVal, lVal, err := ParseGeoPoint(rawBL)
		if err != nil {
			return err
		}
		top, right, bottom, left = tVal, rVal, bVal, lVal
	} else if len(boxMap) == 4 {
		rawT, hasT := boxMap["top"]
		rawL, hasL := boxMap["left"]
		rawB, hasB := boxMap["bottom"]
		rawR, hasR := boxMap["right"]
		if !hasT || !hasL || !hasB || !hasR {
			return fmt.Errorf("parsing_exception: [geo_bounding_box] expected [top], [left], [bottom], [right]")
		}
		var err error
		if top, err = parseGeoCoordFloat(rawT); err != nil {
			return err
		}
		if left, err = parseGeoCoordFloat(rawL); err != nil {
			return err
		}
		if bottom, err = parseGeoCoordFloat(rawB); err != nil {
			return err
		}
		if right, err = parseGeoCoordFloat(rawR); err != nil {
			return err
		}
	} else {
		return fmt.Errorf("parsing_exception: [geo_bounding_box] malformed bounding box specification for [%s]", gb.Field)
	}
	var err error
	top, left, err = validateAndNormalizeGeoPoint(top, left, gb.ValidationMethod)
	if err != nil {
		return err
	}
	bottom, right, err = validateAndNormalizeGeoPoint(bottom, right, gb.ValidationMethod)
	if err != nil {
		return err
	}
	if top < bottom {
		vm := strings.ToUpper(strings.TrimSpace(gb.ValidationMethod))
		if vm == "COERCE" || vm == "IGNORE_MALFORMED" {
			top, bottom = bottom, top
		} else {
			return fmt.Errorf("parsing_exception: [geo_bounding_box] top_left latitude [%v] cannot be smaller than bottom_right latitude [%v]", top, bottom)
		}
	}
	gb.Top = top
	gb.Left = left
	gb.Bottom = bottom
	gb.Right = right
	return nil
}

// GeoPolygonQuery models an Elasticsearch `geo_polygon` query.
type GeoPolygonQuery struct {
	Field            string       `json:"-"`
	Points           [][2]float64 `json:"-"`
	ValidationMethod string       `json:"validation_method,omitempty"`
	IgnoreUnmapped   bool         `json:"ignore_unmapped,omitempty"`
	Boost            *float64     `json:"boost,omitempty"`
	Name             string       `json:"_name,omitempty"`
}

func (gp *GeoPolygonQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	if rawVM, ok := rawMap["validation_method"]; ok {
		var vm string
		if err := json.Unmarshal(rawVM, &vm); err != nil {
			return fmt.Errorf("parsing_exception: [geo_polygon] invalid [validation_method]")
		}
		switch strings.ToUpper(strings.TrimSpace(vm)) {
		case "STRICT", "IGNORE_MALFORMED", "COERCE":
			gp.ValidationMethod = strings.ToUpper(strings.TrimSpace(vm))
		default:
			return fmt.Errorf("parsing_exception: [geo_polygon] invalid validation_method [%s]", vm)
		}
	}
	if rawBoost, ok := rawMap["boost"]; ok {
		b, err := parseOptionalNonNegativeBoost(rawBoost)
		if err != nil {
			return err
		}
		gp.Boost = b
	}
	if rawName, ok := rawMap["_name"]; ok {
		var n string
		if err := json.Unmarshal(rawName, &n); err != nil {
			return fmt.Errorf("parsing_exception: [geo_polygon] invalid [_name]")
		}
		gp.Name = n
	}
	if rawIU, ok := rawMap["ignore_unmapped"]; ok {
		var iu any
		if err := json.Unmarshal(rawIU, &iu); err != nil {
			return fmt.Errorf("parsing_exception: [geo_polygon] invalid [ignore_unmapped]")
		}
		b, err := parseFlexibleBool(iu)
		if err != nil {
			return err
		}
		gp.IgnoreUnmapped = b
	}
	var fieldKeys []string
	for k := range rawMap {
		switch k {
		case "validation_method", "boost", "_name", "ignore_unmapped":
		default:
			fieldKeys = append(fieldKeys, k)
		}
	}
	if len(fieldKeys) != 1 {
		return fmt.Errorf("parsing_exception: [geo_polygon] must specify exactly one field, got %d", len(fieldKeys))
	}
	gp.Field = fieldKeys[0]
	var fieldObj struct {
		Points []json.RawMessage `json:"points"`
	}
	if err := json.Unmarshal(rawMap[gp.Field], &fieldObj); err != nil || len(fieldObj.Points) < 3 {
		return fmt.Errorf("parsing_exception: [geo_polygon] requires at least 3 [points] for [%s]", gp.Field)
	}
	pts := make([][2]float64, 0, len(fieldObj.Points))
	for _, rp := range fieldObj.Points {
		lat, lon, err := ParseGeoPoint(rp)
		if err != nil {
			return err
		}
		lat, lon, err = validateAndNormalizeGeoPoint(lat, lon, gp.ValidationMethod)
		if err != nil {
			return err
		}
		pts = append(pts, [2]float64{lat, lon})
	}
	gp.Points = pts
	return nil
}

// GeoShapeQuery models an Elasticsearch `geo_shape` query.
type GeoShapeQuery struct {
	Field          string         `json:"-"`
	Shape          map[string]any `json:"-"`
	IndexedShape   map[string]any `json:"-"`
	Relation       string         `json:"-"`
	IgnoreUnmapped bool           `json:"ignore_unmapped,omitempty"`
	Boost          *float64       `json:"boost,omitempty"`
	Name           string         `json:"_name,omitempty"`
}

func (gs *GeoShapeQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	if rawBoost, ok := rawMap["boost"]; ok {
		b, err := parseOptionalNonNegativeBoost(rawBoost)
		if err != nil {
			return err
		}
		gs.Boost = b
	}
	if rawName, ok := rawMap["_name"]; ok {
		var n string
		if err := json.Unmarshal(rawName, &n); err != nil {
			return fmt.Errorf("parsing_exception: [geo_shape] invalid [_name]")
		}
		gs.Name = n
	}
	if rawIU, ok := rawMap["ignore_unmapped"]; ok {
		var iu any
		if err := json.Unmarshal(rawIU, &iu); err != nil {
			return fmt.Errorf("parsing_exception: [geo_shape] invalid [ignore_unmapped]")
		}
		b, err := parseFlexibleBool(iu)
		if err != nil {
			return err
		}
		gs.IgnoreUnmapped = b
	}
	var fieldKeys []string
	for k := range rawMap {
		switch k {
		case "boost", "_name", "ignore_unmapped":
		default:
			fieldKeys = append(fieldKeys, k)
		}
	}
	if len(fieldKeys) != 1 {
		return fmt.Errorf("parsing_exception: [geo_shape] must specify exactly one field, got %d", len(fieldKeys))
	}
	gs.Field = fieldKeys[0]
	var specMap map[string]json.RawMessage
	if err := json.Unmarshal(rawMap[gs.Field], &specMap); err != nil {
		return fmt.Errorf("parsing_exception: [geo_shape] field [%s] must be an object", gs.Field)
	}
	for k := range specMap {
		switch k {
		case "shape", "indexed_shape", "relation", "ignore_unmapped", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [geo_shape] unknown field [%s]", k)
		}
	}
	var spec struct {
		Shape          json.RawMessage `json:"shape"`
		IndexedShape   map[string]any  `json:"indexed_shape"`
		Relation       string          `json:"relation"`
		IgnoreUnmapped any             `json:"ignore_unmapped"`
		Boost          json.RawMessage `json:"boost"`
		Name           string          `json:"_name"`
	}
	if err := json.Unmarshal(rawMap[gs.Field], &spec); err != nil {
		return fmt.Errorf("parsing_exception: [geo_shape] field [%s] must be an object", gs.Field)
	}
	if spec.IgnoreUnmapped != nil {
		b, err := parseFlexibleBool(spec.IgnoreUnmapped)
		if err != nil {
			return err
		}
		gs.IgnoreUnmapped = b
	}
	if len(spec.Boost) > 0 && gs.Boost == nil {
		b, err := parseOptionalNonNegativeBoost(spec.Boost)
		if err != nil {
			return err
		}
		gs.Boost = b
	}
	if spec.Name != "" && gs.Name == "" {
		gs.Name = spec.Name
	}
	shapeTrimmed := bytes.TrimSpace(spec.Shape)
	var shapeMap map[string]any
	if len(shapeTrimmed) > 0 && !bytes.Equal(shapeTrimmed, []byte("null")) {
		switch shapeTrimmed[0] {
		case '"':
			var wktStr string
			if err := json.Unmarshal(shapeTrimmed, &wktStr); err != nil {
				return fmt.Errorf("parsing_exception: [geo_shape] invalid WKT [shape]: %w", err)
			}
			parsedWKT, err := ParseWKTGeoShape(wktStr)
			if err != nil {
				return err
			}
			shapeMap = parsedWKT
		case '{':
			if err := json.Unmarshal(shapeTrimmed, &shapeMap); err != nil {
				return fmt.Errorf("parsing_exception: [geo_shape] invalid [shape]: %w", err)
			}
		default:
			return fmt.Errorf("parsing_exception: [geo_shape] [shape] must be an object or WKT string")
		}
	}
	if len(shapeMap) == 0 && len(spec.IndexedShape) == 0 {
		return fmt.Errorf("parsing_exception: [geo_shape] requires [shape] or [indexed_shape]")
	}
	if strings.TrimSpace(spec.Relation) != "" {
		rel := strings.ToUpper(strings.TrimSpace(spec.Relation))
		switch rel {
		case "INTERSECTS", "DISJOINT", "WITHIN", "CONTAINS":
			gs.Relation = rel
		default:
			return fmt.Errorf("parsing_exception: [geo_shape] invalid relation [%s]", spec.Relation)
		}
	} else {
		gs.Relation = "INTERSECTS"
	}
	gs.Shape = shapeMap
	gs.IndexedShape = spec.IndexedShape
	return nil
}

// ParseWKTGeoShape parses a WKT geometry string (`POINT`, `BBOX`/`ENVELOPE`, `LINESTRING`, `POLYGON`, `MULTIPOINT`, `MULTIPOLYGON`, `GEOMETRYCOLLECTION`) into a GeoJSON-like map.
func ParseWKTGeoShape(wkt string) (map[string]any, error) {
	s := strings.TrimSpace(wkt)
	openIdx := strings.IndexByte(s, '(')
	if openIdx <= 0 || !strings.HasSuffix(s, ")") {
		return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT shape [%s]", wkt)
	}
	geomType := strings.ToUpper(strings.TrimSpace(s[:openIdx]))
	inner := strings.TrimSpace(s[openIdx+1 : len(s)-1])
	parseCoordPair := func(pairStr string) ([]any, error) {
		fields := strings.Fields(strings.Trim(strings.TrimSpace(pairStr), "()"))
		if len(fields) < 2 || len(fields) > 3 {
			return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT coordinate pair [%s]", pairStr)
		}
		lon, err1 := strconv.ParseFloat(fields[0], 64)
		lat, err2 := strconv.ParseFloat(fields[1], 64)
		if err1 != nil || err2 != nil || math.IsNaN(lon) || math.IsNaN(lat) || math.IsInf(lon, 0) || math.IsInf(lat, 0) {
			return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT coordinate numbers [%s]", pairStr)
		}
		return []any{lon, lat}, nil
	}
	parseCoordList := func(listStr string) ([]any, error) {
		parts := strings.Split(listStr, ",")
		out := make([]any, 0, len(parts))
		for _, p := range parts {
			pair, err := parseCoordPair(p)
			if err != nil {
				return nil, err
			}
			out = append(out, pair)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("parsing_exception: [geo_shape] empty WKT coordinate list")
		}
		return out, nil
	}
	splitTopLevelGroups := func(str string) []string {
		var groups []string
		depth := 0
		start := 0
		for i := 0; i < len(str); i++ {
			switch str[i] {
			case '(':
				depth++
			case ')':
				depth--
			case ',':
				if depth == 0 {
					groups = append(groups, strings.TrimSpace(str[start:i]))
					start = i + 1
				}
			}
		}
		if last := strings.TrimSpace(str[start:]); last != "" {
			groups = append(groups, last)
		}
		return groups
	}
	switch geomType {
	case "POINT":
		pt, err := parseCoordPair(inner)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "point", "coordinates": pt}, nil
	case "BBOX", "ENVELOPE":
		parts := strings.Split(inner, ",")
		if len(parts) != 4 {
			return nil, fmt.Errorf("parsing_exception: [geo_shape] WKT %s requires 4 coordinates, got [%s]", geomType, wkt)
		}
		minLon, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
		maxLon, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		maxLat, err3 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		minLat, err4 := strconv.ParseFloat(strings.TrimSpace(parts[3]), 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT %s coordinates [%s]", geomType, wkt)
		}
		for _, f := range []float64{minLon, maxLon, maxLat, minLat} {
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT %s coordinate value [%v]", geomType, f)
			}
		}
		if minLon < -180 || minLon > 180 || maxLon < -180 || maxLon > 180 || maxLat < -90 || maxLat > 90 || minLat < -90 || minLat > 90 {
			return nil, fmt.Errorf("parsing_exception: [geo_shape] WKT %s coordinates out of bounds [%s]", geomType, wkt)
		}
		if maxLat < minLat {
			return nil, fmt.Errorf("parsing_exception: [geo_shape] WKT %s maxLat [%v] must be >= minLat [%v]", geomType, maxLat, minLat)
		}
		return map[string]any{
			"type":        "envelope",
			"coordinates": []any{[]any{minLon, maxLat}, []any{maxLon, minLat}},
		}, nil
	case "LINESTRING":
		coords, err := parseCoordList(inner)
		if err != nil || len(coords) < 2 {
			return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT LINESTRING [%s]", wkt)
		}
		return map[string]any{"type": "linestring", "coordinates": coords}, nil
	case "MULTIPOINT":
		coords, err := parseCoordList(inner)
		if err != nil {
			return nil, err
		}
		return map[string]any{"type": "multipoint", "coordinates": coords}, nil
	case "POLYGON":
		ringStrs := splitTopLevelGroups(inner)
		rings := make([]any, 0, len(ringStrs))
		for _, rs := range ringStrs {
			rsTrim := strings.TrimSpace(rs)
			if !strings.HasPrefix(rsTrim, "(") || !strings.HasSuffix(rsTrim, ")") {
				return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT POLYGON ring [%s]", rs)
			}
			ringCoords, err := parseCoordList(rsTrim[1 : len(rsTrim)-1])
			if err != nil || len(ringCoords) < 3 {
				return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT POLYGON coordinates [%s]", wkt)
			}
			rings = append(rings, ringCoords)
		}
		if len(rings) == 0 {
			return nil, fmt.Errorf("parsing_exception: [geo_shape] empty WKT POLYGON [%s]", wkt)
		}
		return map[string]any{"type": "polygon", "coordinates": rings}, nil
	case "MULTIPOLYGON":
		polyStrs := splitTopLevelGroups(inner)
		polys := make([]any, 0, len(polyStrs))
		for _, ps := range polyStrs {
			psTrim := strings.TrimSpace(ps)
			if !strings.HasPrefix(psTrim, "(") || !strings.HasSuffix(psTrim, ")") {
				return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT MULTIPOLYGON element [%s]", ps)
			}
			ringStrs := splitTopLevelGroups(psTrim[1 : len(psTrim)-1])
			rings := make([]any, 0, len(ringStrs))
			for _, rs := range ringStrs {
				rsTrim := strings.TrimSpace(rs)
				if !strings.HasPrefix(rsTrim, "(") || !strings.HasSuffix(rsTrim, ")") {
					return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT MULTIPOLYGON ring [%s]", rs)
				}
				ringCoords, err := parseCoordList(rsTrim[1 : len(rsTrim)-1])
				if err != nil || len(ringCoords) < 3 {
					return nil, fmt.Errorf("parsing_exception: [geo_shape] invalid WKT MULTIPOLYGON coordinates [%s]", wkt)
				}
				rings = append(rings, ringCoords)
			}
			polys = append(polys, rings)
		}
		return map[string]any{"type": "multipolygon", "coordinates": polys}, nil
	case "GEOMETRYCOLLECTION":
		subStrs := splitTopLevelGroups(inner)
		geoms := make([]any, 0, len(subStrs))
		for _, sub := range subStrs {
			g, err := ParseWKTGeoShape(sub)
			if err != nil {
				return nil, err
			}
			geoms = append(geoms, g)
		}
		return map[string]any{"type": "geometrycollection", "geometries": geoms}, nil
	default:
		return nil, fmt.Errorf("parsing_exception: [geo_shape] unsupported WKT shape type [%s]", geomType)
	}
}

// WrapperQuery models an ES `wrapper` query (`{"wrapper": {"query": "eyJ..."}}`).
type WrapperQuery struct {
	Query   string   `json:"query"`
	Decoded *Query   `json:"-"`
	Boost   *float64 `json:"boost,omitempty"`
	Name    string   `json:"_name,omitempty"`
}

func (wq *WrapperQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "query", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [wrapper] unknown field [%s]", k)
		}
	}
	var raw struct {
		Query string          `json:"query"`
		Boost json.RawMessage `json:"boost"`
		Name  string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	qStr := strings.TrimSpace(raw.Query)
	if qStr == "" {
		return fmt.Errorf("parsing_exception: [wrapper] requires non-empty [query]")
	}
	decodedBytes, err := base64.StdEncoding.DecodeString(qStr)
	if err != nil {
		var err2 error
		decodedBytes, err2 = base64.RawStdEncoding.DecodeString(qStr)
		if err2 != nil {
			return fmt.Errorf("parsing_exception: [wrapper] failed to base64 decode [query]: %w", err)
		}
	}
	decTrimmed := bytes.TrimSpace(decodedBytes)
	if len(decTrimmed) == 0 || decTrimmed[0] != '{' {
		return fmt.Errorf("parsing_exception: [wrapper] decoded query must be a JSON object")
	}
	var inner Query
	if err := json.Unmarshal(decTrimmed, &inner); err != nil {
		return fmt.Errorf("parsing_exception: wrapper query decoded payload is invalid query JSON: %w", err)
	}
	wq.Query = qStr
	wq.Decoded = &inner
	wq.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		wq.Boost = b
	}
	return nil
}

// PinnedQuery models an ES `pinned` query (`{"pinned": {"ids": [...], "organic": {...}}}`).
type PinnedQuery struct {
	IDs                 []string         `json:"ids,omitempty"`
	Docs                []map[string]any `json:"docs,omitempty"`
	Organic             *Query           `json:"organic,omitempty"`
	Boost               *float64         `json:"boost,omitempty"`
	Name                string           `json:"_name,omitempty"`
	HasDocsMissingIndex bool             `json:"-"`
}

func (pq *PinnedQuery) EffectiveIDs() []string {
	if pq == nil {
		return nil
	}
	out := make([]string, 0, len(pq.IDs)+len(pq.Docs))
	out = append(out, pq.IDs...)
	for _, d := range pq.Docs {
		if idVal, ok := d["_id"]; ok && idVal != nil {
			s := strings.TrimSpace(fmt.Sprintf("%v", idVal))
			if s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// PinnedDoc models an item in a `pinned` query's `docs` array.
type PinnedDoc struct {
	Index    string `json:"_index,omitempty"`
	ID       string `json:"_id"`
	Type     string `json:"_type,omitempty"`
	HasIndex bool   `json:"-"`
}

func (d *PinnedDoc) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("parsing_exception: [pinned] doc cannot be null")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "_index", "_id", "_type":
		default:
			return fmt.Errorf("parsing_exception: [pinned.docs] unknown field [%s]", k)
		}
	}
	var raw struct {
		ID   any    `json:"_id"`
		Type string `json:"_type"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	d.HasIndex = false
	d.Index = ""
	if rawIdx, hasIdx := rawMap["_index"]; hasIdx {
		idxTrim := bytes.TrimSpace(rawIdx)
		var idxStr string
		if len(idxTrim) == 0 || bytes.Equal(idxTrim, []byte("null")) || json.Unmarshal(idxTrim, &idxStr) != nil {
			return fmt.Errorf("parsing_exception: [pinned.docs] [_index] must be a string")
		}
		if strings.TrimSpace(idxStr) == "" {
			return fmt.Errorf("parsing_exception: [pinned.docs] [_index] must not be empty")
		}
		d.Index = strings.TrimSpace(idxStr)
		d.HasIndex = true
	}
	if raw.ID == nil {
		return fmt.Errorf("parsing_exception: [pinned.docs] [_id] must not be null or empty")
	}
	switch v := raw.ID.(type) {
	case string:
		d.ID = strings.TrimSpace(v)
	case float64, int, int64, json.Number:
		d.ID = strings.TrimSpace(fmt.Sprintf("%v", v))
	default:
		return fmt.Errorf("parsing_exception: [pinned.docs] [_id] must be a string")
	}
	if d.ID == "" {
		return fmt.Errorf("parsing_exception: [pinned.docs] [_id] must not be empty")
	}
	d.Type = raw.Type
	return nil
}

func (pq *PinnedQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "ids", "docs", "organic", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [pinned] unknown field [%s]", k)
		}
	}
	_, hasIDs := rawMap["ids"]
	_, hasDocs := rawMap["docs"]
	if hasIDs && hasDocs {
		return fmt.Errorf("parsing_exception: [pinned] cannot specify both [ids] and [docs]")
	}
	hasDocsMissingIndex := false
	if hasDocs {
		var pDocs []PinnedDoc
		if err := json.Unmarshal(rawMap["docs"], &pDocs); err != nil {
			return err
		}
		for _, pd := range pDocs {
			if !pd.HasIndex {
				hasDocsMissingIndex = true
				break
			}
		}
	}
	var raw struct {
		IDs     any              `json:"ids"`
		Docs    []map[string]any `json:"docs"`
		Organic *Query           `json:"organic"`
		Boost   json.RawMessage  `json:"boost"`
		Name    string           `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if raw.Organic == nil {
		return fmt.Errorf("parsing_exception: [pinned] requires [organic] query")
	}
	if raw.IDs != nil {
		ids, err := parseFlexibleStringSlice(raw.IDs)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if strings.TrimSpace(id) == "" {
				return fmt.Errorf("parsing_exception: [pinned] [ids] cannot contain empty strings")
			}
		}
		pq.IDs = ids
	}
	pq.Docs = raw.Docs
	pq.Organic = raw.Organic
	pq.Name = raw.Name
	pq.HasDocsMissingIndex = hasDocsMissingIndex
	if len(pq.EffectiveIDs()) == 0 {
		return fmt.Errorf("parsing_exception: [pinned] requires non-empty [ids] or [docs]")
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		pq.Boost = b
	}
	return nil
}

// MoreLikeThisQuery models an ES `more_like_this` query.
type MoreLikeThisQuery struct {
	Fields                 []string         `json:"fields,omitempty"`
	Like                   any              `json:"like,omitempty"`
	LikeText               string           `json:"like_text,omitempty"`
	Ids                    []string         `json:"ids,omitempty"`
	Docs                   []map[string]any `json:"docs,omitempty"`
	Unlike                 any              `json:"unlike,omitempty"`
	MinTermFreq            int              `json:"min_term_freq,omitempty"`
	MaxQueryTerms          int              `json:"max_query_terms,omitempty"`
	MinDocFreq             int              `json:"min_doc_freq,omitempty"`
	MaxDocFreq             int              `json:"max_doc_freq,omitempty"`
	MinWordLength          int              `json:"min_word_length,omitempty"`
	MaxWordLength          int              `json:"max_word_length,omitempty"`
	StopWords              []string         `json:"stop_words,omitempty"`
	Analyzer               string           `json:"analyzer,omitempty"`
	MinimumShouldMatch     any              `json:"minimum_should_match,omitempty"`
	BoostTerms             float64          `json:"boost_terms,omitempty"`
	Include                bool             `json:"include,omitempty"`
	FailOnUnsupportedField *bool            `json:"fail_on_unsupported_field,omitempty"`
	Boost                  *float64         `json:"boost,omitempty"`
	Name                   string           `json:"_name,omitempty"`
}

func validateMoreLikeThisDocMap(m map[string]any, fieldName string) error {
	if len(m) == 0 {
		return fmt.Errorf("parsing_exception: [more_like_this] [%s] document item cannot be empty", fieldName)
	}
	hasID := false
	hasDoc := false
	for k, v := range m {
		switch k {
		case "_index", "_type", "fields", "per_field_analyzer":
		case "_routing", "routing":
			if v != nil {
				if isNonScalarOrNullValue(v) {
					return fmt.Errorf("parsing_exception: [more_like_this] [%s] [%s] must be a scalar", fieldName, k)
				}
				m[k] = formatFlexibleScalarString(v)
			}
		case "_id", "id":
			if v != nil {
				if isNonScalarOrNullValue(v) {
					return fmt.Errorf("parsing_exception: [more_like_this] [%s] [%s] must be a string", fieldName, k)
				}
				s := formatFlexibleScalarString(v)
				m["_id"] = s
				if strings.TrimSpace(s) != "" {
					hasID = true
				}
			}
		case "doc", "_source":
			if v != nil {
				docMap, ok := v.(map[string]any)
				if !ok {
					return fmt.Errorf("parsing_exception: [more_like_this] [%s] [%s] must be an object", fieldName, k)
				}
				if len(docMap) > 0 {
					hasDoc = true
				}
			}
		default:
			return fmt.Errorf("parsing_exception: [more_like_this] [%s] unknown document field [%s]", fieldName, k)
		}
	}
	if !hasID && !hasDoc {
		return fmt.Errorf("parsing_exception: [more_like_this] [%s] document must specify [_id] or [doc]/[_source]", fieldName)
	}
	return nil
}

func validateMoreLikeThisLikeArg(val any, fieldName string) error {
	if val == nil {
		return fmt.Errorf("parsing_exception: [more_like_this] [%s] cannot be null", fieldName)
	}
	switch v := val.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("parsing_exception: [more_like_this] [%s] text cannot be empty", fieldName)
		}
		return nil
	case map[string]any:
		return validateMoreLikeThisDocMap(v, fieldName)
	case []any:
		if len(v) == 0 {
			return fmt.Errorf("parsing_exception: [more_like_this] [%s] array cannot be empty", fieldName)
		}
		for _, elem := range v {
			switch item := elem.(type) {
			case string:
				if strings.TrimSpace(item) == "" {
					return fmt.Errorf("parsing_exception: [more_like_this] [%s] item text cannot be empty", fieldName)
				}
			case map[string]any:
				if err := validateMoreLikeThisDocMap(item, fieldName); err != nil {
					return err
				}
			default:
				return fmt.Errorf("parsing_exception: [more_like_this] [%s] item must be a string or document object", fieldName)
			}
		}
		return nil
	default:
		return fmt.Errorf("parsing_exception: [more_like_this] [%s] must be a string, object, or array", fieldName)
	}
}

func (mlt *MoreLikeThisQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "fields", "like", "like_text", "ids", "docs", "unlike", "min_term_freq", "max_query_terms", "min_doc_freq", "max_doc_freq",
			"min_word_length", "max_word_length", "stop_words", "analyzer", "minimum_should_match",
			"boost_terms", "include", "fail_on_unsupported_field", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [more_like_this] unknown field [%s]", k)
		}
	}
	_, hasLike := rawMap["like"]
	_, hasLikeText := rawMap["like_text"]
	_, hasIds := rawMap["ids"]
	_, hasDocs := rawMap["docs"]
	if !hasLike && !hasLikeText && !hasIds && !hasDocs {
		return fmt.Errorf("parsing_exception: [more_like_this] requires [like]")
	}
	type plain MoreLikeThisQuery
	var raw struct {
		plain
		Fields                 any             `json:"fields"`
		Ids                    any             `json:"ids"`
		StopWords              any             `json:"stop_words"`
		FailOnUnsupportedField any             `json:"fail_on_unsupported_field"`
		Boost                  json.RawMessage `json:"boost"`
	}
	if err := unmarshalPreservingLargeInts(trimmed, &raw); err != nil {
		return err
	}
	*mlt = MoreLikeThisQuery(raw.plain)
	if mlt.MinTermFreq < 0 {
		return fmt.Errorf("illegal_argument_exception: [more_like_this] [min_term_freq] must be >= 0")
	}
	if mlt.MaxQueryTerms < 0 {
		return fmt.Errorf("illegal_argument_exception: [more_like_this] [max_query_terms] must be >= 0")
	}
	if mlt.MinDocFreq < 0 {
		return fmt.Errorf("illegal_argument_exception: [more_like_this] [min_doc_freq] must be >= 0")
	}
	if mlt.MaxDocFreq < 0 {
		return fmt.Errorf("illegal_argument_exception: [more_like_this] [max_doc_freq] must be >= 0")
	}
	if mlt.MaxDocFreq > 0 && mlt.MinDocFreq > mlt.MaxDocFreq {
		return fmt.Errorf("illegal_argument_exception: [more_like_this] [min_doc_freq] cannot be greater than [max_doc_freq]")
	}
	if mlt.MinWordLength < 0 {
		return fmt.Errorf("illegal_argument_exception: [more_like_this] [min_word_length] must be >= 0")
	}
	if mlt.MaxWordLength < 0 {
		return fmt.Errorf("illegal_argument_exception: [more_like_this] [max_word_length] must be >= 0")
	}
	if mlt.MaxWordLength > 0 && mlt.MinWordLength > mlt.MaxWordLength {
		return fmt.Errorf("illegal_argument_exception: [more_like_this] [min_word_length] cannot be greater than [max_word_length]")
	}
	if hasLike {
		if err := validateMoreLikeThisLikeArg(mlt.Like, "like"); err != nil {
			return err
		}
	}
	if hasLikeText && strings.TrimSpace(mlt.LikeText) == "" {
		return fmt.Errorf("parsing_exception: [more_like_this] [like_text] cannot be empty")
	}
	if _, hasUnlike := rawMap["unlike"]; hasUnlike {
		if err := validateMoreLikeThisLikeArg(mlt.Unlike, "unlike"); err != nil {
			return err
		}
	}
	if raw.Fields != nil {
		fields, err := parseFlexibleStringSlice(raw.Fields)
		if err != nil {
			return err
		}
		mlt.Fields = fields
	}
	if raw.Ids != nil {
		ids, err := parseFlexibleScalarIDSlice(raw.Ids, "[more_like_this] [ids]")
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return fmt.Errorf("parsing_exception: [more_like_this] [ids] cannot be empty")
		}
		for _, id := range ids {
			if strings.TrimSpace(id) == "" {
				return fmt.Errorf("parsing_exception: [more_like_this] [ids] cannot contain empty strings")
			}
		}
		mlt.Ids = ids
	}
	if hasDocs {
		if len(mlt.Docs) == 0 {
			return fmt.Errorf("parsing_exception: [more_like_this] [docs] cannot be empty")
		}
		for _, doc := range mlt.Docs {
			if err := validateMoreLikeThisDocMap(doc, "docs"); err != nil {
				return err
			}
		}
	}
	if raw.StopWords != nil {
		sw, err := parseFlexibleStringSlice(raw.StopWords)
		if err != nil {
			return err
		}
		mlt.StopWords = sw
	}
	if raw.FailOnUnsupportedField != nil {
		b, err := parseFlexibleBool(raw.FailOnUnsupportedField)
		if err != nil {
			return err
		}
		mlt.FailOnUnsupportedField = &b
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		mlt.Boost = b
	}
	if err := ValidateMinimumShouldMatch(mlt.MinimumShouldMatch); err != nil {
		return err
	}
	return nil
}

// IntervalsRule models a rule in an ES `intervals` query.
type IntervalsRule struct {
	Match    *IntervalsMatch    `json:"match,omitempty"`
	Prefix   *IntervalsPrefix   `json:"prefix,omitempty"`
	Wildcard *IntervalsWildcard `json:"wildcard,omitempty"`
	Fuzzy    *IntervalsFuzzy    `json:"fuzzy,omitempty"`
	AllOf    *IntervalsAllOf    `json:"all_of,omitempty"`
	AnyOf    *IntervalsAnyOf    `json:"any_of,omitempty"`
	Boost    *float64           `json:"boost,omitempty"`
}

type IntervalsMatch struct {
	Query    string           `json:"query"`
	MaxGaps  *int             `json:"max_gaps,omitempty"`
	Ordered  bool             `json:"ordered,omitempty"`
	Analyzer string           `json:"analyzer,omitempty"`
	Filter   *IntervalsFilter `json:"filter,omitempty"`
	UseField string           `json:"use_field,omitempty"`
}

func (im *IntervalsMatch) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "query", "max_gaps", "ordered", "analyzer", "filter", "use_field":
		default:
			return fmt.Errorf("parsing_exception: [intervals.match] unknown field [%s]", k)
		}
	}
	type plain IntervalsMatch
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Query) == "" {
		return fmt.Errorf("parsing_exception: [intervals.match] requires non-empty [query]")
	}
	if p.MaxGaps != nil && *p.MaxGaps < -1 {
		return fmt.Errorf("illegal_argument_exception: [intervals.match] [max_gaps] must be >= -1, got [%d]", *p.MaxGaps)
	}
	*im = IntervalsMatch(p)
	return nil
}

type IntervalsPrefix struct {
	Prefix   string           `json:"prefix"`
	Analyzer string           `json:"analyzer,omitempty"`
	Filter   *IntervalsFilter `json:"filter,omitempty"`
	UseField string           `json:"use_field,omitempty"`
}

func (ip *IntervalsPrefix) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "prefix", "analyzer", "filter", "use_field":
		default:
			return fmt.Errorf("parsing_exception: [intervals.prefix] unknown field [%s]", k)
		}
	}
	type plain IntervalsPrefix
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Prefix) == "" {
		return fmt.Errorf("parsing_exception: [intervals.prefix] requires non-empty [prefix]")
	}
	*ip = IntervalsPrefix(p)
	return nil
}

type IntervalsWildcard struct {
	Pattern  string           `json:"pattern"`
	Analyzer string           `json:"analyzer,omitempty"`
	Filter   *IntervalsFilter `json:"filter,omitempty"`
	UseField string           `json:"use_field,omitempty"`
}

func (iw *IntervalsWildcard) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "pattern", "analyzer", "filter", "use_field":
		default:
			return fmt.Errorf("parsing_exception: [intervals.wildcard] unknown field [%s]", k)
		}
	}
	type plain IntervalsWildcard
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Pattern) == "" {
		return fmt.Errorf("parsing_exception: [intervals.wildcard] requires non-empty [pattern]")
	}
	*iw = IntervalsWildcard(p)
	return nil
}

type IntervalsFuzzy struct {
	Term           string           `json:"term"`
	PrefixLength   int              `json:"prefix_length,omitempty"`
	Transpositions *bool            `json:"transpositions,omitempty"`
	Fuzziness      any              `json:"fuzziness,omitempty"`
	Analyzer       string           `json:"analyzer,omitempty"`
	Filter         *IntervalsFilter `json:"filter,omitempty"`
	UseField       string           `json:"use_field,omitempty"`
}

func (ifz *IntervalsFuzzy) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "term", "prefix_length", "transpositions", "fuzziness", "analyzer", "filter", "use_field":
		default:
			return fmt.Errorf("parsing_exception: [intervals.fuzzy] unknown field [%s]", k)
		}
	}
	type plain IntervalsFuzzy
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Term) == "" {
		return fmt.Errorf("parsing_exception: [intervals.fuzzy] requires non-empty [term]")
	}
	if p.PrefixLength < 0 {
		return fmt.Errorf("parsing_exception: [intervals.fuzzy] [prefix_length] must be >= 0")
	}
	if err := validateFuzzinessValue(p.Fuzziness, "intervals.fuzzy"); err != nil {
		return err
	}
	*ifz = IntervalsFuzzy(p)
	return nil
}

type IntervalsAllOf struct {
	Intervals []IntervalsRule  `json:"intervals"`
	MaxGaps   *int             `json:"max_gaps,omitempty"`
	Ordered   bool             `json:"ordered,omitempty"`
	Filter    *IntervalsFilter `json:"filter,omitempty"`
}

func (ia *IntervalsAllOf) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "intervals", "max_gaps", "ordered", "filter":
		default:
			return fmt.Errorf("parsing_exception: [intervals.all_of] unknown field [%s]", k)
		}
	}
	type plain IntervalsAllOf
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if len(p.Intervals) == 0 {
		return fmt.Errorf("parsing_exception: [intervals.all_of] requires non-empty [intervals]")
	}
	if p.MaxGaps != nil && *p.MaxGaps < -1 {
		return fmt.Errorf("illegal_argument_exception: [intervals.all_of] [max_gaps] must be >= -1, got [%d]", *p.MaxGaps)
	}
	*ia = IntervalsAllOf(p)
	return nil
}

type IntervalsAnyOf struct {
	Intervals []IntervalsRule  `json:"intervals"`
	Filter    *IntervalsFilter `json:"filter,omitempty"`
}

func (iao *IntervalsAnyOf) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "intervals", "filter":
		default:
			return fmt.Errorf("parsing_exception: [intervals.any_of] unknown field [%s]", k)
		}
	}
	type plain IntervalsAnyOf
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if len(p.Intervals) == 0 {
		return fmt.Errorf("parsing_exception: [intervals.any_of] requires non-empty [intervals]")
	}
	*iao = IntervalsAnyOf(p)
	return nil
}

type IntervalsFilterSpec = IntervalsFilter

type IntervalsFilter struct {
	After          *IntervalsRule `json:"after,omitempty"`
	Before         *IntervalsRule `json:"before,omitempty"`
	ContainedBy    *IntervalsRule `json:"contained_by,omitempty"`
	Containing     *IntervalsRule `json:"containing,omitempty"`
	NotContainedBy *IntervalsRule `json:"not_contained_by,omitempty"`
	NotContaining  *IntervalsRule `json:"not_containing,omitempty"`
	NotOverlapping *IntervalsRule `json:"not_overlapping,omitempty"`
	Overlapping    *IntervalsRule `json:"overlapping,omitempty"`
	Script         *ScriptSpec    `json:"script,omitempty"`
}

func (ifl *IntervalsFilter) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	ruleCount := 0
	for k := range rawMap {
		switch k {
		case "after", "before", "contained_by", "containing",
			"not_contained_by", "not_containing", "not_overlapping", "overlapping", "script":
			ruleCount++
		default:
			return fmt.Errorf("parsing_exception: [intervals.filter] unknown field [%s]", k)
		}
	}
	if ruleCount == 0 {
		return fmt.Errorf("parsing_exception: [intervals.filter] requires a filter rule or [script]")
	}
	if rawScript, hasScript := rawMap["script"]; hasScript {
		st := bytes.TrimSpace(rawScript)
		if len(st) == 0 || bytes.Equal(st, []byte("null")) {
			return fmt.Errorf("parsing_exception: [intervals.filter] [script] cannot be null")
		}
	}
	type plain IntervalsFilter
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	*ifl = IntervalsFilter(p)
	return nil
}

func (ir *IntervalsRule) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	ruleCount := 0
	for k := range rawMap {
		switch k {
		case "match", "prefix", "wildcard", "fuzzy", "all_of", "any_of":
			ruleCount++
		case "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [intervals] unknown rule [%s]", k)
		}
	}
	if ruleCount != 1 {
		return fmt.Errorf("parsing_exception: [intervals] rule must specify exactly one of match, prefix, wildcard, fuzzy, all_of, or any_of")
	}
	type plain IntervalsRule
	var raw struct {
		plain
		Boost json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	*ir = IntervalsRule(raw.plain)
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		ir.Boost = b
	}
	return nil
}

// SpanNearQuery models an ES `span_near` query.
type SpanNearQuery struct {
	Clauses []Query  `json:"clauses"`
	Slop    int      `json:"slop,omitempty"`
	InOrder *bool    `json:"in_order,omitempty"`
	Boost   *float64 `json:"boost,omitempty"`
	Name    string   `json:"_name,omitempty"`
}

func (sn *SpanNearQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "clauses", "slop", "in_order", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [span_near] unknown field [%s]", k)
		}
	}
	var raw struct {
		Clauses []Query         `json:"clauses"`
		Slop    int             `json:"slop"`
		InOrder any             `json:"in_order"`
		Boost   json.RawMessage `json:"boost"`
		Name    string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if len(raw.Clauses) == 0 {
		return fmt.Errorf("parsing_exception: [span_near] clauses must contain at least 1 clause")
	}
	if raw.Slop < 0 {
		return fmt.Errorf("parsing_exception: [span_near] slop must be >= 0")
	}
	sn.Clauses = raw.Clauses
	sn.Slop = raw.Slop
	sn.Name = raw.Name
	if raw.InOrder != nil {
		b, err := parseFlexibleBool(raw.InOrder)
		if err != nil {
			return fmt.Errorf("parsing_exception: [span_near] in_order %w", err)
		}
		sn.InOrder = &b
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		sn.Boost = b
	}
	return nil
}

// SpanOrQuery models an ES `span_or` query.
type SpanOrQuery struct {
	Clauses []Query  `json:"clauses"`
	Boost   *float64 `json:"boost,omitempty"`
	Name    string   `json:"_name,omitempty"`
}

func (so *SpanOrQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "clauses", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [span_or] unknown field [%s]", k)
		}
	}
	rawClauses, hasClauses := rawMap["clauses"]
	if !hasClauses || len(bytes.TrimSpace(rawClauses)) == 0 || bytes.Equal(bytes.TrimSpace(rawClauses), []byte("null")) {
		return fmt.Errorf("parsing_exception: [span_or] missing required [clauses] field")
	}
	var raw struct {
		Clauses []Query         `json:"clauses"`
		Boost   json.RawMessage `json:"boost"`
		Name    string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	so.Clauses = raw.Clauses
	so.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		so.Boost = b
	}
	return nil
}

// SpanNotQuery models an ES `span_not` query.
type SpanNotQuery struct {
	Include *Query   `json:"include"`
	Exclude *Query   `json:"exclude"`
	Pre     int      `json:"pre,omitempty"`
	Post    int      `json:"post,omitempty"`
	Dist    int      `json:"dist,omitempty"`
	Boost   *float64 `json:"boost,omitempty"`
	Name    string   `json:"_name,omitempty"`
}

func (sn *SpanNotQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "include", "exclude", "pre", "post", "dist", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [span_not] unknown field [%s]", k)
		}
	}
	var raw struct {
		Include *Query          `json:"include"`
		Exclude *Query          `json:"exclude"`
		Pre     int             `json:"pre"`
		Post    int             `json:"post"`
		Dist    int             `json:"dist"`
		Boost   json.RawMessage `json:"boost"`
		Name    string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if raw.Include == nil || raw.Exclude == nil {
		return fmt.Errorf("parsing_exception: [span_not] requires both [include] and [exclude] clauses")
	}
	if raw.Pre < 0 || raw.Post < 0 || raw.Dist < 0 {
		return fmt.Errorf("parsing_exception: [span_not] pre, post, and dist must be >= 0")
	}
	sn.Include = raw.Include
	sn.Exclude = raw.Exclude
	sn.Pre = raw.Pre
	sn.Post = raw.Post
	sn.Dist = raw.Dist
	sn.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		sn.Boost = b
	}
	return nil
}

// SpanFirstQuery models an ES `span_first` query.
type SpanFirstQuery struct {
	Match *Query   `json:"match"`
	End   int      `json:"end"`
	Boost *float64 `json:"boost,omitempty"`
	Name  string   `json:"_name,omitempty"`
}

func (sf *SpanFirstQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "match", "end", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [span_first] unknown field [%s]", k)
		}
	}
	var raw struct {
		Match *Query          `json:"match"`
		End   int             `json:"end"`
		Boost json.RawMessage `json:"boost"`
		Name  string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if raw.Match == nil {
		return fmt.Errorf("parsing_exception: [span_first] requires [match] clause")
	}
	if raw.End <= 0 {
		return fmt.Errorf("parsing_exception: [span_first] end must be > 0")
	}
	sf.Match = raw.Match
	sf.End = raw.End
	sf.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		sf.Boost = b
	}
	return nil
}

// SpanMultiQuery models an ES `span_multi` query (`{"span_multi": {"match": {"prefix": ...}}}`).
type SpanMultiQuery struct {
	Match *Query   `json:"match"`
	Boost *float64 `json:"boost,omitempty"`
	Name  string   `json:"_name,omitempty"`
}

func (sm *SpanMultiQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "match", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [span_multi] unknown field [%s]", k)
		}
	}
	var raw struct {
		Match *Query          `json:"match"`
		Boost json.RawMessage `json:"boost"`
		Name  string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if raw.Match == nil {
		return fmt.Errorf("parsing_exception: [span_multi] requires [match] clause")
	}
	if len(raw.Match.Prefix) == 0 && len(raw.Match.Wildcard) == 0 && len(raw.Match.Regexp) == 0 && len(raw.Match.Fuzzy) == 0 && len(raw.Match.Range) == 0 {
		return fmt.Errorf("parsing_exception: [span_multi] match must be a multi-term query (prefix, wildcard, regexp, fuzzy, or range)")
	}
	sm.Match = raw.Match
	sm.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		sm.Boost = b
	}
	return nil
}

// SpanPairQuery models an ES `span_containing` or `span_within` query.
type SpanPairQuery struct {
	Little *Query   `json:"little"`
	Big    *Query   `json:"big"`
	Boost  *float64 `json:"boost,omitempty"`
	Name   string   `json:"_name,omitempty"`
}

func (sp *SpanPairQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "little", "big", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [span_pair] unknown field [%s]", k)
		}
	}
	var raw struct {
		Little *Query          `json:"little"`
		Big    *Query          `json:"big"`
		Boost  json.RawMessage `json:"boost"`
		Name   string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if raw.Little == nil || raw.Big == nil {
		return fmt.Errorf("parsing_exception: [span_pair] requires both [little] and [big] clauses")
	}
	sp.Little = raw.Little
	sp.Big = raw.Big
	sp.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		sp.Boost = b
	}
	return nil
}

// FieldMaskingSpanQuery models an ES `field_masking_span` query.
type FieldMaskingSpanQuery struct {
	Query *Query   `json:"query"`
	Field string   `json:"field"`
	Boost *float64 `json:"boost,omitempty"`
	Name  string   `json:"_name,omitempty"`
}

func (fm *FieldMaskingSpanQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "query", "field", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [field_masking_span] unknown field [%s]", k)
		}
	}
	var raw struct {
		Query *Query          `json:"query"`
		Field string          `json:"field"`
		Boost json.RawMessage `json:"boost"`
		Name  string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if raw.Query == nil || strings.TrimSpace(raw.Field) == "" {
		return fmt.Errorf("parsing_exception: [field_masking_span] requires both [query] and non-empty [field]")
	}
	fm.Query = raw.Query
	fm.Field = raw.Field
	fm.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		fm.Boost = b
	}
	return nil
}

// RankFeatureQuery models an ES `rank_feature` query.
type RankFeatureQuery struct {
	Field      string         `json:"field"`
	Boost      *float64       `json:"boost,omitempty"`
	Saturation map[string]any `json:"saturation,omitempty"`
	Log        map[string]any `json:"log,omitempty"`
	Sigmoid    map[string]any `json:"sigmoid,omitempty"`
	Linear     map[string]any `json:"linear,omitempty"`
	Name       string         `json:"_name,omitempty"`
}

func parseStrictPositiveNumber(raw json.RawMessage, errCtx string) (float64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
	}
	var v float64
	if err := json.Unmarshal(trimmed, &v); err != nil || v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
	}
	return v, nil
}

func validatePositiveScaleOrPivot(val any, errCtx string) error {
	if val == nil {
		return fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
	}
	switch v := val.(type) {
	case float64:
		if v <= 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
		}
		return nil
	case int:
		if v <= 0 {
			return fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
		}
		return nil
	case int64:
		if v <= 0 {
			return fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
		}
		return nil
	case json.Number:
		f, err := v.Float64()
		if err != nil || f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
		}
		return nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" || strings.HasPrefix(s, "-") {
			return fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
		}
		numEnd := 0
		for numEnd < len(s) && ((s[numEnd] >= '0' && s[numEnd] <= '9') || s[numEnd] == '.' || s[numEnd] == '+') {
			numEnd++
		}
		if numEnd == 0 {
			return fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
		}
		f, err := strconv.ParseFloat(s[:numEnd], 64)
		if err != nil || f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
		}
		return nil
	default:
		return fmt.Errorf("parsing_exception: %s must be > 0", errCtx)
	}
}

func validateNonNegativeOffset(val any, errCtx string) error {
	if val == nil {
		return nil
	}
	switch v := val.(type) {
	case float64:
		if v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("parsing_exception: %s must be >= 0", errCtx)
		}
		return nil
	case int:
		if v < 0 {
			return fmt.Errorf("parsing_exception: %s must be >= 0", errCtx)
		}
		return nil
	case int64:
		if v < 0 {
			return fmt.Errorf("parsing_exception: %s must be >= 0", errCtx)
		}
		return nil
	case json.Number:
		f, err := v.Float64()
		if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("parsing_exception: %s must be >= 0", errCtx)
		}
		return nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" || strings.HasPrefix(s, "-") {
			return fmt.Errorf("parsing_exception: %s must be >= 0", errCtx)
		}
		numEnd := 0
		for numEnd < len(s) && ((s[numEnd] >= '0' && s[numEnd] <= '9') || s[numEnd] == '.' || s[numEnd] == '+') {
			numEnd++
		}
		if numEnd == 0 {
			return fmt.Errorf("parsing_exception: %s must be >= 0", errCtx)
		}
		f, err := strconv.ParseFloat(s[:numEnd], 64)
		if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("parsing_exception: %s must be >= 0", errCtx)
		}
		return nil
	default:
		return fmt.Errorf("parsing_exception: %s must be >= 0", errCtx)
	}
}

func validateOriginValue(origin any, errCtx string) error {
	if origin == nil {
		return fmt.Errorf("parsing_exception: %s [origin] cannot be null", errCtx)
	}
	switch ov := origin.(type) {
	case string:
		if strings.TrimSpace(ov) == "" {
			return fmt.Errorf("parsing_exception: %s [origin] cannot be empty", errCtx)
		}
		return nil
	case float64, int, int64, json.Number:
		return nil
	case bool:
		return fmt.Errorf("parsing_exception: %s [origin] cannot be a boolean", errCtx)
	case []any:
		if len(ov) != 2 {
			return fmt.Errorf("parsing_exception: %s [origin] array must have 2 elements", errCtx)
		}
		if _, _, err := ParseGeoPoint(ov); err != nil {
			return fmt.Errorf("parsing_exception: %s invalid [origin]: %w", errCtx, err)
		}
		return nil
	case map[string]any:
		if len(ov) == 0 {
			return fmt.Errorf("parsing_exception: %s [origin] object cannot be empty", errCtx)
		}
		if _, _, err := ParseGeoPoint(ov); err != nil {
			return fmt.Errorf("parsing_exception: %s invalid [origin]: %w", errCtx, err)
		}
		return nil
	default:
		return fmt.Errorf("parsing_exception: %s invalid [origin]", errCtx)
	}
}

func (rf *RankFeatureQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	fnCount := 0
	for k := range rawMap {
		switch k {
		case "saturation", "log", "sigmoid", "linear":
			fnCount++
		case "field", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [rank_feature] unknown field [%s]", k)
		}
	}
	if fnCount > 1 {
		return fmt.Errorf("parsing_exception: [rank_feature] cannot specify more than one function")
	}
	if rawSat, ok := rawMap["saturation"]; ok {
		st := bytes.TrimSpace(rawSat)
		if len(st) == 0 || st[0] != '{' {
			return fmt.Errorf("parsing_exception: [rank_feature.saturation] must be an object")
		}
		var satMap map[string]json.RawMessage
		if err := json.Unmarshal(st, &satMap); err != nil {
			return err
		}
		for sk, sv := range satMap {
			if sk != "pivot" {
				return fmt.Errorf("parsing_exception: [rank_feature.saturation] unknown field [%s]", sk)
			}
			if _, err := parseStrictPositiveNumber(sv, "[rank_feature.saturation.pivot]"); err != nil {
				return err
			}
		}
	}
	if rawLog, ok := rawMap["log"]; ok {
		lt := bytes.TrimSpace(rawLog)
		if len(lt) == 0 || lt[0] != '{' {
			return fmt.Errorf("parsing_exception: [rank_feature.log] must be an object")
		}
		var logMap map[string]json.RawMessage
		if err := json.Unmarshal(lt, &logMap); err != nil {
			return err
		}
		rawSF, hasSF := logMap["scaling_factor"]
		if !hasSF || len(logMap) != 1 {
			return fmt.Errorf("parsing_exception: [rank_feature.log] requires only [scaling_factor]")
		}
		sf, err := parseStrictPositiveNumber(rawSF, "[rank_feature.log.scaling_factor]")
		if err != nil {
			return err
		}
		if sf < 1.0 {
			return fmt.Errorf("illegal_argument_exception: [rank_feature.log.scaling_factor] must be >= 1, got [%v]", sf)
		}
	}
	if rawSig, ok := rawMap["sigmoid"]; ok {
		st := bytes.TrimSpace(rawSig)
		if len(st) == 0 || st[0] != '{' {
			return fmt.Errorf("parsing_exception: [rank_feature.sigmoid] must be an object")
		}
		var sigMap map[string]json.RawMessage
		if err := json.Unmarshal(st, &sigMap); err != nil {
			return err
		}
		rawPivot, hasPivot := sigMap["pivot"]
		rawExp, hasExp := sigMap["exponent"]
		if !hasPivot || !hasExp || len(sigMap) != 2 {
			return fmt.Errorf("parsing_exception: [rank_feature.sigmoid] requires both [pivot] and [exponent]")
		}
		if _, err := parseStrictPositiveNumber(rawPivot, "[rank_feature.sigmoid.pivot]"); err != nil {
			return err
		}
		if _, err := parseStrictPositiveNumber(rawExp, "[rank_feature.sigmoid.exponent]"); err != nil {
			return err
		}
	}
	if rawLin, ok := rawMap["linear"]; ok {
		lt := bytes.TrimSpace(rawLin)
		if len(lt) == 0 || lt[0] != '{' {
			return fmt.Errorf("parsing_exception: [rank_feature.linear] must be an object")
		}
		var linMap map[string]json.RawMessage
		if err := json.Unmarshal(lt, &linMap); err != nil {
			return err
		}
		if len(linMap) != 0 {
			return fmt.Errorf("parsing_exception: [rank_feature.linear] does not accept any parameters")
		}
	}
	type plain RankFeatureQuery
	var raw struct {
		plain
		Boost json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Field) == "" {
		return fmt.Errorf("parsing_exception: [rank_feature] requires [field]")
	}
	*rf = RankFeatureQuery(raw.plain)
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		rf.Boost = b
	}
	return nil
}

// DistanceFeatureQuery models an ES `distance_feature` query.
type DistanceFeatureQuery struct {
	Field  string   `json:"field"`
	Origin any      `json:"origin"`
	Pivot  any      `json:"pivot"`
	Boost  *float64 `json:"boost,omitempty"`
	Name   string   `json:"_name,omitempty"`
}

func (dfq *DistanceFeatureQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "field", "origin", "pivot", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [distance_feature] unknown field [%s]", k)
		}
	}
	type plain DistanceFeatureQuery
	var raw struct {
		plain
		Boost json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Field) == "" || raw.Origin == nil || raw.Pivot == nil {
		return fmt.Errorf("parsing_exception: [distance_feature] requires [field], [origin], and [pivot]")
	}
	if err := validateOriginValue(raw.Origin, "[distance_feature]"); err != nil {
		return err
	}
	if err := validatePositiveScaleOrPivot(raw.Pivot, "[distance_feature] [pivot]"); err != nil {
		return err
	}
	*dfq = DistanceFeatureQuery(raw.plain)
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		dfq.Boost = b
	}
	return nil
}

// HasChildQuery models an ES `has_child` join query.
type HasChildQuery struct {
	Type           string         `json:"type"`
	Query          Query          `json:"query"`
	ScoreMode      string         `json:"score_mode,omitempty"`
	MinChildren    *int           `json:"min_children,omitempty"`
	MaxChildren    *int           `json:"max_children,omitempty"`
	IgnoreUnmapped bool           `json:"ignore_unmapped,omitempty"`
	InnerHits      *InnerHitsSpec `json:"inner_hits,omitempty"`
	Boost          *float64       `json:"boost,omitempty"`
	Name           string         `json:"_name,omitempty"`
}

func (hc *HasChildQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "type", "query", "score_mode", "min_children", "max_children", "ignore_unmapped", "inner_hits", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [has_child] unknown field [%s]", k)
		}
	}
	if _, hasQ := rawMap["query"]; !hasQ {
		return fmt.Errorf("parsing_exception: [has_child] requires [query]")
	}
	type plain HasChildQuery
	var raw struct {
		plain
		IgnoreUnmapped any             `json:"ignore_unmapped"`
		Boost          json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Type) == "" {
		return fmt.Errorf("parsing_exception: [has_child] requires [type]")
	}
	switch strings.ToLower(strings.TrimSpace(raw.ScoreMode)) {
	case "", "none", "avg", "sum", "max", "min":
	default:
		return fmt.Errorf("parsing_exception: [has_child] invalid score_mode [%s]", raw.ScoreMode)
	}
	if raw.MinChildren != nil && *raw.MinChildren < 0 {
		return fmt.Errorf("parsing_exception: [has_child] [min_children] must be >= 0")
	}
	if raw.MaxChildren != nil && *raw.MaxChildren < 0 {
		return fmt.Errorf("parsing_exception: [has_child] [max_children] must be >= 0")
	}
	if raw.MinChildren != nil && raw.MaxChildren != nil && *raw.MinChildren > *raw.MaxChildren {
		return fmt.Errorf("parsing_exception: [has_child] [min_children] cannot be greater than [max_children]")
	}
	*hc = HasChildQuery(raw.plain)
	if raw.IgnoreUnmapped != nil {
		b, err := parseFlexibleBool(raw.IgnoreUnmapped)
		if err != nil {
			return err
		}
		hc.IgnoreUnmapped = b
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		hc.Boost = b
	}
	return nil
}

// HasParentQuery models an ES `has_parent` join query.
type HasParentQuery struct {
	ParentType     string         `json:"parent_type"`
	Query          Query          `json:"query"`
	Score          *bool          `json:"score,omitempty"`
	IgnoreUnmapped bool           `json:"ignore_unmapped,omitempty"`
	InnerHits      *InnerHitsSpec `json:"inner_hits,omitempty"`
	Boost          *float64       `json:"boost,omitempty"`
	Name           string         `json:"_name,omitempty"`
}

func (hp *HasParentQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "parent_type", "query", "score", "ignore_unmapped", "inner_hits", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [has_parent] unknown field [%s]", k)
		}
	}
	if _, hasQ := rawMap["query"]; !hasQ {
		return fmt.Errorf("parsing_exception: [has_parent] requires [query]")
	}
	type plain HasParentQuery
	var raw struct {
		plain
		Score          any             `json:"score"`
		IgnoreUnmapped any             `json:"ignore_unmapped"`
		Boost          json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.ParentType) == "" {
		return fmt.Errorf("parsing_exception: [has_parent] requires [parent_type]")
	}
	*hp = HasParentQuery(raw.plain)
	if raw.Score != nil {
		b, err := parseFlexibleBool(raw.Score)
		if err != nil {
			return err
		}
		hp.Score = &b
	}
	if raw.IgnoreUnmapped != nil {
		b, err := parseFlexibleBool(raw.IgnoreUnmapped)
		if err != nil {
			return err
		}
		hp.IgnoreUnmapped = b
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		hp.Boost = b
	}
	return nil
}

// ParentIDQuery models an ES `parent_id` join query.
type ParentIDQuery struct {
	Type           string   `json:"type"`
	ID             any      `json:"id"`
	IgnoreUnmapped bool     `json:"ignore_unmapped,omitempty"`
	Boost          *float64 `json:"boost,omitempty"`
	Name           string   `json:"_name,omitempty"`
}

func (pid *ParentIDQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "type", "id", "ignore_unmapped", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [parent_id] unknown field [%s]", k)
		}
	}
	type plain ParentIDQuery
	var raw struct {
		plain
		IgnoreUnmapped any             `json:"ignore_unmapped"`
		Boost          json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Type) == "" || raw.ID == nil {
		return fmt.Errorf("parsing_exception: [parent_id] requires [type] and [id]")
	}
	switch idv := raw.ID.(type) {
	case string:
		if strings.TrimSpace(idv) == "" {
			return fmt.Errorf("parsing_exception: [parent_id] [id] cannot be empty")
		}
	case float64, int, int64, json.Number:
	default:
		return fmt.Errorf("parsing_exception: [parent_id] [id] must be a string or number")
	}
	*pid = ParentIDQuery(raw.plain)
	if raw.IgnoreUnmapped != nil {
		b, err := parseFlexibleBool(raw.IgnoreUnmapped)
		if err != nil {
			return err
		}
		pid.IgnoreUnmapped = b
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		pid.Boost = b
	}
	return nil
}

// PercolateQuery models an ES `percolate` query.
type PercolateQuery struct {
	Field          string           `json:"field"`
	Document       map[string]any   `json:"document,omitempty"`
	Documents      []map[string]any `json:"documents,omitempty"`
	Index          string           `json:"index,omitempty"`
	Type           string           `json:"type,omitempty"`
	DocumentType   string           `json:"document_type,omitempty"`
	ID             string           `json:"id,omitempty"`
	Routing        string           `json:"routing,omitempty"`
	Preference     string           `json:"preference,omitempty"`
	Version        *int64           `json:"version,omitempty"`
	IgnoreUnmapped bool             `json:"ignore_unmapped,omitempty"`
	Boost          *float64         `json:"boost,omitempty"`
	Name           string           `json:"_name,omitempty"`
}

func (pq *PercolateQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "field", "document", "documents", "index", "type", "document_type", "id", "routing", "preference", "version", "ignore_unmapped", "boost", "_name", "name":
		default:
			return fmt.Errorf("parsing_exception: [percolate] unknown field [%s]", k)
		}
	}
	_, hasDoc := rawMap["document"]
	_, hasDocs := rawMap["documents"]
	_, hasID := rawMap["id"]
	_, hasIndex := rawMap["index"]
	if hasDoc && hasDocs {
		return fmt.Errorf("parsing_exception: [percolate] cannot specify both [document] and [documents]")
	}
	if (hasDoc || hasDocs) && (hasID || hasIndex) {
		return fmt.Errorf("parsing_exception: [percolate] cannot specify both [document]/[documents] and [index]/[id]")
	}
	type plain PercolateQuery
	var raw struct {
		plain
		IgnoreUnmapped any             `json:"ignore_unmapped"`
		AltName        string          `json:"name"`
		Boost          json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Field) == "" {
		return fmt.Errorf("parsing_exception: [percolate] requires [field]")
	}
	if hasDoc && raw.Document == nil {
		return fmt.Errorf("parsing_exception: [percolate] [document] must be a non-null object")
	}
	if hasDocs && len(raw.Documents) == 0 {
		return fmt.Errorf("parsing_exception: [percolate] [documents] must be a non-empty array")
	}
	if !hasDoc && !hasDocs {
		if strings.TrimSpace(raw.Index) == "" || strings.TrimSpace(raw.ID) == "" {
			return fmt.Errorf("parsing_exception: [percolate] requires [document], [documents], or both [index] and [id]")
		}
	}
	iu, err := parseFlexibleBool(raw.IgnoreUnmapped)
	if err != nil {
		return err
	}
	*pq = PercolateQuery(raw.plain)
	pq.IgnoreUnmapped = iu
	if pq.Name == "" && raw.AltName != "" {
		pq.Name = raw.AltName
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		pq.Boost = b
	}
	return nil
}

// ParseGeoDistanceMeters parses an Elasticsearch distance string or number into its normalized string and meters.
func ParseGeoDistanceMeters(raw any) (string, float64, error) {
	switch v := raw.(type) {
	case nil:
		return "", 0, fmt.Errorf("parsing_exception: [geo_distance] distance cannot be null")
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
			return "", 0, fmt.Errorf("parsing_exception: [geo_distance] distance must be > 0")
		}
		return strconv.FormatFloat(v, 'f', -1, 64) + "m", v, nil
	case int:
		if v <= 0 {
			return "", 0, fmt.Errorf("parsing_exception: [geo_distance] distance must be > 0")
		}
		return strconv.Itoa(v) + "m", float64(v), nil
	case int64:
		if v <= 0 {
			return "", 0, fmt.Errorf("parsing_exception: [geo_distance] distance must be > 0")
		}
		return strconv.FormatInt(v, 10) + "m", float64(v), nil
	case json.Number:
		fv, err := v.Float64()
		if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) || fv <= 0 {
			return "", 0, fmt.Errorf("parsing_exception: [geo_distance] distance must be > 0")
		}
		return v.String() + "m", fv, nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return "", 0, fmt.Errorf("parsing_exception: [geo_distance] distance cannot be empty")
		}
		numEnd := 0
		for numEnd < len(s) {
			ch := s[numEnd]
			if (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '+' || ch == 'e' || ch == 'E' {
				numEnd++
			} else {
				break
			}
		}
		if numEnd == 0 {
			return "", 0, fmt.Errorf("parsing_exception: [geo_distance] invalid distance [%s]", v)
		}
		val, err := strconv.ParseFloat(s[:numEnd], 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
			return "", 0, fmt.Errorf("parsing_exception: [geo_distance] distance must be > 0, got [%s]", v)
		}
		unit := strings.ToLower(strings.TrimSpace(s[numEnd:]))
		mult, ok := GeoDistanceUnitMultiplier(unit)
		if !ok {
			return "", 0, fmt.Errorf("parsing_exception: [geo_distance] unknown distance unit [%s]", unit)
		}
		return s, val * mult, nil
	default:
		return "", 0, fmt.Errorf("parsing_exception: [geo_distance] invalid distance [%v]", raw)
	}
}

// GeoDistanceUnitMultiplier returns the conversion factor from the given ES distance unit to meters.
func GeoDistanceUnitMultiplier(unit string) (float64, bool) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "m", "meter", "meters":
		return 1.0, true
	case "km", "kilometer", "kilometers":
		return 1000.0, true
	case "mi", "mile", "miles":
		return 1609.344, true
	case "nmi", "nm", "nauticalmile", "nauticalmiles":
		return 1852.0, true
	case "yd", "yard", "yards":
		return 0.9144, true
	case "ft", "feet", "foot":
		return 0.3048, true
	case "in", "inch", "inches":
		return 0.0254, true
	case "cm", "centimeter", "centimeters":
		return 0.01, true
	case "mm", "millimeter", "millimeters":
		return 0.001, true
	default:
		return 0, false
	}
}

// ParseGeoPoint parses an ES geo_point value from object {"lat", "lon"}, GeoJSON Point, [lon, lat], "lat,lon", WKT "POINT (lon lat)", or geohash.
func ParseGeoPoint(raw any) (lat, lon float64, err error) {
	switch v := raw.(type) {
	case nil:
		return 0, 0, fmt.Errorf("parsing_exception: geo_point cannot be null")
	case json.RawMessage:
		var decoded any
		dec := json.NewDecoder(bytes.NewReader(v))
		dec.UseNumber()
		if err := dec.Decode(&decoded); err != nil {
			return 0, 0, fmt.Errorf("parsing_exception: invalid geo_point JSON: %w", err)
		}
		return ParseGeoPoint(decoded)
	case []byte:
		var decoded any
		dec := json.NewDecoder(bytes.NewReader(v))
		dec.UseNumber()
		if err := dec.Decode(&decoded); err != nil {
			return 0, 0, fmt.Errorf("parsing_exception: invalid geo_point JSON: %w", err)
		}
		return ParseGeoPoint(decoded)
	case map[string]any:
		if rawType, hasType := v["type"]; hasType {
			tStr, _ := rawType.(string)
			if !strings.EqualFold(strings.TrimSpace(tStr), "Point") {
				return 0, 0, fmt.Errorf("parsing_exception: unsupported GeoJSON type [%v]", rawType)
			}
			coords, hasCoords := v["coordinates"]
			if !hasCoords {
				return 0, 0, fmt.Errorf("parsing_exception: GeoJSON Point missing [coordinates]")
			}
			return ParseGeoPoint(coords)
		}
		rawLat, hasLat := v["lat"]
		rawLon, hasLon := v["lon"]
		if !hasLon {
			rawLon, hasLon = v["lng"]
		}
		if !hasLat || !hasLon {
			return 0, 0, fmt.Errorf("parsing_exception: geo_point object requires [lat] and [lon]")
		}
		for k := range v {
			if k != "lat" && k != "lon" && k != "lng" {
				return 0, 0, fmt.Errorf("parsing_exception: unknown geo_point field [%s]", k)
			}
		}
		latVal, err1 := parseGeoCoordAny(rawLat)
		lonVal, err2 := parseGeoCoordAny(rawLon)
		if err1 != nil || err2 != nil {
			return 0, 0, fmt.Errorf("parsing_exception: invalid geo_point coordinates")
		}
		return latVal, lonVal, nil
	case []any:
		if len(v) < 2 || len(v) > 3 {
			return 0, 0, fmt.Errorf("parsing_exception: geo_point array must have [lon, lat]")
		}
		lonVal, err1 := parseGeoCoordAny(v[0])
		latVal, err2 := parseGeoCoordAny(v[1])
		if err1 != nil || err2 != nil {
			return 0, 0, fmt.Errorf("parsing_exception: invalid geo_point array coordinates")
		}
		return latVal, lonVal, nil
	case []float64:
		if len(v) < 2 || len(v) > 3 {
			return 0, 0, fmt.Errorf("parsing_exception: geo_point array must have [lon, lat]")
		}
		return v[1], v[0], nil
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, 0, fmt.Errorf("parsing_exception: geo_point string cannot be empty")
		}
		if len(s) >= 5 && strings.EqualFold(s[:5], "POINT") {
			rest := strings.TrimSpace(s[5:])
			if !strings.HasPrefix(rest, "(") || !strings.HasSuffix(rest, ")") {
				return 0, 0, fmt.Errorf("parsing_exception: invalid WKT POINT [%s]", v)
			}
			inner := strings.Fields(strings.TrimSpace(rest[1 : len(rest)-1]))
			if len(inner) < 2 || len(inner) > 3 {
				return 0, 0, fmt.Errorf("parsing_exception: invalid WKT POINT coordinates [%s]", v)
			}
			lonVal, err1 := strconv.ParseFloat(inner[0], 64)
			latVal, err2 := strconv.ParseFloat(inner[1], 64)
			if err1 != nil || err2 != nil {
				return 0, 0, fmt.Errorf("parsing_exception: invalid WKT POINT numbers [%s]", v)
			}
			return latVal, lonVal, nil
		}
		if strings.Contains(s, ",") {
			parts := strings.Split(s, ",")
			if len(parts) < 2 || len(parts) > 3 {
				return 0, 0, fmt.Errorf("parsing_exception: invalid geo_point string [%s]", v)
			}
			latVal, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
			lonVal, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
			if err1 != nil || err2 != nil {
				return 0, 0, fmt.Errorf("parsing_exception: invalid geo_point string coordinates [%s]", v)
			}
			return latVal, lonVal, nil
		}
		return decodeGeohashMidpoint(s)
	default:
		return 0, 0, fmt.Errorf("parsing_exception: unsupported geo_point value [%v]", raw)
	}
}

func parseGeoCoordFloat(raw json.RawMessage) (float64, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return 0, fmt.Errorf("parsing_exception: invalid coordinate: %w", err)
	}
	return parseGeoCoordAny(v)
}

func parseGeoCoordAny(v any) (float64, error) {
	switch tv := v.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, fmt.Errorf("parsing_exception: coordinate cannot be NaN or Inf")
		}
		return tv, nil
	case int:
		return float64(tv), nil
	case int64:
		return float64(tv), nil
	case json.Number:
		fv, err := tv.Float64()
		if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
			return 0, fmt.Errorf("parsing_exception: invalid coordinate [%v]", v)
		}
		return fv, nil
	case string:
		fv, err := strconv.ParseFloat(strings.TrimSpace(tv), 64)
		if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
			return 0, fmt.Errorf("parsing_exception: invalid coordinate [%s]", tv)
		}
		return fv, nil
	default:
		return 0, fmt.Errorf("parsing_exception: invalid coordinate [%v]", v)
	}
}

func parseGeoWKTBBox(wkt string) (left, right, top, bottom float64, err error) {
	s := strings.TrimSpace(wkt)
	if !strings.HasPrefix(strings.ToUpper(s), "BBOX") {
		return 0, 0, 0, 0, fmt.Errorf("parsing_exception: expected WKT BBOX, got [%s]", wkt)
	}
	rest := strings.TrimSpace(s[4:])
	if !strings.HasPrefix(rest, "(") || !strings.HasSuffix(rest, ")") {
		return 0, 0, 0, 0, fmt.Errorf("parsing_exception: invalid WKT BBOX [%s]", wkt)
	}
	parts := strings.Split(rest[1:len(rest)-1], ",")
	if len(parts) != 4 {
		return 0, 0, 0, 0, fmt.Errorf("parsing_exception: WKT BBOX requires 4 coordinates, got [%s]", wkt)
	}
	left, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	right, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	top, err3 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
	bottom, err4 := strconv.ParseFloat(strings.TrimSpace(parts[3]), 64)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return 0, 0, 0, 0, fmt.Errorf("parsing_exception: invalid WKT BBOX coordinates [%s]", wkt)
	}
	return left, right, top, bottom, nil
}

func decodeGeohashMidpoint(hash string) (lat, lon float64, err error) {
	const base32 = "0123456789bcdefghjkmnpqrstuvwxyz"
	if len(hash) == 0 || len(hash) > 12 {
		return 0, 0, fmt.Errorf("parsing_exception: invalid geohash [%s]", hash)
	}
	minLat, maxLat := -90.0, 90.0
	minLon, maxLon := -180.0, 180.0
	isEven := true
	for i := 0; i < len(hash); i++ {
		idx := strings.IndexByte(base32, hash[i])
		if idx < 0 {
			return 0, 0, fmt.Errorf("parsing_exception: invalid geohash character in [%s]", hash)
		}
		for bit := 4; bit >= 0; bit-- {
			mask := (idx >> bit) & 1
			if isEven {
				mid := (minLon + maxLon) / 2.0
				if mask == 1 {
					minLon = mid
				} else {
					maxLon = mid
				}
			} else {
				mid := (minLat + maxLat) / 2.0
				if mask == 1 {
					minLat = mid
				} else {
					maxLat = mid
				}
			}
			isEven = !isEven
		}
	}
	return (minLat + maxLat) / 2.0, (minLon + maxLon) / 2.0, nil
}

func validateAndNormalizeGeoPoint(lat, lon float64, validationMethod string) (float64, float64, error) {
	if math.IsNaN(lat) || math.IsNaN(lon) || math.IsInf(lat, 0) || math.IsInf(lon, 0) {
		return 0, 0, fmt.Errorf("parsing_exception: geo_point coordinates must be finite")
	}
	vm := strings.ToUpper(strings.TrimSpace(validationMethod))
	if vm == "COERCE" || vm == "IGNORE_MALFORMED" {
		if lat > 90 {
			lat = 90
		} else if lat < -90 {
			lat = -90
		}
		for lon > 180 {
			lon -= 360
		}
		for lon < -180 {
			lon += 360
		}
		return lat, lon, nil
	}
	if lat < -90.0 || lat > 90.0 {
		return 0, 0, fmt.Errorf("parsing_exception: illegal latitude value [%v]", lat)
	}
	if lon < -180.0 || lon > 180.0 {
		return 0, 0, fmt.Errorf("parsing_exception: illegal longitude value [%v]", lon)
	}
	return lat, lon, nil
}

// BoostingQuery represents an ES `boosting` query (`positive`, `negative`, `negative_boost`).
type BoostingQuery struct {
	Positive         Query    `json:"positive"`
	Negative         Query    `json:"negative"`
	NegativeBoost    float64  `json:"negative_boost,omitempty"`
	HasNegativeBoost bool     `json:"-"`
	Boost            *float64 `json:"boost,omitempty"`
	Name             string   `json:"_name,omitempty"`
}

func (bq BoostingQuery) EffectiveNegativeBoost() float64 {
	if bq.HasNegativeBoost {
		return bq.NegativeBoost
	}
	if bq.NegativeBoost > 0 {
		return bq.NegativeBoost
	}
	return 0.5
}

func (bq BoostingQuery) MarshalJSON() ([]byte, error) {
	var negBoostPtr *float64
	if bq.HasNegativeBoost || bq.NegativeBoost != 0 {
		nb := bq.NegativeBoost
		negBoostPtr = &nb
	}
	return json.Marshal(struct {
		Positive      Query    `json:"positive"`
		Negative      Query    `json:"negative"`
		NegativeBoost *float64 `json:"negative_boost,omitempty"`
		Boost         *float64 `json:"boost,omitempty"`
		Name          string   `json:"_name,omitempty"`
	}{
		Positive:      bq.Positive,
		Negative:      bq.Negative,
		NegativeBoost: negBoostPtr,
		Boost:         bq.Boost,
		Name:          bq.Name,
	})
}

func (bq *BoostingQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "positive", "negative", "negative_boost", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [boosting] unknown field [%s]", k)
		}
	}
	for _, reqKey := range []string{"positive", "negative", "negative_boost"} {
		rv, ok := rawMap[reqKey]
		if !ok || len(bytes.TrimSpace(rv)) == 0 || bytes.Equal(bytes.TrimSpace(rv), []byte("null")) {
			return fmt.Errorf("parsing_exception: [boosting] query requires [%s] field", reqKey)
		}
	}
	var raw struct {
		Positive      Query           `json:"positive"`
		Negative      Query           `json:"negative"`
		NegativeBoost json.RawMessage `json:"negative_boost"`
		Boost         json.RawMessage `json:"boost"`
		Name          string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	bq.Positive = raw.Positive
	bq.Negative = raw.Negative
	bq.Name = raw.Name
	if len(raw.NegativeBoost) > 0 {
		nb, err := parseOptionalNonNegativeBoost(raw.NegativeBoost)
		if err != nil {
			return fmt.Errorf("parsing_exception: [boosting] negative_boost must be a non-negative number")
		}
		if nb != nil {
			bq.NegativeBoost = *nb
			bq.HasNegativeBoost = true
		}
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		bq.Boost = b
	}
	return nil
}

// TermsLookupSpec models an external document lookup in a `terms` query (`{"index": "...", "id": "...", "path": "..."}`).
type TermsLookupSpec struct {
	Index   string `json:"index"`
	ID      string `json:"id"`
	Path    string `json:"path"`
	Type    string `json:"type,omitempty"`
	Routing string `json:"routing,omitempty"`
	Store   *bool  `json:"store,omitempty"`
}

func (tls *TermsLookupSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "index", "id", "path", "type", "routing", "store":
		default:
			return fmt.Errorf("parsing_exception: [terms] lookup unknown field [%s]", k)
		}
	}
	var raw struct {
		Index   string `json:"index"`
		ID      any    `json:"id"`
		Path    string `json:"path"`
		Type    string `json:"type"`
		Routing string `json:"routing"`
		Store   any    `json:"store"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	var idStr string
	switch v := raw.ID.(type) {
	case string:
		idStr = v
	case json.Number:
		idStr = v.String()
	case float64, int, int64:
		idStr = formatFlexibleScalarString(v)
	case nil:
	default:
		return fmt.Errorf("parsing_exception: [terms] lookup [id] must be a string or number")
	}
	if strings.TrimSpace(raw.Index) == "" || strings.TrimSpace(idStr) == "" || strings.TrimSpace(raw.Path) == "" {
		return fmt.Errorf("parsing_exception: [terms] lookup requires non-empty [index], [id], and [path]")
	}
	tls.Index = raw.Index
	tls.ID = idStr
	tls.Path = raw.Path
	tls.Type = raw.Type
	tls.Routing = raw.Routing
	if raw.Store != nil {
		b, err := parseFlexibleBool(raw.Store)
		if err != nil {
			return fmt.Errorf("parsing_exception: [terms] lookup [store] %w", err)
		}
		tls.Store = &b
	}
	return nil
}

// TermsQuery handles `"terms": {"field": ["a", "b"], "boost": 1.0}` as well as
// Terms Lookup queries `"terms": {"field": {"index": "users", "id": "u1", "path": "roles"}}`.
type TermsQuery struct {
	Fields          map[string][]any
	Lookups         map[string]TermsLookupSpec
	Boost           float64
	HasBoost        bool
	CaseInsensitive bool
}

func (tq TermsQuery) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, len(tq.Fields)+len(tq.Lookups)+2)
	for k, v := range tq.Fields {
		m[k] = v
	}
	for k, v := range tq.Lookups {
		m[k] = v
	}
	if tq.HasBoost || (tq.Boost != 0 && tq.Boost != 1.0) {
		m["boost"] = tq.Boost
	}
	if tq.CaseInsensitive {
		m["case_insensitive"] = true
	}
	return json.Marshal(m)
}

func (tq *TermsQuery) UnmarshalJSON(data []byte) error {
	tq.Boost = 1.0
	tq.HasBoost = false
	tq.CaseInsensitive = false
	tq.Fields = make(map[string][]any)
	tq.Lookups = make(map[string]TermsLookupSpec)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		trimmed := bytes.TrimSpace(v)
		if k == "boost" && len(trimmed) > 0 && trimmed[0] != '[' && trimmed[0] != '{' {
			var b float64
			parsed := false
			if json.Unmarshal(trimmed, &b) == nil {
				parsed = true
			} else if trimmed[0] == '"' {
				var s string
				if json.Unmarshal(trimmed, &s) == nil {
					if fv, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil {
						b = fv
						parsed = true
					}
				}
			}
			if !parsed || math.IsNaN(b) || math.IsInf(b, 0) || b < 0 {
				return fmt.Errorf("parsing_exception: [terms] invalid boost value: %s", string(trimmed))
			}
			tq.Boost = b
			tq.HasBoost = true
			continue
		}
		if k == "case_insensitive" && len(trimmed) > 0 && trimmed[0] != '[' && trimmed[0] != '{' {
			var ci bool
			if err := json.Unmarshal(v, &ci); err != nil {
				var ciStr string
				if json.Unmarshal(v, &ciStr) == nil {
					ci = strings.EqualFold(strings.TrimSpace(ciStr), "true")
				} else {
					return fmt.Errorf("parsing_exception: [terms] invalid case_insensitive value: %w", err)
				}
			}
			tq.CaseInsensitive = ci
			continue
		}
		if k == "_name" && len(trimmed) > 0 && trimmed[0] == '"' {
			continue
		}
		if len(trimmed) > 0 && trimmed[0] == '[' {
			var arr []any
			if err := unmarshalPreservingLargeInts(trimmed, &arr); err != nil {
				return fmt.Errorf("parsing_exception: [terms] invalid terms array for [%s]: %w", k, err)
			}
			for _, elem := range arr {
				if elem == nil {
					return fmt.Errorf("illegal_argument_exception: Terms cannot contain null")
				}
				switch elem.(type) {
				case []any, map[string]any:
					return fmt.Errorf("parsing_exception: [terms] query does not support non-scalar element in terms array for [%s]", k)
				}
			}
			tq.Fields[k] = normalizeDecodedNumbersPreservingLargeInts(arr).([]any)
			continue
		}
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var lookup TermsLookupSpec
			if err := json.Unmarshal(trimmed, &lookup); err != nil {
				return fmt.Errorf("parsing_exception: [terms] invalid lookup spec for [%s]: %w", k, err)
			}
			if lookup.Index == "" || lookup.ID == "" || lookup.Path == "" {
				return fmt.Errorf("parsing_exception: [terms] lookup for [%s] requires index, id, and path", k)
			}
			tq.Lookups[k] = lookup
			continue
		}
		return fmt.Errorf("parsing_exception: [terms] query does not support scalar value for [%s]", k)
	}
	if len(tq.Fields)+len(tq.Lookups) == 0 {
		return fmt.Errorf("parsing_exception: [terms] query must specify at least one field")
	}
	return nil
}

// TermsSetEntry models a `terms_set` query on a field.
type TermsSetEntry struct {
	Terms                    []any    `json:"terms"`
	MinimumShouldMatchField  string   `json:"minimum_should_match_field,omitempty"`
	MinimumShouldMatchScript any      `json:"minimum_should_match_script,omitempty"`
	Boost                    *float64 `json:"boost,omitempty"`
}

func (tse *TermsSetEntry) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "terms", "minimum_should_match", "minimum_should_match_field", "minimum_should_match_script", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [terms_set] unknown field [%s]", k)
		}
	}
	var full struct {
		Terms                    []any           `json:"terms"`
		MinimumShouldMatch       any             `json:"minimum_should_match"`
		MinimumShouldMatchField  string          `json:"minimum_should_match_field"`
		MinimumShouldMatchScript any             `json:"minimum_should_match_script"`
		Boost                    json.RawMessage `json:"boost"`
	}
	if err := unmarshalPreservingLargeInts(trimmed, &full); err != nil {
		return err
	}
	if len(full.Terms) == 0 {
		return fmt.Errorf("parsing_exception: [terms_set] requires a non-empty [terms] array")
	}
	tse.Terms = normalizeDecodedNumbersPreservingLargeInts(full.Terms).([]any)
	tse.MinimumShouldMatchField = full.MinimumShouldMatchField
	tse.MinimumShouldMatchScript = normalizeDecodedNumbersPreservingLargeInts(full.MinimumShouldMatchScript)
	if tse.MinimumShouldMatchScript == nil && full.MinimumShouldMatch != nil {
		tse.MinimumShouldMatchScript = normalizeDecodedNumbersPreservingLargeInts(full.MinimumShouldMatch)
	}
	hasMSMField := strings.TrimSpace(tse.MinimumShouldMatchField) != ""
	hasMSMScript := tse.MinimumShouldMatchScript != nil
	if hasMSMField && hasMSMScript {
		return fmt.Errorf("parsing_exception: [terms_set] cannot specify both [minimum_should_match_field] and [minimum_should_match_script]")
	}
	if !hasMSMField && !hasMSMScript {
		return fmt.Errorf("parsing_exception: [terms_set] requires either [minimum_should_match_field] or [minimum_should_match_script]")
	}
	if full.MinimumShouldMatchScript != nil {
		if err := validateScriptValue(full.MinimumShouldMatchScript); err != nil {
			return err
		}
	}
	if len(full.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(full.Boost)
		if err != nil {
			return err
		}
		tse.Boost = b
	}
	return nil
}

// FuzzyEntry models a `fuzzy` query (`{"fuzzy": {"name": "alice"}}` or `{"fuzzy": {"name": {"value": "alice", "fuzziness": "AUTO"}}}`).
type FuzzyEntry struct {
	Value           any     `json:"value"`
	Fuzziness       any     `json:"fuzziness,omitempty"`
	PrefixLength    int     `json:"prefix_length,omitempty"`
	MaxExpansions   int     `json:"max_expansions,omitempty"`
	Transpositions  *bool   `json:"transpositions,omitempty"`
	Rewrite         string  `json:"rewrite,omitempty"`
	CaseInsensitive bool    `json:"case_insensitive,omitempty"`
	Boost           float64 `json:"boost,omitempty"`
	HasBoost        bool    `json:"-"`
}

func (f FuzzyEntry) MarshalJSON() ([]byte, error) {
	var boostPtr *float64
	if f.HasBoost || (f.Boost != 0 && f.Boost != 1.0) {
		b := f.Boost
		boostPtr = &b
	}
	return json.Marshal(struct {
		Value           any      `json:"value"`
		Fuzziness       any      `json:"fuzziness,omitempty"`
		PrefixLength    int      `json:"prefix_length,omitempty"`
		MaxExpansions   int      `json:"max_expansions,omitempty"`
		Transpositions  *bool    `json:"transpositions,omitempty"`
		Rewrite         string   `json:"rewrite,omitempty"`
		CaseInsensitive bool     `json:"case_insensitive,omitempty"`
		Boost           *float64 `json:"boost,omitempty"`
	}{
		Value:           f.Value,
		Fuzziness:       f.Fuzziness,
		PrefixLength:    f.PrefixLength,
		MaxExpansions:   f.MaxExpansions,
		Transpositions:  f.Transpositions,
		Rewrite:         f.Rewrite,
		CaseInsensitive: f.CaseInsensitive,
		Boost:           boostPtr,
	})
}

func isNonScalarOrNullValue(v any) bool {
	if v == nil {
		return true
	}
	switch v.(type) {
	case []any, map[string]any:
		return true
	}
	return false
}

func validateQueryOperator(op, clause string) error {
	if op == "" {
		return nil
	}
	lower := strings.ToLower(strings.TrimSpace(op))
	if lower != "or" && lower != "and" {
		return fmt.Errorf("parsing_exception: [%s] operator must be [or] or [and], got [%s]", clause, op)
	}
	return nil
}

func validateZeroTermsQuery(ztq, clause string) error {
	if ztq == "" {
		return nil
	}
	lower := strings.ToLower(strings.TrimSpace(ztq))
	if lower != "none" && lower != "all" {
		return fmt.Errorf("parsing_exception: [%s] unsupported zero_terms_query [%s]", clause, ztq)
	}
	return nil
}

func (f *FuzzyEntry) UnmarshalJSON(data []byte) error {
	f.Boost = 1.0
	f.HasBoost = false
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "value", "fuzziness", "case_insensitive", "boost", "prefix_length", "max_expansions", "transpositions", "rewrite", "_name":
			default:
				return fmt.Errorf("parsing_exception: [fuzzy] unknown field [%s]", k)
			}
		}
		if _, hasVal := rawMap["value"]; !hasVal {
			return fmt.Errorf("parsing_exception: [fuzzy] missing required [value] field")
		}
		var full struct {
			Value           any             `json:"value"`
			Fuzziness       any             `json:"fuzziness"`
			PrefixLength    int             `json:"prefix_length"`
			MaxExpansions   int             `json:"max_expansions"`
			Transpositions  any             `json:"transpositions"`
			Rewrite         string          `json:"rewrite"`
			CaseInsensitive any             `json:"case_insensitive"`
			Boost           json.RawMessage `json:"boost"`
		}
		if err := json.Unmarshal(trimmed, &full); err != nil {
			return err
		}
		if isNonScalarOrNullValue(full.Value) {
			return fmt.Errorf("parsing_exception: [fuzzy] query does not support non-scalar or null value")
		}
		if full.Fuzziness != nil {
			if err := validateFuzzinessValue(full.Fuzziness, "fuzzy"); err != nil {
				return err
			}
		}
		if full.PrefixLength < 0 {
			return fmt.Errorf("parsing_exception: [fuzzy] prefix_length must be non-negative, got [%d]", full.PrefixLength)
		}
		if _, hasMaxExp := rawMap["max_expansions"]; (hasMaxExp && full.MaxExpansions <= 0) || full.MaxExpansions < 0 {
			return fmt.Errorf("parsing_exception: [fuzzy] max_expansions must be positive, got [%d]", full.MaxExpansions)
		}
		ci, err := parseFlexibleBool(full.CaseInsensitive)
		if err != nil {
			return err
		}
		if full.Transpositions != nil {
			tp, err := parseFlexibleBool(full.Transpositions)
			if err != nil {
				return err
			}
			f.Transpositions = &tp
		}
		f.Value = full.Value
		f.Fuzziness = full.Fuzziness
		f.PrefixLength = full.PrefixLength
		f.MaxExpansions = full.MaxExpansions
		f.Rewrite = full.Rewrite
		f.CaseInsensitive = ci
		if len(full.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(full.Boost)
			if err != nil {
				return err
			}
			if b != nil {
				f.Boost = *b
				f.HasBoost = true
			}
		}
		return nil
	}
	if err := json.Unmarshal(trimmed, &f.Value); err != nil {
		return err
	}
	if isNonScalarOrNullValue(f.Value) {
		return fmt.Errorf("parsing_exception: [fuzzy] query does not support non-scalar or null value")
	}
	return nil
}

// CombinedFieldsQuery models an ES 8+ `combined_fields` query.
type CombinedFieldsQuery struct {
	Query              any      `json:"query"`
	Fields             []string `json:"fields,omitempty"`
	Operator           string   `json:"operator,omitempty"`
	MinimumShouldMatch any      `json:"minimum_should_match,omitempty"`
	ZeroTermsQuery     string   `json:"zero_terms_query,omitempty"`
	Boost              *float64 `json:"boost,omitempty"`
}

func (cfq *CombinedFieldsQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "query", "fields", "operator", "minimum_should_match", "zero_terms_query", "auto_generate_synonyms_phrase_query", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [combined_fields] unknown field [%s]", k)
		}
	}
	if _, hasQ := rawMap["query"]; !hasQ {
		return fmt.Errorf("parsing_exception: [combined_fields] missing required [query] field")
	}
	type plain CombinedFieldsQuery
	var raw struct {
		plain
		Fields any             `json:"fields"`
		Boost  json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	*cfq = CombinedFieldsQuery(raw.plain)
	if isNonScalarOrNullValue(cfq.Query) {
		return fmt.Errorf("parsing_exception: [combined_fields] query does not support non-scalar or null value")
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		cfq.Boost = b
	}
	if err := validateQueryOperator(cfq.Operator, "combined_fields"); err != nil {
		return err
	}
	if err := validateZeroTermsQuery(cfq.ZeroTermsQuery, "combined_fields"); err != nil {
		return err
	}
	if err := ValidateMinimumShouldMatch(cfq.MinimumShouldMatch); err != nil {
		return err
	}
	if raw.Fields != nil {
		fields, err := parseFlexibleStringSlice(raw.Fields)
		if err != nil {
			return err
		}
		if err := validateQueryFieldWeights(fields, "combined_fields"); err != nil {
			return err
		}
		cfq.Fields = fields
	}
	return nil
}

// ScriptScoreQuery models an ES `script_score` query (`{"script_score": {"query": {...}, "script": {...}}}`).
type ScriptScoreQuery struct {
	Query    *Query   `json:"query,omitempty"`
	Script   any      `json:"script,omitempty"`
	MinScore *float64 `json:"min_score,omitempty"`
	Boost    *float64 `json:"boost,omitempty"`
}

func (ssq *ScriptScoreQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "query", "script", "min_score", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [script_score] unknown field [%s]", k)
		}
	}
	rawQuery, hasQuery := rawMap["query"]
	if !hasQuery || len(bytes.TrimSpace(rawQuery)) == 0 || bytes.Equal(bytes.TrimSpace(rawQuery), []byte("null")) {
		return fmt.Errorf("parsing_exception: [script_score] missing required [query] field")
	}
	rawScript, hasScript := rawMap["script"]
	if !hasScript || len(bytes.TrimSpace(rawScript)) == 0 || bytes.Equal(bytes.TrimSpace(rawScript), []byte("null")) {
		return fmt.Errorf("parsing_exception: [script_score] missing required [script] field")
	}
	var full struct {
		Query    *Query          `json:"query"`
		Script   any             `json:"script"`
		MinScore json.RawMessage `json:"min_score"`
		Boost    json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &full); err != nil {
		return err
	}
	if err := validateScriptValue(full.Script); err != nil {
		return err
	}
	ssq.Query = full.Query
	ssq.Script = full.Script
	if len(full.MinScore) > 0 {
		ms, err := parseOptionalNonNegativeBoost(full.MinScore)
		if err != nil {
			return fmt.Errorf("parsing_exception: [script_score] min_score must be a non-negative number")
		}
		ssq.MinScore = ms
	}
	if len(full.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(full.Boost)
		if err != nil {
			return err
		}
		ssq.Boost = b
	}
	return nil
}

// ScriptQuery models an ES `script` filter query (`{"script": {"script": {...}}}`).
type ScriptQuery struct {
	Script any      `json:"script,omitempty"`
	Boost  *float64 `json:"boost,omitempty"`
}

func (sq *ScriptQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		if err := validateScriptValue(s); err != nil {
			return err
		}
		sq.Script = s
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	_, hasInnerScript := rawMap["script"]
	for k := range rawMap {
		if hasInnerScript {
			switch k {
			case "script", "boost", "_name":
			default:
				return fmt.Errorf("parsing_exception: [script] unknown field [%s]", k)
			}
		} else {
			switch k {
			case "source", "inline", "id", "lang", "params", "options", "boost", "_name":
			default:
				return fmt.Errorf("parsing_exception: [script] unknown field [%s]", k)
			}
		}
	}
	if rawBoost, ok := rawMap["boost"]; ok {
		b, err := parseOptionalNonNegativeBoost(rawBoost)
		if err != nil {
			return err
		}
		sq.Boost = b
	}
	var m map[string]any
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return err
	}
	if inner, ok := m["script"]; ok {
		if inner == nil {
			return fmt.Errorf("parsing_exception: [script] script cannot be null")
		}
		if err := validateScriptValue(inner); err != nil {
			return err
		}
		sq.Script = inner
	} else {
		scriptMap := make(map[string]any, len(m))
		for k, v := range m {
			if k == "boost" || k == "_name" {
				continue
			}
			scriptMap[k] = v
		}
		if err := validateScriptValue(scriptMap); err != nil {
			return err
		}
		sq.Script = scriptMap
	}
	return nil
}

// BoolQuery represents an ES `bool` compound query (`must`, `filter`, `should`, `must_not`).
type BoolQuery struct {
	Must               QuerySlice `json:"must,omitempty"`
	Filter             QuerySlice `json:"filter,omitempty"`
	Should             QuerySlice `json:"should,omitempty"`
	MustNot            QuerySlice `json:"must_not,omitempty"`
	MinimumShouldMatch any        `json:"minimum_should_match,omitempty"`
	AdjustPureNegative *bool      `json:"adjust_pure_negative,omitempty"`
	Boost              *float64   `json:"boost,omitempty"`
}

func (bq *BoolQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	for k := range raw {
		switch k {
		case "must", "filter", "should", "must_not", "minimum_should_match", "boost", "_name", "adjust_pure_negative":
		default:
			return fmt.Errorf("parsing_exception: [bool] unknown field [%s]", k)
		}
	}
	type plain BoolQuery
	var dec struct {
		plain
		AdjustPureNegative any             `json:"adjust_pure_negative"`
		Boost              json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &dec); err != nil {
		return err
	}
	*bq = BoolQuery(dec.plain)
	if len(dec.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(dec.Boost)
		if err != nil {
			return err
		}
		bq.Boost = b
	}
	if dec.AdjustPureNegative != nil {
		apn, err := parseFlexibleBool(dec.AdjustPureNegative)
		if err != nil {
			return fmt.Errorf("parsing_exception: [bool] [adjust_pure_negative] %w", err)
		}
		bq.AdjustPureNegative = &apn
	}
	if err := ValidateMinimumShouldMatch(bq.MinimumShouldMatch); err != nil {
		return err
	}
	return nil
}

// ValidateMinimumShouldMatch validates an Elasticsearch `minimum_should_match` specification.
func ValidateMinimumShouldMatch(v any) error {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case int, int32, int64:
		return nil
	case json.Number:
		if _, err := val.Int64(); err == nil {
			return nil
		}
		return fmt.Errorf("illegal_argument_exception: invalid [minimum_should_match] value [%s]", val.String())
	case float64:
		if !math.IsNaN(val) && !math.IsInf(val, 0) && val == math.Trunc(val) && val >= math.MinInt32 && val <= math.MaxInt32 {
			return nil
		}
		return fmt.Errorf("illegal_argument_exception: invalid [minimum_should_match] value [%v]", val)
	case string:
		s := strings.TrimSpace(val)
		if s == "" {
			return fmt.Errorf("illegal_argument_exception: [minimum_should_match] cannot be empty")
		}
		if !strings.Contains(s, "<") && !strings.ContainsAny(s, " \t\n\r") {
			if isValidSingleMSMSpec(s) {
				return nil
			}
			return fmt.Errorf("illegal_argument_exception: invalid [minimum_should_match] specification [%s]", val)
		}
		parts := strings.Fields(s)
		if len(parts) == 0 {
			return fmt.Errorf("illegal_argument_exception: [minimum_should_match] cannot be empty")
		}
		prevK := 0
		for _, part := range parts {
			ltIdx := strings.IndexByte(part, '<')
			if ltIdx <= 0 || strings.IndexByte(part[ltIdx+1:], '<') >= 0 {
				return fmt.Errorf("illegal_argument_exception: invalid [minimum_should_match] clause [%s]", part)
			}
			kStr := part[:ltIdx]
			spec := part[ltIdx+1:]
			if !IsAllASCIIDigits(kStr) {
				return fmt.Errorf("illegal_argument_exception: invalid [minimum_should_match] condition [%s]", part)
			}
			k, err := strconv.Atoi(kStr)
			if err != nil || k < 1 || k <= prevK {
				return fmt.Errorf("illegal_argument_exception: [minimum_should_match] conditions must have strictly ascending positive counts, got [%s]", val)
			}
			if !isValidSingleMSMSpec(spec) {
				return fmt.Errorf("illegal_argument_exception: invalid [minimum_should_match] spec [%s] in [%s]", spec, val)
			}
			prevK = k
		}
		return nil
	default:
		return fmt.Errorf("illegal_argument_exception: invalid [minimum_should_match] value [%v]", v)
	}
}

func isValidSingleMSMSpec(spec string) bool {
	if spec == "" {
		return false
	}
	spec = strings.TrimPrefix(spec, "-")
	spec = strings.TrimSuffix(spec, "%")
	if !IsAllASCIIDigits(spec) {
		return false
	}
	_, err := strconv.Atoi(spec)
	return err == nil
}

func validateQueryFieldWeights(fields []string, clause string) error {
	for _, rawEntry := range fields {
		entry := strings.TrimSpace(rawEntry)
		if entry == "" {
			return fmt.Errorf("illegal_argument_exception: [%s] field name cannot be empty", clause)
		}
		if caretIdx := strings.IndexByte(rawEntry, '^'); caretIdx >= 0 {
			fieldName := strings.TrimSpace(rawEntry[:caretIdx])
			weightStr := strings.TrimSpace(rawEntry[caretIdx+1:])
			if fieldName == "" {
				return fmt.Errorf("illegal_argument_exception: [%s] field name cannot be empty in [%s]", clause, rawEntry)
			}
			if weightStr == "" || strings.Contains(weightStr, "^") {
				return fmt.Errorf("parsing_exception: [%s] invalid field boost in [%s]", clause, rawEntry)
			}
			w, err := strconv.ParseFloat(weightStr, 64)
			if err != nil || math.IsNaN(w) || math.IsInf(w, 0) || w < 0 {
				return fmt.Errorf("illegal_argument_exception: [%s] field boost must be a finite non-negative number in [%s]", clause, rawEntry)
			}
		}
	}
	return nil
}

// QuerySlice unmarshals either a single Query object `{...}` or an array of Query objects `[{...}]`.
type QuerySlice []Query

func (qs *QuerySlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*qs = nil
		return nil
	}
	if trimmed[0] == '[' {
		var list []Query
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		*qs = list
		return nil
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("parsing_exception: [bool] query clause must be an object or array of objects")
	}
	var single Query
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*qs = []Query{single}
	return nil
}

// TermEntry supports both `"term": {"field": "val"}` and `"term": {"field": {"value": "val", "boost": 2.0}}`.
type TermEntry struct {
	Value           any     `json:"value"`
	Boost           float64 `json:"boost,omitempty"`
	CaseInsensitive bool    `json:"case_insensitive,omitempty"`
	HasBoost        bool    `json:"-"`
	Name            string  `json:"-"`
}

func (t TermEntry) MarshalJSON() ([]byte, error) {
	var boostPtr *float64
	if t.HasBoost || (t.Boost != 0 && t.Boost != 1.0) {
		b := t.Boost
		boostPtr = &b
	}
	return json.Marshal(struct {
		Value           any      `json:"value"`
		Boost           *float64 `json:"boost,omitempty"`
		CaseInsensitive bool     `json:"case_insensitive,omitempty"`
		Name            string   `json:"_name,omitempty"`
	}{
		Value:           t.Value,
		Boost:           boostPtr,
		CaseInsensitive: t.CaseInsensitive,
		Name:            t.Name,
	})
}

func (t *TermEntry) UnmarshalJSON(data []byte) error {
	t.Boost = 1.0
	t.HasBoost = false
	t.Name = ""
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "value", "term", "boost", "case_insensitive", "_name":
			default:
				return fmt.Errorf("parsing_exception: [term] unknown field [%s]", k)
			}
		}
		_, hasVal := rawMap["value"]
		_, hasTerm := rawMap["term"]
		if hasVal && hasTerm {
			return fmt.Errorf("parsing_exception: [term] cannot specify both [value] and [term]")
		}
		if !hasVal && !hasTerm {
			return fmt.Errorf("parsing_exception: [term] missing required [value] field")
		}
		var full struct {
			Value           any             `json:"value"`
			Term            any             `json:"term"`
			Boost           json.RawMessage `json:"boost"`
			CaseInsensitive any             `json:"case_insensitive"`
			Name            string          `json:"_name"`
		}
		if err := unmarshalPreservingLargeInts(trimmed, &full); err != nil {
			return err
		}
		rawVal := full.Value
		if hasTerm {
			rawVal = full.Term
		}
		rawVal = normalizeDecodedNumbersPreservingLargeInts(rawVal)
		full.CaseInsensitive = normalizeDecodedNumbersPreservingLargeInts(full.CaseInsensitive)
		if isNonScalarOrNullValue(rawVal) {
			return fmt.Errorf("parsing_exception: [term] query does not support non-scalar or null value")
		}
		ci, err := parseFlexibleBool(full.CaseInsensitive)
		if err != nil {
			return err
		}
		t.Value = rawVal
		t.Name = full.Name
		if len(full.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(full.Boost)
			if err != nil {
				return err
			}
			if b != nil {
				t.Boost = *b
				t.HasBoost = true
			}
		}
		t.CaseInsensitive = ci
		return nil
	}
	if err := unmarshalPreservingLargeInts(trimmed, &t.Value); err != nil {
		return err
	}
	t.Value = normalizeDecodedNumbersPreservingLargeInts(t.Value)
	if isNonScalarOrNullValue(t.Value) {
		return fmt.Errorf("parsing_exception: [term] query does not support non-scalar or null value")
	}
	return nil
}

type IdsQuery struct {
	Values            []string           `json:"values"`
	Boost             *float64           `json:"boost,omitempty"`
	Name              string             `json:"_name,omitempty"`
	ResolvedScores    map[string]float64 `json:"-"`
	ResolvedInnerHits map[string]any     `json:"-"`
	InnerHitsSpec     *InnerHitsSpec     `json:"-"`
	JoinQueryType     string             `json:"-"`
	JoinRelType       string             `json:"-"`
	JoinScoreMode     string             `json:"-"`
}

func (iq *IdsQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "values", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [ids] unknown field [%s]", k)
		}
	}
	var raw struct {
		Values any             `json:"values"`
		Boost  json.RawMessage `json:"boost"`
		Name   string          `json:"_name"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	iq.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		iq.Boost = b
	}
	switch v := raw.Values.(type) {
	case nil:
	case []any:
		iq.Values = make([]string, 0, len(v))
		for _, item := range v {
			if isNonScalarOrNullValue(item) {
				return fmt.Errorf("parsing_exception: [ids] values cannot contain null or non-scalar elements")
			}
			iq.Values = append(iq.Values, formatFlexibleScalarString(item))
		}
	default:
		if isNonScalarOrNullValue(v) {
			return fmt.Errorf("parsing_exception: [ids] values must be an array of scalars")
		}
		iq.Values = []string{formatFlexibleScalarString(v)}
	}
	return nil
}

type ExistsQuery struct {
	Field   string   `json:"field,omitempty"`
	Boost   *float64 `json:"boost,omitempty"`
	Name    string   `json:"_name,omitempty"`
	Script  any      `json:"script,omitempty"`
	Missing any      `json:"missing,omitempty"`
}

func (eq *ExistsQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "field", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [exists] unknown field [%s]", k)
		}
	}
	var raw struct {
		Field string          `json:"field"`
		Boost json.RawMessage `json:"boost"`
		Name  string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Field) == "" {
		return fmt.Errorf("parsing_exception: [exists] requires non-empty [field]")
	}
	eq.Field = raw.Field
	eq.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		eq.Boost = b
	}
	return nil
}

// RangeCond supports both standard `gt`/`gte`/`lt`/`lte` bounds and Java `RangeQueryBuilder`
// `from`/`to`/`include_lower`/`include_upper` bounds.
type RangeCond struct {
	GT           any      `json:"gt,omitempty"`
	GTE          any      `json:"gte,omitempty"`
	LT           any      `json:"lt,omitempty"`
	LTE          any      `json:"lte,omitempty"`
	From         any      `json:"from,omitempty"`
	To           any      `json:"to,omitempty"`
	IncludeLower *bool    `json:"include_lower,omitempty"`
	IncludeUpper *bool    `json:"include_upper,omitempty"`
	Boost        *float64 `json:"boost,omitempty"`
	Format       string   `json:"format,omitempty"`
	TimeZone     string   `json:"time_zone,omitempty"`
	Relation     string   `json:"relation,omitempty"`
}

func (rc *RangeCond) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "gt", "gte", "lt", "lte", "from", "to", "include_lower", "include_upper", "boost", "format", "time_zone", "relation", "_name":
		default:
			return fmt.Errorf("parsing_exception: [range] unknown field [%s]", k)
		}
	}
	var full struct {
		GT           any             `json:"gt"`
		GTE          any             `json:"gte"`
		LT           any             `json:"lt"`
		LTE          any             `json:"lte"`
		From         any             `json:"from"`
		To           any             `json:"to"`
		IncludeLower *bool           `json:"include_lower"`
		IncludeUpper *bool           `json:"include_upper"`
		Boost        json.RawMessage `json:"boost"`
		Format       string          `json:"format"`
		TimeZone     string          `json:"time_zone"`
		Relation     string          `json:"relation"`
	}
	if err := unmarshalPreservingLargeInts(trimmed, &full); err != nil {
		return err
	}
	if strings.TrimSpace(full.Relation) != "" {
		rel := strings.ToUpper(strings.TrimSpace(full.Relation))
		switch rel {
		case "INTERSECTS", "CONTAINS", "WITHIN":
			rc.Relation = rel
		default:
			return fmt.Errorf("parsing_exception: [range] relation [%s] is not supported; must be INTERSECTS, CONTAINS, or WITHIN", full.Relation)
		}
	}
	rc.GT = normalizeDecodedNumbersPreservingLargeInts(full.GT)
	rc.GTE = normalizeDecodedNumbersPreservingLargeInts(full.GTE)
	rc.LT = normalizeDecodedNumbersPreservingLargeInts(full.LT)
	rc.LTE = normalizeDecodedNumbersPreservingLargeInts(full.LTE)
	rc.From = normalizeDecodedNumbersPreservingLargeInts(full.From)
	rc.To = normalizeDecodedNumbersPreservingLargeInts(full.To)
	rc.IncludeLower = full.IncludeLower
	rc.IncludeUpper = full.IncludeUpper
	rc.Format = full.Format
	rc.TimeZone = full.TimeZone
	if len(full.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(full.Boost)
		if err != nil {
			return err
		}
		rc.Boost = b
	}
	return nil
}

// NormalizedBounds returns the effective (gt, gte, lt, lte) bounds after normalizing `from`/`to`.
func (rc RangeCond) NormalizedBounds() (gt, gte, lt, lte any) {
	gt, gte, lt, lte = rc.GT, rc.GTE, rc.LT, rc.LTE
	if rc.From != nil && gt == nil && gte == nil {
		incLower := rc.IncludeLower == nil || *rc.IncludeLower
		if incLower {
			gte = rc.From
		} else {
			gt = rc.From
		}
	}
	if rc.To != nil && lt == nil && lte == nil {
		incUpper := rc.IncludeUpper == nil || *rc.IncludeUpper
		if incUpper {
			lte = rc.To
		} else {
			lt = rc.To
		}
	}
	return gt, gte, lt, lte
}

type PrefixEntry struct {
	Value           string  `json:"value"`
	CaseInsensitive bool    `json:"case_insensitive,omitempty"`
	Boost           float64 `json:"boost,omitempty"`
	HasBoost        bool    `json:"-"`
}

func (p PrefixEntry) MarshalJSON() ([]byte, error) {
	var boostPtr *float64
	if p.HasBoost || (p.Boost != 0 && p.Boost != 1.0) {
		b := p.Boost
		boostPtr = &b
	}
	return json.Marshal(struct {
		Value           string   `json:"value"`
		CaseInsensitive bool     `json:"case_insensitive,omitempty"`
		Boost           *float64 `json:"boost,omitempty"`
	}{
		Value:           p.Value,
		CaseInsensitive: p.CaseInsensitive,
		Boost:           boostPtr,
	})
}

func (p *PrefixEntry) UnmarshalJSON(data []byte) error {
	p.Boost = 1.0
	p.HasBoost = false
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "value", "prefix", "case_insensitive", "boost", "rewrite", "_name":
			default:
				return fmt.Errorf("parsing_exception: [prefix] unknown field [%s]", k)
			}
		}
		_, hasVal := rawMap["value"]
		_, hasPfx := rawMap["prefix"]
		if !hasVal && !hasPfx {
			return fmt.Errorf("parsing_exception: [prefix] missing required [value] field")
		}
		var full struct {
			Value           any             `json:"value"`
			Prefix          any             `json:"prefix"`
			CaseInsensitive any             `json:"case_insensitive"`
			Boost           json.RawMessage `json:"boost"`
		}
		if err := json.Unmarshal(trimmed, &full); err != nil {
			return err
		}
		ci, err := parseFlexibleBool(full.CaseInsensitive)
		if err != nil {
			return err
		}
		val := full.Value
		if val == nil {
			val = full.Prefix
		}
		if isNonScalarOrNullValue(val) {
			return fmt.Errorf("parsing_exception: [prefix] query does not support non-scalar or null value")
		}
		p.Value = fmt.Sprintf("%v", val)
		p.CaseInsensitive = ci
		if len(full.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(full.Boost)
			if err != nil {
				return err
			}
			if b != nil {
				p.Boost = *b
				p.HasBoost = true
			}
		}
		return nil
	}
	var raw any
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if isNonScalarOrNullValue(raw) {
		return fmt.Errorf("parsing_exception: [prefix] query does not support non-scalar or null value")
	}
	p.Value = fmt.Sprintf("%v", raw)
	return nil
}

type WildcardEntry struct {
	Value           string  `json:"value"`
	CaseInsensitive bool    `json:"case_insensitive,omitempty"`
	Boost           float64 `json:"boost,omitempty"`
	HasBoost        bool    `json:"-"`
}

func (w WildcardEntry) MarshalJSON() ([]byte, error) {
	var boostPtr *float64
	if w.HasBoost || (w.Boost != 0 && w.Boost != 1.0) {
		b := w.Boost
		boostPtr = &b
	}
	return json.Marshal(struct {
		Value           string   `json:"value"`
		CaseInsensitive bool     `json:"case_insensitive,omitempty"`
		Boost           *float64 `json:"boost,omitempty"`
	}{
		Value:           w.Value,
		CaseInsensitive: w.CaseInsensitive,
		Boost:           boostPtr,
	})
}

func (w *WildcardEntry) UnmarshalJSON(data []byte) error {
	w.Boost = 1.0
	w.HasBoost = false
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "value", "wildcard", "case_insensitive", "boost", "rewrite", "_name":
			default:
				return fmt.Errorf("parsing_exception: [wildcard] unknown field [%s]", k)
			}
		}
		_, hasVal := rawMap["value"]
		_, hasWc := rawMap["wildcard"]
		if !hasVal && !hasWc {
			return fmt.Errorf("parsing_exception: [wildcard] missing required [value] field")
		}
		var full struct {
			Value           any             `json:"value"`
			Wildcard        any             `json:"wildcard"`
			CaseInsensitive any             `json:"case_insensitive"`
			Boost           json.RawMessage `json:"boost"`
		}
		if err := json.Unmarshal(trimmed, &full); err != nil {
			return err
		}
		ci, err := parseFlexibleBool(full.CaseInsensitive)
		if err != nil {
			return err
		}
		val := full.Value
		if val == nil {
			val = full.Wildcard
		}
		if isNonScalarOrNullValue(val) {
			return fmt.Errorf("parsing_exception: [wildcard] query does not support non-scalar or null value")
		}
		w.Value = fmt.Sprintf("%v", val)
		w.CaseInsensitive = ci
		if len(full.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(full.Boost)
			if err != nil {
				return err
			}
			if b != nil {
				w.Boost = *b
				w.HasBoost = true
			}
		}
		return nil
	}
	var raw any
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if isNonScalarOrNullValue(raw) {
		return fmt.Errorf("parsing_exception: [wildcard] query does not support non-scalar or null value")
	}
	w.Value = fmt.Sprintf("%v", raw)
	return nil
}

type RegexpEntry struct {
	Value           string  `json:"value"`
	Flags           string  `json:"flags,omitempty"`
	CaseInsensitive bool    `json:"case_insensitive,omitempty"`
	Boost           float64 `json:"boost,omitempty"`
	HasBoost        bool    `json:"-"`
}

func (r RegexpEntry) MarshalJSON() ([]byte, error) {
	var boostPtr *float64
	if r.HasBoost || (r.Boost != 0 && r.Boost != 1.0) {
		b := r.Boost
		boostPtr = &b
	}
	flagsOut := r.Flags
	if strings.EqualFold(flagsOut, "ALL") {
		flagsOut = ""
	}
	return json.Marshal(struct {
		Value           string   `json:"value"`
		Flags           string   `json:"flags,omitempty"`
		CaseInsensitive bool     `json:"case_insensitive,omitempty"`
		Boost           *float64 `json:"boost,omitempty"`
	}{
		Value:           r.Value,
		Flags:           flagsOut,
		CaseInsensitive: r.CaseInsensitive,
		Boost:           boostPtr,
	})
}

func validateMaxDeterminizedStates(raw json.RawMessage, queryName string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("parsing_exception: [%s] [max_determinized_states] cannot be null", queryName)
	}
	var v int
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return fmt.Errorf("parsing_exception: [%s] [max_determinized_states] must be an integer: %w", queryName, err)
	}
	if v <= 0 {
		return fmt.Errorf("illegal_argument_exception: [%s] [max_determinized_states] must be > 0, got [%d]", queryName, v)
	}
	return nil
}

func (r *RegexpEntry) UnmarshalJSON(data []byte) error {
	r.Boost = 1.0
	r.HasBoost = false
	r.Flags = "ALL"
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "value", "regexp", "case_insensitive", "boost", "flags", "max_determinized_states", "rewrite", "_name":
			default:
				return fmt.Errorf("parsing_exception: [regexp] unknown field [%s]", k)
			}
		}
		_, hasVal := rawMap["value"]
		_, hasRx := rawMap["regexp"]
		if !hasVal && !hasRx {
			return fmt.Errorf("parsing_exception: [regexp] missing required [value] field")
		}
		if hasVal && hasRx {
			return fmt.Errorf("parsing_exception: [regexp] cannot specify both [value] and [regexp]")
		}
		if rawMDS, hasMDS := rawMap["max_determinized_states"]; hasMDS {
			if err := validateMaxDeterminizedStates(rawMDS, "regexp"); err != nil {
				return err
			}
		}
		if rawFlags, hasFlags := rawMap["flags"]; hasFlags {
			ftTrim := bytes.TrimSpace(rawFlags)
			if bytes.Equal(ftTrim, []byte("null")) {
				return fmt.Errorf("parsing_exception: [regexp] [flags] cannot be null")
			}
			var flagsStr string
			if err := json.Unmarshal(ftTrim, &flagsStr); err != nil {
				return fmt.Errorf("parsing_exception: [regexp] [flags] must be a string: %w", err)
			}
			if strings.TrimSpace(flagsStr) != "" {
				validRegexpFlags := map[string]bool{
					"ALL": true, "COMPLEMENT": true, "INTERVAL": true,
					"INTERSECTION": true, "ANYSTRING": true, "NONE": true,
				}
				for _, tok := range strings.Split(flagsStr, "|") {
					ft := strings.ToUpper(strings.TrimSpace(tok))
					if !validRegexpFlags[ft] {
						return fmt.Errorf("illegal_argument_exception: [regexp] unknown flag [%s] in [flags]", tok)
					}
				}
				r.Flags = strings.TrimSpace(flagsStr)
			} else {
				r.Flags = "NONE"
			}
		}
		var full struct {
			Value           any             `json:"value"`
			Regexp          any             `json:"regexp"`
			CaseInsensitive any             `json:"case_insensitive"`
			Boost           json.RawMessage `json:"boost"`
		}
		if err := json.Unmarshal(trimmed, &full); err != nil {
			return err
		}
		ci, err := parseFlexibleBool(full.CaseInsensitive)
		if err != nil {
			return err
		}
		val := full.Value
		if val == nil {
			val = full.Regexp
		}
		if isNonScalarOrNullValue(val) {
			return fmt.Errorf("parsing_exception: [regexp] query does not support non-scalar or null value")
		}
		r.Value = fmt.Sprintf("%v", val)
		r.CaseInsensitive = ci
		if len(full.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(full.Boost)
			if err != nil {
				return err
			}
			if b != nil {
				r.Boost = *b
				r.HasBoost = true
			}
		}
		return nil
	}
	var raw any
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if isNonScalarOrNullValue(raw) {
		return fmt.Errorf("parsing_exception: [regexp] query does not support non-scalar or null value")
	}
	r.Value = fmt.Sprintf("%v", raw)
	return nil
}

type MatchEntry struct {
	Query                           any     `json:"query"`
	Type                            string  `json:"type,omitempty"`
	Operator                        string  `json:"operator,omitempty"`
	Analyzer                        string  `json:"analyzer,omitempty"`
	Boost                           float64 `json:"boost,omitempty"`
	CutoffFrequency                 float64 `json:"cutoff_frequency,omitempty"`
	ZeroTermsQuery                  string  `json:"zero_terms_query,omitempty"`
	MinimumShouldMatch              any     `json:"minimum_should_match,omitempty"`
	Fuzziness                       any     `json:"fuzziness,omitempty"`
	PrefixLength                    int     `json:"prefix_length,omitempty"`
	MaxExpansions                   int     `json:"max_expansions,omitempty"`
	FuzzyTranspositions             *bool   `json:"fuzzy_transpositions,omitempty"`
	FuzzyRewrite                    string  `json:"fuzzy_rewrite,omitempty"`
	Lenient                         *bool   `json:"lenient,omitempty"`
	AutoGenerateSynonymsPhraseQuery *bool   `json:"auto_generate_synonyms_phrase_query,omitempty"`
	HasBoost                        bool    `json:"-"`
}

func (m MatchEntry) MarshalJSON() ([]byte, error) {
	var boostPtr *float64
	if m.HasBoost || (m.Boost != 0 && m.Boost != 1.0) {
		b := m.Boost
		boostPtr = &b
	}
	return json.Marshal(struct {
		Query                           any      `json:"query"`
		Type                            string   `json:"type,omitempty"`
		Operator                        string   `json:"operator,omitempty"`
		Analyzer                        string   `json:"analyzer,omitempty"`
		Boost                           *float64 `json:"boost,omitempty"`
		CutoffFrequency                 float64  `json:"cutoff_frequency,omitempty"`
		ZeroTermsQuery                  string   `json:"zero_terms_query,omitempty"`
		MinimumShouldMatch              any      `json:"minimum_should_match,omitempty"`
		Fuzziness                       any      `json:"fuzziness,omitempty"`
		PrefixLength                    int      `json:"prefix_length,omitempty"`
		MaxExpansions                   int      `json:"max_expansions,omitempty"`
		FuzzyTranspositions             *bool    `json:"fuzzy_transpositions,omitempty"`
		FuzzyRewrite                    string   `json:"fuzzy_rewrite,omitempty"`
		Lenient                         *bool    `json:"lenient,omitempty"`
		AutoGenerateSynonymsPhraseQuery *bool    `json:"auto_generate_synonyms_phrase_query,omitempty"`
	}{
		Query:                           m.Query,
		Type:                            m.Type,
		Operator:                        m.Operator,
		Analyzer:                        m.Analyzer,
		Boost:                           boostPtr,
		CutoffFrequency:                 m.CutoffFrequency,
		ZeroTermsQuery:                  m.ZeroTermsQuery,
		MinimumShouldMatch:              m.MinimumShouldMatch,
		Fuzziness:                       m.Fuzziness,
		PrefixLength:                    m.PrefixLength,
		MaxExpansions:                   m.MaxExpansions,
		FuzzyTranspositions:             m.FuzzyTranspositions,
		FuzzyRewrite:                    m.FuzzyRewrite,
		Lenient:                         m.Lenient,
		AutoGenerateSynonymsPhraseQuery: m.AutoGenerateSynonymsPhraseQuery,
	})
}

func (m *MatchEntry) UnmarshalJSON(data []byte) error {
	m.Boost = 1.0
	m.HasBoost = false
	m.Operator = "or"
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "query", "type", "operator", "boost", "zero_terms_query", "minimum_should_match", "fuzziness", "lenient",
				"analyzer", "auto_generate_synonyms_phrase_query", "fuzzy_transpositions", "fuzzy_rewrite",
				"max_expansions", "prefix_length", "cutoff_frequency", "_name":
			default:
				return fmt.Errorf("parsing_exception: [match] unknown field [%s]", k)
			}
		}
		if _, hasQ := rawMap["query"]; !hasQ {
			return fmt.Errorf("parsing_exception: [match] missing required [query] field")
		}
		_, hasCutoff := rawMap["cutoff_frequency"]
		var full struct {
			Query                           any             `json:"query"`
			Type                            string          `json:"type"`
			Operator                        string          `json:"operator"`
			Analyzer                        string          `json:"analyzer"`
			Boost                           json.RawMessage `json:"boost"`
			CutoffFrequency                 float64         `json:"cutoff_frequency"`
			ZeroTermsQuery                  string          `json:"zero_terms_query"`
			MinimumShouldMatch              any             `json:"minimum_should_match"`
			Fuzziness                       any             `json:"fuzziness"`
			PrefixLength                    int             `json:"prefix_length"`
			MaxExpansions                   int             `json:"max_expansions"`
			FuzzyTranspositions             *bool           `json:"fuzzy_transpositions"`
			FuzzyRewrite                    string          `json:"fuzzy_rewrite"`
			Lenient                         any             `json:"lenient"`
			AutoGenerateSynonymsPhraseQuery any             `json:"auto_generate_synonyms_phrase_query"`
		}
		if err := json.Unmarshal(trimmed, &full); err != nil {
			return err
		}
		if isNonScalarOrNullValue(full.Query) {
			return fmt.Errorf("parsing_exception: [match] query does not support non-scalar or null value")
		}
		if _, hasType := rawMap["type"]; hasType && !hasCutoff {
			return fmt.Errorf("parsing_exception: [match] unknown field [type]")
		}
		m.Query = full.Query
		m.Type = strings.ToLower(strings.TrimSpace(full.Type))
		m.Analyzer = strings.TrimSpace(full.Analyzer)
		m.CutoffFrequency = full.CutoffFrequency
		if full.Operator != "" {
			if err := validateQueryOperator(full.Operator, "match"); err != nil {
				return err
			}
			m.Operator = strings.ToLower(strings.TrimSpace(full.Operator))
		}
		if len(full.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(full.Boost)
			if err != nil {
				return err
			}
			if b != nil {
				m.Boost = *b
				m.HasBoost = true
			}
		}
		if err := validateZeroTermsQuery(full.ZeroTermsQuery, "match"); err != nil {
			return err
		}
		if full.Fuzziness != nil {
			if err := validateFuzzinessValue(full.Fuzziness, "match"); err != nil {
				return err
			}
		}
		if full.PrefixLength < 0 {
			return fmt.Errorf("parsing_exception: [match] prefix_length must be non-negative, got [%d]", full.PrefixLength)
		}
		if _, hasMaxExp := rawMap["max_expansions"]; (hasMaxExp && full.MaxExpansions <= 0) || full.MaxExpansions < 0 {
			return fmt.Errorf("parsing_exception: [match] max_expansions must be positive, got [%d]", full.MaxExpansions)
		}
		m.ZeroTermsQuery = full.ZeroTermsQuery
		if err := ValidateMinimumShouldMatch(full.MinimumShouldMatch); err != nil {
			return err
		}
		m.MinimumShouldMatch = full.MinimumShouldMatch
		m.Fuzziness = full.Fuzziness
		m.PrefixLength = full.PrefixLength
		m.MaxExpansions = full.MaxExpansions
		m.FuzzyTranspositions = full.FuzzyTranspositions
		m.FuzzyRewrite = full.FuzzyRewrite
		if full.Lenient != nil {
			ln, err := parseFlexibleBool(full.Lenient)
			if err != nil {
				return err
			}
			m.Lenient = &ln
		}
		if full.AutoGenerateSynonymsPhraseQuery != nil {
			ag, err := parseFlexibleBool(full.AutoGenerateSynonymsPhraseQuery)
			if err != nil {
				return fmt.Errorf("parsing_exception: [match] [auto_generate_synonyms_phrase_query] %w", err)
			}
			m.AutoGenerateSynonymsPhraseQuery = &ag
		}
		return nil
	}
	if err := json.Unmarshal(trimmed, &m.Query); err != nil {
		return err
	}
	if isNonScalarOrNullValue(m.Query) {
		return fmt.Errorf("parsing_exception: [match] query does not support non-scalar or null value")
	}
	return nil
}

type CommonTermsEntry struct {
	Query              any     `json:"query"`
	Type               string  `json:"type,omitempty"`
	CutoffFrequency    float64 `json:"cutoff_frequency,omitempty"`
	LowFreqOperator    string  `json:"low_freq_operator,omitempty"`
	HighFreqOperator   string  `json:"high_freq_operator,omitempty"`
	MinimumShouldMatch any     `json:"minimum_should_match,omitempty"`
	Analyzer           string  `json:"analyzer,omitempty"`
	Boost              float64 `json:"boost,omitempty"`
	HasBoost           bool    `json:"-"`
}

func (c CommonTermsEntry) MarshalJSON() ([]byte, error) {
	var boostPtr *float64
	if c.HasBoost || (c.Boost != 0 && c.Boost != 1.0) {
		b := c.Boost
		boostPtr = &b
	}
	return json.Marshal(struct {
		Query              any      `json:"query"`
		Type               string   `json:"type,omitempty"`
		CutoffFrequency    float64  `json:"cutoff_frequency,omitempty"`
		LowFreqOperator    string   `json:"low_freq_operator,omitempty"`
		HighFreqOperator   string   `json:"high_freq_operator,omitempty"`
		MinimumShouldMatch any      `json:"minimum_should_match,omitempty"`
		Analyzer           string   `json:"analyzer,omitempty"`
		Boost              *float64 `json:"boost,omitempty"`
	}{
		Query:              c.Query,
		Type:               c.Type,
		CutoffFrequency:    c.CutoffFrequency,
		LowFreqOperator:    c.LowFreqOperator,
		HighFreqOperator:   c.HighFreqOperator,
		MinimumShouldMatch: c.MinimumShouldMatch,
		Analyzer:           c.Analyzer,
		Boost:              boostPtr,
	})
}

func (c *CommonTermsEntry) UnmarshalJSON(data []byte) error {
	c.Boost = 1.0
	c.HasBoost = false
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "query", "type", "cutoff_frequency", "low_freq_operator", "high_freq_operator", "minimum_should_match", "analyzer", "boost", "_name":
			default:
				return fmt.Errorf("parsing_exception: [common] unknown field [%s]", k)
			}
		}
		if _, hasQuery := rawMap["query"]; !hasQuery {
			return fmt.Errorf("parsing_exception: [common] missing required [query] field")
		}
		_, hasCutoff := rawMap["cutoff_frequency"]
		var full struct {
			Query              any             `json:"query"`
			Type               string          `json:"type"`
			CutoffFrequency    float64         `json:"cutoff_frequency"`
			LowFreqOperator    string          `json:"low_freq_operator"`
			HighFreqOperator   string          `json:"high_freq_operator"`
			MinimumShouldMatch any             `json:"minimum_should_match"`
			Analyzer           string          `json:"analyzer"`
			Boost              json.RawMessage `json:"boost"`
		}
		if err := json.Unmarshal(trimmed, &full); err != nil {
			return err
		}
		if isNonScalarOrNullValue(full.Query) {
			return fmt.Errorf("parsing_exception: [common] query does not support non-scalar or null value")
		}
		if _, hasType := rawMap["type"]; hasType && !hasCutoff {
			return fmt.Errorf("parsing_exception: [common] unknown field [type]")
		}
		c.Query = full.Query
		c.Type = strings.ToLower(strings.TrimSpace(full.Type))
		c.CutoffFrequency = full.CutoffFrequency
		c.Analyzer = strings.TrimSpace(full.Analyzer)
		if full.LowFreqOperator != "" {
			if err := validateQueryOperator(full.LowFreqOperator, "common"); err != nil {
				return err
			}
			c.LowFreqOperator = strings.ToLower(strings.TrimSpace(full.LowFreqOperator))
		}
		if full.HighFreqOperator != "" {
			if err := validateQueryOperator(full.HighFreqOperator, "common"); err != nil {
				return err
			}
			c.HighFreqOperator = strings.ToLower(strings.TrimSpace(full.HighFreqOperator))
		}
		if msmMap, isMap := full.MinimumShouldMatch.(map[string]any); isMap {
			if len(msmMap) == 0 {
				return fmt.Errorf("parsing_exception: [common] [minimum_should_match] object cannot be empty")
			}
			for mk, mv := range msmMap {
				switch mk {
				case "low_freq", "high_freq":
					if mv == nil {
						return fmt.Errorf("illegal_argument_exception: invalid [minimum_should_match] [%s] value [null]", mk)
					}
					if err := ValidateMinimumShouldMatch(mv); err != nil {
						return err
					}
				default:
					return fmt.Errorf("parsing_exception: [common] unknown [minimum_should_match] field [%s]", mk)
				}
			}
		} else if err := ValidateMinimumShouldMatch(full.MinimumShouldMatch); err != nil {
			return err
		}
		c.MinimumShouldMatch = full.MinimumShouldMatch
		if len(full.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(full.Boost)
			if err != nil {
				return err
			}
			if b != nil {
				c.Boost = *b
				c.HasBoost = true
			}
		}
		return nil
	}
	if err := json.Unmarshal(trimmed, &c.Query); err != nil {
		return err
	}
	if isNonScalarOrNullValue(c.Query) {
		return fmt.Errorf("parsing_exception: [common] query does not support non-scalar or null value")
	}
	return nil
}

type PhraseEntry struct {
	Query               string  `json:"query"`
	Slop                int     `json:"slop,omitempty"`
	Operator            string  `json:"operator,omitempty"`
	Analyzer            string  `json:"analyzer,omitempty"`
	MinimumShouldMatch  any     `json:"minimum_should_match,omitempty"`
	ZeroTermsQuery      string  `json:"zero_terms_query,omitempty"`
	Fuzziness           any     `json:"fuzziness,omitempty"`
	MaxExpansions       int     `json:"max_expansions,omitempty"`
	PrefixLength        int     `json:"prefix_length,omitempty"`
	FuzzyTranspositions *bool   `json:"fuzzy_transpositions,omitempty"`
	FuzzyRewrite        string  `json:"fuzzy_rewrite,omitempty"`
	Lenient             *bool   `json:"lenient,omitempty"`
	Boost               float64 `json:"boost,omitempty"`
	HasBoost            bool    `json:"-"`
}

func (p PhraseEntry) MarshalJSON() ([]byte, error) {
	var boostPtr *float64
	if p.HasBoost || (p.Boost != 0 && p.Boost != 1.0) {
		b := p.Boost
		boostPtr = &b
	}
	return json.Marshal(struct {
		Query               string   `json:"query"`
		Slop                int      `json:"slop,omitempty"`
		Operator            string   `json:"operator,omitempty"`
		Analyzer            string   `json:"analyzer,omitempty"`
		MinimumShouldMatch  any      `json:"minimum_should_match,omitempty"`
		ZeroTermsQuery      string   `json:"zero_terms_query,omitempty"`
		Fuzziness           any      `json:"fuzziness,omitempty"`
		MaxExpansions       int      `json:"max_expansions,omitempty"`
		PrefixLength        int      `json:"prefix_length,omitempty"`
		FuzzyTranspositions *bool    `json:"fuzzy_transpositions,omitempty"`
		FuzzyRewrite        string   `json:"fuzzy_rewrite,omitempty"`
		Lenient             *bool    `json:"lenient,omitempty"`
		Boost               *float64 `json:"boost,omitempty"`
	}{
		Query:               p.Query,
		Slop:                p.Slop,
		Operator:            p.Operator,
		Analyzer:            p.Analyzer,
		MinimumShouldMatch:  p.MinimumShouldMatch,
		ZeroTermsQuery:      p.ZeroTermsQuery,
		Fuzziness:           p.Fuzziness,
		MaxExpansions:       p.MaxExpansions,
		PrefixLength:        p.PrefixLength,
		FuzzyTranspositions: p.FuzzyTranspositions,
		FuzzyRewrite:        p.FuzzyRewrite,
		Lenient:             p.Lenient,
		Boost:               boostPtr,
	})
}

func (p *PhraseEntry) UnmarshalJSON(data []byte) error {
	p.Boost = 1.0
	p.HasBoost = false
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "query", "slop", "operator", "minimum_should_match", "zero_terms_query", "fuzziness", "boost", "analyzer",
				"max_expansions", "prefix_length", "fuzzy_transpositions", "fuzzy_rewrite", "lenient",
				"auto_generate_synonyms_phrase_query", "_name":
			default:
				return fmt.Errorf("parsing_exception: [match_phrase] unknown field [%s]", k)
			}
		}
		if _, hasQ := rawMap["query"]; !hasQ {
			return fmt.Errorf("parsing_exception: [match_phrase] missing required [query] field")
		}
		var full struct {
			Query               any             `json:"query"`
			Slop                int             `json:"slop"`
			Operator            string          `json:"operator"`
			Analyzer            string          `json:"analyzer"`
			MinimumShouldMatch  any             `json:"minimum_should_match"`
			ZeroTermsQuery      string          `json:"zero_terms_query"`
			Fuzziness           any             `json:"fuzziness"`
			MaxExpansions       int             `json:"max_expansions"`
			PrefixLength        int             `json:"prefix_length"`
			FuzzyTranspositions any             `json:"fuzzy_transpositions"`
			FuzzyRewrite        string          `json:"fuzzy_rewrite"`
			Lenient             any             `json:"lenient"`
			Boost               json.RawMessage `json:"boost"`
		}
		if err := json.Unmarshal(trimmed, &full); err != nil {
			return err
		}
		if isNonScalarOrNullValue(full.Query) {
			return fmt.Errorf("parsing_exception: [match_phrase] query does not support non-scalar or null value")
		}
		p.Query = fmt.Sprintf("%v", full.Query)
		p.Analyzer = strings.TrimSpace(full.Analyzer)
		if full.Slop < 0 {
			return fmt.Errorf("parsing_exception: [match_phrase] slop must be non-negative, got [%d]", full.Slop)
		}
		if full.Fuzziness != nil {
			if err := validateFuzzinessValue(full.Fuzziness, "match_phrase"); err != nil {
				return err
			}
		}
		if _, hasMaxExp := rawMap["max_expansions"]; (hasMaxExp && full.MaxExpansions <= 0) || full.MaxExpansions < 0 {
			return fmt.Errorf("parsing_exception: [match_phrase] max_expansions must be positive, got [%d]", full.MaxExpansions)
		}
		if full.PrefixLength < 0 {
			return fmt.Errorf("parsing_exception: [match_phrase] prefix_length must be non-negative, got [%d]", full.PrefixLength)
		}
		p.Slop = full.Slop
		p.MaxExpansions = full.MaxExpansions
		p.PrefixLength = full.PrefixLength
		p.FuzzyRewrite = full.FuzzyRewrite
		if full.FuzzyTranspositions != nil {
			ft, err := parseFlexibleBool(full.FuzzyTranspositions)
			if err != nil {
				return err
			}
			p.FuzzyTranspositions = &ft
		}
		if full.Lenient != nil {
			ln, err := parseFlexibleBool(full.Lenient)
			if err != nil {
				return err
			}
			p.Lenient = &ln
		}
		if err := validateQueryOperator(full.Operator, "match_phrase"); err != nil {
			return err
		}
		p.Operator = strings.ToLower(strings.TrimSpace(full.Operator))
		if err := ValidateMinimumShouldMatch(full.MinimumShouldMatch); err != nil {
			return err
		}
		p.MinimumShouldMatch = full.MinimumShouldMatch
		if err := validateZeroTermsQuery(full.ZeroTermsQuery, "match_phrase"); err != nil {
			return err
		}
		p.ZeroTermsQuery = full.ZeroTermsQuery
		p.Fuzziness = full.Fuzziness
		if len(full.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(full.Boost)
			if err != nil {
				return err
			}
			if b != nil {
				p.Boost = *b
				p.HasBoost = true
			}
		}
		return nil
	}
	var raw any
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if isNonScalarOrNullValue(raw) {
		return fmt.Errorf("parsing_exception: [match_phrase] query does not support non-scalar or null value")
	}
	p.Query = fmt.Sprintf("%v", raw)
	return nil
}

type MultiMatchQuery struct {
	Query                           any      `json:"query"`
	Fields                          []string `json:"fields,omitempty"`
	Type                            string   `json:"type,omitempty"`
	Operator                        string   `json:"operator,omitempty"`
	Analyzer                        string   `json:"analyzer,omitempty"`
	Slop                            int      `json:"slop,omitempty"`
	MinimumShouldMatch              any      `json:"minimum_should_match,omitempty"`
	TieBreaker                      *float64 `json:"tie_breaker,omitempty"`
	ZeroTermsQuery                  string   `json:"zero_terms_query,omitempty"`
	CutoffFrequency                 float64  `json:"cutoff_frequency,omitempty"`
	Fuzziness                       any      `json:"fuzziness,omitempty"`
	PrefixLength                    int      `json:"prefix_length,omitempty"`
	MaxExpansions                   int      `json:"max_expansions,omitempty"`
	FuzzyTranspositions             *bool    `json:"fuzzy_transpositions,omitempty"`
	Lenient                         *bool    `json:"lenient,omitempty"`
	AutoGenerateSynonymsPhraseQuery *bool    `json:"auto_generate_synonyms_phrase_query,omitempty"`
	Boost                           *float64 `json:"boost,omitempty"`
}

func (mmq *MultiMatchQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "query", "fields", "type", "operator", "slop", "minimum_should_match", "tie_breaker",
			"zero_terms_query", "fuzziness", "lenient", "boost", "analyzer", "prefix_length",
			"max_expansions", "fuzzy_rewrite", "fuzzy_transpositions",
			"auto_generate_synonyms_phrase_query", "cutoff_frequency", "rewrite", "_name":
		default:
			return fmt.Errorf("parsing_exception: [multi_match] unknown field [%s]", k)
		}
	}
	if _, hasQ := rawMap["query"]; !hasQ {
		return fmt.Errorf("parsing_exception: [multi_match] missing required [query] field")
	}
	type plain MultiMatchQuery
	var raw struct {
		plain
		Fields                          any             `json:"fields"`
		FuzzyTranspositions             any             `json:"fuzzy_transpositions"`
		Lenient                         any             `json:"lenient"`
		AutoGenerateSynonymsPhraseQuery any             `json:"auto_generate_synonyms_phrase_query"`
		Boost                           json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	*mmq = MultiMatchQuery(raw.plain)
	if isNonScalarOrNullValue(mmq.Query) {
		return fmt.Errorf("parsing_exception: [multi_match] query does not support non-scalar or null value")
	}
	if raw.FuzzyTranspositions != nil {
		ft, err := parseFlexibleBool(raw.FuzzyTranspositions)
		if err != nil {
			return err
		}
		mmq.FuzzyTranspositions = &ft
	}
	if raw.Lenient != nil {
		ln, err := parseFlexibleBool(raw.Lenient)
		if err != nil {
			return err
		}
		mmq.Lenient = &ln
	}
	if raw.AutoGenerateSynonymsPhraseQuery != nil {
		ag, err := parseFlexibleBool(raw.AutoGenerateSynonymsPhraseQuery)
		if err != nil {
			return fmt.Errorf("parsing_exception: [multi_match] [auto_generate_synonyms_phrase_query] %w", err)
		}
		mmq.AutoGenerateSynonymsPhraseQuery = &ag
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		mmq.Boost = b
	}
	switch strings.ToLower(strings.TrimSpace(mmq.Type)) {
	case "", "best_fields", "most_fields", "cross_fields", "phrase", "phrase_prefix", "bool_prefix":
		mmq.Type = strings.ToLower(strings.TrimSpace(mmq.Type))
	default:
		return fmt.Errorf("parsing_exception: [multi_match] unsupported type [%s]", mmq.Type)
	}
	if mmq.Type == "bool_prefix" {
		if _, hasSlop := rawMap["slop"]; hasSlop {
			return fmt.Errorf("parsing_exception: [slop] not allowed for type [bool_prefix]")
		}
		if _, hasCF := rawMap["cutoff_frequency"]; hasCF {
			return fmt.Errorf("parsing_exception: [cutoff_frequency] not allowed for type [bool_prefix]")
		}
	}
	if err := validateQueryOperator(mmq.Operator, "multi_match"); err != nil {
		return err
	}
	if err := validateZeroTermsQuery(mmq.ZeroTermsQuery, "multi_match"); err != nil {
		return err
	}
	if mmq.Slop < 0 {
		return fmt.Errorf("parsing_exception: [multi_match] slop must be non-negative, got [%d]", mmq.Slop)
	}
	if mmq.Fuzziness != nil {
		if err := validateFuzzinessValue(mmq.Fuzziness, "multi_match"); err != nil {
			return err
		}
	}
	if mmq.PrefixLength < 0 {
		return fmt.Errorf("parsing_exception: [multi_match] prefix_length must be non-negative, got [%d]", mmq.PrefixLength)
	}
	if _, hasMaxExp := rawMap["max_expansions"]; (hasMaxExp && mmq.MaxExpansions <= 0) || mmq.MaxExpansions < 0 {
		return fmt.Errorf("parsing_exception: [multi_match] max_expansions must be positive, got [%d]", mmq.MaxExpansions)
	}
	if mmq.TieBreaker != nil && (*mmq.TieBreaker < 0 || *mmq.TieBreaker > 1.0 || math.IsNaN(*mmq.TieBreaker)) {
		return fmt.Errorf("parsing_exception: [multi_match] tie_breaker must be in [0.0, 1.0], got [%v]", *mmq.TieBreaker)
	}
	if err := ValidateMinimumShouldMatch(mmq.MinimumShouldMatch); err != nil {
		return err
	}
	if raw.Fields != nil {
		fields, err := parseFlexibleStringSlice(raw.Fields)
		if err != nil {
			return err
		}
		if err := validateQueryFieldWeights(fields, "multi_match"); err != nil {
			return err
		}
		mmq.Fields = fields
	}
	return nil
}

type QueryStringQuery struct {
	Query                           string   `json:"query"`
	DefaultField                    string   `json:"default_field,omitempty"`
	Fields                          []string `json:"fields,omitempty"`
	DefaultOperator                 string   `json:"default_operator,omitempty"`
	Operator                        string   `json:"operator,omitempty"`
	Analyzer                        string   `json:"analyzer,omitempty"`
	QuoteAnalyzer                   string   `json:"quote_analyzer,omitempty"`
	MinimumShouldMatch              any      `json:"minimum_should_match,omitempty"`
	QuoteFieldSuffix                string   `json:"quote_field_suffix,omitempty"`
	Flags                           string   `json:"flags,omitempty"`
	TimeZone                        string   `json:"time_zone,omitempty"`
	Type                            string   `json:"type,omitempty"`
	TieBreaker                      *float64 `json:"tie_breaker,omitempty"`
	PhraseSlop                      int      `json:"phrase_slop,omitempty"`
	Fuzziness                       any      `json:"fuzziness,omitempty"`
	FuzzyPrefixLength               int      `json:"fuzzy_prefix_length,omitempty"`
	FuzzyMaxExpansions              int      `json:"fuzzy_max_expansions,omitempty"`
	FuzzyTranspositions             *bool    `json:"fuzzy_transpositions,omitempty"`
	Lenient                         *bool    `json:"lenient,omitempty"`
	ZeroTermsQuery                  string   `json:"zero_terms_query,omitempty"`
	AnalyzeWildcard                 *bool    `json:"analyze_wildcard,omitempty"`
	AllowLeadingWildcard            *bool    `json:"allow_leading_wildcard,omitempty"`
	AutoGenerateSynonymsPhraseQuery *bool    `json:"auto_generate_synonyms_phrase_query,omitempty"`
	SplitOnWhitespace               *bool    `json:"split_on_whitespace,omitempty"`
	Escape                          *bool    `json:"escape,omitempty"`
	Boost                           *float64 `json:"boost,omitempty"`
}

// IsAllASCIIDigits reports whether s is non-empty and consists solely of ASCII decimal digits.
func IsAllASCIIDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validateFuzzinessValue(v any, queryName string) error {
	if v == nil {
		return nil
	}
	switch val := v.(type) {
	case float64:
		if val == 0 || val == 1 || val == 2 {
			return nil
		}
	case int:
		if val >= 0 && val <= 2 {
			return nil
		}
	case int64:
		if val >= 0 && val <= 2 {
			return nil
		}
	case json.Number:
		if n, err := val.Int64(); err == nil && n >= 0 && n <= 2 {
			return nil
		}
	case string:
		s := strings.ToUpper(strings.TrimSpace(val))
		if s == "0" || s == "1" || s == "2" || s == "AUTO" {
			return nil
		}
		if strings.HasPrefix(s, "AUTO:") {
			parts := strings.Split(s[len("AUTO:"):], ",")
			if len(parts) == 2 && IsAllASCIIDigits(parts[0]) && IsAllASCIIDigits(parts[1]) {
				low, err1 := strconv.Atoi(parts[0])
				high, err2 := strconv.Atoi(parts[1])
				if err1 == nil && err2 == nil && low >= 0 && low <= high {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("illegal_argument_exception: [%s] invalid fuzziness [%v]", queryName, v)
}

func (qsq *QueryStringQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "query", "default_field", "fields", "default_operator", "operator", "minimum_should_match",
			"quote_field_suffix", "quote_analyzer", "analyzer", "escape", "flags", "time_zone", "type",
			"tie_breaker", "phrase_slop", "fuzziness", "fuzzy_transpositions", "fuzzy_max_expansions",
			"fuzzy_prefix_length", "fuzzy_rewrite", "lenient", "zero_terms_query", "analyze_wildcard",
			"allow_leading_wildcard", "auto_generate_synonyms_phrase_query", "enable_position_increments",
			"max_determinized_states", "split_on_whitespace", "rewrite", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [query_string] unknown field [%s]", k)
		}
	}
	if _, hasQ := rawMap["query"]; !hasQ {
		return fmt.Errorf("parsing_exception: [query_string] must be provided with a [query]")
	}
	if rawMDS, hasMDS := rawMap["max_determinized_states"]; hasMDS {
		if err := validateMaxDeterminizedStates(rawMDS, "query_string"); err != nil {
			return err
		}
	}
	type plain QueryStringQuery
	var raw struct {
		plain
		Query                           any             `json:"query"`
		Fields                          any             `json:"fields"`
		FuzzyMaxExpansions              *int            `json:"fuzzy_max_expansions"`
		FuzzyPrefixLength               *int            `json:"fuzzy_prefix_length"`
		FuzzyTranspositions             any             `json:"fuzzy_transpositions"`
		Lenient                         any             `json:"lenient"`
		AnalyzeWildcard                 any             `json:"analyze_wildcard"`
		AllowLeadingWildcard            any             `json:"allow_leading_wildcard"`
		AutoGenerateSynonymsPhraseQuery any             `json:"auto_generate_synonyms_phrase_query"`
		EnablePositionIncrements        any             `json:"enable_position_increments"`
		SplitOnWhitespace               any             `json:"split_on_whitespace"`
		Escape                          any             `json:"escape"`
		Boost                           json.RawMessage `json:"boost"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	*qsq = QueryStringQuery(raw.plain)
	if raw.FuzzyMaxExpansions != nil {
		if *raw.FuzzyMaxExpansions <= 0 {
			return fmt.Errorf("illegal_argument_exception: [query_string] [fuzzy_max_expansions] must be > 0")
		}
		qsq.FuzzyMaxExpansions = *raw.FuzzyMaxExpansions
	}
	if raw.FuzzyPrefixLength != nil {
		if *raw.FuzzyPrefixLength < 0 {
			return fmt.Errorf("illegal_argument_exception: [query_string] [fuzzy_prefix_length] must be >= 0")
		}
		qsq.FuzzyPrefixLength = *raw.FuzzyPrefixLength
	}
	if qsq.Fuzziness != nil {
		if err := validateFuzzinessValue(qsq.Fuzziness, "query_string"); err != nil {
			return err
		}
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		qsq.Boost = b
	}
	if raw.FuzzyTranspositions != nil {
		b, err := parseFlexibleBool(raw.FuzzyTranspositions)
		if err != nil {
			return fmt.Errorf("parsing_exception: [query_string] [fuzzy_transpositions] %w", err)
		}
		qsq.FuzzyTranspositions = &b
	}
	if raw.Lenient != nil {
		b, err := parseFlexibleBool(raw.Lenient)
		if err != nil {
			return fmt.Errorf("parsing_exception: [query_string] [lenient] %w", err)
		}
		qsq.Lenient = &b
	}
	if raw.AnalyzeWildcard != nil {
		b, err := parseFlexibleBool(raw.AnalyzeWildcard)
		if err != nil {
			return fmt.Errorf("parsing_exception: [query_string] [analyze_wildcard] %w", err)
		}
		qsq.AnalyzeWildcard = &b
	}
	if raw.AllowLeadingWildcard != nil {
		b, err := parseFlexibleBool(raw.AllowLeadingWildcard)
		if err != nil {
			return fmt.Errorf("parsing_exception: [query_string] [allow_leading_wildcard] %w", err)
		}
		qsq.AllowLeadingWildcard = &b
	}
	if raw.AutoGenerateSynonymsPhraseQuery != nil {
		b, err := parseFlexibleBool(raw.AutoGenerateSynonymsPhraseQuery)
		if err != nil {
			return fmt.Errorf("parsing_exception: [query_string] [auto_generate_synonyms_phrase_query] %w", err)
		}
		qsq.AutoGenerateSynonymsPhraseQuery = &b
	}
	if raw.Escape != nil {
		b, err := parseFlexibleBool(raw.Escape)
		if err != nil {
			return fmt.Errorf("parsing_exception: [query_string] [escape] %w", err)
		}
		qsq.Escape = &b
	}
	if raw.SplitOnWhitespace != nil {
		b, err := parseFlexibleBool(raw.SplitOnWhitespace)
		if err != nil {
			return fmt.Errorf("parsing_exception: [query_string] [split_on_whitespace] %w", err)
		}
		qsq.SplitOnWhitespace = &b
	}
	if raw.EnablePositionIncrements != nil {
		if _, err := parseFlexibleBool(raw.EnablePositionIncrements); err != nil {
			return fmt.Errorf("parsing_exception: [query_string] [enable_position_increments] %w", err)
		}
	}
	switch strings.ToLower(strings.TrimSpace(qsq.Type)) {
	case "", "best_fields", "most_fields", "cross_fields", "phrase", "phrase_prefix", "bool_prefix":
	default:
		return fmt.Errorf("parsing_exception: [query_string] unknown type [%s]", qsq.Type)
	}
	if strings.TrimSpace(qsq.Flags) != "" {
		validFlags := map[string]bool{
			"ALL": true, "NONE": true, "AND": true, "OR": true, "NOT": true,
			"PREFIX": true, "PHRASE": true, "PRECEDENCE": true, "ESCAPE": true,
			"WHITESPACE": true, "FUZZY": true, "NEAR": true, "SLOP": true,
		}
		for _, tok := range strings.Split(qsq.Flags, "|") {
			ft := strings.ToUpper(strings.TrimSpace(tok))
			if !validFlags[ft] {
				return fmt.Errorf("illegal_argument_exception: [query_string] unknown flag [%s] in [flags]", tok)
			}
		}
	}
	if err := validateQueryOperator(qsq.DefaultOperator, "query_string"); err != nil {
		return err
	}
	if err := validateQueryOperator(qsq.Operator, "query_string"); err != nil {
		return err
	}
	if err := validateZeroTermsQuery(qsq.ZeroTermsQuery, "query_string"); err != nil {
		return err
	}
	if qsq.PhraseSlop < 0 {
		return fmt.Errorf("parsing_exception: [query_string] phrase_slop must be non-negative, got [%d]", qsq.PhraseSlop)
	}
	if qsq.TieBreaker != nil && (*qsq.TieBreaker < 0 || *qsq.TieBreaker > 1.0 || math.IsNaN(*qsq.TieBreaker)) {
		return fmt.Errorf("parsing_exception: [query_string] tie_breaker must be in [0.0, 1.0], got [%v]", *qsq.TieBreaker)
	}
	if isNonScalarOrNullValue(raw.Query) {
		return fmt.Errorf("parsing_exception: [query_string] query does not support non-scalar or null value")
	}
	if err := ValidateMinimumShouldMatch(qsq.MinimumShouldMatch); err != nil {
		return err
	}
	qsq.Query = formatFlexibleScalarString(raw.Query)
	if err := ValidateQueryStringDepth(qsq.Query); err != nil {
		return err
	}
	if raw.Fields != nil {
		fields, err := parseFlexibleStringSlice(raw.Fields)
		if err != nil {
			return err
		}
		if err := validateQueryFieldWeights(fields, "query_string"); err != nil {
			return err
		}
		qsq.Fields = fields
	}
	return nil
}

type NestedQuery struct {
	Path           string         `json:"path"`
	Query          Query          `json:"query"`
	ScoreMode      string         `json:"score_mode,omitempty"`
	IgnoreUnmapped bool           `json:"ignore_unmapped,omitempty"`
	Boost          *float64       `json:"boost,omitempty"`
	InnerHits      *InnerHitsSpec `json:"inner_hits,omitempty"`
	Name           string         `json:"_name,omitempty"`
}

func (nq *NestedQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "path", "query", "score_mode", "ignore_unmapped", "inner_hits", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [nested] unknown field [%s]", k)
		}
	}
	rawQuery, hasQuery := rawMap["query"]
	if !hasQuery || len(bytes.TrimSpace(rawQuery)) == 0 || bytes.Equal(bytes.TrimSpace(rawQuery), []byte("null")) {
		return fmt.Errorf("parsing_exception: [nested] missing required [query] field")
	}
	var raw struct {
		Path           string          `json:"path"`
		Query          Query           `json:"query"`
		ScoreMode      string          `json:"score_mode"`
		IgnoreUnmapped any             `json:"ignore_unmapped"`
		Boost          json.RawMessage `json:"boost"`
		InnerHits      *InnerHitsSpec  `json:"inner_hits"`
		Name           string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Path) == "" {
		return fmt.Errorf("parsing_exception: [nested] requires non-empty [path]")
	}
	switch strings.ToLower(strings.TrimSpace(raw.ScoreMode)) {
	case "", "avg", "sum", "min", "max", "none":
		nq.ScoreMode = strings.ToLower(strings.TrimSpace(raw.ScoreMode))
	default:
		return fmt.Errorf("parsing_exception: [nested] invalid score_mode [%s]", raw.ScoreMode)
	}
	if raw.IgnoreUnmapped != nil {
		iu, err := parseFlexibleBool(raw.IgnoreUnmapped)
		if err != nil {
			return fmt.Errorf("parsing_exception: [nested] %w", err)
		}
		nq.IgnoreUnmapped = iu
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		nq.Boost = b
	}
	nq.Path = raw.Path
	nq.Query = raw.Query
	nq.InnerHits = raw.InnerHits
	nq.Name = raw.Name
	return nil
}

type ConstantScoreQuery struct {
	Filter Query    `json:"filter"`
	Boost  *float64 `json:"boost,omitempty"`
	Name   string   `json:"_name,omitempty"`
}

func (csq *ConstantScoreQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "filter", "boost", "_name":
		default:
			return fmt.Errorf("parsing_exception: [constant_score] unknown field [%s]", k)
		}
	}
	rawFilter, hasFilter := rawMap["filter"]
	if !hasFilter || len(bytes.TrimSpace(rawFilter)) == 0 || bytes.Equal(bytes.TrimSpace(rawFilter), []byte("null")) {
		return fmt.Errorf("parsing_exception: [constant_score] missing required [filter] field")
	}
	var raw struct {
		Filter Query           `json:"filter"`
		Boost  json.RawMessage `json:"boost"`
		Name   string          `json:"_name"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	csq.Filter = raw.Filter
	csq.Name = raw.Name
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		csq.Boost = b
	}
	return nil
}

// DecayFunctionSpec models a `gauss`, `exp`, or `linear` decay function inside `function_score`.
type DecayFunctionSpec struct {
	Field          string   `json:"-"`
	Origin         any      `json:"origin"`
	Scale          any      `json:"scale"`
	Offset         any      `json:"offset,omitempty"`
	Decay          *float64 `json:"decay,omitempty"`
	MultiValueMode string   `json:"multi_value_mode,omitempty"`
}

func (df DecayFunctionSpec) MarshalJSON() ([]byte, error) {
	inner := map[string]any{
		"origin": df.Origin,
		"scale":  df.Scale,
	}
	if df.Offset != nil {
		inner["offset"] = df.Offset
	}
	if df.Decay != nil {
		inner["decay"] = *df.Decay
	}
	m := map[string]any{}
	if df.Field != "" {
		m[df.Field] = inner
	}
	if df.MultiValueMode != "" {
		m["multi_value_mode"] = df.MultiValueMode
	}
	return json.Marshal(m)
}

func (df *DecayFunctionSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	var fieldKeys []string
	for k, v := range rawMap {
		if k == "multi_value_mode" {
			var mvm string
			if err := json.Unmarshal(v, &mvm); err != nil {
				return fmt.Errorf("parsing_exception: invalid [multi_value_mode] in decay function")
			}
			switch strings.ToLower(strings.TrimSpace(mvm)) {
			case "", "min", "max", "avg", "sum":
				df.MultiValueMode = strings.ToLower(strings.TrimSpace(mvm))
			default:
				return fmt.Errorf("parsing_exception: invalid multi_value_mode [%s] in decay function", mvm)
			}
			continue
		}
		fieldKeys = append(fieldKeys, k)
	}
	if len(fieldKeys) != 1 {
		return fmt.Errorf("parsing_exception: decay function must specify exactly one field, got %d", len(fieldKeys))
	}
	df.Field = fieldKeys[0]
	var innerMap map[string]json.RawMessage
	if err := json.Unmarshal(rawMap[df.Field], &innerMap); err != nil {
		return fmt.Errorf("parsing_exception: decay function field [%s] must be an object", df.Field)
	}
	for k := range innerMap {
		switch k {
		case "origin", "scale", "offset", "decay", "multi_value_mode":
		default:
			return fmt.Errorf("parsing_exception: unknown field [%s] in decay function for [%s]", k, df.Field)
		}
	}
	if _, hasOrigin := innerMap["origin"]; !hasOrigin {
		return fmt.Errorf("parsing_exception: decay function for [%s] requires [origin]", df.Field)
	}
	if _, hasScale := innerMap["scale"]; !hasScale {
		return fmt.Errorf("parsing_exception: decay function for [%s] requires [scale]", df.Field)
	}
	var inner struct {
		Origin         any             `json:"origin"`
		Scale          any             `json:"scale"`
		Offset         any             `json:"offset"`
		Decay          json.RawMessage `json:"decay"`
		MultiValueMode string          `json:"multi_value_mode"`
	}
	dec := json.NewDecoder(bytes.NewReader(rawMap[df.Field]))
	dec.UseNumber()
	if err := dec.Decode(&inner); err != nil {
		return err
	}
	if inner.Origin == nil || inner.Scale == nil {
		return fmt.Errorf("parsing_exception: decay function for [%s] requires non-null [origin] and [scale]", df.Field)
	}
	if err := validateOriginValue(inner.Origin, fmt.Sprintf("decay function for [%s]", df.Field)); err != nil {
		return err
	}
	if err := validatePositiveScaleOrPivot(inner.Scale, fmt.Sprintf("decay function [%s] [scale]", df.Field)); err != nil {
		return err
	}
	if err := validateNonNegativeOffset(inner.Offset, fmt.Sprintf("decay function [%s] [offset]", df.Field)); err != nil {
		return err
	}
	df.Origin = inner.Origin
	df.Scale = inner.Scale
	df.Offset = inner.Offset
	if inner.MultiValueMode != "" && df.MultiValueMode == "" {
		switch strings.ToLower(strings.TrimSpace(inner.MultiValueMode)) {
		case "min", "max", "avg", "sum":
			df.MultiValueMode = strings.ToLower(strings.TrimSpace(inner.MultiValueMode))
		default:
			return fmt.Errorf("parsing_exception: invalid multi_value_mode [%s] in decay function", inner.MultiValueMode)
		}
	}
	if len(inner.Decay) > 0 {
		d, err := parseOptionalNonNegativeBoost(inner.Decay)
		if err != nil || d == nil || *d <= 0 || *d >= 1.0 {
			return fmt.Errorf("parsing_exception: [decay] must be in (0.0, 1.0)")
		}
		df.Decay = d
	}
	return nil
}

type FunctionScoreQuery struct {
	Query            *Query                   `json:"query,omitempty"`
	Functions        []ScoreFunctionSpec      `json:"functions,omitempty"`
	ScoreMode        string                   `json:"score_mode,omitempty"`
	BoostMode        string                   `json:"boost_mode,omitempty"`
	MaxBoost         *float64                 `json:"max_boost,omitempty"`
	MinScore         *float64                 `json:"min_score,omitempty"`
	Boost            *float64                 `json:"boost,omitempty"`
	Weight           *float64                 `json:"weight,omitempty"`
	FieldValueFactor *FieldValueFactorSpec    `json:"field_value_factor,omitempty"`
	ScriptScore      *ScriptScoreFunctionSpec `json:"script_score,omitempty"`
	RandomScore      *RandomScoreSpec         `json:"random_score,omitempty"`
	Gauss            *DecayFunctionSpec       `json:"gauss,omitempty"`
	Exp              *DecayFunctionSpec       `json:"exp,omitempty"`
	Linear           *DecayFunctionSpec       `json:"linear,omitempty"`
	Name             string                   `json:"_name,omitempty"`
}

func (fsq *FunctionScoreQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "query", "functions", "score_mode", "boost_mode", "max_boost", "min_score", "boost",
			"weight", "field_value_factor", "script_score", "random_score", "gauss", "exp", "linear", "_name":
		default:
			return fmt.Errorf("parsing_exception: [function_score] unknown field [%s]", k)
		}
	}
	type plain FunctionScoreQuery
	var raw struct {
		plain
		MaxBoost json.RawMessage `json:"max_boost"`
		MinScore json.RawMessage `json:"min_score"`
		Boost    json.RawMessage `json:"boost"`
		Weight   json.RawMessage `json:"weight"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	*fsq = FunctionScoreQuery(raw.plain)
	switch strings.ToLower(strings.TrimSpace(fsq.ScoreMode)) {
	case "", "multiply", "sum", "avg", "first", "max", "min":
		fsq.ScoreMode = strings.ToLower(strings.TrimSpace(fsq.ScoreMode))
	default:
		return fmt.Errorf("parsing_exception: [function_score] unknown score_mode [%s]", fsq.ScoreMode)
	}
	switch strings.ToLower(strings.TrimSpace(fsq.BoostMode)) {
	case "", "multiply", "replace", "sum", "avg", "max", "min":
		fsq.BoostMode = strings.ToLower(strings.TrimSpace(fsq.BoostMode))
	default:
		return fmt.Errorf("parsing_exception: [function_score] unknown boost_mode [%s]", fsq.BoostMode)
	}
	if len(raw.Boost) > 0 {
		b, err := parseOptionalNonNegativeBoost(raw.Boost)
		if err != nil {
			return err
		}
		fsq.Boost = b
	}
	if len(raw.MaxBoost) > 0 {
		mb, err := parseOptionalNonNegativeBoost(raw.MaxBoost)
		if err != nil {
			return fmt.Errorf("parsing_exception: [function_score] max_boost must be a non-negative number")
		}
		fsq.MaxBoost = mb
	}
	if len(raw.MinScore) > 0 {
		ms, err := parseOptionalNonNegativeBoost(raw.MinScore)
		if err != nil {
			return fmt.Errorf("parsing_exception: [function_score] min_score must be a non-negative number")
		}
		fsq.MinScore = ms
	}
	if len(raw.Weight) > 0 {
		w, err := parseOptionalNonNegativeBoost(raw.Weight)
		if err != nil {
			return fmt.Errorf("parsing_exception: [function_score] weight must be a non-negative number")
		}
		fsq.Weight = w
	}
	topFuncs := 0
	if fsq.FieldValueFactor != nil {
		topFuncs++
	}
	if fsq.ScriptScore != nil {
		topFuncs++
	}
	if fsq.RandomScore != nil {
		topFuncs++
	}
	if fsq.Gauss != nil {
		topFuncs++
	}
	if fsq.Exp != nil {
		topFuncs++
	}
	if fsq.Linear != nil {
		topFuncs++
	}
	if topFuncs > 1 || (len(fsq.Functions) > 0 && (topFuncs > 0 || fsq.Weight != nil)) {
		return fmt.Errorf("parsing_exception: [function_score] cannot combine multiple inline score functions or [functions] with inline function")
	}
	return nil
}

type ScoreFunction = ScoreFunctionSpec

type ScoreFunctionSpec struct {
	Filter           *Query                   `json:"filter,omitempty"`
	Weight           *float64                 `json:"weight,omitempty"`
	FieldValueFactor *FieldValueFactorSpec    `json:"field_value_factor,omitempty"`
	ScriptScore      *ScriptScoreFunctionSpec `json:"script_score,omitempty"`
	RandomScore      *RandomScoreSpec         `json:"random_score,omitempty"`
	Gauss            *DecayFunctionSpec       `json:"gauss,omitempty"`
	Exp              *DecayFunctionSpec       `json:"exp,omitempty"`
	Linear           *DecayFunctionSpec       `json:"linear,omitempty"`
}

func (sfs *ScoreFunctionSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "filter", "weight", "field_value_factor", "script_score", "random_score", "gauss", "exp", "linear":
		default:
			return fmt.Errorf("parsing_exception: [function_score] unknown field [%s] in score function", k)
		}
	}
	type plain ScoreFunctionSpec
	var raw struct {
		plain
		Weight json.RawMessage `json:"weight"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	*sfs = ScoreFunctionSpec(raw.plain)
	if len(raw.Weight) > 0 {
		w, err := parseOptionalNonNegativeBoost(raw.Weight)
		if err != nil {
			return fmt.Errorf("parsing_exception: [function_score] weight must be a non-negative number")
		}
		sfs.Weight = w
	}
	fnCount := 0
	if sfs.FieldValueFactor != nil {
		fnCount++
	}
	if sfs.ScriptScore != nil {
		fnCount++
	}
	if sfs.RandomScore != nil {
		fnCount++
	}
	if sfs.Gauss != nil {
		fnCount++
	}
	if sfs.Exp != nil {
		fnCount++
	}
	if sfs.Linear != nil {
		fnCount++
	}
	if fnCount > 1 {
		return fmt.Errorf("parsing_exception: [function_score] each entry in [functions] may specify at most one score function")
	}
	if fnCount == 0 && sfs.Weight == nil {
		return fmt.Errorf("parsing_exception: [function_score] each entry in [functions] must specify a score function or [weight]")
	}
	return nil
}

type RandomScoreSpec struct {
	Seed  any    `json:"seed,omitempty"`
	Field string `json:"field,omitempty"`
}

func (rs *RandomScoreSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "seed", "field":
		default:
			return fmt.Errorf("parsing_exception: [random_score] unknown field [%s]", k)
		}
	}
	type plain RandomScoreSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if _, hasSeed := rawMap["seed"]; hasSeed {
		if p.Seed == nil {
			return fmt.Errorf("parsing_exception: [random_score] [seed] cannot be null")
		}
		switch sv := p.Seed.(type) {
		case string:
			if strings.TrimSpace(sv) == "" {
				return fmt.Errorf("parsing_exception: [random_score] [seed] cannot be empty")
			}
		case float64, int, int64, json.Number:
		default:
			return fmt.Errorf("parsing_exception: [random_score] [seed] must be a number or string")
		}
	}
	*rs = RandomScoreSpec(p)
	return nil
}

type ScriptScoreFunctionSpec struct {
	Script any `json:"script,omitempty"`
}

func validateScriptValue(script any) error {
	if script == nil {
		return fmt.Errorf("parsing_exception: [script_score] requires [script]")
	}
	switch sv := script.(type) {
	case string:
		if strings.TrimSpace(sv) == "" {
			return fmt.Errorf("parsing_exception: [script_score] [script] cannot be empty")
		}
		return nil
	case map[string]any:
		if len(sv) == 0 {
			return fmt.Errorf("parsing_exception: [script_score] [script] requires [source] or [id]")
		}
		hasCode := false
		hasInlineSrc := false
		hasStoredID := false
		for k, v := range sv {
			switch k {
			case "source", "inline":
				s, ok := v.(string)
				if !ok {
					return fmt.Errorf("parsing_exception: [script_score] [%s] must be a string", k)
				}
				if strings.TrimSpace(s) != "" {
					hasCode = true
					hasInlineSrc = true
				}
			case "id":
				s, ok := v.(string)
				if !ok {
					return fmt.Errorf("parsing_exception: [script_score] [id] must be a string")
				}
				if strings.TrimSpace(s) != "" {
					hasCode = true
					hasStoredID = true
				}
			case "lang", "params", "options":
			default:
				return fmt.Errorf("parsing_exception: [script_score] unknown field [%s] in [script]", k)
			}
		}
		if hasInlineSrc && hasStoredID {
			return fmt.Errorf("illegal_argument_exception: [script] cannot specify both [source] and [id]")
		}
		if !hasCode {
			return fmt.Errorf("parsing_exception: [script_score] [script] requires non-empty [source] or [id]")
		}
		return nil
	default:
		return fmt.Errorf("parsing_exception: [script_score] [script] must be a string or object")
	}
}

func (ssf *ScriptScoreFunctionSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		if k != "script" {
			return fmt.Errorf("parsing_exception: [script_score] unknown field [%s]", k)
		}
	}
	rawScript, hasScript := rawMap["script"]
	if !hasScript || len(bytes.TrimSpace(rawScript)) == 0 || bytes.Equal(bytes.TrimSpace(rawScript), []byte("null")) {
		return fmt.Errorf("parsing_exception: [script_score] requires [script]")
	}
	type plain ScriptScoreFunctionSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if err := validateScriptValue(p.Script); err != nil {
		return err
	}
	*ssf = ScriptScoreFunctionSpec(p)
	return nil
}

type FieldValueFactorSpec struct {
	Field    string   `json:"field"`
	Factor   *float64 `json:"factor,omitempty"`
	Modifier string   `json:"modifier,omitempty"`
	Missing  *float64 `json:"missing,omitempty"`
}

func (fvf *FieldValueFactorSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "field", "factor", "modifier", "missing":
		default:
			return fmt.Errorf("parsing_exception: [field_value_factor] unknown field [%s]", k)
		}
	}
	type plain FieldValueFactorSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Field) == "" {
		return fmt.Errorf("parsing_exception: [field_value_factor] requires non-empty [field]")
	}
	if p.Factor != nil && (*p.Factor < 0 || math.IsNaN(*p.Factor) || math.IsInf(*p.Factor, 0)) {
		return fmt.Errorf("parsing_exception: [field_value_factor] [factor] must be >= 0")
	}
	switch strings.ToLower(strings.TrimSpace(p.Modifier)) {
	case "", "none", "log", "log1p", "log2p", "ln", "ln1p", "ln2p", "square", "sqrt", "reciprocal":
		p.Modifier = strings.ToLower(strings.TrimSpace(p.Modifier))
	default:
		return fmt.Errorf("parsing_exception: [field_value_factor] unknown modifier [%s]", p.Modifier)
	}
	*fvf = FieldValueFactorSpec(p)
	return nil
}

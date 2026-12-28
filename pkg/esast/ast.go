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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

var autoIDCounter uint64

// NextAutoID generates a unique time-ordered document ID when an ES client omits `_id`.
func NextAutoID() string {
	seq := atomic.AddUint64(&autoIDCounter, 1)
	return fmt.Sprintf("auto-%d-%d", time.Now().UnixNano(), seq)
}

// SearchRequest models an Elasticsearch / OpenSearch `/_search` request payload.
type SearchRequest struct {
	Query                        *Query                   `json:"query,omitempty"`
	Retriever                    *RetrieverSpec           `json:"-"`
	SubSearches                  []SubSearchSpec          `json:"sub_searches,omitempty"`
	Rank                         *RankSpec                `json:"rank,omitempty"`
	retrieverLowered             bool                     `json:"-"`
	AliasFilter                  *Query                   `json:"-"`
	Routing                      string                   `json:"-"`
	KNN                          KNNSlice                 `json:"knn,omitempty"`
	PostFilter                   *Query                   `json:"post_filter,omitempty"`
	From                         *int                     `json:"from,omitempty"`
	Size                         *int                     `json:"size,omitempty"`
	TerminateAfter               *int                     `json:"terminate_after,omitempty"`
	BatchedReduceSize            *int                     `json:"batched_reduce_size,omitempty"`
	MinScore                     *float64                 `json:"min_score,omitempty"`
	MinScoreLoweredFromRetriever bool                     `json:"-"`
	Aggs                         map[string]AggSpec       `json:"aggs,omitempty"`
	Aggregations                 map[string]AggSpec       `json:"aggregations,omitempty"`
	Sort                         SortSlice                `json:"sort,omitempty"`
	SearchAfter                  []any                    `json:"search_after,omitempty"`
	Source                       *SourceFilter            `json:"_source,omitempty"`
	TrackTotalHits               any                      `json:"track_total_hits,omitempty"`
	TrackScores                  *bool                    `json:"track_scores,omitempty"`
	Version                      bool                     `json:"version,omitempty"`
	SeqNoPrimaryTerm             bool                     `json:"seq_no_primary_term,omitempty"`
	Explain                      bool                     `json:"explain,omitempty"`
	Profile                      bool                     `json:"profile,omitempty"`
	IndicesBoost                 map[string]float64       `json:"-"`
	Highlight                    *HighlightSpec           `json:"highlight,omitempty"`
	Collapse                     *CollapseSpec            `json:"collapse,omitempty"`
	Rescore                      RescoreSlice             `json:"rescore,omitempty"`
	PIT                          *PITSpec                 `json:"pit,omitempty"`
	Slice                        *SliceSpec               `json:"slice,omitempty"`
	Fields                       []FieldRequestSpec       `json:"fields,omitempty"`
	DocvalueFields               []FieldRequestSpec       `json:"docvalue_fields,omitempty"`
	StoredFields                 any                      `json:"stored_fields,omitempty"`
	ScriptFields                 map[string]any           `json:"script_fields,omitempty"`
	RuntimeMappings              map[string]FieldProperty `json:"runtime_mappings,omitempty"`
	Suggest                      map[string]SuggestSpec   `json:"suggest,omitempty"`
	Stats                        []string                 `json:"stats,omitempty"`
}

// SubSearchSpec models an entry in `sub_searches`.
type SubSearchSpec struct {
	Query *Query `json:"query,omitempty"`
	Name  string `json:"_name,omitempty"`
}

func (s *SubSearchSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("parsing_exception: [sub_searches] entry cannot be null")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return fmt.Errorf("parsing_exception: [sub_searches] entry must be an object: %w", err)
	}
	for k := range rawMap {
		switch k {
		case "query", "_name":
		default:
			return fmt.Errorf("parsing_exception: [sub_searches] unknown field [%s]", k)
		}
	}
	rawQuery, hasQuery := rawMap["query"]
	if !hasQuery {
		return fmt.Errorf("parsing_exception: [sub_searches] requires [query]")
	}
	qTrim := bytes.TrimSpace(rawQuery)
	if len(qTrim) == 0 || bytes.Equal(qTrim, []byte("null")) || bytes.Equal(qTrim, []byte("{}")) {
		return fmt.Errorf("parsing_exception: [sub_searches] [query] must be a non-empty query object")
	}
	var q Query
	if err := json.Unmarshal(qTrim, &q); err != nil {
		return err
	}
	s.Query = &q
	if rawName, hasName := rawMap["_name"]; hasName {
		var nameStr string
		if err := json.Unmarshal(rawName, &nameStr); err != nil {
			return fmt.Errorf("parsing_exception: [sub_searches] [_name] must be a string: %w", err)
		}
		s.Name = nameStr
	}
	return nil
}

// RankSpec models top-level `rank` in a search request.
type RankSpec struct {
	RRF *RRFSpec `json:"rrf,omitempty"`
}

func (r *RankSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return fmt.Errorf("parsing_exception: [rank] must be an object: %w", err)
	}
	if len(rawMap) != 1 {
		return fmt.Errorf("parsing_exception: [rank] must specify exactly one rank method, got %d", len(rawMap))
	}
	for k, v := range rawMap {
		switch k {
		case "rrf":
			vTrim := bytes.TrimSpace(v)
			if len(vTrim) == 0 || bytes.Equal(vTrim, []byte("null")) {
				return fmt.Errorf("parsing_exception: [rrf] cannot be null")
			}
			var rrf RRFSpec
			if err := json.Unmarshal(vTrim, &rrf); err != nil {
				return err
			}
			r.RRF = &rrf
		default:
			return fmt.Errorf("parsing_exception: [rank] unknown field [%s]", k)
		}
	}
	if r.RRF == nil {
		return fmt.Errorf("parsing_exception: [rank] requires [rrf]")
	}
	return nil
}

// RRFSpec models reciprocal rank fusion parameters.
type RRFSpec struct {
	WindowSize     *int   `json:"window_size,omitempty"`
	RankWindowSize *int   `json:"rank_window_size,omitempty"`
	RankConstant   *int   `json:"rank_constant,omitempty"`
	Filter         *Query `json:"filter,omitempty"`
}

func (r *RRFSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return fmt.Errorf("parsing_exception: [rrf] must be an object: %w", err)
	}
	for k := range rawMap {
		switch k {
		case "window_size", "rank_window_size", "rank_constant", "filter":
		default:
			return fmt.Errorf("parsing_exception: [rrf] unknown field [%s]", k)
		}
	}
	_, hasWin := rawMap["window_size"]
	_, hasRankWin := rawMap["rank_window_size"]
	if hasWin && hasRankWin {
		return fmt.Errorf("parsing_exception: [rrf] cannot specify both [window_size] and [rank_window_size]")
	}
	type plain RRFSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.RankWindowSize != nil && p.WindowSize == nil {
		p.WindowSize = p.RankWindowSize
	}
	if p.WindowSize != nil && *p.WindowSize < 1 {
		return fmt.Errorf("illegal_argument_exception: [rrf] [window_size] must be >= 1, got [%d]", *p.WindowSize)
	}
	if p.RankConstant != nil && *p.RankConstant < 1 {
		return fmt.Errorf("illegal_argument_exception: [rrf] [rank_constant] must be >= 1, got [%d]", *p.RankConstant)
	}
	*r = RRFSpec(p)
	return nil
}

// RetrieverSpec models an Elasticsearch 8.x `retriever` tree node.
type RetrieverSpec struct {
	Standard               *StandardRetrieverSpec               `json:"standard,omitempty"`
	KNN                    *KNNRetrieverSpec                    `json:"knn,omitempty"`
	RRF                    *RRFRetrieverSpec                    `json:"rrf,omitempty"`
	Linear                 *LinearRetrieverSpec                 `json:"linear,omitempty"`
	Rule                   *RuleRetrieverSpec                   `json:"rule,omitempty"`
	TextSimilarityReranker *TextSimilarityRerankerRetrieverSpec `json:"text_similarity_reranker,omitempty"`
}

type LinearSubRetrieverSpec struct {
	Retriever  *RetrieverSpec `json:"retriever"`
	Weight     *float64       `json:"weight,omitempty"`
	Normalizer string         `json:"normalizer,omitempty"`
}

type LinearRetrieverSpec struct {
	Retrievers     []LinearSubRetrieverSpec `json:"retrievers"`
	RankWindowSize *int                     `json:"rank_window_size,omitempty"`
	MinScore       *float64                 `json:"min_score,omitempty"`
	Filter         QuerySlice               `json:"filter,omitempty"`
}

type StandardRetrieverSpec struct {
	Query          *Query        `json:"query,omitempty"`
	Filter         QuerySlice    `json:"filter,omitempty"`
	Collapse       *CollapseSpec `json:"collapse,omitempty"`
	Sort           SortSlice     `json:"sort,omitempty"`
	SearchAfter    []any         `json:"search_after,omitempty"`
	TerminateAfter *int          `json:"terminate_after,omitempty"`
	MinScore       *float64      `json:"min_score,omitempty"`
	RankWindowSize *int          `json:"rank_window_size,omitempty"`
}

type KNNRetrieverSpec struct {
	Field              string         `json:"field"`
	QueryVector        []float64      `json:"query_vector,omitempty"`
	QueryVectorHex     string         `json:"-"`
	QueryVectorFromHex bool           `json:"-"`
	QueryVectorBuilder map[string]any `json:"query_vector_builder,omitempty"`
	K                  int            `json:"k,omitempty"`
	HasK               bool           `json:"-"`
	NumCandidates      int            `json:"num_candidates,omitempty"`
	HasNumCandidates   bool           `json:"-"`
	Filter             QuerySlice     `json:"filter,omitempty"`
	Similarity         *float64       `json:"similarity,omitempty"`
	MinScore           *float64       `json:"min_score,omitempty"`
	MaxDistance        *float64       `json:"max_distance,omitempty"`
	Boost              *float64       `json:"boost,omitempty"`
	InnerHits          *InnerHitsSpec `json:"inner_hits,omitempty"`
	Name               string         `json:"_name,omitempty"`
}

type RRFRetrieverSpec struct {
	Retrievers     []RetrieverSpec `json:"retrievers"`
	RankWindowSize *int            `json:"rank_window_size,omitempty"`
	RankConstant   *int            `json:"rank_constant,omitempty"`
	Filter         QuerySlice      `json:"filter,omitempty"`
}

type RuleRetrieverSpec struct {
	Retriever     *RetrieverSpec `json:"retriever"`
	RulesetIDs    []string       `json:"ruleset_ids,omitempty"`
	RulesetID     string         `json:"ruleset_id,omitempty"`
	MatchCriteria map[string]any `json:"match_criteria,omitempty"`
}

type TextSimilarityRerankerRetrieverSpec struct {
	Retriever      *RetrieverSpec `json:"retriever"`
	Field          string         `json:"field"`
	InferenceID    string         `json:"inference_id"`
	InferenceText  string         `json:"inference_text"`
	RankWindowSize *int           `json:"rank_window_size,omitempty"`
	MinScore       *float64       `json:"min_score,omitempty"`
	Filter         QuerySlice     `json:"filter,omitempty"`
}

func (r *RetrieverSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return fmt.Errorf("parsing_exception: [retriever] must be an object: %w", err)
	}
	if len(rawMap) != 1 {
		return fmt.Errorf("parsing_exception: [retriever] must specify exactly one retriever type, got %d", len(rawMap))
	}
	for k, v := range rawMap {
		switch k {
		case "standard":
			var subMap map[string]json.RawMessage
			if err := json.Unmarshal(v, &subMap); err != nil {
				return fmt.Errorf("parsing_exception: [standard] retriever must be an object: %w", err)
			}
			for sk := range subMap {
				switch sk {
				case "query", "filter", "collapse", "sort", "search_after", "terminate_after", "min_score", "rank_window_size":
				default:
					return fmt.Errorf("parsing_exception: [standard] retriever unknown field [%s]", sk)
				}
			}
			type plainStd StandardRetrieverSpec
			var rawStd struct {
				plainStd
				TerminateAfter json.RawMessage `json:"terminate_after"`
			}
			if err := json.Unmarshal(v, &rawStd); err != nil {
				return err
			}
			std := StandardRetrieverSpec(rawStd.plainStd)
			if len(rawStd.TerminateAfter) > 0 {
				ta, err := parseStrictSearchIntJSON(rawStd.TerminateAfter, "terminate_after")
				if err != nil {
					return err
				}
				if ta != nil && *ta <= 0 {
					return fmt.Errorf("illegal_argument_exception: [terminate_after] must be greater than 0, found [%d]", *ta)
				}
				std.TerminateAfter = ta
			}
			if rawSA, hasSA := subMap["search_after"]; hasSA {
				saTrim := bytes.TrimSpace(rawSA)
				if len(saTrim) > 0 && !bytes.Equal(saTrim, []byte("null")) {
					var saVals []any
					if err := unmarshalPreservingLargeInts(saTrim, &saVals); err == nil {
						std.SearchAfter = normalizeDecodedNumbersPreservingLargeInts(saVals).([]any)
					}
				}
			}
			if std.MinScore != nil && (math.IsNaN(*std.MinScore) || math.IsInf(*std.MinScore, 0)) {
				return fmt.Errorf("parsing_exception: [standard] retriever [min_score] must be finite")
			}
			if std.RankWindowSize != nil && *std.RankWindowSize < 1 {
				return fmt.Errorf("illegal_argument_exception: [standard] retriever [rank_window_size] must be >= 1")
			}
			r.Standard = &std
		case "knn":
			var subMap map[string]json.RawMessage
			if err := json.Unmarshal(v, &subMap); err != nil {
				return fmt.Errorf("parsing_exception: [knn] retriever must be an object: %w", err)
			}
			for sk := range subMap {
				switch sk {
				case "field", "query_vector", "query_vector_builder", "k", "num_candidates", "filter", "similarity", "min_score", "max_distance", "boost", "inner_hits", "_name":
				default:
					return fmt.Errorf("parsing_exception: [knn] retriever unknown field [%s]", sk)
				}
			}
			var rawKNN struct {
				Field              string          `json:"field"`
				QueryVectorRaw     json.RawMessage `json:"query_vector"`
				QueryVectorBuilder map[string]any  `json:"query_vector_builder,omitempty"`
				K                  *int            `json:"k"`
				NumCandidates      *int            `json:"num_candidates"`
				Filter             QuerySlice      `json:"filter,omitempty"`
				Similarity         *float64        `json:"similarity,omitempty"`
				MinScore           *float64        `json:"min_score,omitempty"`
				MaxDistance        *float64        `json:"max_distance,omitempty"`
				Boost              json.RawMessage `json:"boost"`
				InnerHits          *InnerHitsSpec  `json:"inner_hits,omitempty"`
				Name               string          `json:"_name,omitempty"`
			}
			if err := json.Unmarshal(v, &rawKNN); err != nil {
				return err
			}
			var knn KNNRetrieverSpec
			knn.Field = rawKNN.Field
			knn.QueryVectorBuilder = rawKNN.QueryVectorBuilder
			knn.Filter = rawKNN.Filter
			knn.Similarity = rawKNN.Similarity
			knn.MinScore = rawKNN.MinScore
			knn.MaxDistance = rawKNN.MaxDistance
			knn.InnerHits = rawKNN.InnerHits
			knn.Name = rawKNN.Name
			if len(bytes.TrimSpace(rawKNN.QueryVectorRaw)) > 0 && !bytes.Equal(bytes.TrimSpace(rawKNN.QueryVectorRaw), []byte("null")) {
				qv, qvHex, fromHex, err := parseKNNQueryVectorRawV2(rawKNN.QueryVectorRaw)
				if err != nil {
					return err
				}
				knn.QueryVector = qv
				knn.QueryVectorHex = qvHex
				knn.QueryVectorFromHex = fromHex
			}
			if strings.TrimSpace(knn.Field) == "" {
				return fmt.Errorf("parsing_exception: [knn] retriever requires [field]")
			}
			hasVec := len(knn.QueryVector) > 0
			hasBuilder := len(knn.QueryVectorBuilder) > 0
			if hasVec == hasBuilder {
				return fmt.Errorf("parsing_exception: [knn] retriever requires exactly one of [query_vector] or [query_vector_builder]")
			}
			if rawKNN.K != nil {
				if *rawKNN.K <= 0 {
					return fmt.Errorf("illegal_argument_exception: [knn] retriever [k] must be > 0")
				}
				if *rawKNN.K > 10000 {
					return fmt.Errorf("illegal_argument_exception: [k] cannot be greater than [10000]")
				}
				knn.K = *rawKNN.K
				knn.HasK = true
			}
			if rawKNN.NumCandidates != nil {
				if *rawKNN.NumCandidates > 10000 {
					return fmt.Errorf("illegal_argument_exception: [num_candidates] cannot be greater than [10000]")
				}
				if *rawKNN.NumCandidates <= 0 || (knn.HasK && *rawKNN.NumCandidates < knn.K) {
					return fmt.Errorf("illegal_argument_exception: [knn] retriever [num_candidates] must be >= [k]")
				}
				knn.NumCandidates = *rawKNN.NumCandidates
				knn.HasNumCandidates = true
			}
			if len(rawKNN.Boost) > 0 {
				b, err := parseOptionalNonNegativeBoost(rawKNN.Boost)
				if err != nil {
					return err
				}
				knn.Boost = b
			}
			r.KNN = &knn
		case "rrf":
			var subMap map[string]json.RawMessage
			if err := json.Unmarshal(v, &subMap); err != nil {
				return fmt.Errorf("parsing_exception: [rrf] retriever must be an object: %w", err)
			}
			for sk := range subMap {
				switch sk {
				case "retrievers", "rank_window_size", "rank_constant", "filter":
				default:
					return fmt.Errorf("parsing_exception: [rrf] retriever unknown field [%s]", sk)
				}
			}
			var rrf RRFRetrieverSpec
			if err := json.Unmarshal(v, &rrf); err != nil {
				return err
			}
			if len(rrf.Retrievers) < 1 {
				return fmt.Errorf("parsing_exception: [rrf] retriever requires at least 1 child in [retrievers]")
			}
			if rrf.RankWindowSize != nil && *rrf.RankWindowSize <= 0 {
				return fmt.Errorf("illegal_argument_exception: [rrf] retriever [rank_window_size] must be > 0")
			}
			if rrf.RankConstant != nil && *rrf.RankConstant < 1 {
				return fmt.Errorf("illegal_argument_exception: [rrf] retriever [rank_constant] must be >= 1")
			}
			r.RRF = &rrf
		case "rule":
			var subMap map[string]json.RawMessage
			if err := json.Unmarshal(v, &subMap); err != nil {
				return fmt.Errorf("parsing_exception: [rule] retriever must be an object: %w", err)
			}
			for sk := range subMap {
				switch sk {
				case "retriever", "ruleset_ids", "ruleset_id", "match_criteria":
				default:
					return fmt.Errorf("parsing_exception: [rule] retriever unknown field [%s]", sk)
				}
			}
			_, hasSingleID := subMap["ruleset_id"]
			_, hasMultiIDs := subMap["ruleset_ids"]
			if hasSingleID && hasMultiIDs {
				return fmt.Errorf("parsing_exception: [rule] retriever cannot specify both [ruleset_id] and [ruleset_ids]")
			}
			var rule RuleRetrieverSpec
			if err := json.Unmarshal(v, &rule); err != nil {
				return err
			}
			if rule.Retriever == nil || (len(rule.RulesetIDs) == 0 && strings.TrimSpace(rule.RulesetID) == "") {
				return fmt.Errorf("parsing_exception: [rule] retriever requires [retriever] and [ruleset_ids]")
			}
			for _, id := range rule.RulesetIDs {
				if strings.TrimSpace(id) == "" {
					return fmt.Errorf("illegal_argument_exception: [rule] retriever [ruleset_ids] cannot contain empty strings")
				}
			}
			r.Rule = &rule
		case "text_similarity_reranker":
			var subMap map[string]json.RawMessage
			if err := json.Unmarshal(v, &subMap); err != nil {
				return fmt.Errorf("parsing_exception: [text_similarity_reranker] retriever must be an object: %w", err)
			}
			for sk := range subMap {
				switch sk {
				case "retriever", "field", "inference_id", "inference_text", "rank_window_size", "min_score", "filter":
				default:
					return fmt.Errorf("parsing_exception: [text_similarity_reranker] retriever unknown field [%s]", sk)
				}
			}
			var tsr TextSimilarityRerankerRetrieverSpec
			if err := json.Unmarshal(v, &tsr); err != nil {
				return err
			}
			if tsr.Retriever == nil || strings.TrimSpace(tsr.Field) == "" || strings.TrimSpace(tsr.InferenceID) == "" || strings.TrimSpace(tsr.InferenceText) == "" {
				return fmt.Errorf("parsing_exception: [text_similarity_reranker] requires [retriever], [field], [inference_id], and [inference_text]")
			}
			if tsr.RankWindowSize != nil && (*tsr.RankWindowSize <= 0 || *tsr.RankWindowSize > 10000) {
				return fmt.Errorf("illegal_argument_exception: [text_similarity_reranker] [rank_window_size] must be between 1 and 10000")
			}
			if tsr.MinScore != nil && (*tsr.MinScore < 0 || math.IsNaN(*tsr.MinScore) || math.IsInf(*tsr.MinScore, 0)) {
				return fmt.Errorf("illegal_argument_exception: [text_similarity_reranker] [min_score] must be a finite non-negative number")
			}
			r.TextSimilarityReranker = &tsr
		case "linear":
			var subMap map[string]json.RawMessage
			if err := json.Unmarshal(v, &subMap); err != nil {
				return fmt.Errorf("parsing_exception: [linear] retriever must be an object: %w", err)
			}
			for sk := range subMap {
				switch sk {
				case "retrievers", "rank_window_size", "min_score", "filter":
				default:
					return fmt.Errorf("parsing_exception: [linear] retriever unknown field [%s]", sk)
				}
			}
			var lin LinearRetrieverSpec
			if err := json.Unmarshal(v, &lin); err != nil {
				return err
			}
			if len(lin.Retrievers) == 0 {
				return fmt.Errorf("parsing_exception: [linear] retriever requires non-empty [retrievers]")
			}
			for i, sr := range lin.Retrievers {
				if sr.Retriever == nil {
					return fmt.Errorf("parsing_exception: [linear] retriever entry [%d] requires [retriever]", i)
				}
				if sr.Weight != nil && (*sr.Weight < 0 || math.IsNaN(*sr.Weight) || math.IsInf(*sr.Weight, 0)) {
					return fmt.Errorf("illegal_argument_exception: [linear] retriever [weight] must be a finite non-negative number")
				}
				switch strings.ToLower(strings.TrimSpace(sr.Normalizer)) {
				case "", "none", "minmax", "min_max", "l2", "l2_norm":
				default:
					return fmt.Errorf("illegal_argument_exception: [linear] retriever unknown [normalizer] [%s]", sr.Normalizer)
				}
			}
			if lin.RankWindowSize != nil && (*lin.RankWindowSize <= 0 || *lin.RankWindowSize > 10000) {
				return fmt.Errorf("illegal_argument_exception: [linear] retriever [rank_window_size] must be between 1 and 10000")
			}
			if lin.MinScore != nil && (*lin.MinScore < 0 || math.IsNaN(*lin.MinScore) || math.IsInf(*lin.MinScore, 0)) {
				return fmt.Errorf("illegal_argument_exception: [linear] retriever [min_score] must be a finite non-negative number")
			}
			r.Linear = &lin
		default:
			return fmt.Errorf("parsing_exception: unknown retriever [%s]", k)
		}
	}
	return nil
}

// LowerRetrieverToSearchRequest lowers an ES 8.x `retriever` tree into standard `SearchRequest` fields.
func LowerRetrieverToSearchRequest(req *SearchRequest) {
	if req == nil || req.Retriever == nil || req.retrieverLowered {
		return
	}
	lowerRetrieverNode(req.Retriever, req)
	req.retrieverLowered = true
}

// CloneWithRetriever returns a shallow copy of req with its retriever replaced by ret
// and any previously lowered retriever fields reset so ret is lowered cleanly.
func (req *SearchRequest) CloneWithRetriever(ret *RetrieverSpec) *SearchRequest {
	if req == nil {
		return nil
	}
	cp := *req
	cp.Retriever = ret
	cp.Query = nil
	cp.KNN = nil
	cp.Rank = nil
	cp.SubSearches = nil
	cp.retrieverLowered = false
	LowerRetrieverToSearchRequest(&cp)
	return &cp
}

func combineFiltersAsQuery(filters []Query) *Query {
	if len(filters) == 0 {
		return nil
	}
	if len(filters) == 1 {
		q := filters[0]
		return &q
	}
	cp := make([]Query, len(filters))
	copy(cp, filters)
	return &Query{Bool: &BoolQuery{Filter: QuerySlice(cp)}}
}

func lowerRetrieverNode(ret *RetrieverSpec, req *SearchRequest) {
	if ret == nil || req == nil {
		return
	}
	switch {
	case ret.Standard != nil:
		std := ret.Standard
		if std.Collapse != nil && req.Collapse == nil {
			req.Collapse = std.Collapse
		}
		if len(std.Sort) > 0 && len(req.Sort) == 0 {
			req.Sort = std.Sort
		}
		if len(std.SearchAfter) > 0 && len(req.SearchAfter) == 0 {
			req.SearchAfter = std.SearchAfter
		}
		if std.TerminateAfter != nil && req.TerminateAfter == nil {
			req.TerminateAfter = std.TerminateAfter
		}
		if std.MinScore != nil && req.MinScore == nil {
			req.MinScore = std.MinScore
			req.MinScoreLoweredFromRetriever = true
		}
		if len(std.Filter) == 0 {
			if std.Query != nil {
				req.Query = std.Query
			} else {
				req.Query = &Query{MatchAll: map[string]any{}}
			}
		} else {
			bq := &BoolQuery{Filter: std.Filter}
			if std.Query != nil {
				bq.Must = QuerySlice{*std.Query}
			}
			req.Query = &Query{Bool: bq}
		}
	case ret.KNN != nil:
		k := ret.KNN
		knnSpec := KNNQuery{
			Field:              k.Field,
			QueryVector:        k.QueryVector,
			QueryVectorHex:     k.QueryVectorHex,
			QueryVectorFromHex: k.QueryVectorFromHex,
			QueryVectorBuilder: k.QueryVectorBuilder,
			K:                  k.K,
			HasK:               k.HasK,
			NumCandidates:      k.NumCandidates,
			HasNumCandidates:   k.HasNumCandidates,
			Filter:             k.Filter,
			Similarity:         k.Similarity,
			MinScore:           k.MinScore,
			MaxDistance:        k.MaxDistance,
			Boost:              k.Boost,
			InnerHits:          k.InnerHits,
			Name:               k.Name,
		}
		req.KNN = append(req.KNN, knnSpec)
	case ret.RRF != nil:
		for i := range ret.RRF.Retrievers {
			var subReq SearchRequest
			lowerRetrieverNode(&ret.RRF.Retrievers[i], &subReq)
			if subReq.Query != nil {
				req.SubSearches = append(req.SubSearches, SubSearchSpec{Query: subReq.Query})
			}
			if len(subReq.KNN) > 0 {
				req.KNN = append(req.KNN, subReq.KNN...)
			}
		}
		req.Rank = &RankSpec{
			RRF: &RRFSpec{
				WindowSize:     ret.RRF.RankWindowSize,
				RankWindowSize: ret.RRF.RankWindowSize,
				RankConstant:   ret.RRF.RankConstant,
			},
		}
		if len(ret.RRF.Filter) > 0 {
			filterQ := combineFiltersAsQuery(ret.RRF.Filter)
			if req.Query == nil {
				req.Query = filterQ
			} else {
				req.Query = &Query{Bool: &BoolQuery{Must: QuerySlice{*req.Query}, Filter: ret.RRF.Filter}}
			}
		}
	case ret.Rule != nil:
		lowerRetrieverNode(ret.Rule.Retriever, req)
	case ret.TextSimilarityReranker != nil:
		lowerRetrieverNode(ret.TextSimilarityReranker.Retriever, req)
		if ret.TextSimilarityReranker.MinScore != nil && req.MinScore == nil {
			req.MinScore = ret.TextSimilarityReranker.MinScore
			req.MinScoreLoweredFromRetriever = true
		}
		if len(ret.TextSimilarityReranker.Filter) > 0 {
			if req.Query == nil {
				req.Query = combineFiltersAsQuery(ret.TextSimilarityReranker.Filter)
			} else {
				req.Query = &Query{Bool: &BoolQuery{Must: QuerySlice{*req.Query}, Filter: ret.TextSimilarityReranker.Filter}}
			}
		}
	case ret.Linear != nil:
		if len(ret.Linear.Retrievers) > 0 && ret.Linear.Retrievers[0].Retriever != nil {
			lowerRetrieverNode(ret.Linear.Retrievers[0].Retriever, req)
		}
		if ret.Linear.MinScore != nil && req.MinScore == nil {
			req.MinScore = ret.Linear.MinScore
			req.MinScoreLoweredFromRetriever = true
		}
		if len(ret.Linear.Filter) > 0 {
			if req.Query == nil {
				req.Query = combineFiltersAsQuery(ret.Linear.Filter)
			} else {
				req.Query = &Query{Bool: &BoolQuery{Must: QuerySlice{*req.Query}, Filter: ret.Linear.Filter}}
			}
		}
	}
}

var knownSearchRequestKeys = map[string]bool{
	"query":                 true,
	"retriever":             true,
	"knn":                   true,
	"post_filter":           true,
	"from":                  true,
	"size":                  true,
	"terminate_after":       true,
	"batched_reduce_size":   true,
	"min_score":             true,
	"aggs":                  true,
	"aggregations":          true,
	"sort":                  true,
	"search_after":          true,
	"_source":               true,
	"track_total_hits":      true,
	"track_scores":          true,
	"version":               true,
	"seq_no_primary_term":   true,
	"explain":               true,
	"indices_boost":         true,
	"highlight":             true,
	"collapse":              true,
	"rescore":               true,
	"pit":                   true,
	"point_in_time":         true,
	"fields":                true,
	"docvalue_fields":       true,
	"stored_fields":         true,
	"script_fields":         true,
	"runtime_mappings":      true,
	"suggest":               true,
	"timeout":               true,
	"slice":                 true,
	"profile":               true,
	"stats":                 true,
	"ext":                   true,
	"sub_searches":          true,
	"rank":                  true,
	"pre_filter_shard_size": true,
}

func parseIndicesBoost(raw json.RawMessage) (map[string]float64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	parseEntryMap := func(m map[string]json.RawMessage, out map[string]float64) error {
		if len(m) == 0 {
			return fmt.Errorf("parsing_exception: [indices_boost] entry cannot be empty")
		}
		for idx, rawVal := range m {
			idxTrim := strings.TrimSpace(idx)
			if idxTrim == "" {
				return fmt.Errorf("parsing_exception: [indices_boost] index name cannot be empty")
			}
			b, err := parseOptionalNonNegativeBoost(rawVal)
			if err != nil || b == nil {
				return fmt.Errorf("parsing_exception: [indices_boost] boost for [%s] must be a non-negative number", idx)
			}
			out[idxTrim] = *b
		}
		return nil
	}
	if trimmed[0] == '[' {
		var list []json.RawMessage
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("parsing_exception: [indices_boost] invalid array: %w", err)
		}
		out := make(map[string]float64, len(list))
		for _, elem := range list {
			et := bytes.TrimSpace(elem)
			if len(et) == 0 || et[0] != '{' {
				return nil, fmt.Errorf("parsing_exception: [indices_boost] array element must be an object")
			}
			var m map[string]json.RawMessage
			if err := json.Unmarshal(et, &m); err != nil {
				return nil, fmt.Errorf("parsing_exception: [indices_boost] invalid element: %w", err)
			}
			if err := parseEntryMap(m, out); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	if trimmed[0] == '{' {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return nil, fmt.Errorf("parsing_exception: [indices_boost] invalid object: %w", err)
		}
		out := make(map[string]float64, len(m))
		if len(m) > 0 {
			if err := parseEntryMap(m, out); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	return nil, fmt.Errorf("parsing_exception: [indices_boost] must be an object or array of objects")
}

func (r *SearchRequest) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		if !knownSearchRequestKeys[k] {
			return fmt.Errorf("parsing_exception: Unknown key for a START_OBJECT in [%s]", k)
		}
	}
	_, hasPIT := rawMap["pit"]
	rawPointInTime, hasPointInTime := rawMap["point_in_time"]
	if hasPIT && hasPointInTime {
		return fmt.Errorf("parsing_exception: cannot specify both [pit] and [point_in_time]")
	}
	rawRetriever, hasRetriever := rawMap["retriever"]
	if hasRetriever {
		if _, hasQ := rawMap["query"]; hasQ {
			return fmt.Errorf("parsing_exception: cannot specify both [retriever] and [query]")
		}
		if _, hasK := rawMap["knn"]; hasK {
			return fmt.Errorf("parsing_exception: cannot specify both [retriever] and [knn]")
		}
		if _, hasSub := rawMap["sub_searches"]; hasSub {
			return fmt.Errorf("parsing_exception: cannot specify both [retriever] and [sub_searches]")
		}
		if _, hasRank := rawMap["rank"]; hasRank {
			return fmt.Errorf("parsing_exception: cannot specify both [retriever] and [rank]")
		}
	}
	type plain SearchRequest
	var raw struct {
		plain
		From              json.RawMessage `json:"from"`
		Size              json.RawMessage `json:"size"`
		TerminateAfter    json.RawMessage `json:"terminate_after"`
		BatchedReduceSize json.RawMessage `json:"batched_reduce_size"`
		MinScore          json.RawMessage `json:"min_score"`
		TrackTotalHits    json.RawMessage `json:"track_total_hits"`
		TrackScores       any             `json:"track_scores"`
		Version           any             `json:"version"`
		SeqNoPrimaryTerm  any             `json:"seq_no_primary_term"`
		Explain           any             `json:"explain"`
		IndicesBoost      json.RawMessage `json:"indices_boost"`
		Stats             json.RawMessage `json:"stats"`
		Aggs              json.RawMessage `json:"aggs"`
		Aggregations      json.RawMessage `json:"aggregations"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	*r = SearchRequest(raw.plain)
	if len(raw.Aggs) > 0 {
		m, err := unmarshalAggMapWithContext(raw.Aggs)
		if err != nil {
			return err
		}
		r.Aggs = m
	}
	if len(raw.Aggregations) > 0 {
		m, err := unmarshalAggMapWithContext(raw.Aggregations)
		if err != nil {
			return err
		}
		r.Aggregations = m
	}
	if len(raw.Stats) > 0 {
		stats, err := parseStringOrStringArrayStrict(raw.Stats, "stats")
		if err != nil {
			return err
		}
		r.Stats = stats
	}
	if len(raw.From) > 0 {
		fr, err := parseStrictSearchIntJSON(raw.From, "from")
		if err != nil {
			return err
		}
		if fr != nil && *fr < 0 {
			return fmt.Errorf("illegal_argument_exception: [from] parameter cannot be negative, found [%d]", *fr)
		}
		r.From = fr
	}
	if len(raw.Size) > 0 {
		sz, err := parseStrictSearchIntJSON(raw.Size, "size")
		if err != nil {
			return err
		}
		if sz != nil && *sz < 0 {
			return fmt.Errorf("illegal_argument_exception: [size] parameter cannot be negative, found [%d]", *sz)
		}
		r.Size = sz
	}
	if len(raw.TerminateAfter) > 0 {
		ta, err := parseStrictSearchIntJSON(raw.TerminateAfter, "terminate_after")
		if err != nil {
			return err
		}
		if ta != nil && *ta <= 0 {
			return fmt.Errorf("illegal_argument_exception: [terminate_after] must be greater than 0, found [%d]", *ta)
		}
		r.TerminateAfter = ta
	}
	if len(raw.BatchedReduceSize) > 0 {
		brs, err := parseStrictSearchIntJSON(raw.BatchedReduceSize, "batched_reduce_size")
		if err != nil {
			return err
		}
		if brs != nil && *brs < 2 {
			return fmt.Errorf("illegal_argument_exception: batchedReduceSize must be >= 2 (batched_reduce_size)")
		}
		r.BatchedReduceSize = brs
	}
	if rawPF, hasPF := rawMap["pre_filter_shard_size"]; hasPF && len(bytes.TrimSpace(rawPF)) > 0 {
		pf, err := parseStrictSearchIntJSON(rawPF, "pre_filter_shard_size")
		if err != nil {
			return err
		}
		if pf != nil && *pf < 1 {
			return fmt.Errorf("illegal_argument_exception: preFilterShardSize must be >= 1")
		}
	}
	if len(raw.MinScore) > 0 {
		ms, err := parseStrictSearchFloatJSON(raw.MinScore, "min_score")
		if err != nil {
			return err
		}
		r.MinScore = ms
	}
	if len(raw.TrackTotalHits) > 0 {
		tth, err := parseTrackTotalHitsJSON(raw.TrackTotalHits)
		if err != nil {
			return err
		}
		r.TrackTotalHits = tth
	}
	if rawSA, hasSA := rawMap["search_after"]; hasSA {
		saTrim := bytes.TrimSpace(rawSA)
		if len(saTrim) > 0 && !bytes.Equal(saTrim, []byte("null")) {
			var saVals []any
			if err := unmarshalPreservingLargeInts(saTrim, &saVals); err == nil {
				r.SearchAfter = normalizeDecodedNumbersPreservingLargeInts(saVals).([]any)
			}
		}
	}
	if rawSub, hasSub := rawMap["sub_searches"]; hasSub {
		subTrim := bytes.TrimSpace(rawSub)
		if !bytes.Equal(subTrim, []byte("null")) && len(r.SubSearches) == 0 {
			return fmt.Errorf("parsing_exception: [sub_searches] must contain at least 1 sub-search")
		}
	}
	if hasRetriever {
		retTrim := bytes.TrimSpace(rawRetriever)
		if len(retTrim) == 0 || bytes.Equal(retTrim, []byte("null")) {
			return fmt.Errorf("parsing_exception: [retriever] cannot be null")
		}
		var ret RetrieverSpec
		if err := json.Unmarshal(retTrim, &ret); err != nil {
			return err
		}
		r.Retriever = &ret
		LowerRetrieverToSearchRequest(r)
	}
	if r.Size != nil {
		if err := r.ValidateRRFWindowSize(*r.Size); err != nil {
			return err
		}
	}
	if hasPointInTime {
		ptTrim := bytes.TrimSpace(rawPointInTime)
		if len(ptTrim) > 0 && !bytes.Equal(ptTrim, []byte("null")) {
			var pit PITSpec
			if err := json.Unmarshal(ptTrim, &pit); err != nil {
				return err
			}
			r.PIT = &pit
		}
	}
	if raw.TrackScores != nil {
		ts, err := parseFlexibleBool(raw.TrackScores)
		if err != nil {
			return fmt.Errorf("parsing_exception: [track_scores] %w", err)
		}
		r.TrackScores = &ts
	}
	if raw.Version != nil {
		v, err := parseFlexibleBool(raw.Version)
		if err != nil {
			return fmt.Errorf("parsing_exception: [version] %w", err)
		}
		r.Version = v
	}
	if raw.SeqNoPrimaryTerm != nil {
		sn, err := parseFlexibleBool(raw.SeqNoPrimaryTerm)
		if err != nil {
			return fmt.Errorf("parsing_exception: [seq_no_primary_term] %w", err)
		}
		r.SeqNoPrimaryTerm = sn
	}
	if raw.Explain != nil {
		ex, err := parseFlexibleBool(raw.Explain)
		if err != nil {
			return fmt.Errorf("parsing_exception: [explain] %w", err)
		}
		r.Explain = ex
	}
	if len(raw.IndicesBoost) > 0 {
		ib, err := parseIndicesBoost(raw.IndicesBoost)
		if err != nil {
			return err
		}
		r.IndicesBoost = ib
	}
	if err := validateScriptFieldsMap(r.ScriptFields, "search"); err != nil {
		return err
	}
	if err := validateSearchRequestAggMap(r.EffectiveAggs()); err != nil {
		return err
	}
	return nil
}

// ValidateRRFWindowSize validates that any RRF rank_window_size/window_size is >= effective size.
func (r *SearchRequest) ValidateRRFWindowSize(defaultSize int) error {
	if r == nil || r.Rank == nil || r.Rank.RRF == nil || r.Rank.RRF.WindowSize == nil {
		return nil
	}
	effSize := defaultSize
	if r.Size != nil {
		effSize = *r.Size
	}
	if *r.Rank.RRF.WindowSize < effSize {
		return fmt.Errorf("illegal_argument_exception: [rank] requires [rank_window_size: %d] be greater than or equal to [size: %d]", *r.Rank.RRF.WindowSize, effSize)
	}
	return nil
}

func parseStrictSearchIntJSON(raw json.RawMessage, field string) (*int, error) {
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 || bytes.Equal(trim, []byte("null")) {
		return nil, nil
	}
	if trim[0] == '"' {
		var s string
		if err := json.Unmarshal(trim, &s); err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: failed to parse int parameter [%s] with value [%s]", field, string(trim))
		}
		s = strings.TrimSpace(s)
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: failed to parse int parameter [%s] with value [%s]", field, s)
		}
		return &n, nil
	}
	n, err := strconv.Atoi(string(trim))
	if err != nil {
		return nil, fmt.Errorf("illegal_argument_exception: failed to parse int parameter [%s] with value [%s]", field, string(trim))
	}
	return &n, nil
}

func parseStrictSearchFloatJSON(raw json.RawMessage, field string) (*float64, error) {
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 || bytes.Equal(trim, []byte("null")) {
		return nil, nil
	}
	if trim[0] == '"' {
		var s string
		if err := json.Unmarshal(trim, &s); err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: failed to parse float parameter [%s]", field)
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("illegal_argument_exception: failed to parse float parameter [%s] with value [%s]", field, s)
		}
		return &f, nil
	}
	if trim[0] == '{' || trim[0] == '[' || bytes.Equal(trim, []byte("true")) || bytes.Equal(trim, []byte("false")) {
		return nil, fmt.Errorf("illegal_argument_exception: failed to parse float parameter [%s] with value [%s]", field, string(trim))
	}
	var f float64
	if err := json.Unmarshal(trim, &f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, fmt.Errorf("illegal_argument_exception: failed to parse float parameter [%s] with value [%s]", field, string(trim))
	}
	return &f, nil
}

func parseTrackTotalHitsJSON(raw json.RawMessage) (any, error) {
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 || bytes.Equal(trim, []byte("null")) {
		return nil, nil
	}
	if bytes.Equal(trim, []byte("true")) {
		return true, nil
	}
	if bytes.Equal(trim, []byte("false")) {
		return false, nil
	}
	if trim[0] == '"' {
		var s string
		if err := json.Unmarshal(trim, &s); err != nil {
			return nil, fmt.Errorf("illegal_argument_exception: failed to parse [track_total_hits]")
		}
		st := strings.TrimSpace(s)
		if strings.EqualFold(st, "true") {
			return true, nil
		}
		if strings.EqualFold(st, "false") {
			return false, nil
		}
		n, err := strconv.ParseInt(st, 10, 64)
		if err != nil || n < -1 {
			return nil, fmt.Errorf("illegal_argument_exception: failed to parse [track_total_hits] value [%s]", s)
		}
		return float64(n), nil
	}
	n, err := strconv.ParseInt(string(trim), 10, 64)
	if err != nil || n < -1 {
		return nil, fmt.Errorf("illegal_argument_exception: failed to parse [track_total_hits] value [%s]", string(trim))
	}
	return float64(n), nil
}

func validateScriptFieldsMap(sf map[string]any, ctx string) error {
	for fieldName, entryRaw := range sf {
		if strings.TrimSpace(fieldName) == "" {
			return fmt.Errorf("parsing_exception: [%s] [script_fields] field name cannot be empty", ctx)
		}
		entryMap, ok := entryRaw.(map[string]any)
		if !ok || entryMap == nil {
			return fmt.Errorf("parsing_exception: [%s] [script_fields] [%s] must be an object", ctx, fieldName)
		}
		for k := range entryMap {
			switch k {
			case "script", "ignore_failure":
			default:
				return fmt.Errorf("parsing_exception: [%s] [script_fields] unknown field [%s] in [%s]", ctx, k, fieldName)
			}
		}
		scriptVal, hasScript := entryMap["script"]
		if !hasScript {
			return fmt.Errorf("parsing_exception: [%s] [script_fields] [%s] requires [script]", ctx, fieldName)
		}
		if err := validateScriptValue(scriptVal); err != nil {
			return err
		}
		if igVal, hasIG := entryMap["ignore_failure"]; hasIG {
			if igVal == nil {
				return fmt.Errorf("parsing_exception: [%s] [script_fields] [%s] [ignore_failure] cannot be null", ctx, fieldName)
			}
			if _, err := parseFlexibleBool(igVal); err != nil {
				return fmt.Errorf("parsing_exception: [%s] [script_fields] [%s] [ignore_failure] %w", ctx, fieldName, err)
			}
		}
	}
	return nil
}

func validateSearchRequestAggMap(aggs map[string]AggSpec) error {
	for _, agg := range aggs {
		if agg.Filters != nil && len(agg.Filters.Filters) == 0 && len(agg.Filters.AnonymousFilters) == 0 && !agg.Filters.OtherBucket {
			return fmt.Errorf("parsing_exception: [filters] cannot be empty")
		}
		if agg.ScriptedMetric != nil && agg.ScriptedMetric.MapScript == nil {
			return fmt.Errorf("parsing_exception: [scripted_metric] requires [map_script]")
		}
		if err := validateSearchRequestAggMap(agg.SubAggs()); err != nil {
			return err
		}
	}
	return nil
}

// SuggestSpec models an entry in a search request `suggest` map (`term`, `phrase`, `completion`, or global `text`).
type SuggestSpec struct {
	Text       string                 `json:"text,omitempty"`
	Prefix     string                 `json:"prefix,omitempty"`
	Regex      string                 `json:"regex,omitempty"`
	Term       *TermSuggestSpec       `json:"term,omitempty"`
	Phrase     *PhraseSuggestSpec     `json:"phrase,omitempty"`
	Completion *CompletionSuggestSpec `json:"completion,omitempty"`
}

func (ss *SuggestSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		ss.Text = s
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "text", "prefix", "regex", "term", "phrase", "completion":
		default:
			return fmt.Errorf("parsing_exception: [suggest] unknown field [%s]", k)
		}
	}
	type alias SuggestSpec
	var a alias
	if err := json.Unmarshal(trimmed, &a); err != nil {
		return err
	}
	count := 0
	if a.Term != nil {
		count++
	}
	if a.Phrase != nil {
		count++
	}
	if a.Completion != nil {
		count++
	}
	if count == 0 {
		return fmt.Errorf("parsing_exception: [suggest] suggester must specify one of [term], [phrase], or [completion]")
	}
	if count > 1 {
		return fmt.Errorf("parsing_exception: [suggest] suggester cannot specify multiple suggester types")
	}
	*ss = SuggestSpec(a)
	return nil
}

// TermSuggestSpec models a `term` suggester configuration.
type TermSuggestSpec struct {
	Field          string `json:"field"`
	Size           int    `json:"size,omitempty"`
	SuggestMode    string `json:"suggest_mode,omitempty"`
	MaxEdits       int    `json:"max_edits,omitempty"`
	PrefixLength   int    `json:"prefix_length,omitempty"`
	MinWordLength  int    `json:"min_word_length,omitempty"`
	MinDocFreq     int    `json:"min_doc_freq,omitempty"`
	StringDistance string `json:"string_distance,omitempty"`
	Sort           string `json:"sort,omitempty"`
}

func (ts *TermSuggestSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "size", "suggest_mode", "max_edits", "prefix_length", "min_word_length",
			"max_inspections", "min_doc_freq", "max_term_freq", "string_distance", "sort",
			"analyzer", "lowercase_terms", "shard_size", "text", "prefix":
		default:
			return fmt.Errorf("parsing_exception: [term] unknown field [%s]", k)
		}
	}
	type plain TermSuggestSpec
	var raw struct {
		plain
		Size           *int     `json:"size"`
		MaxEdits       *int     `json:"max_edits"`
		PrefixLength   *int     `json:"prefix_length"`
		MinWordLength  *int     `json:"min_word_length"`
		MaxInspections *int     `json:"max_inspections"`
		MinDocFreq     *float64 `json:"min_doc_freq"`
		MaxTermFreq    *float64 `json:"max_term_freq"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if strings.TrimSpace(p.Field) == "" {
		return fmt.Errorf("parsing_exception: [term] field is required")
	}
	if raw.Size != nil {
		if *raw.Size <= 0 {
			return fmt.Errorf("illegal_argument_exception: [term] [size] must be > 0")
		}
		p.Size = *raw.Size
	}
	switch strings.ToLower(strings.TrimSpace(p.SuggestMode)) {
	case "", "missing", "popular", "always":
	default:
		return fmt.Errorf("illegal_argument_exception: [term] unknown suggest_mode [%s]", p.SuggestMode)
	}
	switch strings.ToLower(strings.TrimSpace(p.Sort)) {
	case "", "score", "frequency":
	default:
		return fmt.Errorf("illegal_argument_exception: [term] unknown sort [%s]", p.Sort)
	}
	switch strings.ToLower(strings.TrimSpace(p.StringDistance)) {
	case "", "internal", "damerau_levenshtein", "levenshtein", "jaro_winkler", "ngram":
	default:
		return fmt.Errorf("illegal_argument_exception: [term] unknown string_distance [%s]", p.StringDistance)
	}
	if raw.MaxEdits != nil {
		if *raw.MaxEdits < 1 || *raw.MaxEdits > 2 {
			return fmt.Errorf("illegal_argument_exception: [term] [max_edits] can only be between 1 and 2")
		}
		p.MaxEdits = *raw.MaxEdits
	}
	if raw.PrefixLength != nil {
		if *raw.PrefixLength < 0 {
			return fmt.Errorf("illegal_argument_exception: [term] [prefix_length] must be >= 0")
		}
		p.PrefixLength = *raw.PrefixLength
	}
	if raw.MinWordLength != nil {
		if *raw.MinWordLength <= 0 {
			return fmt.Errorf("illegal_argument_exception: [term] [min_word_length] must be > 0")
		}
		p.MinWordLength = *raw.MinWordLength
	}
	if raw.MaxInspections != nil && *raw.MaxInspections <= 0 {
		return fmt.Errorf("illegal_argument_exception: [term] [max_inspections] must be > 0")
	}
	if raw.MinDocFreq != nil {
		if *raw.MinDocFreq < 0 {
			return fmt.Errorf("illegal_argument_exception: [term] [min_doc_freq] must be >= 0")
		}
		p.MinDocFreq = int(*raw.MinDocFreq)
	}
	if raw.MaxTermFreq != nil && *raw.MaxTermFreq < 0 {
		return fmt.Errorf("illegal_argument_exception: [term] [max_term_freq] must be >= 0")
	}
	*ts = TermSuggestSpec(p)
	return nil
}

// PhraseSuggestSpec models a `phrase` suggester configuration.
type PhraseSuggestSpec struct {
	Field           string               `json:"field"`
	Analyzer        string               `json:"analyzer,omitempty"`
	Size            int                  `json:"size,omitempty"`
	GramSize        *int                 `json:"gram_size,omitempty"`
	MaxErrors       float64              `json:"max_errors,omitempty"`
	Confidence      *float64             `json:"confidence,omitempty"`
	ForceUnigrams   *bool                `json:"force_unigrams,omitempty"`
	DirectGenerator []map[string]any     `json:"direct_generator,omitempty"`
	Highlight       *PhraseHighlightSpec `json:"highlight,omitempty"`
}

func (ps *PhraseSuggestSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "size", "real_word_error_likelihood", "confidence", "max_errors",
			"separator", "gram_size", "analyzer", "shard_size", "text", "prefix",
			"highlight", "direct_generator", "collate", "smoothing", "token_limit", "force_unigrams":
		default:
			return fmt.Errorf("parsing_exception: [phrase] unknown field [%s]", k)
		}
	}
	type plain PhraseSuggestSpec
	var raw struct {
		plain
		Size       *int     `json:"size"`
		GramSize   *int     `json:"gram_size"`
		MaxErrors  *float64 `json:"max_errors"`
		Confidence *float64 `json:"confidence"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if strings.TrimSpace(p.Field) == "" {
		return fmt.Errorf("parsing_exception: [phrase] field is required")
	}
	if raw.Size != nil {
		if *raw.Size <= 0 {
			return fmt.Errorf("illegal_argument_exception: [phrase] [size] must be > 0")
		}
		p.Size = *raw.Size
	}
	if raw.GramSize != nil {
		if *raw.GramSize <= 0 {
			return fmt.Errorf("illegal_argument_exception: [phrase] [gram_size] must be > 0")
		}
		p.GramSize = raw.GramSize
	}
	if raw.MaxErrors != nil {
		if *raw.MaxErrors < 0 {
			return fmt.Errorf("illegal_argument_exception: [phrase] [max_errors] must be >= 0")
		}
		p.MaxErrors = *raw.MaxErrors
	}
	if raw.Confidence != nil {
		if *raw.Confidence < 0 {
			return fmt.Errorf("illegal_argument_exception: [phrase] [confidence] must be >= 0")
		}
		p.Confidence = raw.Confidence
	}
	*ps = PhraseSuggestSpec(p)
	return nil
}

// PhraseHighlightSpec models `highlight` options on a `phrase` suggester.
type PhraseHighlightSpec struct {
	PreTag  string `json:"pre_tag,omitempty"`
	PostTag string `json:"post_tag,omitempty"`
}

func (ph *PhraseHighlightSpec) UnmarshalJSON(data []byte) error {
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
		case "pre_tag", "post_tag":
		default:
			return fmt.Errorf("parsing_exception: [phrase.highlight] unknown field [%s]", k)
		}
	}
	type plain PhraseHighlightSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	*ph = PhraseHighlightSpec(p)
	return nil
}

// CompletionFuzzySpec models the `fuzzy` options block inside a `completion` suggester.
type CompletionFuzzySpec struct {
	Enabled        bool  `json:"-"`
	Fuzziness      any   `json:"fuzziness,omitempty"`
	Transpositions *bool `json:"transpositions,omitempty"`
	MinLength      *int  `json:"min_length,omitempty"`
	PrefixLength   *int  `json:"prefix_length,omitempty"`
	UnicodeAware   *bool `json:"unicode_aware,omitempty"`
}

func (cf *CompletionFuzzySpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] != '{' {
		var val any
		if err := json.Unmarshal(trimmed, &val); err != nil {
			return fmt.Errorf("parsing_exception: [completion.fuzzy] invalid value: %w", err)
		}
		b, err := parseFlexibleBool(val)
		if err != nil {
			return fmt.Errorf("parsing_exception: [completion.fuzzy] must be a boolean or object")
		}
		cf.Enabled = b
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "fuzziness", "transpositions", "min_length", "prefix_length", "unicode_aware":
		default:
			return fmt.Errorf("parsing_exception: [completion.fuzzy] unknown field [%s]", k)
		}
	}
	var raw struct {
		Fuzziness      any  `json:"fuzziness"`
		Transpositions any  `json:"transpositions"`
		MinLength      *int `json:"min_length"`
		PrefixLength   *int `json:"prefix_length"`
		UnicodeAware   any  `json:"unicode_aware"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if raw.Fuzziness != nil {
		switch fv := raw.Fuzziness.(type) {
		case float64:
			if fv < 0 || fv > 2 || fv != math.Trunc(fv) {
				return fmt.Errorf("illegal_argument_exception: [completion.fuzzy] invalid [fuzziness] [%v]", fv)
			}
		case string:
			fs := strings.ToUpper(strings.TrimSpace(fv))
			if fs != "0" && fs != "1" && fs != "2" && fs != "AUTO" && !strings.HasPrefix(fs, "AUTO:") {
				return fmt.Errorf("illegal_argument_exception: [completion.fuzzy] invalid [fuzziness] [%s]", fv)
			}
		default:
			return fmt.Errorf("parsing_exception: [completion.fuzzy] invalid [fuzziness] [%v]", raw.Fuzziness)
		}
		cf.Fuzziness = raw.Fuzziness
	}
	if raw.Transpositions != nil {
		b, err := parseFlexibleBool(raw.Transpositions)
		if err != nil {
			return fmt.Errorf("parsing_exception: [completion.fuzzy] [transpositions] %w", err)
		}
		cf.Transpositions = &b
	}
	if raw.MinLength != nil {
		if *raw.MinLength < 0 {
			return fmt.Errorf("illegal_argument_exception: [completion.fuzzy] [min_length] must be >= 0")
		}
		cf.MinLength = raw.MinLength
	}
	if raw.PrefixLength != nil {
		if *raw.PrefixLength < 0 {
			return fmt.Errorf("illegal_argument_exception: [completion.fuzzy] [prefix_length] must be >= 0")
		}
		cf.PrefixLength = raw.PrefixLength
	}
	if raw.UnicodeAware != nil {
		b, err := parseFlexibleBool(raw.UnicodeAware)
		if err != nil {
			return fmt.Errorf("parsing_exception: [completion.fuzzy] [unicode_aware] %w", err)
		}
		cf.UnicodeAware = &b
	}
	cf.Enabled = true
	return nil
}

// CompletionRegexSpec models the `regex` options block inside a `completion` suggester.
type CompletionRegexSpec struct {
	Flags                 string `json:"flags,omitempty"`
	MaxDeterminizedStates *int   `json:"max_determinized_states,omitempty"`
}

func (cr *CompletionRegexSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return fmt.Errorf("parsing_exception: [completion.regex] must be an object: %w", err)
	}
	for k := range rawMap {
		switch k {
		case "flags", "max_determinized_states":
		default:
			return fmt.Errorf("parsing_exception: [completion.regex] unknown field [%s]", k)
		}
	}
	type plain CompletionRegexSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.MaxDeterminizedStates != nil && *p.MaxDeterminizedStates <= 0 {
		return fmt.Errorf("illegal_argument_exception: [completion.regex] [max_determinized_states] must be > 0")
	}
	*cr = CompletionRegexSpec(p)
	return nil
}

// CompletionSuggestSpec models a `completion` suggester configuration.
type CompletionSuggestSpec struct {
	Field             string                              `json:"field"`
	Size              int                                 `json:"size,omitempty"`
	SkipDuplicates    bool                                `json:"skip_duplicates,omitempty"`
	SkipDuplicatesPtr *bool                               `json:"-"`
	Fuzzy             map[string]any                      `json:"fuzzy,omitempty"`
	Regex             map[string]any                      `json:"regex,omitempty"`
	Contexts          map[string][]CompletionQueryContext `json:"contexts,omitempty"`
	Analyzer          string                              `json:"analyzer,omitempty"`
	Prefix            string                              `json:"prefix,omitempty"`
}

func (cs *CompletionSuggestSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "size", "skip_duplicates", "fuzzy", "regex", "contexts", "analyzer", "text", "prefix":
		default:
			return fmt.Errorf("parsing_exception: [completion] unknown field [%s]", k)
		}
	}
	rawFuzzy, hasFuzzy := rawMap["fuzzy"]
	rawRegex, hasRegex := rawMap["regex"]
	hasFuzzyVal := hasFuzzy && len(bytes.TrimSpace(rawFuzzy)) > 0 && !bytes.Equal(bytes.TrimSpace(rawFuzzy), []byte("null"))
	hasRegexVal := hasRegex && len(bytes.TrimSpace(rawRegex)) > 0 && !bytes.Equal(bytes.TrimSpace(rawRegex), []byte("null"))
	if hasFuzzyVal && hasRegexVal {
		return fmt.Errorf("parsing_exception: [completion] cannot specify both [fuzzy] and [regex]")
	}
	var raw struct {
		Field          string `json:"field"`
		Size           *int   `json:"size"`
		SkipDuplicates any    `json:"skip_duplicates"`
		Analyzer       string `json:"analyzer"`
		Prefix         string `json:"prefix"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Field) == "" {
		return fmt.Errorf("parsing_exception: [completion] field is required")
	}
	var p CompletionSuggestSpec
	p.Field = raw.Field
	p.Analyzer = raw.Analyzer
	p.Prefix = raw.Prefix
	if raw.Size != nil {
		if *raw.Size <= 0 {
			return fmt.Errorf("illegal_argument_exception: [completion] [size] must be > 0")
		}
		p.Size = *raw.Size
	}
	if _, hasSD := rawMap["skip_duplicates"]; hasSD {
		if raw.SkipDuplicates == nil {
			return fmt.Errorf("parsing_exception: [completion] [skip_duplicates] cannot be null")
		}
		sd, err := parseFlexibleBool(raw.SkipDuplicates)
		if err != nil {
			return fmt.Errorf("parsing_exception: [completion] [skip_duplicates] %w", err)
		}
		p.SkipDuplicates = sd
		p.SkipDuplicatesPtr = &sd
	}
	if rawCtx, hasCtx := rawMap["contexts"]; hasCtx {
		ctxs, err := parseCompletionQueryContextsMap(rawCtx)
		if err != nil {
			return err
		}
		p.Contexts = ctxs
	}
	if hasFuzzyVal {
		var cf CompletionFuzzySpec
		if err := json.Unmarshal(rawFuzzy, &cf); err != nil {
			return err
		}
		if cf.Enabled {
			p.Fuzzy = make(map[string]any)
			if cf.Fuzziness != nil {
				p.Fuzzy["fuzziness"] = cf.Fuzziness
			}
			if cf.Transpositions != nil {
				p.Fuzzy["transpositions"] = *cf.Transpositions
			}
			if cf.MinLength != nil {
				p.Fuzzy["min_length"] = *cf.MinLength
			}
			if cf.PrefixLength != nil {
				p.Fuzzy["prefix_length"] = *cf.PrefixLength
			}
			if cf.UnicodeAware != nil {
				p.Fuzzy["unicode_aware"] = *cf.UnicodeAware
			}
		}
	}
	if hasRegexVal {
		var cr CompletionRegexSpec
		if err := json.Unmarshal(rawRegex, &cr); err != nil {
			return err
		}
		p.Regex = make(map[string]any)
		if cr.Flags != "" {
			p.Regex["flags"] = cr.Flags
		}
		if cr.MaxDeterminizedStates != nil {
			p.Regex["max_determinized_states"] = *cr.MaxDeterminizedStates
		}
	}
	*cs = p
	return nil
}

// StoredFieldsSlice normalizes a `stored_fields` value (string or []string) into a slice of field names.
func StoredFieldsSlice(raw any) []string {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		var out []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, el := range v {
			if s, ok := el.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

// HasStoredFieldsNone reports whether `stored_fields` is set to `_none_`.
func (r *SearchRequest) HasStoredFieldsNone() bool {
	if r == nil {
		return false
	}
	for _, f := range StoredFieldsSlice(r.StoredFields) {
		if f == "_none_" {
			return true
		}
	}
	return false
}

// FieldRequestSpec represents an entry in `fields` or `docvalue_fields` in a search request,
// which in Elasticsearch/OpenSearch can be either a plain string `"@timestamp"` or an object
// `{"field": "@timestamp", "format": "strict_date_optional_time"}`.
type FieldRequestSpec struct {
	Field           string `json:"field"`
	Format          string `json:"format,omitempty"`
	IncludeUnmapped any    `json:"include_unmapped,omitempty"`
}

func (frs *FieldRequestSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("parsing_exception: [fields] field name cannot be empty")
		}
		frs.Field = s
		return nil
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("parsing_exception: [fields] entry must be a string or object")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "field", "format", "include_unmapped":
		default:
			return fmt.Errorf("parsing_exception: [fields] unknown field [%s]", k)
		}
	}
	type alias FieldRequestSpec
	var obj alias
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	if strings.TrimSpace(obj.Field) == "" {
		return fmt.Errorf("parsing_exception: [fields] requires non-empty [field]")
	}
	if obj.IncludeUnmapped != nil {
		b, err := parseFlexibleBool(obj.IncludeUnmapped)
		if err != nil {
			return fmt.Errorf("parsing_exception: [fields] [include_unmapped] %w", err)
		}
		obj.IncludeUnmapped = b
	}
	*frs = FieldRequestSpec(obj)
	return nil
}

// EffectiveFieldSpecs returns the combined `fields`, `docvalue_fields`, and `stored_fields` specifications.
func (r *SearchRequest) EffectiveFieldSpecs() []FieldRequestSpec {
	if r == nil {
		return nil
	}
	sfList := StoredFieldsSlice(r.StoredFields)
	if len(r.Fields) == 0 && len(r.DocvalueFields) == 0 && len(sfList) == 0 {
		return nil
	}
	out := make([]FieldRequestSpec, 0, len(r.Fields)+len(r.DocvalueFields)+len(sfList))
	out = append(out, r.Fields...)
	out = append(out, r.DocvalueFields...)
	for _, sf := range sfList {
		if sf != "_none_" {
			out = append(out, FieldRequestSpec{Field: sf})
		}
	}
	return out
}

// ShouldTrackTotalHits returns false only when TrackTotalHits is explicitly disabled (`false` or `<= 0`).
func (r *SearchRequest) ShouldTrackTotalHits() bool {
	if r == nil || r.TrackTotalHits == nil {
		return true
	}
	switch v := r.TrackTotalHits.(type) {
	case bool:
		return v
	case string:
		trimmed := strings.TrimSpace(v)
		if strings.EqualFold(trimmed, "false") {
			return false
		}
		if strings.EqualFold(trimmed, "true") {
			return true
		}
		if f, err := strconv.ParseFloat(trimmed, 64); err == nil {
			return f > 0
		}
		return true
	case int:
		return v > 0
	case int64:
		return v > 0
	case float64:
		return v > 0
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return n > 0
		}
		if f, err := v.Float64(); err == nil {
			return f > 0
		}
	}
	return true
}

// ExpandHexBitVector decodes an even-length hexadecimal string into MSB-first {0.0, 1.0} bit values.
func ExpandHexBitVector(hexStr string) ([]float64, error) {
	if len(hexStr) == 0 || len(hexStr)%2 != 0 {
		return nil, fmt.Errorf("illegal_argument_exception: bit vector hex string must have a positive even length, got [%d]", len(hexStr))
	}
	rawBytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("illegal_argument_exception: invalid hexadecimal bit vector [%s]: %w", hexStr, err)
	}
	out := make([]float64, 0, len(rawBytes)*8)
	for _, b := range rawBytes {
		for bit := 7; bit >= 0; bit-- {
			if (b>>uint(bit))&1 == 1 {
				out = append(out, 1.0)
			} else {
				out = append(out, 0.0)
			}
		}
	}
	return out, nil
}

// KNNQuery represents an Elasticsearch 8/9 or OpenSearch `knn` vector search clause.
type KNNQuery struct {
	Field              string         `json:"field,omitempty"`
	QueryVector        []float64      `json:"query_vector,omitempty"`
	QueryVectorHex     string         `json:"-"`
	QueryVectorFromHex bool           `json:"-"`
	QueryVectorBuilder map[string]any `json:"query_vector_builder,omitempty"`
	K                  int            `json:"k,omitempty"`
	HasK               bool           `json:"-"`
	NumCandidates      int            `json:"num_candidates,omitempty"`
	HasNumCandidates   bool           `json:"-"`
	Similarity         *float64       `json:"similarity,omitempty"`
	MinScore           *float64       `json:"min_score,omitempty"`
	MaxDistance        *float64       `json:"max_distance,omitempty"`
	Boost              *float64       `json:"boost,omitempty"`
	Filter             QuerySlice     `json:"filter,omitempty"`
	InnerHits          *InnerHitsSpec `json:"inner_hits,omitempty"`
	Name               string         `json:"_name,omitempty"`
}

func (kq *KNNQuery) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	_, hasField := rawMap["field"]
	_, hasQV := rawMap["query_vector"]
	_, hasQVB := rawMap["query_vector_builder"]
	_, hasVec := rawMap["vector"]
	_, hasK := rawMap["k"]
	_, hasNC := rawMap["num_candidates"]
	_, hasSim := rawMap["similarity"]
	_, hasMinScore := rawMap["min_score"]
	_, hasMaxDist := rawMap["max_distance"]
	_, hasFilter := rawMap["filter"]
	_, hasInnerHits := rawMap["inner_hits"]
	if hasField || hasQV || hasQVB || hasVec || hasK || hasNC || hasSim || hasMinScore || hasMaxDist || hasFilter || hasInnerHits {
		for k := range rawMap {
			switch k {
			case "field", "query_vector", "query_vector_builder", "vector", "k", "num_candidates", "filter", "similarity", "min_score", "max_distance", "boost", "inner_hits", "_name":
			default:
				return fmt.Errorf("parsing_exception: [knn] unknown field [%s]", k)
			}
		}
		var std struct {
			Field              string          `json:"field,omitempty"`
			QueryVectorRaw     json.RawMessage `json:"query_vector,omitempty"`
			VectorRaw          json.RawMessage `json:"vector,omitempty"`
			QueryVectorBuilder map[string]any  `json:"query_vector_builder,omitempty"`
			K                  int             `json:"k,omitempty"`
			NumCandidates      int             `json:"num_candidates,omitempty"`
			Similarity         *float64        `json:"similarity,omitempty"`
			MinScore           *float64        `json:"min_score,omitempty"`
			MaxDistance        *float64        `json:"max_distance,omitempty"`
			Boost              json.RawMessage `json:"boost,omitempty"`
			Filter             QuerySlice      `json:"filter,omitempty"`
			InnerHits          *InnerHitsSpec  `json:"inner_hits,omitempty"`
			Name               string          `json:"_name,omitempty"`
		}
		if err := json.Unmarshal(trimmed, &std); err != nil {
			return err
		}
		vecRaw := std.QueryVectorRaw
		if len(bytes.TrimSpace(vecRaw)) == 0 {
			vecRaw = std.VectorRaw
		}
		qv, qvHex, fromHex, err := parseKNNQueryVectorRawV2(vecRaw)
		if err != nil {
			return err
		}
		*kq = KNNQuery{
			Field:              std.Field,
			QueryVector:        qv,
			QueryVectorHex:     qvHex,
			QueryVectorFromHex: fromHex,
			QueryVectorBuilder: std.QueryVectorBuilder,
			K:                  std.K,
			HasK:               hasK,
			NumCandidates:      std.NumCandidates,
			HasNumCandidates:   hasNC,
			Similarity:         std.Similarity,
			MinScore:           std.MinScore,
			MaxDistance:        std.MaxDistance,
			Filter:             std.Filter,
			InnerHits:          std.InnerHits,
			Name:               std.Name,
		}
		if kq.MinScore != nil && (math.IsNaN(*kq.MinScore) || math.IsInf(*kq.MinScore, 0)) {
			return fmt.Errorf("illegal_argument_exception: [knn] [min_score] must be a finite number")
		}
		if kq.MaxDistance != nil && (math.IsNaN(*kq.MaxDistance) || math.IsInf(*kq.MaxDistance, 0) || *kq.MaxDistance < 0) {
			return fmt.Errorf("illegal_argument_exception: [knn] [max_distance] must be a finite non-negative number")
		}
		if kq.MinScore != nil && kq.MaxDistance != nil {
			return fmt.Errorf("illegal_argument_exception: [knn] cannot specify both [min_score] and [max_distance]")
		}
		if len(std.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(std.Boost)
			if err != nil {
				return fmt.Errorf("parsing_exception: [knn] boost must be a non-negative number")
			}
			kq.Boost = b
		}
		if strings.TrimSpace(kq.Field) == "" {
			return fmt.Errorf("x_content_parse_exception: [knn] requires non-empty [field]")
		}
		if len(kq.QueryVector) == 0 && len(kq.QueryVectorBuilder) == 0 {
			return fmt.Errorf("x_content_parse_exception: [knn] requires non-empty [query_vector]")
		}
		if hasK {
			if kq.K <= 0 {
				return fmt.Errorf("x_content_parse_exception: illegal_argument_exception: [k] must be greater than 0")
			}
			if kq.K > 10000 {
				return fmt.Errorf("illegal_argument_exception: [k] cannot be greater than [10000]")
			}
		}
		if hasNC {
			if kq.NumCandidates > 10000 {
				return fmt.Errorf("illegal_argument_exception: [num_candidates] cannot be greater than [10000]")
			}
			if kq.NumCandidates <= 0 {
				return fmt.Errorf("x_content_parse_exception: illegal_argument_exception: [num_candidates] must be greater than 0")
			}
			if hasK && kq.NumCandidates < kq.K {
				return fmt.Errorf("x_content_parse_exception: illegal_argument_exception: [num_candidates] cannot be less than [k]")
			}
		}
		return nil
	}
	// Support OpenSearch knn syntax: {"<field>": {"vector": [...], "k": 5, "filter": {...}}}
	cleaned, mapBoost, err := stripNamedQueryAndMapBoost(trimmed, false)
	if err != nil {
		return err
	}
	var byField map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &byField); err != nil {
		return err
	}
	foundField := false
	for field, rawSpec := range byField {
		if field == "_name" || field == "boost" {
			continue
		}
		var specMap map[string]json.RawMessage
		if err := json.Unmarshal(rawSpec, &specMap); err != nil {
			return fmt.Errorf("parsing_exception: [knn] invalid field specification for [%s]: %w", field, err)
		}
		for k := range specMap {
			switch k {
			case "vector", "query_vector", "query_vector_builder", "k", "num_candidates", "similarity", "min_score", "max_distance", "rescore", "method_parameters", "expand_nested_docs", "boost", "filter", "inner_hits", "_name":
			default:
				return fmt.Errorf("parsing_exception: [knn] unknown field [%s]", k)
			}
		}
		var spec struct {
			VectorRaw          json.RawMessage `json:"vector"`
			QueryVectorRaw     json.RawMessage `json:"query_vector"`
			QueryVectorBuilder map[string]any  `json:"query_vector_builder"`
			K                  int             `json:"k"`
			NumCandidates      int             `json:"num_candidates"`
			Similarity         *float64        `json:"similarity"`
			MinScore           *float64        `json:"min_score"`
			MaxDistance        *float64        `json:"max_distance"`
			Boost              json.RawMessage `json:"boost"`
			Filter             QuerySlice      `json:"filter"`
			InnerHits          *InnerHitsSpec  `json:"inner_hits"`
		}
		if err := json.Unmarshal(rawSpec, &spec); err != nil {
			return err
		}
		vecRaw := spec.VectorRaw
		if len(bytes.TrimSpace(vecRaw)) == 0 {
			vecRaw = spec.QueryVectorRaw
		}
		vec, qvHex, fromHex, err := parseKNNQueryVectorRawV2(vecRaw)
		if err != nil {
			return err
		}
		_, okK := specMap["k"]
		_, okNC := specMap["num_candidates"]
		kq.Field = field
		kq.QueryVector = vec
		kq.QueryVectorHex = qvHex
		kq.QueryVectorFromHex = fromHex
		kq.QueryVectorBuilder = spec.QueryVectorBuilder
		kq.K = spec.K
		kq.HasK = okK
		kq.NumCandidates = spec.NumCandidates
		kq.HasNumCandidates = okNC
		kq.Similarity = spec.Similarity
		kq.MinScore = spec.MinScore
		kq.MaxDistance = spec.MaxDistance
		if kq.MinScore != nil && (math.IsNaN(*kq.MinScore) || math.IsInf(*kq.MinScore, 0)) {
			return fmt.Errorf("illegal_argument_exception: [knn] [min_score] must be a finite number")
		}
		if kq.MaxDistance != nil && (math.IsNaN(*kq.MaxDistance) || math.IsInf(*kq.MaxDistance, 0) || *kq.MaxDistance < 0) {
			return fmt.Errorf("illegal_argument_exception: [knn] [max_distance] must be a finite non-negative number")
		}
		if kq.MinScore != nil && kq.MaxDistance != nil {
			return fmt.Errorf("illegal_argument_exception: [knn] cannot specify both [min_score] and [max_distance]")
		}
		kq.InnerHits = spec.InnerHits
		if len(spec.Boost) > 0 {
			b, err := parseOptionalNonNegativeBoost(spec.Boost)
			if err != nil {
				return fmt.Errorf("parsing_exception: [knn] boost must be a non-negative number")
			}
			kq.Boost = b
		} else {
			kq.Boost = mapBoost
		}
		kq.Filter = spec.Filter
		if okK {
			if kq.K <= 0 {
				return fmt.Errorf("x_content_parse_exception: [knn] [k] must be greater than 0")
			}
			if kq.K > 10000 {
				return fmt.Errorf("illegal_argument_exception: [k] cannot be greater than [10000]")
			}
		}
		if okNC {
			if kq.NumCandidates > 10000 {
				return fmt.Errorf("illegal_argument_exception: [num_candidates] cannot be greater than [10000]")
			}
			if kq.NumCandidates <= 0 || (okK && kq.NumCandidates < kq.K) {
				return fmt.Errorf("x_content_parse_exception: [knn] [num_candidates] must be >= [k] and > 0")
			}
		}
		foundField = true
		break
	}
	if !foundField || strings.TrimSpace(kq.Field) == "" || (len(kq.QueryVector) == 0 && len(kq.QueryVectorBuilder) == 0) {
		return fmt.Errorf("x_content_parse_exception: [knn] requires non-empty [field] and [query_vector]")
	}
	return nil
}

// KNNSlice unmarshals either a single `KNNQuery` object `{...}` or an array `[{...}]`.
type KNNSlice []KNNQuery

func (ks *KNNSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*ks = nil
		return nil
	}
	if trimmed[0] == '[' {
		var list []KNNQuery
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		*ks = list
		return nil
	}
	var single KNNQuery
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*ks = []KNNQuery{single}
	return nil
}

type PITSpec struct {
	ID        string `json:"id"`
	KeepAlive string `json:"keep_alive,omitempty"`
}

func parsePositiveDuration(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "-") {
		return fmt.Errorf("parsing_exception: invalid duration [%s]: must be positive", raw)
	}
	for _, unit := range []string{"nanos", "micros", "ms", "s", "m", "h", "d", "w"} {
		if strings.HasSuffix(s, unit) {
			numPart := strings.TrimSpace(strings.TrimSuffix(s, unit))
			if numPart == "" {
				return fmt.Errorf("parsing_exception: invalid duration [%s]", raw)
			}
			v, err := strconv.ParseFloat(numPart, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
				return fmt.Errorf("parsing_exception: invalid duration [%s]: must be > 0", raw)
			}
			return nil
		}
	}
	return fmt.Errorf("parsing_exception: invalid duration [%s]: missing or unsupported time unit", raw)
}

func (p *PITSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		if k != "id" && k != "keep_alive" {
			return fmt.Errorf("parsing_exception: [pit] unknown field [%s]", k)
		}
	}
	type plain PITSpec
	var raw plain
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.ID) == "" {
		return fmt.Errorf("parsing_exception: [pit] requires non-empty [id]")
	}
	if raw.KeepAlive != "" {
		if err := parsePositiveDuration(raw.KeepAlive); err != nil {
			return err
		}
	}
	*p = PITSpec(raw)
	return nil
}

type SliceSpec struct {
	ID    int    `json:"id"`
	Max   int    `json:"max"`
	Field string `json:"field,omitempty"`
}

func (s *SliceSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		if k != "id" && k != "max" && k != "field" {
			return fmt.Errorf("parsing_exception: [slice] unknown field [%s]", k)
		}
	}
	rawID, hasID := rawMap["id"]
	rawMax, hasMax := rawMap["max"]
	if !hasID || len(bytes.TrimSpace(rawID)) == 0 || bytes.Equal(bytes.TrimSpace(rawID), []byte("null")) {
		return fmt.Errorf("parsing_exception: [slice] requires [id]")
	}
	if !hasMax || len(bytes.TrimSpace(rawMax)) == 0 || bytes.Equal(bytes.TrimSpace(rawMax), []byte("null")) {
		return fmt.Errorf("parsing_exception: [slice] requires [max]")
	}
	parsedID, err := parseStrictSearchIntJSON(rawID, "id")
	if err != nil || parsedID == nil {
		return fmt.Errorf("parsing_exception: [slice] invalid [id]: %w", err)
	}
	parsedMax, err := parseStrictSearchIntJSON(rawMax, "max")
	if err != nil || parsedMax == nil {
		return fmt.Errorf("parsing_exception: [slice] invalid [max]: %w", err)
	}
	var fieldName string
	if rawField, hasField := rawMap["field"]; hasField {
		if err := json.Unmarshal(rawField, &fieldName); err != nil {
			return err
		}
	}
	if *parsedMax <= 1 {
		return fmt.Errorf("parsing_exception: [slice] max must be greater than 1, got [%d]", *parsedMax)
	}
	if *parsedID < 0 || *parsedID >= *parsedMax {
		return fmt.Errorf("parsing_exception: [slice] id must be >= 0 and < max [%d], got [%d]", *parsedMax, *parsedID)
	}
	*s = SliceSpec{
		ID:    *parsedID,
		Max:   *parsedMax,
		Field: fieldName,
	}
	return nil
}

type InnerHitsSpec struct {
	Name             string             `json:"name,omitempty"`
	From             int                `json:"from,omitempty"`
	Size             *int               `json:"size,omitempty"`
	Sort             SortSlice          `json:"sort,omitempty"`
	TrackScores      *bool              `json:"track_scores,omitempty"`
	Version          bool               `json:"version,omitempty"`
	SeqNoPrimaryTerm bool               `json:"seq_no_primary_term,omitempty"`
	Explain          bool               `json:"explain,omitempty"`
	IgnoreUnmapped   bool               `json:"ignore_unmapped,omitempty"`
	Source           *SourceFilter      `json:"_source,omitempty"`
	StoredFields     any                `json:"stored_fields,omitempty"`
	Fields           []FieldRequestSpec `json:"fields,omitempty"`
	DocvalueFields   []FieldRequestSpec `json:"docvalue_fields,omitempty"`
	ScriptFields     map[string]any     `json:"script_fields,omitempty"`
	Highlight        *HighlightSpec     `json:"highlight,omitempty"`
	Collapse         *CollapseSpec      `json:"collapse,omitempty"`
}

func (ih *InnerHitsSpec) UnmarshalJSON(data []byte) error {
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
		case "name", "from", "size", "sort", "track_scores", "_source", "stored_fields",
			"fields", "docvalue_fields", "script_fields", "highlight", "collapse",
			"version", "seq_no_primary_term", "explain", "ignore_unmapped":
		default:
			return fmt.Errorf("parsing_exception: [inner_hits] unknown field [%s]", k)
		}
	}
	type plain InnerHitsSpec
	var raw struct {
		plain
		Version          any `json:"version"`
		SeqNoPrimaryTerm any `json:"seq_no_primary_term"`
		Explain          any `json:"explain"`
		IgnoreUnmapped   any `json:"ignore_unmapped"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if raw.Version != nil {
		v, err := parseFlexibleBool(raw.Version)
		if err != nil {
			return fmt.Errorf("parsing_exception: [inner_hits.version] %w", err)
		}
		p.Version = v
	}
	if raw.SeqNoPrimaryTerm != nil {
		sn, err := parseFlexibleBool(raw.SeqNoPrimaryTerm)
		if err != nil {
			return fmt.Errorf("parsing_exception: [inner_hits.seq_no_primary_term] %w", err)
		}
		p.SeqNoPrimaryTerm = sn
	}
	if raw.Explain != nil {
		ex, err := parseFlexibleBool(raw.Explain)
		if err != nil {
			return fmt.Errorf("parsing_exception: [inner_hits.explain] %w", err)
		}
		p.Explain = ex
	}
	if raw.IgnoreUnmapped != nil {
		iu, err := parseFlexibleBool(raw.IgnoreUnmapped)
		if err != nil {
			return fmt.Errorf("parsing_exception: [inner_hits.ignore_unmapped] %w", err)
		}
		p.IgnoreUnmapped = iu
	}
	if p.From < 0 {
		return fmt.Errorf("parsing_exception: [inner_hits] [from] must be >= 0")
	}
	if p.Size != nil && *p.Size < 0 {
		return fmt.Errorf("parsing_exception: [inner_hits] [size] must be >= 0")
	}
	if err := validateScriptFieldsMap(p.ScriptFields, "inner_hits"); err != nil {
		return err
	}
	if p.Collapse != nil && len(p.Collapse.InnerHits) > 0 {
		return fmt.Errorf("illegal_argument_exception: [collapse] second level of collapsing does not allow [inner_hits]")
	}
	*ih = InnerHitsSpec(p)
	return nil
}

func (ih *InnerHitsSpec) HasStoredFieldsNone() bool {
	if ih == nil {
		return false
	}
	for _, f := range StoredFieldsSlice(ih.StoredFields) {
		if f == "_none_" {
			return true
		}
	}
	return false
}

func (ih *InnerHitsSpec) EffectiveFieldSpecs() []FieldRequestSpec {
	if ih == nil {
		return nil
	}
	sfList := StoredFieldsSlice(ih.StoredFields)
	if len(ih.Fields) == 0 && len(ih.DocvalueFields) == 0 && len(sfList) == 0 {
		return nil
	}
	out := make([]FieldRequestSpec, 0, len(ih.Fields)+len(ih.DocvalueFields)+len(sfList))
	out = append(out, ih.Fields...)
	out = append(out, ih.DocvalueFields...)
	for _, sf := range sfList {
		if sf != "_none_" {
			out = append(out, FieldRequestSpec{Field: sf})
		}
	}
	return out
}

func (ih *InnerHitsSpec) EffectiveSize() int {
	if ih == nil || ih.Size == nil {
		return 3
	}
	if *ih.Size < 0 {
		return 0
	}
	return *ih.Size
}

type CollapseInnerHits []InnerHitsSpec

func (ci *CollapseInnerHits) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		*ci = nil
		return nil
	}
	if trimmed[0] == '[' {
		var list []InnerHitsSpec
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		*ci = list
		return nil
	}
	var single InnerHitsSpec
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*ci = []InnerHitsSpec{single}
	return nil
}

type CollapseSpec struct {
	Field                      string            `json:"field"`
	InnerHits                  CollapseInnerHits `json:"inner_hits,omitempty"`
	MaxConcurrentGroupSearches *int              `json:"max_concurrent_group_searches,omitempty"`
}

func (cs *CollapseSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "inner_hits", "max_concurrent_group_searches":
		default:
			return fmt.Errorf("parsing_exception: [collapse] unknown field [%s]", k)
		}
	}
	type plain CollapseSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Field) == "" {
		return fmt.Errorf("parsing_exception: [collapse] requires non-empty [field]")
	}
	if p.MaxConcurrentGroupSearches != nil && *p.MaxConcurrentGroupSearches <= 0 {
		return fmt.Errorf("parsing_exception: [collapse] [max_concurrent_group_searches] must be > 0")
	}
	*cs = CollapseSpec(p)
	return nil
}

// RescoreQuerySpec models the `query` object inside a `rescore` block.
type RescoreQuerySpec struct {
	RescoreQuery       *Query   `json:"rescore_query,omitempty"`
	QueryWeight        *float64 `json:"query_weight,omitempty"`
	RescoreQueryWeight *float64 `json:"rescore_query_weight,omitempty"`
	ScoreMode          string   `json:"score_mode,omitempty"`
}

func (rqs *RescoreQuerySpec) UnmarshalJSON(data []byte) error {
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
		case "rescore_query", "query_weight", "rescore_query_weight", "score_mode":
		default:
			return fmt.Errorf("parsing_exception: [rescore] unknown field [%s]", k)
		}
	}
	rawRQ, hasRQ := rawMap["rescore_query"]
	if !hasRQ || len(bytes.TrimSpace(rawRQ)) == 0 || bytes.Equal(bytes.TrimSpace(rawRQ), []byte("null")) {
		return fmt.Errorf("parsing_exception: [rescore] missing required [rescore_query]")
	}
	type plain RescoreQuerySpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.RescoreQuery == nil {
		return fmt.Errorf("parsing_exception: [rescore] missing required [rescore_query]")
	}
	switch strings.ToLower(strings.TrimSpace(p.ScoreMode)) {
	case "", "total", "multiply", "avg", "max", "min":
		p.ScoreMode = strings.ToLower(strings.TrimSpace(p.ScoreMode))
	default:
		return fmt.Errorf("parsing_exception: [rescore] invalid score_mode [%s]", p.ScoreMode)
	}
	*rqs = RescoreQuerySpec(p)
	return nil
}

// LearningToRankRescoreSpec models the `learning_to_rank` object inside a `rescore` block.
type LearningToRankRescoreSpec struct {
	ModelID string         `json:"model_id"`
	Params  map[string]any `json:"params,omitempty"`
}

func (l *LearningToRankRescoreSpec) UnmarshalJSON(data []byte) error {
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
		case "model_id", "params":
		default:
			return fmt.Errorf("parsing_exception: [learning_to_rank] unknown field [%s]", k)
		}
	}
	type plain LearningToRankRescoreSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.ModelID) == "" {
		return fmt.Errorf("parsing_exception: [learning_to_rank] requires [model_id]")
	}
	*l = LearningToRankRescoreSpec(p)
	return nil
}

// RescoreSpec models a single `rescore` entry in a search request.
type RescoreSpec struct {
	WindowSize     *int                       `json:"window_size,omitempty"`
	Query          *RescoreQuerySpec          `json:"query,omitempty"`
	LearningToRank *LearningToRankRescoreSpec `json:"learning_to_rank,omitempty"`
}

func (rs *RescoreSpec) UnmarshalJSON(data []byte) error {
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
		case "window_size", "query", "learning_to_rank":
		default:
			return fmt.Errorf("parsing_exception: [rescore] unknown field [%s]", k)
		}
	}
	type plain RescoreSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.WindowSize != nil && *p.WindowSize < 0 {
		return fmt.Errorf("parsing_exception: [rescore] window_size must be >= 0")
	}
	hasQuery := p.Query != nil && p.Query.RescoreQuery != nil
	hasLTR := p.LearningToRank != nil
	if hasQuery && hasLTR {
		return fmt.Errorf("parsing_exception: [rescore] cannot specify both [query] and [learning_to_rank]")
	}
	if !hasQuery && !hasLTR {
		return fmt.Errorf("parsing_exception: [rescore] requires [query.rescore_query]")
	}
	*rs = RescoreSpec(p)
	return nil
}

// RescoreSlice unmarshals either a single `RescoreSpec` object `{...}` or an array `[{...}]`.
type RescoreSlice []RescoreSpec

func (rs *RescoreSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*rs = nil
		return nil
	}
	if trimmed[0] == '[' {
		var list []RescoreSpec
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		*rs = list
		return nil
	}
	var single RescoreSpec
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*rs = []RescoreSpec{single}
	return nil
}

// HighlightFieldSpec models per-field highlight configuration inside `highlight.fields.<field>`.
type HighlightFieldSpec struct {
	PreTags               []string       `json:"pre_tags,omitempty"`
	PostTags              []string       `json:"post_tags,omitempty"`
	TagSchema             string         `json:"tag_schema,omitempty"`
	TagsSchema            string         `json:"tags_schema,omitempty"`
	Encoder               string         `json:"encoder,omitempty"`
	HighlightQuery        *Query         `json:"highlight_query,omitempty"`
	RequireFieldMatch     *bool          `json:"require_field_match,omitempty"`
	MatchedFields         []string       `json:"matched_fields,omitempty"`
	FragmentSize          *int           `json:"fragment_size,omitempty"`
	NumberOfFragments     *int           `json:"number_of_fragments,omitempty"`
	NoMatchSize           *int           `json:"no_match_size,omitempty"`
	Type                  string         `json:"type,omitempty"`
	Order                 string         `json:"order,omitempty"`
	BoundaryScanner       string         `json:"boundary_scanner,omitempty"`
	BoundaryScannerLocale string         `json:"boundary_scanner_locale,omitempty"`
	BoundaryChars         string         `json:"boundary_chars,omitempty"`
	BoundaryMaxScan       *int           `json:"boundary_max_scan,omitempty"`
	FragmentOffset        *int           `json:"fragment_offset,omitempty"`
	Fragmenter            string         `json:"fragmenter,omitempty"`
	MaxAnalyzedOffset     *int           `json:"max_analyzed_offset,omitempty"`
	PhraseLimit           *int           `json:"phrase_limit,omitempty"`
	ForceSource           *bool          `json:"force_source,omitempty"`
	MaxFragmentLength     *int           `json:"max_fragment_length,omitempty"`
	Options               map[string]any `json:"options,omitempty"`
}

// HighlightField is an alias for HighlightFieldSpec.
type HighlightField = HighlightFieldSpec

const (
	MaxHighlightTagsCount  = 64
	MaxHighlightTagByteLen = 256
)

func validateHighlightCommonFields(
	rawMap map[string]json.RawMessage,
	allowFields bool,
	hType, order, encoder, boundaryScanner, fragmenter, tagSchema, tagsSchema string,
	fragSize, numFrags, noMatchSize, boundaryMaxScan, fragOffset, maxAnalyzedOffset, phraseLimit *int,
	preTags, postTags []string,
) error {
	for k := range rawMap {
		if k == "fields" && allowFields {
			continue
		}
		switch k {
		case "pre_tags", "post_tags", "tag_schema", "tags_schema", "encoder", "highlight_query",
			"require_field_match", "matched_fields", "fragment_size", "number_of_fragments",
			"no_match_size", "type", "order", "boundary_scanner", "boundary_scanner_locale",
			"boundary_chars", "boundary_max_scan", "fragment_offset", "fragmenter",
			"max_analyzed_offset", "phrase_limit", "force_source", "max_fragment_length", "options":
		default:
			return fmt.Errorf("parsing_exception: [highlight] unknown field [%s]", k)
		}
	}
	switch strings.ToLower(strings.TrimSpace(hType)) {
	case "", "unified", "plain", "fvh", "fast-vector-highlighter", "annotated":
	default:
		return fmt.Errorf("parsing_exception: [highlight] invalid highlighter type [%s]", hType)
	}
	switch strings.ToLower(strings.TrimSpace(order)) {
	case "", "none", "score":
	default:
		return fmt.Errorf("parsing_exception: [highlight] invalid order [%s]", order)
	}
	switch strings.ToLower(strings.TrimSpace(encoder)) {
	case "", "default", "html":
	default:
		return fmt.Errorf("parsing_exception: [highlight] invalid encoder [%s]", encoder)
	}
	switch strings.ToLower(strings.TrimSpace(boundaryScanner)) {
	case "", "chars", "sentence", "word":
	default:
		return fmt.Errorf("parsing_exception: [highlight] invalid boundary_scanner [%s]", boundaryScanner)
	}
	switch strings.ToLower(strings.TrimSpace(fragmenter)) {
	case "", "simple", "span":
	default:
		return fmt.Errorf("parsing_exception: [highlight] invalid fragmenter [%s]", fragmenter)
	}
	for _, ts := range []string{tagSchema, tagsSchema} {
		switch strings.ToLower(strings.TrimSpace(ts)) {
		case "", "styled":
		default:
			return fmt.Errorf("parsing_exception: [highlight] invalid tags_schema [%s]", ts)
		}
	}
	if fragSize != nil && *fragSize < 0 {
		return fmt.Errorf("parsing_exception: [highlight] [fragment_size] must be >= 0")
	}
	if numFrags != nil && *numFrags < 0 {
		return fmt.Errorf("parsing_exception: [highlight] [number_of_fragments] must be >= 0")
	}
	if noMatchSize != nil && *noMatchSize < 0 {
		return fmt.Errorf("parsing_exception: [highlight] [no_match_size] must be >= 0")
	}
	if boundaryMaxScan != nil && *boundaryMaxScan < 0 {
		return fmt.Errorf("parsing_exception: [highlight] [boundary_max_scan] must be >= 0")
	}
	if fragOffset != nil && *fragOffset < 0 {
		return fmt.Errorf("parsing_exception: [highlight] [fragment_offset] must be >= 0")
	}
	if maxAnalyzedOffset != nil && *maxAnalyzedOffset < 0 {
		return fmt.Errorf("x_content_parse_exception: illegal_argument_exception: [max_analyzed_offset] must be a positive integer")
	}
	if phraseLimit != nil && *phraseLimit < 0 {
		return fmt.Errorf("parsing_exception: [highlight] [phrase_limit] must be >= 0")
	}
	if (len(preTags) > 0 || len(postTags) > 0) && len(preTags) != len(postTags) {
		return fmt.Errorf("parsing_exception: [highlight] requires both [pre_tags] and [post_tags] to have the same number of elements")
	}
	if len(preTags) > MaxHighlightTagsCount || len(postTags) > MaxHighlightTagsCount {
		return fmt.Errorf("parsing_exception: [highlight] [pre_tags]/[post_tags] cannot have more than %d elements", MaxHighlightTagsCount)
	}
	for _, tag := range preTags {
		if len(tag) > MaxHighlightTagByteLen {
			return fmt.Errorf("parsing_exception: [highlight] [pre_tags] element exceeds max length of %d bytes", MaxHighlightTagByteLen)
		}
	}
	for _, tag := range postTags {
		if len(tag) > MaxHighlightTagByteLen {
			return fmt.Errorf("parsing_exception: [highlight] [post_tags] element exceeds max length of %d bytes", MaxHighlightTagByteLen)
		}
	}
	return nil
}

func parseFlexibleStringSlice(v any) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	switch val := v.(type) {
	case string:
		return []string{val}, nil
	case []string:
		return val, nil
	case []any:
		out := make([]string, 0, len(val))
		for _, el := range val {
			if el != nil {
				out = append(out, formatFlexibleScalarString(el))
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("parsing_exception: expected string or array of strings, got %T", v)
	}
}

func formatExactFloatInt(fv float64) (string, bool) {
	if math.IsNaN(fv) || math.IsInf(fv, 0) || fv != math.Trunc(fv) {
		return "", false
	}
	if fv >= -9223372036854775808.0 && fv < 9223372036854775808.0 {
		return strconv.FormatInt(int64(fv), 10), true
	}
	if fv >= 9223372036854775808.0 && fv < 18446744073709551616.0 {
		return strconv.FormatUint(uint64(fv), 10), true
	}
	return "", false
}

func normalizeDecodedNumbersPreservingLargeInts(v any) any {
	switch tv := v.(type) {
	case json.Number:
		s := tv.String()
		if strings.ContainsAny(s, ".eE") {
			if f, err := tv.Float64(); err == nil {
				return f
			}
			return tv
		}
		if iv, err := tv.Int64(); err == nil {
			if iv >= -9007199254740992 && iv <= 9007199254740992 {
				return float64(iv)
			}
			return tv
		}
		if _, err := strconv.ParseUint(s, 10, 64); err == nil {
			return tv
		}
		if f, err := tv.Float64(); err == nil {
			return f
		}
		return tv
	case []any:
		for i, el := range tv {
			tv[i] = normalizeDecodedNumbersPreservingLargeInts(el)
		}
		return tv
	case map[string]any:
		for k, el := range tv {
			tv[k] = normalizeDecodedNumbersPreservingLargeInts(el)
		}
		return tv
	default:
		return v
	}
}

func unmarshalPreservingLargeInts(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("parsing_exception: unexpected trailing JSON value")
		}
		return err
	}
	return nil
}

func formatFlexibleScalarString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	if nv, ok := v.(json.Number); ok {
		return nv.String()
	}
	if fv, ok := v.(float64); ok {
		if s, okInt := formatExactFloatInt(fv); okInt {
			return s
		}
	}
	return fmt.Sprintf("%v", v)
}

func (hfs *HighlightFieldSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	flexInts, cleanedMap, err := extractHighlightFlexibleInts(rawMap)
	if err != nil {
		return err
	}
	cleanedBytes, _ := json.Marshal(cleanedMap)
	type plain HighlightFieldSpec
	var raw struct {
		plain
		PreTags       any `json:"pre_tags"`
		PostTags      any `json:"post_tags"`
		MatchedFields any `json:"matched_fields"`
	}
	if err := json.Unmarshal(cleanedBytes, &raw); err != nil {
		return err
	}
	*hfs = HighlightFieldSpec(raw.plain)
	hfs.FragmentSize = flexInts.FragmentSize
	hfs.NumberOfFragments = flexInts.NumberOfFragments
	hfs.NoMatchSize = flexInts.NoMatchSize
	hfs.BoundaryMaxScan = flexInts.BoundaryMaxScan
	hfs.FragmentOffset = flexInts.FragmentOffset
	hfs.MaxAnalyzedOffset = flexInts.MaxAnalyzedOffset
	hfs.PhraseLimit = flexInts.PhraseLimit
	hfs.MaxFragmentLength = flexInts.MaxFragmentLength
	if hfs.TagSchema == "" && hfs.TagsSchema != "" {
		hfs.TagSchema = hfs.TagsSchema
	}
	if raw.PreTags != nil {
		tags, err := parseFlexibleStringSlice(raw.PreTags)
		if err != nil {
			return err
		}
		hfs.PreTags = tags
	}
	if raw.PostTags != nil {
		tags, err := parseFlexibleStringSlice(raw.PostTags)
		if err != nil {
			return err
		}
		hfs.PostTags = tags
	}
	if raw.MatchedFields != nil {
		mf, err := parseFlexibleStringSlice(raw.MatchedFields)
		if err != nil {
			return err
		}
		hfs.MatchedFields = mf
	}
	return validateHighlightCommonFields(
		rawMap, false,
		hfs.Type, hfs.Order, hfs.Encoder, hfs.BoundaryScanner, hfs.Fragmenter, hfs.TagSchema, hfs.TagsSchema,
		hfs.FragmentSize, hfs.NumberOfFragments, hfs.NoMatchSize, hfs.BoundaryMaxScan, hfs.FragmentOffset, hfs.MaxAnalyzedOffset, hfs.PhraseLimit,
		hfs.PreTags, hfs.PostTags,
	)
}

type HighlightSpec struct {
	PreTags               []string       `json:"pre_tags,omitempty"`
	PostTags              []string       `json:"post_tags,omitempty"`
	TagSchema             string         `json:"tag_schema,omitempty"`
	TagsSchema            string         `json:"tags_schema,omitempty"`
	Encoder               string         `json:"encoder,omitempty"`
	HighlightQuery        *Query         `json:"highlight_query,omitempty"`
	RequireFieldMatch     *bool          `json:"require_field_match,omitempty"`
	FragmentSize          *int           `json:"fragment_size,omitempty"`
	NumberOfFragments     *int           `json:"number_of_fragments,omitempty"`
	NoMatchSize           *int           `json:"no_match_size,omitempty"`
	Type                  string         `json:"type,omitempty"`
	Order                 string         `json:"order,omitempty"`
	BoundaryScanner       string         `json:"boundary_scanner,omitempty"`
	BoundaryScannerLocale string         `json:"boundary_scanner_locale,omitempty"`
	BoundaryChars         string         `json:"boundary_chars,omitempty"`
	BoundaryMaxScan       *int           `json:"boundary_max_scan,omitempty"`
	FragmentOffset        *int           `json:"fragment_offset,omitempty"`
	Fragmenter            string         `json:"fragmenter,omitempty"`
	MaxAnalyzedOffset     *int           `json:"max_analyzed_offset,omitempty"`
	PhraseLimit           *int           `json:"phrase_limit,omitempty"`
	ForceSource           *bool          `json:"force_source,omitempty"`
	MaxFragmentLength     *int           `json:"max_fragment_length,omitempty"`
	Options               map[string]any `json:"options,omitempty"`
	Fields                map[string]any `json:"fields,omitempty"`
	OrderedFieldNames     []string       `json:"-"`
}

func (h *HighlightSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	flexInts, cleanedMap, err := extractHighlightFlexibleInts(rawMap)
	if err != nil {
		return err
	}
	delete(cleanedMap, "fields")
	cleanedBytes, _ := json.Marshal(cleanedMap)
	type plain HighlightSpec
	var raw struct {
		plain
		PreTags  any `json:"pre_tags"`
		PostTags any `json:"post_tags"`
	}
	if err := json.Unmarshal(cleanedBytes, &raw); err != nil {
		return err
	}
	*h = HighlightSpec(raw.plain)
	h.FragmentSize = flexInts.FragmentSize
	h.NumberOfFragments = flexInts.NumberOfFragments
	h.NoMatchSize = flexInts.NoMatchSize
	h.BoundaryMaxScan = flexInts.BoundaryMaxScan
	h.FragmentOffset = flexInts.FragmentOffset
	h.MaxAnalyzedOffset = flexInts.MaxAnalyzedOffset
	h.PhraseLimit = flexInts.PhraseLimit
	h.MaxFragmentLength = flexInts.MaxFragmentLength
	if h.TagSchema == "" && h.TagsSchema != "" {
		h.TagSchema = h.TagsSchema
	}
	if raw.PreTags != nil {
		tags, err := parseFlexibleStringSlice(raw.PreTags)
		if err != nil {
			return err
		}
		h.PreTags = tags
	}
	if raw.PostTags != nil {
		tags, err := parseFlexibleStringSlice(raw.PostTags)
		if err != nil {
			return err
		}
		h.PostTags = tags
	}
	if err := validateHighlightCommonFields(
		rawMap, true,
		h.Type, h.Order, h.Encoder, h.BoundaryScanner, h.Fragmenter, h.TagSchema, h.TagsSchema,
		h.FragmentSize, h.NumberOfFragments, h.NoMatchSize, h.BoundaryMaxScan, h.FragmentOffset, h.MaxAnalyzedOffset, h.PhraseLimit,
		h.PreTags, h.PostTags,
	); err != nil {
		return err
	}
	if rawFields, hasFields := rawMap["fields"]; hasFields {
		fieldsMap, orderedNames, err := parseFlexibleHighlightFields(rawFields)
		if err != nil {
			return err
		}
		h.Fields = fieldsMap
		h.OrderedFieldNames = orderedNames
	}
	return nil
}

// FieldSpec decodes the per-field highlight configuration for field into HighlightFieldSpec.
func (h *HighlightSpec) FieldSpec(field string) HighlightFieldSpec {
	if h == nil || h.Fields == nil {
		return HighlightFieldSpec{}
	}
	raw, ok := h.Fields[field]
	if !ok || raw == nil {
		return HighlightFieldSpec{}
	}
	var spec HighlightFieldSpec
	if b, err := json.Marshal(raw); err == nil {
		_ = json.Unmarshal(b, &spec)
	}
	return spec
}

// EffectiveAggs returns whichever of `aggs` or `aggregations` was populated.
func (r *SearchRequest) EffectiveAggs() map[string]AggSpec {
	if len(r.Aggs) > 0 {
		return r.Aggs
	}
	return r.Aggregations
}

type SortEntry = SortFieldSpec

type SortFieldSpec struct {
	Field                 string
	Order                 string
	Mode                  string
	Missing               string
	Script                any
	Type                  string
	NumericType           string `json:"numeric_type,omitempty"`
	Format                string
	IgnoreUnmapped        bool
	Nested                *NestedSortSpec
	WasLegacyNestedPath   bool `json:"-"`
	WasLegacyNestedFilter bool `json:"-"`
}

type SortSpec struct {
	Entry SortFieldSpec
}

func (s SortSpec) MarshalJSON() ([]byte, error) {
	order := s.Entry.Order
	if order == "" {
		order = "asc"
	}
	if s.Entry.Field == "_script" {
		inner := map[string]any{"order": order}
		if s.Entry.Script != nil {
			inner["script"] = s.Entry.Script
		}
		if s.Entry.Type != "" {
			inner["type"] = s.Entry.Type
		}
		if s.Entry.Mode != "" {
			inner["mode"] = s.Entry.Mode
		}
		if s.Entry.Missing != "" {
			inner["missing"] = s.Entry.Missing
		}
		if s.Entry.Nested != nil {
			inner["nested"] = s.Entry.Nested
		}
		return json.Marshal(map[string]any{"_script": inner})
	}
	if s.Entry.Field == "_geo_distance" {
		if geoMap, ok := s.Entry.Script.(map[string]any); ok {
			outMap := make(map[string]any, len(geoMap)+4)
			for k, v := range geoMap {
				outMap[k] = v
			}
			if s.Entry.Order != "" {
				outMap["order"] = order
			}
			if s.Entry.Mode != "" {
				outMap["mode"] = s.Entry.Mode
			}
			if s.Entry.Missing != "" {
				outMap["missing"] = s.Entry.Missing
			}
			if s.Entry.Nested != nil {
				outMap["nested"] = s.Entry.Nested
			}
			return json.Marshal(map[string]any{"_geo_distance": outMap})
		}
		inner := map[string]any{"order": order}
		if s.Entry.Mode != "" {
			inner["mode"] = s.Entry.Mode
		}
		if s.Entry.Missing != "" {
			inner["missing"] = s.Entry.Missing
		}
		if s.Entry.Nested != nil {
			inner["nested"] = s.Entry.Nested
		}
		return json.Marshal(map[string]any{"_geo_distance": inner})
	}
	if s.Entry.Mode != "" || s.Entry.Missing != "" || s.Entry.Nested != nil || s.Entry.Type != "" || s.Entry.NumericType != "" || s.Entry.Format != "" || s.Entry.IgnoreUnmapped {
		inner := map[string]any{"order": order}
		if s.Entry.Mode != "" {
			inner["mode"] = s.Entry.Mode
		}
		if s.Entry.Missing != "" {
			inner["missing"] = s.Entry.Missing
		}
		if s.Entry.Type != "" {
			inner["type"] = s.Entry.Type
		}
		if s.Entry.NumericType != "" {
			inner["numeric_type"] = s.Entry.NumericType
		}
		if s.Entry.Format != "" {
			inner["format"] = s.Entry.Format
		}
		if s.Entry.IgnoreUnmapped {
			inner["ignore_unmapped"] = true
		}
		if s.Entry.Nested != nil {
			inner["nested"] = s.Entry.Nested
		}
		return json.Marshal(map[string]any{s.Entry.Field: inner})
	}
	return json.Marshal(map[string]string{s.Entry.Field: order})
}

// SortSlice accepts either a single sort specification (`"_doc"` / `{"updatedAt": "desc"}`) or an array.
type SortSlice []SortSpec

func unmarshalSortElement(raw []byte) ([]SortSpec, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '{' {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return nil, err
		}
		if _, hasScript := m["_script"]; !hasScript {
			if _, hasGeo := m["_geo_distance"]; !hasGeo {
				reservedOpts := map[string]bool{
					"order": true, "mode": true, "missing": true, "unmapped_type": true,
					"numeric_type": true, "type": true, "format": true, "nested": true, "nested_path": true,
					"nested_filter": true, "unit": true, "distance_type": true,
					"validation_method": true, "ignore_unmapped": true,
				}
				var orderedKeys []string
				dec := json.NewDecoder(bytes.NewReader(trimmed))
				if tok, err := dec.Token(); err == nil && tok == json.Delim('{') {
					for dec.More() {
						kt, err := dec.Token()
						if err != nil {
							break
						}
						if ks, ok := kt.(string); ok {
							orderedKeys = append(orderedKeys, ks)
						}
						var skip json.RawMessage
						if err := dec.Decode(&skip); err != nil {
							break
						}
					}
				}
				if len(orderedKeys) == 0 {
					for k := range m {
						orderedKeys = append(orderedKeys, k)
					}
					sort.Strings(orderedKeys)
				}
				var fieldKeys []string
				for _, k := range orderedKeys {
					rawV := m[k]
					if len(m) > 1 && reservedOpts[k] {
						vTrim := bytes.TrimSpace(rawV)
						if len(vTrim) > 0 && vTrim[0] == '{' && k != "nested" && k != "nested_filter" {
							fieldKeys = append(fieldKeys, k)
						}
						continue
					}
					fieldKeys = append(fieldKeys, k)
				}
				if len(fieldKeys) > 1 {
					out := make([]SortSpec, 0, len(fieldKeys))
					for _, fk := range fieldKeys {
						singleBytes, _ := json.Marshal(map[string]json.RawMessage{fk: m[fk]})
						var sp SortSpec
						if err := json.Unmarshal(singleBytes, &sp); err != nil {
							return nil, err
						}
						out = append(out, sp)
					}
					return out, nil
				}
			}
		}
	}
	var single SortSpec
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, err
	}
	return []SortSpec{single}, nil
}

func (ss *SortSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*ss = nil
		return nil
	}
	if trimmed[0] == '[' {
		var rawList []json.RawMessage
		if err := json.Unmarshal(trimmed, &rawList); err != nil {
			return err
		}
		var out []SortSpec
		for _, item := range rawList {
			specs, err := unmarshalSortElement(item)
			if err != nil {
				return err
			}
			out = append(out, specs...)
		}
		*ss = out
		return nil
	}
	specs, err := unmarshalSortElement(trimmed)
	if err != nil {
		return err
	}
	*ss = specs
	return nil
}

func validateSortOrderString(order string) (string, error) {
	ord := strings.ToLower(strings.TrimSpace(order))
	switch ord {
	case "", "asc":
		return "asc", nil
	case "desc":
		return "desc", nil
	default:
		return "", fmt.Errorf("illegal_argument_exception: No enum constant org.elasticsearch.search.sort.SortOrder.%s", order)
	}
}

func validateSortModeString(mode string, isGeo bool) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case "", "min", "max", "avg", "median":
		return m, nil
	case "sum":
		if isGeo {
			return "", fmt.Errorf("illegal_argument_exception: [_geo_distance] sort does not support [sum] mode")
		}
		return m, nil
	default:
		return "", fmt.Errorf("illegal_argument_exception: unknown sort [mode] [%s]", mode)
	}
}

func validateGeoSortTargetValue(raw any, validationMethod string) error {
	if raw == nil {
		return fmt.Errorf("parsing_exception: [_geo_distance] target point cannot be null")
	}
	if arr, ok := raw.([]any); ok {
		if len(arr) == 0 {
			return fmt.Errorf("parsing_exception: [_geo_distance] target point array cannot be empty")
		}
		// Check if it is a [lon, lat] numeric coordinate pair vs an array of geo points
		isCoordPair := (len(arr) == 2 || len(arr) == 3)
		if isCoordPair {
			for _, elem := range arr {
				switch elem.(type) {
				case float64, int, int64, json.Number:
				default:
					isCoordPair = false
				}
			}
		}
		if !isCoordPair {
			for _, elem := range arr {
				lat, lon, err := ParseGeoPoint(elem)
				if err != nil {
					return err
				}
				if _, _, err := validateAndNormalizeGeoPoint(lat, lon, validationMethod); err != nil {
					return err
				}
			}
			return nil
		}
	}
	lat, lon, err := ParseGeoPoint(raw)
	if err != nil {
		return err
	}
	_, _, err = validateAndNormalizeGeoPoint(lat, lon, validationMethod)
	return err
}

func (s *SortSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("parsing_exception: sort specification cannot be null")
	}
	if trimmed[0] == '"' {
		var fieldName string
		if err := json.Unmarshal(trimmed, &fieldName); err != nil {
			return err
		}
		if strings.TrimSpace(fieldName) == "" {
			return fmt.Errorf("parsing_exception: sort field name cannot be empty")
		}
		order := "asc"
		if fieldName == "_score" {
			order = "desc"
		}
		s.Entry = SortFieldSpec{Field: fieldName, Order: order}
		return nil
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("parsing_exception: sort element must be a string or object")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &m); err != nil {
		return err
	}
	if len(m) == 0 {
		return fmt.Errorf("parsing_exception: sort object cannot be empty")
	}
	if rawVal, ok := m["_script"]; ok {
		allowedScriptSortKeys := map[string]bool{
			"script": true, "type": true, "order": true, "mode": true,
			"nested": true, "nested_path": true, "nested_filter": true, "missing": true,
		}
		for k := range m {
			if k != "_script" && !allowedScriptSortKeys[k] {
				return fmt.Errorf("parsing_exception: [_script] sort unknown field [%s]", k)
			}
		}
		var innerRawMap map[string]json.RawMessage
		if err := json.Unmarshal(rawVal, &innerRawMap); err != nil {
			return fmt.Errorf("parsing_exception: [_script] sort must be an object: %w", err)
		}
		for k := range innerRawMap {
			if !allowedScriptSortKeys[k] {
				return fmt.Errorf("parsing_exception: [_script] sort unknown field [%s]", k)
			}
		}
		order := "asc"
		var obj struct {
			Order        string          `json:"order"`
			Script       any             `json:"script"`
			Type         string          `json:"type"`
			Mode         string          `json:"mode"`
			Missing      any             `json:"missing"`
			Nested       *NestedSortSpec `json:"nested"`
			NestedPath   string          `json:"nested_path"`
			NestedFilter *Query          `json:"nested_filter"`
		}
		if err := json.Unmarshal(rawVal, &obj); err != nil {
			return err
		}
		if obj.Order != "" {
			order = obj.Order
		} else if ordRaw, hasOrd := m["order"]; hasOrd {
			var ordStr string
			if err := json.Unmarshal(ordRaw, &ordStr); err != nil {
				return fmt.Errorf("parsing_exception: [_script] sort [order] must be a string")
			}
			order = ordStr
		}
		normOrder, err := validateSortOrderString(order)
		if err != nil {
			return err
		}
		if err := validateScriptValue(obj.Script); err != nil {
			return err
		}
		scriptType := obj.Type
		if scriptType == "" {
			if typeRaw, hasType := m["type"]; hasType {
				if err := json.Unmarshal(typeRaw, &scriptType); err != nil {
					return fmt.Errorf("parsing_exception: [_script] sort [type] must be a string")
				}
			}
		}
		switch strings.ToLower(strings.TrimSpace(scriptType)) {
		case "number", "string", "version":
			scriptType = strings.ToLower(strings.TrimSpace(scriptType))
		default:
			return fmt.Errorf("parsing_exception: [_script] sort requires [type] in [number, string, version], got [%s]", scriptType)
		}
		mode := obj.Mode
		if mode == "" {
			if modeRaw, hasMode := m["mode"]; hasMode {
				if err := json.Unmarshal(modeRaw, &mode); err != nil {
					return fmt.Errorf("parsing_exception: [_script] sort [mode] must be a string")
				}
			}
		}
		normMode, err := validateSortModeString(mode, false)
		if err != nil {
			return err
		}
		missingVal := obj.Missing
		if missingVal == nil {
			if missRaw, hasMiss := m["missing"]; hasMiss {
				_ = json.Unmarshal(missRaw, &missingVal)
			}
		}
		missing := formatFlexibleScalarString(missingVal)
		nestedSpec := obj.Nested
		if nestedSpec == nil && (obj.NestedPath != "" || obj.NestedFilter != nil) {
			nestedSpec = &NestedSortSpec{Path: obj.NestedPath, Filter: obj.NestedFilter}
		}
		if nestedSpec == nil {
			if rawNested, hasNested := m["nested"]; hasNested {
				var ns NestedSortSpec
				if err := json.Unmarshal(rawNested, &ns); err != nil {
					return err
				}
				nestedSpec = &ns
			}
		}
		if nestedSpec == nil {
			var np string
			var nf *Query
			if rawNP, ok := m["nested_path"]; ok {
				if err := json.Unmarshal(rawNP, &np); err != nil {
					return err
				}
			}
			if rawNF, ok := m["nested_filter"]; ok {
				var q Query
				if err := json.Unmarshal(rawNF, &q); err != nil {
					return err
				}
				nf = &q
			}
			if np != "" || nf != nil {
				nestedSpec = &NestedSortSpec{Path: np, Filter: nf}
			}
		}
		_, hasInnerNP := innerRawMap["nested_path"]
		_, hasOuterNP := m["nested_path"]
		_, hasInnerNF := innerRawMap["nested_filter"]
		_, hasOuterNF := m["nested_filter"]
		s.Entry = SortFieldSpec{
			Field:                 "_script",
			Order:                 normOrder,
			Script:                obj.Script,
			Type:                  scriptType,
			Mode:                  normMode,
			Missing:               missing,
			Nested:                nestedSpec,
			WasLegacyNestedPath:   hasInnerNP || hasOuterNP,
			WasLegacyNestedFilter: hasInnerNF || hasOuterNF,
		}
		return nil
	}
	if rawVal, ok := m["_geo_distance"]; ok {
		order := "asc"
		var obj struct {
			Order        string          `json:"order"`
			Mode         string          `json:"mode"`
			Missing      any             `json:"missing"`
			Nested       *NestedSortSpec `json:"nested"`
			NestedPath   string          `json:"nested_path"`
			NestedFilter *Query          `json:"nested_filter"`
		}
		if err := json.Unmarshal(rawVal, &obj); err != nil {
			return fmt.Errorf("parsing_exception: [_geo_distance] sort must be an object: %w", err)
		}
		if obj.Order != "" {
			order = obj.Order
		} else if ordRaw, hasOrd := m["order"]; hasOrd {
			var ordStr string
			if err := json.Unmarshal(ordRaw, &ordStr); err != nil {
				return fmt.Errorf("parsing_exception: [_geo_distance] sort [order] must be a string")
			}
			order = ordStr
		}
		normOrder, err := validateSortOrderString(order)
		if err != nil {
			return err
		}
		mode := obj.Mode
		if mode == "" {
			if modeRaw, hasMode := m["mode"]; hasMode {
				if err := json.Unmarshal(modeRaw, &mode); err != nil {
					return fmt.Errorf("parsing_exception: [_geo_distance] sort [mode] must be a string")
				}
			}
		}
		normMode, err := validateSortModeString(mode, true)
		if err != nil {
			return err
		}
		missingVal := obj.Missing
		if missingVal == nil {
			if missRaw, hasMiss := m["missing"]; hasMiss {
				_ = json.Unmarshal(missRaw, &missingVal)
			}
		}
		missing := formatFlexibleScalarString(missingVal)
		nestedSpec := obj.Nested
		if nestedSpec == nil && (obj.NestedPath != "" || obj.NestedFilter != nil) {
			nestedSpec = &NestedSortSpec{Path: obj.NestedPath, Filter: obj.NestedFilter}
		}
		if nestedSpec == nil {
			if rawNested, hasNested := m["nested"]; hasNested {
				var ns NestedSortSpec
				if err := json.Unmarshal(rawNested, &ns); err != nil {
					return err
				}
				nestedSpec = &ns
			}
		}
		if nestedSpec == nil {
			var np string
			var nf *Query
			if rawNP, ok := m["nested_path"]; ok {
				if err := json.Unmarshal(rawNP, &np); err != nil {
					return err
				}
			}
			if rawNF, ok := m["nested_filter"]; ok {
				var q Query
				if err := json.Unmarshal(rawNF, &q); err != nil {
					return err
				}
				nf = &q
			}
			if np != "" || nf != nil {
				nestedSpec = &NestedSortSpec{Path: np, Filter: nf}
			}
		}
		var geoMap map[string]any
		if err := json.Unmarshal(rawVal, &geoMap); err != nil {
			return fmt.Errorf("parsing_exception: [_geo_distance] sort must be an object: %w", err)
		}
		if geoMap == nil {
			geoMap = make(map[string]any)
		}
		for _, siblingKey := range []string{"unit", "distance_type", "validation_method", "ignore_unmapped", "unmapped_type"} {
			if _, exists := geoMap[siblingKey]; !exists {
				if rawOpt, hasOpt := m[siblingKey]; hasOpt {
					var optVal any
					if json.Unmarshal(rawOpt, &optVal) == nil {
						geoMap[siblingKey] = optVal
					}
				}
			}
		}
		ignoreUnmapped := false
		if rawIU, hasIU := geoMap["ignore_unmapped"]; hasIU && rawIU != nil {
			bv, err := parseFlexibleBool(rawIU)
			if err != nil {
				return fmt.Errorf("parsing_exception: [_geo_distance] [ignore_unmapped] %w", err)
			}
			ignoreUnmapped = bv
		}
		validationMethod := ""
		if rawVM, hasVM := geoMap["validation_method"]; hasVM && rawVM != nil {
			vmStr, ok := rawVM.(string)
			if !ok {
				return fmt.Errorf("parsing_exception: [_geo_distance] [validation_method] must be a string")
			}
			switch strings.ToUpper(strings.TrimSpace(vmStr)) {
			case "STRICT", "IGNORE_MALFORMED", "COERCE":
				validationMethod = strings.ToUpper(strings.TrimSpace(vmStr))
			default:
				return fmt.Errorf("parsing_exception: [_geo_distance] invalid [validation_method] [%s]", vmStr)
			}
		}
		if rawDT, hasDT := geoMap["distance_type"]; hasDT && rawDT != nil {
			dtStr, ok := rawDT.(string)
			if !ok {
				return fmt.Errorf("parsing_exception: [_geo_distance] [distance_type] must be a string")
			}
			switch strings.ToLower(strings.TrimSpace(dtStr)) {
			case "arc", "plane":
			default:
				return fmt.Errorf("parsing_exception: [_geo_distance] invalid [distance_type] [%s]", dtStr)
			}
		}
		if rawUnit, hasUnit := geoMap["unit"]; hasUnit && rawUnit != nil {
			uStr, ok := rawUnit.(string)
			if !ok {
				return fmt.Errorf("parsing_exception: [_geo_distance] [unit] must be a string")
			}
			if _, ok := GeoDistanceUnitMultiplier(uStr); !ok {
				if _, _, err := ParseGeoDistanceMeters("1" + strings.TrimSpace(uStr)); err != nil {
					return fmt.Errorf("parsing_exception: [_geo_distance] unknown [unit] [%s]", uStr)
				}
			}
		}
		knownGeoOpts := map[string]bool{
			"order": true, "mode": true, "missing": true, "nested": true,
			"nested_path": true, "nested_filter": true, "unit": true,
			"distance_type": true, "validation_method": true,
			"ignore_unmapped": true, "unmapped_type": true, "type": true,
		}
		targetFieldCount := 0
		for gk, gv := range geoMap {
			if knownGeoOpts[gk] {
				continue
			}
			if strings.TrimSpace(gk) == "" {
				return fmt.Errorf("parsing_exception: [_geo_distance] field name cannot be empty")
			}
			if err := validateGeoSortTargetValue(gv, validationMethod); err != nil {
				return err
			}
			targetFieldCount++
		}
		if targetFieldCount == 0 {
			return fmt.Errorf("parsing_exception: [_geo_distance] sort requires at least one target field")
		}
		unmappedType := ""
		if utStr, okUT := geoMap["unmapped_type"].(string); okUT {
			unmappedType = strings.ToLower(strings.TrimSpace(utStr))
		}
		_, hasGeoNP := geoMap["nested_path"]
		_, hasOuterGeoNP := m["nested_path"]
		_, hasGeoNF := geoMap["nested_filter"]
		_, hasOuterGeoNF := m["nested_filter"]
		s.Entry = SortFieldSpec{
			Field:                 "_geo_distance",
			Order:                 normOrder,
			Mode:                  normMode,
			Missing:               missing,
			Type:                  unmappedType,
			IgnoreUnmapped:        ignoreUnmapped,
			Nested:                nestedSpec,
			Script:                geoMap,
			WasLegacyNestedPath:   hasGeoNP || hasOuterGeoNP,
			WasLegacyNestedFilter: hasGeoNF || hasOuterGeoNF,
		}
		return nil
	}

	reservedOpts := map[string]bool{
		"order": true, "mode": true, "missing": true, "unmapped_type": true,
		"numeric_type": true, "type": true, "format": true, "nested": true, "nested_path": true,
		"nested_filter": true, "unit": true, "distance_type": true,
		"validation_method": true, "ignore_unmapped": true,
	}
	keys := make([]string, 0, len(m))
	for k, rawV := range m {
		if len(m) > 1 && reservedOpts[k] {
			vTrim := bytes.TrimSpace(rawV)
			if len(vTrim) > 0 && vTrim[0] == '{' && k != "nested" && k != "nested_filter" {
				keys = append(keys, k)
			}
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 && len(m) > 0 {
		for k, rawV := range m {
			var strV string
			if json.Unmarshal(rawV, &strV) == nil && (strings.EqualFold(strV, "asc") || strings.EqualFold(strV, "desc")) {
				if k != "order" || len(m) == 1 {
					keys = append(keys, k)
				}
			}
		}
		if len(keys) == 0 {
			if rawOrd, ok := m["order"]; ok {
				var strV string
				if json.Unmarshal(rawOrd, &strV) == nil && (strings.EqualFold(strV, "asc") || strings.EqualFold(strV, "desc")) {
					keys = append(keys, "order")
				}
			}
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return fmt.Errorf("parsing_exception: invalid sort specification")
	}
	field := keys[0]
	if strings.TrimSpace(field) == "" {
		return fmt.Errorf("parsing_exception: sort field name cannot be empty")
	}
	rawVal := m[field]
	order := "asc"
	if field == "_score" {
		order = "desc"
	}
	missing := ""
	mode := ""
	sortType := ""
	numericType := ""
	sortFormat := ""
	if rawOrd, hasOrd := m["order"]; hasOrd && field != "order" {
		var ordStr string
		if err := json.Unmarshal(rawOrd, &ordStr); err != nil {
			return fmt.Errorf("parsing_exception: [sort] [order] must be a string")
		}
		if ordStr != "" {
			order = ordStr
		}
	}
	if rawMode, hasMode := m["mode"]; hasMode && field != "mode" {
		if err := json.Unmarshal(rawMode, &mode); err != nil {
			return fmt.Errorf("parsing_exception: [sort] [mode] must be a string")
		}
	}
	if rawFmt, hasFmt := m["format"]; hasFmt && field != "format" {
		_ = json.Unmarshal(rawFmt, &sortFormat)
	}
	if rawMissing, hasMissing := m["missing"]; hasMissing && field != "missing" {
		var mv any
		if unmarshalPreservingLargeInts(bytes.TrimSpace(rawMissing), &mv) == nil && mv != nil {
			missing = formatFlexibleScalarString(normalizeDecodedNumbersPreservingLargeInts(mv))
		}
	}
	if rawUT, hasUT := m["unmapped_type"]; hasUT && field != "unmapped_type" {
		_ = json.Unmarshal(rawUT, &sortType)
	}
	if rawNT, hasNT := m["numeric_type"]; hasNT && field != "numeric_type" {
		var nt string
		if err := json.Unmarshal(rawNT, &nt); err != nil {
			return fmt.Errorf("parsing_exception: [sort] numeric_type must be a string")
		}
		ntLower := strings.ToLower(strings.TrimSpace(nt))
		if ntLower != "double" && ntLower != "long" && ntLower != "date" && ntLower != "date_nanos" {
			return fmt.Errorf("parsing_exception: [sort] invalid numeric_type [%s]", nt)
		}
		numericType = ntLower
	}
	if sortType == "" {
		if rawT, hasT := m["type"]; hasT && field != "type" {
			_ = json.Unmarshal(rawT, &sortType)
		}
	}
	ignoreUnmapped := false
	if rawIU, hasIU := m["ignore_unmapped"]; hasIU && field != "ignore_unmapped" {
		var iuVal any
		if err := json.Unmarshal(rawIU, &iuVal); err != nil {
			return err
		}
		bv, err := parseFlexibleBool(iuVal)
		if err != nil {
			return fmt.Errorf("parsing_exception: [sort] [ignore_unmapped] %w", err)
		}
		ignoreUnmapped = bv
	}
	var nestedSpec *NestedSortSpec
	_, hasOuterNP := m["nested_path"]
	_, hasOuterNF := m["nested_filter"]
	wasLegacyNP := hasOuterNP && field != "nested_path"
	wasLegacyNF := hasOuterNF && field != "nested_filter"
	if rawNested, hasNested := m["nested"]; hasNested && field != "nested" {
		var ns NestedSortSpec
		if err := json.Unmarshal(rawNested, &ns); err != nil {
			return err
		}
		nestedSpec = &ns
	}
	if nestedSpec == nil {
		var np string
		var nf *Query
		if rawNP, ok := m["nested_path"]; ok && field != "nested_path" {
			if err := json.Unmarshal(rawNP, &np); err != nil {
				return err
			}
		}
		if rawNF, ok := m["nested_filter"]; ok && field != "nested_filter" {
			var q Query
			if err := json.Unmarshal(rawNF, &q); err != nil {
				return err
			}
			nf = &q
		}
		if np != "" || nf != nil {
			nestedSpec = &NestedSortSpec{Path: np, Filter: nf}
		}
	}
	valTrimmed := bytes.TrimSpace(rawVal)
	if len(valTrimmed) == 0 || bytes.Equal(valTrimmed, []byte("null")) {
		return fmt.Errorf("parsing_exception: sort option for [%s] cannot be null", field)
	}
	if valTrimmed[0] == '"' {
		if err := json.Unmarshal(valTrimmed, &order); err != nil {
			return err
		}
		normOrder, err := validateSortOrderString(order)
		if err != nil {
			return err
		}
		normMode, err := validateSortModeString(mode, false)
		if err != nil {
			return err
		}
		s.Entry = SortFieldSpec{Field: field, Order: normOrder, Mode: normMode, Missing: missing, Type: strings.ToLower(sortType), NumericType: numericType, Format: sortFormat, IgnoreUnmapped: ignoreUnmapped, Nested: nestedSpec, WasLegacyNestedPath: wasLegacyNP, WasLegacyNestedFilter: wasLegacyNF}
		return nil
	}
	if valTrimmed[0] == '{' {
		var innerMap map[string]json.RawMessage
		if err := json.Unmarshal(valTrimmed, &innerMap); err != nil {
			return err
		}
		for ik := range innerMap {
			switch ik {
			case "order", "mode", "missing", "unmapped_type", "numeric_type", "type", "format", "ignore_unmapped", "nested", "nested_path", "nested_filter":
			default:
				return fmt.Errorf("parsing_exception: [sort] unknown field [%s] for [%s]", ik, field)
			}
		}
		_, hasInnerNP := innerMap["nested_path"]
		_, hasInnerNF := innerMap["nested_filter"]
		wasLegacyNP = wasLegacyNP || hasInnerNP
		wasLegacyNF = wasLegacyNF || hasInnerNF
		var obj struct {
			Order          string          `json:"order"`
			Mode           string          `json:"mode"`
			Missing        any             `json:"missing"`
			UnmappedType   string          `json:"unmapped_type"`
			NumericType    string          `json:"numeric_type"`
			Type           string          `json:"type"`
			Format         string          `json:"format"`
			IgnoreUnmapped any             `json:"ignore_unmapped"`
			Nested         *NestedSortSpec `json:"nested"`
			NestedPath     string          `json:"nested_path"`
			NestedFilter   *Query          `json:"nested_filter"`
		}
		if err := json.Unmarshal(valTrimmed, &obj); err != nil {
			return err
		}
		if obj.Order != "" {
			order = obj.Order
		}
		normOrder, err := validateSortOrderString(order)
		if err != nil {
			return err
		}
		if obj.Mode != "" {
			mode = obj.Mode
		}
		normMode, err := validateSortModeString(mode, false)
		if err != nil {
			return err
		}
		if obj.Format != "" {
			sortFormat = obj.Format
		}
		if obj.IgnoreUnmapped != nil {
			bv, err := parseFlexibleBool(obj.IgnoreUnmapped)
			if err != nil {
				return fmt.Errorf("parsing_exception: [sort] [ignore_unmapped] %w", err)
			}
			ignoreUnmapped = bv
		}
		if rawInnerMissing, hasInnerMissing := innerMap["missing"]; hasInnerMissing {
			var mv any
			if unmarshalPreservingLargeInts(bytes.TrimSpace(rawInnerMissing), &mv) == nil && mv != nil {
				missing = formatFlexibleScalarString(normalizeDecodedNumbersPreservingLargeInts(mv))
			}
		} else if obj.Missing != nil {
			missing = formatFlexibleScalarString(obj.Missing)
		}
		if obj.Nested != nil {
			nestedSpec = obj.Nested
		} else if obj.NestedPath != "" || obj.NestedFilter != nil {
			nestedSpec = &NestedSortSpec{Path: obj.NestedPath, Filter: obj.NestedFilter}
		}
		if obj.UnmappedType != "" {
			sortType = obj.UnmappedType
		} else if obj.Type != "" {
			sortType = obj.Type
		}
		if obj.NumericType != "" {
			ntLower := strings.ToLower(strings.TrimSpace(obj.NumericType))
			if ntLower != "double" && ntLower != "long" && ntLower != "date" && ntLower != "date_nanos" {
				return fmt.Errorf("parsing_exception: [sort] invalid numeric_type [%s]", obj.NumericType)
			}
			numericType = ntLower
		}
		s.Entry = SortFieldSpec{Field: field, Order: normOrder, Mode: normMode, Missing: missing, Type: strings.ToLower(sortType), NumericType: numericType, Format: sortFormat, IgnoreUnmapped: ignoreUnmapped, Nested: nestedSpec, WasLegacyNestedPath: wasLegacyNP, WasLegacyNestedFilter: wasLegacyNF}
		return nil
	}
	return fmt.Errorf("parsing_exception: sort option for [%s] must be a string or object", field)
}

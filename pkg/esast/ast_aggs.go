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
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/saferegex"
)

var knownAggTypeKeys = map[string]bool{
	"terms":                     true,
	"multi_terms":               true,
	"rare_terms":                true,
	"significant_terms":         true,
	"significant_text":          true,
	"date_histogram":            true,
	"auto_date_histogram":       true,
	"variable_width_histogram":  true,
	"histogram":                 true,
	"range":                     true,
	"date_range":                true,
	"ip_range":                  true,
	"composite":                 true,
	"filter":                    true,
	"filters":                   true,
	"adjacency_matrix":          true,
	"missing":                   true,
	"nested":                    true,
	"reverse_nested":            true,
	"global":                    true,
	"sampler":                   true,
	"diversified_sampler":       true,
	"cardinality":               true,
	"value_count":               true,
	"avg":                       true,
	"weighted_avg":              true,
	"sum":                       true,
	"min":                       true,
	"max":                       true,
	"median_absolute_deviation": true,
	"stats":                     true,
	"extended_stats":            true,
	"matrix_stats":              true,
	"t_test":                    true,
	"string_stats":              true,
	"boxplot":                   true,
	"percentiles":               true,
	"percentile_ranks":          true,
	"top_hits":                  true,
	"top_metrics":               true,
	"rate":                      true,
	"geo_bounds":                true,
	"geo_centroid":              true,
	"geo_distance":              true,
	"geohash_grid":              true,
	"geotile_grid":              true,
	"geohex_grid":               true,
	"bucket_sort":               true,
	"cumulative_sum":            true,
	"cumulative_cardinality":    true,
	"derivative":                true,
	"moving_avg":                true,
	"moving_fn":                 true,
	"serial_diff":               true,
	"normalize":                 true,
	"avg_bucket":                true,
	"sum_bucket":                true,
	"min_bucket":                true,
	"max_bucket":                true,
	"stats_bucket":              true,
	"extended_stats_bucket":     true,
	"percentiles_bucket":        true,
	"bucket_selector":           true,
	"bucket_script":             true,
	"scripted_metric":           true,
	"categorize_text":           true,
	"frequent_item_sets":        true,
	"frequent_items":            true,
	"bucket_correlation":        true,
	"bucket_count_ks_test":      true,
	"change_point":              true,
	"inference":                 true,
	"moving_percentiles":        true,
	"cartesian_bounds":          true,
	"cartesian_centroid":        true,
	"geo_line":                  true,
	"random_sampler":            true,
	"ip_prefix":                 true,
	"time_series":               true,
	"children":                  true,
	"parent":                    true,
	"counted_terms":             true,
}

// AggSpec represents an Elasticsearch aggregation definition.
type AggSpec struct {
	Terms                   *TermsAggSpec                  `json:"terms,omitempty"`
	CountedTerms            *TermsAggSpec                  `json:"counted_terms,omitempty"`
	MultiTerms              *MultiTermsAggSpec             `json:"multi_terms,omitempty"`
	RareTerms               *RareTermsAggSpec              `json:"rare_terms,omitempty"`
	SignificantTerms        *TermsAggSpec                  `json:"significant_terms,omitempty"`
	SignificantText         *TermsAggSpec                  `json:"significant_text,omitempty"`
	CategorizeText          *CategorizeTextAggSpec         `json:"categorize_text,omitempty"`
	FrequentItemSets        *FrequentItemSetsAggSpec       `json:"frequent_item_sets,omitempty"`
	DateHistogram           *DateHistogramAggSpec          `json:"date_histogram,omitempty"`
	AutoDateHistogram       *AutoDateHistogramAggSpec      `json:"auto_date_histogram,omitempty"`
	VariableWidthHistogram  *VariableWidthHistogramAggSpec `json:"variable_width_histogram,omitempty"`
	Histogram               *HistogramAggSpec              `json:"histogram,omitempty"`
	Range                   *RangeAggSpec                  `json:"range,omitempty"`
	DateRange               *RangeAggSpec                  `json:"date_range,omitempty"`
	IPRange                 *RangeAggSpec                  `json:"ip_range,omitempty"`
	Composite               *CompositeAggSpec              `json:"composite,omitempty"`
	Filter                  *Query                         `json:"filter,omitempty"`
	Filters                 *FiltersAggSpec                `json:"filters,omitempty"`
	AdjacencyMatrix         *AdjacencyMatrixAggSpec        `json:"adjacency_matrix,omitempty"`
	Missing                 *ExistsQuery                   `json:"missing,omitempty"`
	Nested                  *NestedAggSpec                 `json:"nested,omitempty"`
	ReverseNested           map[string]any                 `json:"reverse_nested,omitempty"`
	Global                  map[string]any                 `json:"global,omitempty"`
	Sampler                 *SamplerAggSpec                `json:"sampler,omitempty"`
	DiversifiedSampler      *SamplerAggSpec                `json:"diversified_sampler,omitempty"`
	RandomSampler           *RandomSamplerAggSpec          `json:"random_sampler,omitempty"`
	Cardinality             *MetricAggSpec                 `json:"cardinality,omitempty"`
	ValueCount              *MetricAggSpec                 `json:"value_count,omitempty"`
	Avg                     *MetricAggSpec                 `json:"avg,omitempty"`
	WeightedAvg             *WeightedAvgAggSpec            `json:"weighted_avg,omitempty"`
	Sum                     *MetricAggSpec                 `json:"sum,omitempty"`
	Min                     *MetricAggSpec                 `json:"min,omitempty"`
	Max                     *MetricAggSpec                 `json:"max,omitempty"`
	MedianAbsoluteDeviation *MetricAggSpec                 `json:"median_absolute_deviation,omitempty"`
	Stats                   *MetricAggSpec                 `json:"stats,omitempty"`
	ExtendedStats           *MetricAggSpec                 `json:"extended_stats,omitempty"`
	MatrixStats             *MatrixStatsAggSpec            `json:"matrix_stats,omitempty"`
	TTest                   *TTestAggSpec                  `json:"t_test,omitempty"`
	StringStats             *MetricAggSpec                 `json:"string_stats,omitempty"`
	Boxplot                 *MetricAggSpec                 `json:"boxplot,omitempty"`
	Percentiles             *PercentilesAggSpec            `json:"percentiles,omitempty"`
	PercentileRanks         *PercentileRanksAggSpec        `json:"percentile_ranks,omitempty"`
	TopHits                 *TopHitsAggSpec                `json:"top_hits,omitempty"`
	TopMetrics              *TopMetricsAggSpec             `json:"top_metrics,omitempty"`
	Rate                    *RateAggSpec                   `json:"rate,omitempty"`
	GeoBounds               *GeoBoundsAggSpec              `json:"geo_bounds,omitempty"`
	GeoCentroid             *MetricAggSpec                 `json:"geo_centroid,omitempty"`
	CartesianBounds         *GeoBoundsAggSpec              `json:"cartesian_bounds,omitempty"`
	CartesianCentroid       *MetricAggSpec                 `json:"cartesian_centroid,omitempty"`
	GeoLine                 *GeoLineAggSpec                `json:"geo_line,omitempty"`
	GeoDistance             *GeoDistanceAggSpec            `json:"geo_distance,omitempty"`
	GeohashGrid             *GeoGridAggSpec                `json:"geohash_grid,omitempty"`
	GeotileGrid             *GeoGridAggSpec                `json:"geotile_grid,omitempty"`
	GeoHexGrid              *GeoHexGridAggSpec             `json:"geohex_grid,omitempty"`
	BucketSort              *BucketSortAggSpec             `json:"bucket_sort,omitempty"`
	CumulativeSum           *PipelineAggSpec               `json:"cumulative_sum,omitempty"`
	CumulativeCardinality   *PipelineAggSpec               `json:"cumulative_cardinality,omitempty"`
	Derivative              *PipelineAggSpec               `json:"derivative,omitempty"`
	MovingAvg               *MovingAvgAggSpec              `json:"moving_avg,omitempty"`
	MovingFn                *MovingAvgAggSpec              `json:"moving_fn,omitempty"`
	MovingPercentiles       *MovingPercentilesAggSpec      `json:"moving_percentiles,omitempty"`
	SerialDiff              *SerialDiffAggSpec             `json:"serial_diff,omitempty"`
	Normalize               *NormalizeAggSpec              `json:"normalize,omitempty"`
	AvgBucket               *PipelineAggSpec               `json:"avg_bucket,omitempty"`
	SumBucket               *PipelineAggSpec               `json:"sum_bucket,omitempty"`
	MinBucket               *PipelineAggSpec               `json:"min_bucket,omitempty"`
	MaxBucket               *PipelineAggSpec               `json:"max_bucket,omitempty"`
	StatsBucket             *PipelineAggSpec               `json:"stats_bucket,omitempty"`
	ExtendedStatsBucket     *PipelineAggSpec               `json:"extended_stats_bucket,omitempty"`
	PercentilesBucket       *PercentilesBucketAggSpec      `json:"percentiles_bucket,omitempty"`
	BucketCorrelation       *BucketCorrelationAggSpec      `json:"bucket_correlation,omitempty"`
	BucketCountKSTest       *BucketCountKSTestAggSpec      `json:"bucket_count_ks_test,omitempty"`
	ChangePoint             *ChangePointAggSpec            `json:"change_point,omitempty"`
	Inference               *InferenceAggSpec              `json:"inference,omitempty"`
	BucketSelector          *BucketSelectorAggSpec         `json:"bucket_selector,omitempty"`
	BucketScript            *BucketSelectorAggSpec         `json:"bucket_script,omitempty"`
	ScriptedMetric          *ScriptedMetricAggSpec         `json:"scripted_metric,omitempty"`
	IPPrefix                *IPPrefixAggSpec               `json:"ip_prefix,omitempty"`
	TimeSeries              *TimeSeriesAggSpec             `json:"time_series,omitempty"`
	Children                *ChildrenAggSpec               `json:"children,omitempty"`
	Parent                  *ParentAggSpec                 `json:"parent,omitempty"`
	Meta                    map[string]any                 `json:"meta,omitempty"`
	Aggs                    map[string]AggSpec             `json:"aggs,omitempty"`
	Aggregations            map[string]AggSpec             `json:"aggregations,omitempty"`
}

// CategorizeTextAggSpec models an ES `categorize_text` bucket aggregation.
type CategorizeTextAggSpec struct {
	Field                  string         `json:"field"`
	CategorizationAnalyzer any            `json:"categorization_analyzer,omitempty"`
	CategorizationFilters  []string       `json:"categorization_filters,omitempty"`
	MaxMatchedTokens       *int           `json:"max_matched_tokens,omitempty"`
	MinDocCount            *int           `json:"min_doc_count,omitempty"`
	ShardMinDocCount       *int           `json:"shard_min_doc_count,omitempty"`
	Size                   *int           `json:"size,omitempty"`
	ShardSize              *int           `json:"shard_size,omitempty"`
	SimilarityThreshold    *int           `json:"similarity_threshold,omitempty"`
	Order                  map[string]any `json:"order,omitempty"`
}

type CategorizeTextAgg = CategorizeTextAggSpec

func (c *CategorizeTextAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "categorization_analyzer", "categorization_filters", "max_matched_tokens",
			"min_doc_count", "shard_min_doc_count", "size", "shard_size", "similarity_threshold",
			"order", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [categorize_text] unknown field [%s]", k)
		}
	}
	type plain CategorizeTextAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Field) == "" {
		return fmt.Errorf("parsing_exception: [categorize_text] requires non-empty [field]")
	}
	if p.Size != nil && *p.Size < 1 {
		return fmt.Errorf("illegal_argument_exception: [categorize_text] [size] must be >= 1")
	}
	if p.ShardSize != nil && *p.ShardSize < 1 {
		return fmt.Errorf("illegal_argument_exception: [categorize_text] [shard_size] must be >= 1")
	}
	if p.MinDocCount != nil && *p.MinDocCount < 1 {
		return fmt.Errorf("illegal_argument_exception: [categorize_text] [min_doc_count] must be >= 1")
	}
	if p.ShardMinDocCount != nil && *p.ShardMinDocCount < 1 {
		return fmt.Errorf("illegal_argument_exception: [categorize_text] [shard_min_doc_count] must be >= 1")
	}
	if p.MaxMatchedTokens != nil && (*p.MaxMatchedTokens < 1 || *p.MaxMatchedTokens > 100) {
		return fmt.Errorf("illegal_argument_exception: [categorize_text] [max_matched_tokens] must be in [1, 100]")
	}
	if p.SimilarityThreshold != nil && (*p.SimilarityThreshold < 1 || *p.SimilarityThreshold > 100) {
		return fmt.Errorf("illegal_argument_exception: [categorize_text] [similarity_threshold] must be in the range [1, 100]")
	}
	if len(p.CategorizationFilters) > 0 && p.CategorizationAnalyzer != nil {
		return fmt.Errorf("parsing_exception: [categorize_text] [categorization_filters] cannot be used with [categorization_analyzer]")
	}
	*c = CategorizeTextAggSpec(p)
	return nil
}

// FrequentItemSetsFieldSpec models an entry in `frequent_item_sets.fields`.
type FrequentItemSetsFieldSpec struct {
	Field          string   `json:"field"`
	Include        []string `json:"include,omitempty"`
	Exclude        []string `json:"exclude,omitempty"`
	IncludePattern string   `json:"-"`
	ExcludePattern string   `json:"-"`
}

func (fs *FrequentItemSetsFieldSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var raw struct {
		Field   string          `json:"field"`
		Include json.RawMessage `json:"include"`
		Exclude json.RawMessage `json:"exclude"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	parseFilter := func(rawVal json.RawMessage) ([]string, string, error) {
		t := bytes.TrimSpace(rawVal)
		if len(t) == 0 || bytes.Equal(t, []byte("null")) {
			return nil, "", nil
		}
		if t[0] == '"' {
			var pat string
			if err := json.Unmarshal(t, &pat); err != nil {
				return nil, "", err
			}
			if _, err := saferegex.Compile(pat); err != nil {
				return nil, "", fmt.Errorf("illegal_argument_exception: [frequent_item_sets] invalid regex pattern [%s]: %w", pat, err)
			}
			return nil, pat, nil
		}
		var list []string
		if err := json.Unmarshal(t, &list); err != nil {
			return nil, "", err
		}
		return list, "", nil
	}
	inc, incPat, err := parseFilter(raw.Include)
	if err != nil {
		return err
	}
	exc, excPat, err := parseFilter(raw.Exclude)
	if err != nil {
		return err
	}
	*fs = FrequentItemSetsFieldSpec{
		Field:          raw.Field,
		Include:        inc,
		Exclude:        exc,
		IncludePattern: incPat,
		ExcludePattern: excPat,
	}
	return nil
}

// FrequentItemSetsAggSpec models an ES `frequent_item_sets` bucket aggregation.
type FrequentItemSetsAggSpec struct {
	Fields              []FrequentItemSetsFieldSpec `json:"fields"`
	MinimumSetSize      *int                        `json:"minimum_set_size,omitempty"`
	Support             *float64                    `json:"support,omitempty"`
	MinimumSupport      *float64                    `json:"minimum_support,omitempty"`
	Size                *int                        `json:"size,omitempty"`
	Filter              *Query                      `json:"filter,omitempty"`
	FromDeprecatedAlias bool                        `json:"-"`
}

func (f *FrequentItemSetsAggSpec) EffectiveMinimumSupport() float64 {
	if f == nil {
		return 0.01
	}
	if f.MinimumSupport != nil {
		return *f.MinimumSupport
	}
	if f.Support != nil {
		return *f.Support
	}
	return 0.01
}

type FrequentItemSetsAgg = FrequentItemSetsAggSpec

func (f *FrequentItemSetsAggSpec) UnmarshalJSON(data []byte) error {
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
		case "fields", "minimum_set_size", "support", "minimum_support", "size", "filter", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [frequent_item_sets] unknown field [%s]", k)
		}
	}
	type plain FrequentItemSetsAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if len(p.Fields) == 0 {
		return fmt.Errorf("parsing_exception: [frequent_item_sets] requires non-empty [fields]")
	}
	for _, fld := range p.Fields {
		if strings.TrimSpace(fld.Field) == "" {
			return fmt.Errorf("parsing_exception: [frequent_item_sets] field entry requires non-empty [field]")
		}
	}
	if p.MinimumSetSize != nil && *p.MinimumSetSize < 1 {
		return fmt.Errorf("illegal_argument_exception: [frequent_item_sets] [minimum_set_size] must be >= 1")
	}
	if p.Support != nil && (*p.Support <= 0 || *p.Support > 1 || math.IsNaN(*p.Support) || math.IsInf(*p.Support, 0)) {
		return fmt.Errorf("illegal_argument_exception: [frequent_item_sets] [support] must be in (0, 1]")
	}
	if p.MinimumSupport != nil && (*p.MinimumSupport <= 0 || *p.MinimumSupport > 1 || math.IsNaN(*p.MinimumSupport) || math.IsInf(*p.MinimumSupport, 0)) {
		return fmt.Errorf("illegal_argument_exception: [frequent_item_sets] [minimum_support] must be in (0, 1]")
	}
	if p.Size != nil && *p.Size < 1 {
		return fmt.Errorf("illegal_argument_exception: [frequent_item_sets] [size] must be >= 1")
	}
	*f = FrequentItemSetsAggSpec(p)
	return nil
}

// BucketCorrelationAggSpec models an ES `bucket_correlation` sibling pipeline aggregation.
type BucketCorrelationAggSpec struct {
	BucketsPath string         `json:"buckets_path,omitempty"`
	Function    map[string]any `json:"function,omitempty"`
	GapPolicy   string         `json:"gap_policy,omitempty"`
	Format      string         `json:"format,omitempty"`
}

func (bc *BucketCorrelationAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "function", "gap_policy", "format", "meta":
		default:
			return fmt.Errorf("parsing_exception: [bucket_correlation] unknown field [%s]", k)
		}
	}
	type plain BucketCorrelationAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.BucketsPath) == "" {
		return fmt.Errorf("parsing_exception: Required [buckets_path]")
	}
	if len(p.Function) == 0 {
		return fmt.Errorf("parsing_exception: Required [function]")
	}
	*bc = BucketCorrelationAggSpec(p)
	return nil
}

// BucketCountKSTestAggSpec models an ES `bucket_count_ks_test` sibling pipeline aggregation.
type BucketCountKSTestAggSpec struct {
	BucketsPath string    `json:"buckets_path,omitempty"`
	Fractions   []float64 `json:"fractions,omitempty"`
	Alternative []string  `json:"alternative,omitempty"`
	Sampling    any       `json:"sampling,omitempty"`
	GapPolicy   string    `json:"gap_policy,omitempty"`
	HasAlt      bool      `json:"-"`
}

func (ks *BucketCountKSTestAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "fractions", "alternative", "sampling", "gap_policy", "meta":
		default:
			return fmt.Errorf("parsing_exception: [bucket_count_ks_test] unknown field [%s]", k)
		}
	}
	type plain BucketCountKSTestAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if _, hasAlt := rawMap["alternative"]; hasAlt {
		p.HasAlt = true
		if len(p.Alternative) == 0 {
			return fmt.Errorf("action_request_validation_exception: Validation Failed: 1: [alternative] must not be empty for aggregation;")
		}
	}
	if strings.TrimSpace(p.BucketsPath) == "" {
		return fmt.Errorf("parsing_exception: Required [buckets_path]")
	}
	*ks = BucketCountKSTestAggSpec(p)
	return nil
}

// ChangePointAggSpec models an ES `change_point` sibling pipeline aggregation.
type ChangePointAggSpec struct {
	BucketsPath     string         `json:"buckets_path,omitempty"`
	ChangePointType map[string]any `json:"change_point_type,omitempty"`
	GapPolicy       string         `json:"gap_policy,omitempty"`
}

func (cp *ChangePointAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "change_point_type", "gap_policy", "meta":
		default:
			return fmt.Errorf("parsing_exception: [change_point] unknown field [%s]", k)
		}
	}
	type plain ChangePointAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.BucketsPath) == "" {
		return fmt.Errorf("parsing_exception: Required [buckets_path]")
	}
	*cp = ChangePointAggSpec(p)
	return nil
}

// InferenceAggSpec models an ES `inference` pipeline aggregation.
type InferenceAggSpec struct {
	ModelID         string         `json:"model_id,omitempty"`
	BucketsPath     any            `json:"buckets_path,omitempty"`
	InferenceConfig map[string]any `json:"inference_config,omitempty"`
	GapPolicy       string         `json:"gap_policy,omitempty"`
}

func (inf *InferenceAggSpec) UnmarshalJSON(data []byte) error {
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
		case "model_id", "buckets_path", "inference_config", "gap_policy", "meta":
		default:
			return fmt.Errorf("parsing_exception: [inference] unknown field [%s]", k)
		}
	}
	type plain InferenceAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.InferenceConfig != nil {
		for _, subVal := range p.InferenceConfig {
			if subMap, ok := subVal.(map[string]any); ok {
				if rfVal, hasRF := subMap["results_field"]; hasRF && rfVal != nil {
					return fmt.Errorf("action_request_validation_exception: Validation Failed: 1: setting option [results_field] to [%v] is not valid for inference aggregations;", rfVal)
				}
			}
		}
	}
	if strings.TrimSpace(p.ModelID) == "" {
		return fmt.Errorf("parsing_exception: Required [model_id]")
	}
	*inf = InferenceAggSpec(p)
	return nil
}

// MovingPercentilesAggSpec models an ES `moving_percentiles` pipeline aggregation.
type MovingPercentilesAggSpec struct {
	BucketsPath string    `json:"buckets_path"`
	Window      *int      `json:"window,omitempty"`
	Shift       *int      `json:"shift,omitempty"`
	Keyed       *bool     `json:"keyed,omitempty"`
	Percents    []float64 `json:"percents,omitempty"`
	Percentiles []float64 `json:"percentiles,omitempty"`
	Script      any       `json:"script,omitempty"`
	Format      string    `json:"format,omitempty"`
	GapPolicy   string    `json:"gap_policy,omitempty"`
}

type MovingPercentilesAgg = MovingPercentilesAggSpec

func (mp *MovingPercentilesAggSpec) EffectivePath() string {
	if mp == nil {
		return ""
	}
	return strings.TrimSpace(mp.BucketsPath)
}

func (mp *MovingPercentilesAggSpec) EffectiveWindow() int {
	if mp == nil || mp.Window == nil || *mp.Window <= 0 {
		return 10
	}
	return *mp.Window
}

func (mp *MovingPercentilesAggSpec) EffectiveShift() int {
	if mp == nil || mp.Shift == nil || *mp.Shift < 0 {
		return 0
	}
	return *mp.Shift
}

func (mp *MovingPercentilesAggSpec) EffectivePercents() []float64 {
	if mp == nil {
		return nil
	}
	if len(mp.Percents) > 0 {
		return mp.Percents
	}
	if len(mp.Percentiles) > 0 {
		return mp.Percentiles
	}
	return nil
}

func (mp *MovingPercentilesAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "window", "shift", "keyed", "percents", "percentiles", "script", "format", "gap_policy", "meta":
		default:
			return fmt.Errorf("parsing_exception: [moving_percentiles] unknown field [%s]", k)
		}
	}
	type plain MovingPercentilesAggSpec
	var raw struct {
		plain
		Percents    json.RawMessage `json:"percents"`
		Percentiles json.RawMessage `json:"percentiles"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if strings.TrimSpace(p.BucketsPath) == "" {
		return fmt.Errorf("parsing_exception: [moving_percentiles] requires non-empty [buckets_path]")
	}
	if p.Window != nil && *p.Window <= 0 {
		return fmt.Errorf("parsing_exception: [moving_percentiles] [window] must be a positive, non-zero integer.") //nolint:staticcheck // Exact Elasticsearch error message
	}
	if p.Shift != nil && *p.Shift < 0 {
		return fmt.Errorf("illegal_argument_exception: [moving_percentiles] [shift] must be >= 0")
	}
	if rawPct, hasPercents := rawMap["percents"]; hasPercents {
		pcts, err := parseFlexiblePercentsSlice(rawPct, "moving_percentiles")
		if err != nil {
			return err
		}
		p.Percents = pcts
	}
	if rawPct, hasPercentiles := rawMap["percentiles"]; hasPercentiles {
		pcts, err := parseFlexiblePercentsSlice(rawPct, "moving_percentiles")
		if err != nil {
			return err
		}
		p.Percentiles = pcts
		if len(p.Percents) == 0 {
			p.Percents = pcts
		}
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if err := validateGapPolicy(p.GapPolicy, "moving_percentiles"); err != nil {
		return err
	}
	*mp = MovingPercentilesAggSpec(p)
	return nil
}

// GeoLinePointSpec models `point` or `sort` inside `geo_line`.
type GeoLinePointSpec struct {
	Field string `json:"field"`
}

// GeoLineAggSpec models an ES `geo_line` metric aggregation.
type GeoLineAggSpec struct {
	Point       GeoLinePointSpec  `json:"point"`
	Sort        *GeoLinePointSpec `json:"sort,omitempty"`
	IncludeSort *bool             `json:"include_sort,omitempty"`
	SortOrder   string            `json:"sort_order,omitempty"`
	Size        *int              `json:"size,omitempty"`
}

type GeoLineAgg = GeoLineAggSpec
type GeoBoundsAgg = GeoBoundsAggSpec
type GeoCentroidAgg = MetricAggSpec

func (gl *GeoLineAggSpec) UnmarshalJSON(data []byte) error {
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
		case "point", "sort", "include_sort", "sort_order", "size", "meta":
		default:
			return fmt.Errorf("parsing_exception: [geo_line] unknown field [%s]", k)
		}
	}
	type plain GeoLineAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Point.Field) == "" {
		return fmt.Errorf("parsing_exception: [geo_line] requires [point.field]")
	}
	if p.Sort != nil && strings.TrimSpace(p.Sort.Field) == "" {
		return fmt.Errorf("parsing_exception: [geo_line] [sort] requires non-empty [field]")
	}
	switch strings.ToUpper(strings.TrimSpace(p.SortOrder)) {
	case "", "ASC", "DESC":
	default:
		return fmt.Errorf("illegal_argument_exception: [geo_line] invalid [sort_order] [%s]", p.SortOrder)
	}
	if p.Size != nil && (*p.Size < 1 || *p.Size > 10000) {
		return fmt.Errorf("illegal_argument_exception: [geo_line] [size] must be between 1 and 10000")
	}
	*gl = GeoLineAggSpec(p)
	return nil
}

// RandomSamplerAggSpec models an ES `random_sampler` bucket aggregation.
type RandomSamplerAggSpec struct {
	Probability *float64 `json:"probability"`
	Seed        *int64   `json:"seed,omitempty"`
}

type RandomSamplerAgg = RandomSamplerAggSpec

func (rs *RandomSamplerAggSpec) UnmarshalJSON(data []byte) error {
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
		case "probability", "seed", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [random_sampler] unknown field [%s]", k)
		}
	}
	type plain RandomSamplerAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if _, hasProb := rawMap["probability"]; !hasProb {
		defProb := 0.1
		p.Probability = &defProb
	} else if p.Probability == nil || *p.Probability <= 0 || *p.Probability >= 1 || math.IsNaN(*p.Probability) || math.IsInf(*p.Probability, 0) {
		return fmt.Errorf("illegal_argument_exception: [random_sampler] [probability] must be in (0, 1)")
	}
	*rs = RandomSamplerAggSpec(p)
	return nil
}

// RareTermsAggSpec models an ES `rare_terms` bucket aggregation.
type RareTermsAggSpec struct {
	Field       string `json:"field"`
	MaxDocCount *int   `json:"max_doc_count,omitempty"`
	Include     any    `json:"include,omitempty"`
	Exclude     any    `json:"exclude,omitempty"`
	Missing     any    `json:"missing,omitempty"`
}

func (r *RareTermsAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "max_doc_count", "include", "exclude", "missing", "precision", "value_type", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [rare_terms] unknown field [%s]", k)
		}
	}
	type plain RareTermsAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Field) == "" {
		return fmt.Errorf("parsing_exception: [rare_terms] requires [field]")
	}
	if p.MaxDocCount != nil && (*p.MaxDocCount < 1 || *p.MaxDocCount > 100) {
		return fmt.Errorf("illegal_argument_exception: [rare_terms] [max_doc_count] must be between 1 and 100")
	}
	*r = RareTermsAggSpec(p)
	return nil
}

func (r *RareTermsAggSpec) EffectiveMaxDocCount() int {
	if r != nil && r.MaxDocCount != nil && *r.MaxDocCount >= 0 {
		return *r.MaxDocCount
	}
	return 1
}

// AutoDateHistogramAggSpec models an ES `auto_date_histogram` bucket aggregation.
type AutoDateHistogramAggSpec struct {
	Field           string `json:"field"`
	Buckets         int    `json:"buckets,omitempty"`
	Format          string `json:"format,omitempty"`
	TimeZone        string `json:"time_zone,omitempty"`
	MinimumInterval string `json:"minimum_interval,omitempty"`
	Missing         any    `json:"missing,omitempty"`
	Script          any    `json:"script,omitempty"`
}

func (a *AutoDateHistogramAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "buckets", "format", "time_zone", "minimum_interval", "missing", "keyed", "offset", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [auto_date_histogram] unknown field [%s]", k)
		}
	}
	type plain AutoDateHistogramAggSpec
	var raw struct {
		plain
		Buckets *int `json:"buckets"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: [auto_date_histogram] requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if raw.Buckets != nil {
		if *raw.Buckets <= 0 {
			return fmt.Errorf("parsing_exception: [auto_date_histogram] [buckets] must be > 0")
		}
		p.Buckets = *raw.Buckets
	}
	switch strings.ToLower(strings.TrimSpace(p.MinimumInterval)) {
	case "", "second", "minute", "hour", "day", "month", "year":
	default:
		return fmt.Errorf("parsing_exception: [auto_date_histogram] unknown [minimum_interval] [%s]", p.MinimumInterval)
	}
	*a = AutoDateHistogramAggSpec(p)
	return nil
}

func (a *AutoDateHistogramAggSpec) EffectiveBuckets() int {
	if a != nil && a.Buckets > 0 {
		return a.Buckets
	}
	return 10
}

// VariableWidthHistogramAggSpec models an ES `variable_width_histogram` bucket aggregation.
type VariableWidthHistogramAggSpec struct {
	Field         string `json:"field"`
	Buckets       int    `json:"buckets,omitempty"`
	InitialBuffer int    `json:"initial_buffer,omitempty"`
	ShardSize     int    `json:"shard_size,omitempty"`
	Missing       any    `json:"missing,omitempty"`
	Script        any    `json:"script,omitempty"`
}

func (v *VariableWidthHistogramAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "buckets", "initial_buffer", "shard_size", "missing", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [variable_width_histogram] unknown field [%s]", k)
		}
	}
	type plain VariableWidthHistogramAggSpec
	var raw struct {
		plain
		Buckets       *int `json:"buckets"`
		InitialBuffer *int `json:"initial_buffer"`
		ShardSize     *int `json:"shard_size"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: [variable_width_histogram] requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if raw.Buckets != nil {
		if *raw.Buckets < 1 || *raw.Buckets > 100000 {
			return fmt.Errorf("illegal_argument_exception: [variable_width_histogram] [buckets] must be between 1 and 100000")
		}
		p.Buckets = *raw.Buckets
	}
	if raw.InitialBuffer != nil {
		if *raw.InitialBuffer < 1 {
			return fmt.Errorf("illegal_argument_exception: [variable_width_histogram] [initial_buffer] must be >= 1")
		}
		p.InitialBuffer = *raw.InitialBuffer
	}
	if raw.ShardSize != nil {
		if *raw.ShardSize < 1 {
			return fmt.Errorf("illegal_argument_exception: [variable_width_histogram] [shard_size] must be >= 1")
		}
		p.ShardSize = *raw.ShardSize
	}
	*v = VariableWidthHistogramAggSpec(p)
	return nil
}

func (v *VariableWidthHistogramAggSpec) EffectiveBuckets() int {
	if v != nil && v.Buckets > 0 {
		return v.Buckets
	}
	return 10
}

// WeightedAvgFieldSpec models the `value` or `weight` field/script block in `weighted_avg`.
type WeightedAvgFieldSpec struct {
	Field   string `json:"field,omitempty"`
	Missing any    `json:"missing,omitempty"`
	Script  any    `json:"script,omitempty"`
}

func (wf *WeightedAvgFieldSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "missing":
		default:
			return fmt.Errorf("parsing_exception: [weighted_avg] unknown field [%s]", k)
		}
	}
	type plain WeightedAvgFieldSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: [weighted_avg] requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	*wf = WeightedAvgFieldSpec(p)
	return nil
}

// WeightedAvgAggSpec models an ES `weighted_avg` metric aggregation.
type WeightedAvgAggSpec struct {
	Value     WeightedAvgFieldSpec `json:"value"`
	Weight    WeightedAvgFieldSpec `json:"weight"`
	Format    string               `json:"format,omitempty"`
	ValueType string               `json:"value_type,omitempty"`
}

func (w *WeightedAvgAggSpec) UnmarshalJSON(data []byte) error {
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
		case "value", "weight", "format", "value_type", "meta":
		default:
			return fmt.Errorf("parsing_exception: [weighted_avg] unknown field [%s]", k)
		}
	}
	type plain WeightedAvgAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if (strings.TrimSpace(p.Value.Field) == "" && p.Value.Script == nil) ||
		(strings.TrimSpace(p.Weight.Field) == "" && p.Weight.Script == nil) {
		return fmt.Errorf("parsing_exception: [weighted_avg] requires both [value] and [weight]")
	}
	*w = WeightedAvgAggSpec(p)
	return nil
}

// GeoBoundsAggSpec models an ES `geo_bounds` metric aggregation.
type GeoBoundsAggSpec struct {
	Field         string `json:"field"`
	WrapLongitude *bool  `json:"wrap_longitude,omitempty"`
}

func (gb *GeoBoundsAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "wrap_longitude", "meta":
		default:
			return fmt.Errorf("parsing_exception: [geo_bounds] unknown field [%s]", k)
		}
	}
	var raw struct {
		Field         string `json:"field"`
		WrapLongitude any    `json:"wrap_longitude"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Field) == "" {
		return fmt.Errorf("parsing_exception: [geo_bounds] requires [field]")
	}
	gb.Field = raw.Field
	if raw.WrapLongitude != nil {
		b, err := parseFlexibleBool(raw.WrapLongitude)
		if err != nil {
			return fmt.Errorf("parsing_exception: [geo_bounds] [wrap_longitude] %w", err)
		}
		gb.WrapLongitude = &b
	}
	return nil
}

// GeoDistanceAggSpec models an ES `geo_distance` bucket aggregation.
type GeoDistanceAggSpec struct {
	Field        string           `json:"field"`
	Origin       any              `json:"origin"`
	Unit         string           `json:"unit,omitempty"`
	DistanceType string           `json:"distance_type,omitempty"`
	Keyed        bool             `json:"keyed,omitempty"`
	Ranges       []RangeAggBucket `json:"ranges"`
}

func (gd *GeoDistanceAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "origin", "ranges", "unit", "distance_type", "keyed", "key", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [geo_distance] unknown field [%s]", k)
		}
	}
	type plain GeoDistanceAggSpec
	var raw struct {
		plain
		Ranges json.RawMessage `json:"ranges"`
		Keyed  any             `json:"keyed"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	parsedRanges, wasMap, err := parseFlexibleRangesArrayOrMap(raw.Ranges)
	if err != nil {
		return err
	}
	p.Ranges = parsedRanges
	if wasMap && raw.Keyed == nil {
		p.Keyed = true
	}
	if strings.TrimSpace(p.Field) == "" {
		return fmt.Errorf("parsing_exception: [geo_distance] requires [field]")
	}
	if p.Origin == nil {
		return fmt.Errorf("parsing_exception: [geo_distance] requires [origin]")
	}
	if _, _, err := ParseGeoPoint(p.Origin); err != nil {
		return fmt.Errorf("parsing_exception: [geo_distance] invalid [origin]: %w", err)
	}
	if len(p.Ranges) == 0 {
		return fmt.Errorf("parsing_exception: [geo_distance] requires non-empty [ranges]")
	}
	for _, r := range p.Ranges {
		if r.From == nil && r.To == nil {
			return fmt.Errorf("parsing_exception: [geo_distance] range bucket requires [from] or [to]")
		}
		if r.Mask != "" {
			return fmt.Errorf("parsing_exception: [geo_distance] range bucket does not support [mask]")
		}
	}
	if strings.TrimSpace(p.Unit) != "" {
		if _, ok := GeoDistanceUnitMultiplier(p.Unit); !ok {
			if _, _, err := ParseGeoDistanceMeters("1" + strings.TrimSpace(p.Unit)); err != nil {
				return fmt.Errorf("parsing_exception: [geo_distance] unknown distance unit [%s]", p.Unit)
			}
		}
	}
	switch strings.ToLower(strings.TrimSpace(p.DistanceType)) {
	case "", "arc", "plane":
	default:
		return fmt.Errorf("parsing_exception: [geo_distance] invalid [distance_type] [%s]", p.DistanceType)
	}
	if raw.Keyed != nil {
		b, err := parseFlexibleBool(raw.Keyed)
		if err != nil {
			return fmt.Errorf("parsing_exception: [geo_distance] [keyed] %w", err)
		}
		p.Keyed = b
	}
	*gd = GeoDistanceAggSpec(p)
	return nil
}

// ParseGeoBoundingBox validates and extracts `(top, left, bottom, right)` from an ES bounding-box map.
func ParseGeoBoundingBox(bounds map[string]any) (top, left, bottom, right float64, err error) {
	if len(bounds) == 0 {
		return 0, 0, 0, 0, fmt.Errorf("parsing_exception: [bounds] cannot be empty")
	}
	rawBytes, err := json.Marshal(map[string]any{"loc": bounds})
	if err != nil {
		return 0, 0, 0, 0, err
	}
	var q GeoBoundingBoxQuery
	if err := json.Unmarshal(rawBytes, &q); err != nil {
		return 0, 0, 0, 0, err
	}
	return q.Top, q.Left, q.Bottom, q.Right, nil
}

func geohashPrecisionFromMeters(meters float64) int {
	thresholds := []struct {
		maxMeters float64
		precision int
	}{
		{0.037, 12},
		{0.149, 11},
		{1.19, 10},
		{4.77, 9},
		{38.2, 8},
		{153.0, 7},
		{1220.0, 6},
		{4890.0, 5},
		{39100.0, 4},
		{156000.0, 3},
		{1250000.0, 2},
	}
	for _, th := range thresholds {
		if meters <= th.maxMeters {
			return th.precision
		}
	}
	return 1
}

// GeoGridAggSpec models an ES `geohash_grid` or `geotile_grid` bucket aggregation.
type GeoGridAggSpec struct {
	Field                  string         `json:"field"`
	Precision              *int           `json:"precision,omitempty"`
	precisionWasDistString bool           `json:"-"`
	Size                   int            `json:"size,omitempty"`
	ShardSize              int            `json:"shard_size,omitempty"`
	Bounds                 map[string]any `json:"bounds,omitempty"`
	Order                  any            `json:"order,omitempty"`
	MissingBucket          bool           `json:"missing_bucket,omitempty"`
	MissingOrder           string         `json:"missing_order,omitempty"`
}

func (gg *GeoGridAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "precision", "bounds", "size", "shard_size", "order", "missing_bucket", "missing_order", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [geo_grid] unknown field [%s]", k)
		}
	}
	var raw struct {
		Field         string          `json:"field"`
		Precision     json.RawMessage `json:"precision"`
		Size          *int            `json:"size"`
		ShardSize     *int            `json:"shard_size"`
		Bounds        map[string]any  `json:"bounds"`
		Order         any             `json:"order"`
		MissingBucket bool            `json:"missing_bucket"`
		MissingOrder  string          `json:"missing_order"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Field) == "" {
		return fmt.Errorf("parsing_exception: [geo_grid] requires [field]")
	}
	var p GeoGridAggSpec
	p.Field = raw.Field
	p.Order = raw.Order
	p.MissingBucket = raw.MissingBucket
	p.MissingOrder = raw.MissingOrder
	if raw.Size != nil {
		if *raw.Size <= 0 {
			return fmt.Errorf("illegal_argument_exception: [geo_grid] [size] must be > 0")
		}
		p.Size = *raw.Size
	}
	if raw.ShardSize != nil {
		if *raw.ShardSize <= 0 {
			return fmt.Errorf("illegal_argument_exception: [geo_grid] [shard_size] must be > 0")
		}
		p.ShardSize = *raw.ShardSize
	}
	if raw.Bounds != nil {
		if _, _, _, _, err := ParseGeoBoundingBox(raw.Bounds); err != nil {
			return err
		}
		p.Bounds = raw.Bounds
	}
	precTrim := bytes.TrimSpace(raw.Precision)
	if len(precTrim) > 0 && !bytes.Equal(precTrim, []byte("null")) {
		var precInt int
		if err := json.Unmarshal(precTrim, &precInt); err == nil {
			p.Precision = &precInt
		} else {
			var precStr string
			if err := json.Unmarshal(precTrim, &precStr); err != nil {
				return fmt.Errorf("parsing_exception: [geo_grid] invalid [precision]")
			}
			if iv, err := strconv.Atoi(strings.TrimSpace(precStr)); err == nil {
				p.Precision = &iv
			} else {
				_, meters, err := ParseGeoDistanceMeters(precStr)
				if err != nil {
					return fmt.Errorf("parsing_exception: [geo_grid] invalid [precision] [%s]: %w", precStr, err)
				}
				mapped := geohashPrecisionFromMeters(meters)
				p.Precision = &mapped
				p.precisionWasDistString = true
			}
		}
	}
	*gg = p
	return nil
}

// AdjacencyMatrixAggSpec models an ES `adjacency_matrix` bucket aggregation.
type AdjacencyMatrixAggSpec struct {
	Filters   map[string]Query `json:"filters"`
	Separator string           `json:"separator,omitempty"`
	Keyed     bool             `json:"keyed,omitempty"`
}

func (am *AdjacencyMatrixAggSpec) UnmarshalJSON(data []byte) error {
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
		case "filters", "separator", "keyed", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [adjacency_matrix] unknown field [%s]", k)
		}
	}
	type plain AdjacencyMatrixAggSpec
	var raw struct {
		plain
		Keyed any `json:"keyed"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if len(p.Filters) == 0 {
		return fmt.Errorf("parsing_exception: [adjacency_matrix] requires non-empty [filters]")
	}
	if raw.Keyed != nil {
		b, err := parseFlexibleBool(raw.Keyed)
		if err != nil {
			return fmt.Errorf("parsing_exception: [adjacency_matrix] [keyed] %w", err)
		}
		p.Keyed = b
	}
	*am = AdjacencyMatrixAggSpec(p)
	return nil
}

// MultiTermTermSpec models a single term source in a `multi_terms` aggregation.
type MultiTermTermSpec struct {
	Field     string `json:"field,omitempty"`
	Missing   any    `json:"missing,omitempty"`
	Script    any    `json:"script,omitempty"`
	ValueType string `json:"value_type,omitempty"`
	Format    string `json:"format,omitempty"`
}

func (mt *MultiTermTermSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("parsing_exception: [multi_terms] term cannot be null")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "field", "script", "missing", "value_type", "format":
		default:
			return fmt.Errorf("parsing_exception: [multi_terms.terms] unknown field [%s]", k)
		}
	}
	type plain MultiTermTermSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: [multi_terms.terms] requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	*mt = MultiTermTermSpec(p)
	return nil
}

// MultiTermsAggSpec models an ES `multi_terms` bucket aggregation.
type MultiTermsAggSpec struct {
	Terms               []MultiTermTermSpec `json:"terms"`
	Size                int                 `json:"size,omitempty"`
	ShardSize           int                 `json:"shard_size,omitempty"`
	MinDocCount         *int                `json:"min_doc_count,omitempty"`
	ShardMinDocCount    *int                `json:"shard_min_doc_count,omitempty"`
	CollectMode         string              `json:"collect_mode,omitempty"`
	ShowTermDocCountErr *bool               `json:"show_term_doc_count_error,omitempty"`
	Order               any                 `json:"order,omitempty"`
}

func (m *MultiTermsAggSpec) UnmarshalJSON(data []byte) error {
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
		case "terms", "order", "size", "shard_size", "min_doc_count", "shard_min_doc_count", "collect_mode", "show_term_doc_count_error", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [multi_terms] unknown field [%s]", k)
		}
	}
	type plain MultiTermsAggSpec
	var raw struct {
		plain
		Size                *int `json:"size"`
		ShardSize           *int `json:"shard_size"`
		ShowTermDocCountErr any  `json:"show_term_doc_count_error"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if len(p.Terms) == 0 {
		return fmt.Errorf("parsing_exception: [multi_terms] requires non-empty [terms]")
	}
	if p.Order != nil {
		if err := validateBucketAggOrderSpec(p.Order, "multi_terms"); err != nil {
			return err
		}
	}
	if raw.Size != nil {
		if *raw.Size <= 0 {
			return fmt.Errorf("illegal_argument_exception: [multi_terms] [size] must be > 0")
		}
		p.Size = *raw.Size
	}
	if raw.ShardSize != nil {
		if *raw.ShardSize <= 0 {
			return fmt.Errorf("illegal_argument_exception: [multi_terms] [shard_size] must be > 0")
		}
		p.ShardSize = *raw.ShardSize
	}
	if p.MinDocCount != nil && *p.MinDocCount < 0 {
		return fmt.Errorf("illegal_argument_exception: [multi_terms] [min_doc_count] must be >= 0")
	}
	if p.ShardMinDocCount != nil && *p.ShardMinDocCount < 0 {
		return fmt.Errorf("illegal_argument_exception: [multi_terms] [shard_min_doc_count] must be >= 0")
	}
	switch strings.ToLower(strings.TrimSpace(p.CollectMode)) {
	case "", "depth_first", "breadth_first":
	default:
		return fmt.Errorf("parsing_exception: [multi_terms] unknown [collect_mode] [%s]", p.CollectMode)
	}
	if raw.ShowTermDocCountErr != nil {
		b, err := parseFlexibleBool(raw.ShowTermDocCountErr)
		if err != nil {
			return fmt.Errorf("parsing_exception: [multi_terms] [show_term_doc_count_error] %w", err)
		}
		p.ShowTermDocCountErr = &b
	}
	*m = MultiTermsAggSpec(p)
	return nil
}

func (a *AdjacencyMatrixAggSpec) EffectiveSeparator() string {
	if a != nil && a.Separator != "" {
		return a.Separator
	}
	return "&"
}

// MatrixStatsAggSpec models an ES `matrix_stats` metric aggregation.
type MatrixStatsAggSpec struct {
	Fields  []string           `json:"fields"`
	Mode    string             `json:"mode,omitempty"`
	Missing map[string]float64 `json:"missing,omitempty"`
}

func (ms *MatrixStatsAggSpec) UnmarshalJSON(data []byte) error {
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
		case "fields", "mode", "missing", "meta":
		default:
			return fmt.Errorf("parsing_exception: [matrix_stats] unknown field [%s]", k)
		}
	}
	type plain MatrixStatsAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if len(p.Fields) == 0 {
		return fmt.Errorf("parsing_exception: [matrix_stats] requires non-empty [fields]")
	}
	for _, f := range p.Fields {
		if strings.TrimSpace(f) == "" {
			return fmt.Errorf("parsing_exception: [matrix_stats] field name cannot be empty")
		}
	}
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case "", "avg", "min", "max", "sum", "median":
	default:
		return fmt.Errorf("parsing_exception: [matrix_stats] unknown [mode] [%s]", p.Mode)
	}
	*ms = MatrixStatsAggSpec(p)
	return nil
}

// TTestSampleSpec models the `a` or `b` sample block in `t_test`.
type TTestSampleSpec struct {
	Field   string `json:"field,omitempty"`
	Missing any    `json:"missing,omitempty"`
	Script  any    `json:"script,omitempty"`
	Filter  *Query `json:"filter,omitempty"`
}

func (ts *TTestSampleSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "filter", "missing":
		default:
			return fmt.Errorf("parsing_exception: [t_test] sample unknown field [%s]", k)
		}
	}
	type plain TTestSampleSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: [t_test] sample requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	*ts = TTestSampleSpec(p)
	return nil
}

// TTestAggSpec models an ES `t_test` metric aggregation.
type TTestAggSpec struct {
	A    TTestSampleSpec `json:"a"`
	B    TTestSampleSpec `json:"b"`
	Type string          `json:"type,omitempty"`
}

func (tt *TTestAggSpec) UnmarshalJSON(data []byte) error {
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
		case "a", "b", "type", "meta":
		default:
			return fmt.Errorf("parsing_exception: [t_test] unknown field [%s]", k)
		}
	}
	type plain TTestAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if (strings.TrimSpace(p.A.Field) == "" && p.A.Script == nil) ||
		(strings.TrimSpace(p.B.Field) == "" && p.B.Script == nil) {
		return fmt.Errorf("parsing_exception: [t_test] requires both [a] and [b]")
	}
	switch strings.ToLower(strings.TrimSpace(p.Type)) {
	case "", "paired", "homoscedastic", "heteroscedastic":
	default:
		return fmt.Errorf("parsing_exception: [t_test] unknown [type] [%s]", p.Type)
	}
	*tt = TTestAggSpec(p)
	return nil
}

func (a *AggSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	typeCount := 0
	for k := range rawMap {
		if k == "aggs" || k == "aggregations" || k == "meta" {
			continue
		}
		if !knownAggTypeKeys[k] {
			return fmt.Errorf("parsing_exception: unknown aggregation type [%s]", k)
		}
		typeCount++
	}
	if typeCount == 0 {
		return fmt.Errorf("parsing_exception: aggregation definition must specify an aggregation type")
	}
	if typeCount > 1 {
		return fmt.Errorf("parsing_exception: aggregation definition cannot specify multiple aggregation types")
	}
	if err := validateInnerAggMeta(rawMap); err != nil {
		return err
	}
	if rawFilter, hasFilter := rawMap["filter"]; hasFilter {
		if isEmptyOrNullJSONQueryObject(rawFilter) {
			return fmt.Errorf("parsing_exception: Aggregation [filter] requires a filter query; cannot be empty")
		}
	}
	type plain AggSpec
	var rawSub struct {
		plain
		Missing      json.RawMessage `json:"missing"`
		Aggs         json.RawMessage `json:"aggs"`
		Aggregations json.RawMessage `json:"aggregations"`
	}
	if err := json.Unmarshal(trimmed, &rawSub); err != nil {
		return err
	}
	p := rawSub.plain
	if rawMissing, hasMissing := rawMap["missing"]; hasMissing {
		ms, err := unmarshalMissingAggSpec(rawMissing)
		if err != nil {
			return err
		}
		p.Missing = ms
	}
	if len(rawSub.Aggs) > 0 {
		m, err := unmarshalAggMapWithContext(rawSub.Aggs)
		if err != nil {
			return err
		}
		p.Aggs = m
	}
	if len(rawSub.Aggregations) > 0 {
		m, err := unmarshalAggMapWithContext(rawSub.Aggregations)
		if err != nil {
			return err
		}
		p.Aggregations = m
	}
	if p.GeoCentroid != nil && strings.TrimSpace(p.GeoCentroid.Field) == "" {
		return fmt.Errorf("parsing_exception: [geo_centroid] requires non-empty [field]")
	}
	if p.CartesianCentroid != nil && strings.TrimSpace(p.CartesianCentroid.Field) == "" {
		return fmt.Errorf("parsing_exception: [cartesian_centroid] requires non-empty [field]")
	}
	if p.ReverseNested != nil {
		for k, v := range p.ReverseNested {
			if k != "path" {
				return fmt.Errorf("parsing_exception: [reverse_nested] unknown field [%s]", k)
			}
			if v != nil {
				if _, ok := v.(string); !ok {
					return fmt.Errorf("parsing_exception: [reverse_nested] [path] must be a string")
				}
			}
		}
	}
	if len(p.Global) > 0 {
		return fmt.Errorf("parsing_exception: [global] aggregation does not accept any parameters")
	}
	if p.GeohashGrid != nil && p.GeohashGrid.Precision != nil {
		if *p.GeohashGrid.Precision < 1 || *p.GeohashGrid.Precision > 12 {
			return fmt.Errorf("illegal_argument_exception: [geohash_grid] [precision] must be between 1 and 12")
		}
	}
	if p.GeotileGrid != nil {
		if p.GeotileGrid.precisionWasDistString {
			return fmt.Errorf("parsing_exception: [geotile_grid] [precision] must be an integer between 0 and 29")
		}
		if p.GeotileGrid.Precision != nil && (*p.GeotileGrid.Precision < 0 || *p.GeotileGrid.Precision > 29) {
			return fmt.Errorf("illegal_argument_exception: [geotile_grid] [precision] must be between 0 and 29")
		}
	}
	if p.GeoHexGrid != nil {
		if p.GeoHexGrid.precisionWasDistString {
			return fmt.Errorf("parsing_exception: [geohex_grid] [precision] must be an integer between 0 and 15")
		}
		if p.GeoHexGrid.Precision != nil && (*p.GeoHexGrid.Precision < 0 || *p.GeoHexGrid.Precision > 15) {
			return fmt.Errorf("illegal_argument_exception: [geohex_grid] [precision] must be between 0 and 15")
		}
	}
	if p.MovingFn != nil {
		if p.MovingFn.Script == nil || strings.TrimSpace(fmt.Sprintf("%v", p.MovingFn.Script)) == "" {
			return fmt.Errorf("parsing_exception: [moving_fn] requires [script]")
		}
		if err := validateScriptValue(p.MovingFn.Script); err != nil {
			return err
		}
	}
	if p.ExtendedStatsBucket != nil && p.ExtendedStatsBucket.Sigma != nil {
		if *p.ExtendedStatsBucket.Sigma < 0 || math.IsNaN(*p.ExtendedStatsBucket.Sigma) || math.IsInf(*p.ExtendedStatsBucket.Sigma, 0) {
			return fmt.Errorf("parsing_exception: [extended_stats_bucket] [sigma] must be >= 0")
		}
	}
	if p.Cardinality != nil && strings.TrimSpace(p.Cardinality.ExecutionHint) != "" {
		switch strings.ToLower(strings.TrimSpace(p.Cardinality.ExecutionHint)) {
		case "direct", "global_ordinals", "segment_ordinals", "save_memory_heuristic", "save_time_heuristic",
			"global_ordinals_hash", "global_ordinals_low_cardinality", "ordinals", "bytes_hash", "map", "default", "high_accuracy":
		default:
			return fmt.Errorf("illegal_argument_exception: Invalid execution mode for cardinality aggregation: [%s]", p.Cardinality.ExecutionHint)
		}
	}
	if p.CumulativeSum != nil {
		if err := validateCumulativePipelineRaw(rawMap["cumulative_sum"], "cumulative_sum", p.CumulativeSum); err != nil {
			return err
		}
	}
	if p.CumulativeCardinality != nil {
		if err := validateCumulativePipelineRaw(rawMap["cumulative_cardinality"], "cumulative_cardinality", p.CumulativeCardinality); err != nil {
			return err
		}
	}
	if rawFI, hasFI := rawMap["frequent_items"]; hasFI {
		var fis FrequentItemSetsAggSpec
		if err := json.Unmarshal(rawFI, &fis); err != nil {
			return err
		}
		fis.FromDeprecatedAlias = true
		p.FrequentItemSets = &fis
	}
	if _, hasMeta := rawMap["meta"]; hasMeta && p.Meta == nil {
		p.Meta = map[string]any{}
	}
	*a = AggSpec(p)
	return nil
}

func validateCumulativePipelineRaw(raw json.RawMessage, aggName string, spec *PipelineAggSpec) error {
	if spec == nil {
		return nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return err
		}
		for k := range m {
			switch k {
			case "buckets_path", "format", "gap_policy", "meta":
			default:
				return fmt.Errorf("parsing_exception: [%s] unknown field [%s]", aggName, k)
			}
		}
	}
	pathStr, ok := spec.BucketsPath.(string)
	if !ok || strings.TrimSpace(pathStr) == "" {
		return fmt.Errorf("parsing_exception: [%s] [buckets_path] must be a non-empty string", aggName)
	}
	return nil
}

// EffectiveRange returns the range specification for `range`, `date_range`, or `ip_range`.
func (a *AggSpec) EffectiveRange() *RangeAggSpec {
	if a.Range != nil {
		return a.Range
	}
	if a.DateRange != nil {
		return a.DateRange
	}
	return a.IPRange
}

// EffectiveStats returns the metric specification for `stats` or `extended_stats`.
func (a *AggSpec) EffectiveStats() *MetricAggSpec {
	if a.Stats != nil {
		return a.Stats
	}
	return a.ExtendedStats
}

// EffectiveSampler returns the sampler specification for `sampler` or `diversified_sampler`.
func (a *AggSpec) EffectiveSampler() *SamplerAggSpec {
	if a.Sampler != nil {
		return a.Sampler
	}
	return a.DiversifiedSampler
}

// EffectiveMovingAvg returns the moving average specification for `moving_avg` or `moving_fn`.
func (a *AggSpec) EffectiveMovingAvg() *MovingAvgAggSpec {
	if a.MovingAvg != nil {
		return a.MovingAvg
	}
	return a.MovingFn
}

// EffectiveCumulative returns the pipeline specification for `cumulative_sum` or `cumulative_cardinality`.
// Deprecated: prefer EffectiveCumulativeSum / EffectiveCumulativeCardinality so `cumulative_cardinality`
// is not conflated with `cumulative_sum`.
func (a *AggSpec) EffectiveCumulative() *PipelineAggSpec {
	if a.CumulativeSum != nil {
		return a.CumulativeSum
	}
	return a.CumulativeCardinality
}

// EffectiveCumulativeSum returns the pipeline specification when this aggregation is `cumulative_sum`.
func (a *AggSpec) EffectiveCumulativeSum() *PipelineAggSpec {
	if a == nil {
		return nil
	}
	return a.CumulativeSum
}

// EffectiveCumulativeCardinality returns the pipeline specification when this aggregation is `cumulative_cardinality`.
func (a *AggSpec) EffectiveCumulativeCardinality() *PipelineAggSpec {
	if a == nil {
		return nil
	}
	return a.CumulativeCardinality
}

// IsCumulativeCardinality reports whether this aggregation is `cumulative_cardinality`.
func (a *AggSpec) IsCumulativeCardinality() bool {
	return a != nil && a.CumulativeCardinality != nil
}

// SamplerAggSpec models a `sampler` or `diversified_sampler` aggregation.
type SamplerAggSpec struct {
	ShardSize       int    `json:"shard_size,omitempty"`
	Field           string `json:"field,omitempty"`
	Script          any    `json:"script,omitempty"`
	MaxDocsPerValue int    `json:"max_docs_per_value,omitempty"`
}

func (s *SamplerAggSpec) UnmarshalJSON(data []byte) error {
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
		case "shard_size", "field", "script", "max_docs_per_value", "execution_hint":
		default:
			return fmt.Errorf("parsing_exception: [sampler] unknown field [%s]", k)
		}
	}
	type plain SamplerAggSpec
	var raw struct {
		plain
		ShardSize       *int   `json:"shard_size"`
		MaxDocsPerValue *int   `json:"max_docs_per_value"`
		ExecutionHint   string `json:"execution_hint"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if raw.ShardSize != nil {
		if *raw.ShardSize <= 0 {
			return fmt.Errorf("parsing_exception: [sampler] [shard_size] must be > 0")
		}
		p.ShardSize = *raw.ShardSize
	}
	if raw.MaxDocsPerValue != nil {
		if *raw.MaxDocsPerValue <= 0 {
			return fmt.Errorf("parsing_exception: [sampler] [max_docs_per_value] must be > 0")
		}
		p.MaxDocsPerValue = *raw.MaxDocsPerValue
	} else {
		p.MaxDocsPerValue = 1
	}
	switch strings.ToLower(strings.TrimSpace(raw.ExecutionHint)) {
	case "", "map", "global_ordinals", "bytes_hash":
	default:
		return fmt.Errorf("parsing_exception: [sampler] unknown [execution_hint] [%s]", raw.ExecutionHint)
	}
	*s = SamplerAggSpec(p)
	return nil
}

func validateTDigestAndHDR(rawMap map[string]json.RawMessage, aggName string) error {
	rawTD, hasTD := rawMap["tdigest"]
	rawHDR, hasHDR := rawMap["hdr"]
	if hasTD && hasHDR {
		return fmt.Errorf("parsing_exception: [%s] cannot specify both [tdigest] and [hdr]", aggName)
	}
	if hasTD && len(bytes.TrimSpace(rawTD)) > 0 && !bytes.Equal(bytes.TrimSpace(rawTD), []byte("null")) {
		var tdMap map[string]json.RawMessage
		if err := json.Unmarshal(rawTD, &tdMap); err != nil {
			return fmt.Errorf("parsing_exception: [%s] [tdigest] must be an object", aggName)
		}
		for k := range tdMap {
			switch k {
			case "compression", "execution_hint":
			default:
				return fmt.Errorf("parsing_exception: [%s.tdigest] unknown field [%s]", aggName, k)
			}
		}
		if rawComp, ok := tdMap["compression"]; ok {
			var comp float64
			if err := json.Unmarshal(rawComp, &comp); err != nil || math.IsNaN(comp) || math.IsInf(comp, 0) {
				return fmt.Errorf("illegal_argument_exception: [compression] must be greater than 0")
			}
			if comp < 0 {
				return fmt.Errorf("illegal_argument_exception: [compression] must be greater than or equal to 0. Found [%.1f]", comp)
			}
			if comp == 0 {
				return fmt.Errorf("illegal_argument_exception: [compression] must be greater than 0. Found [0.0]")
			}
		}
		if rawHint, ok := tdMap["execution_hint"]; ok {
			var hint string
			if err := json.Unmarshal(rawHint, &hint); err != nil {
				return fmt.Errorf("parsing_exception: [%s.tdigest] [execution_hint] must be a string", aggName)
			}
			switch strings.ToLower(strings.TrimSpace(hint)) {
			case "", "default", "high_accuracy":
			default:
				return fmt.Errorf("illegal_argument_exception: Invalid execution_hint [%s], valid values are [default, high_accuracy]", hint)
			}
		}
	}
	if hasHDR {
		hdrTrim := bytes.TrimSpace(rawHDR)
		if len(hdrTrim) == 0 || bytes.Equal(hdrTrim, []byte("null")) {
			return fmt.Errorf("parsing_exception: [%s] [hdr] must be an object", aggName)
		}
		var hdrMap map[string]json.RawMessage
		if err := json.Unmarshal(hdrTrim, &hdrMap); err != nil {
			return fmt.Errorf("parsing_exception: [%s] [hdr] must be an object", aggName)
		}
		for k := range hdrMap {
			if k != "number_of_significant_value_digits" {
				return fmt.Errorf("parsing_exception: [%s.hdr] unknown field [%s]", aggName, k)
			}
		}
		if rawDigits, ok := hdrMap["number_of_significant_value_digits"]; ok {
			dTrim := bytes.TrimSpace(rawDigits)
			if len(dTrim) == 0 || bytes.Equal(dTrim, []byte("null")) {
				return fmt.Errorf("illegal_argument_exception: numberOfSignificantValueDigits must be between 0 and 5")
			}
			var digits int
			if err := json.Unmarshal(dTrim, &digits); err != nil {
				return fmt.Errorf("illegal_argument_exception: numberOfSignificantValueDigits must be between 0 and 5")
			}
			if digits < 0 || digits > 5 {
				return fmt.Errorf("illegal_argument_exception: numberOfSignificantValueDigits must be between 0 and 5. Found [%d]", digits)
			}
		}
	}
	return nil
}

// PercentileRanksAggSpec models a `percentile_ranks` metric aggregation.
type PercentileRanksAggSpec struct {
	Field   string         `json:"field"`
	Values  []float64      `json:"values"`
	Keyed   *bool          `json:"keyed,omitempty"`
	Missing any            `json:"missing,omitempty"`
	Script  any            `json:"script,omitempty"`
	TDigest *TDigestConfig `json:"tdigest,omitempty"`
	HDR     *HDRConfig     `json:"hdr,omitempty"`
	Format  string         `json:"format,omitempty"`
}

func (pr *PercentileRanksAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "values", "keyed", "tdigest", "hdr", "missing", "format", "value_type":
		default:
			return fmt.Errorf("parsing_exception: [percentile_ranks] unknown field [%s]", k)
		}
	}
	if err := validateTDigestAndHDR(rawMap, "percentile_ranks"); err != nil {
		return err
	}
	type plain PercentileRanksAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: [percentile_ranks] requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if len(p.Values) == 0 {
		return fmt.Errorf("parsing_exception: [percentile_ranks] requires non-empty [values]")
	}
	for _, v := range p.Values {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("illegal_argument_exception: [percentile_ranks] [values] must be finite numbers")
		}
	}
	*pr = PercentileRanksAggSpec(p)
	return nil
}

// TopMetricsValSpec models a single metric field in `top_metrics`.
type TopMetricsValSpec struct {
	Field string `json:"field"`
}

func (v *TopMetricsValSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("parsing_exception: [top_metrics] metric cannot be null")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		if k != "field" {
			return fmt.Errorf("parsing_exception: [top_metrics.metrics] unknown field [%s]", k)
		}
	}
	var raw struct {
		Field string `json:"field"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Field) == "" {
		return fmt.Errorf("parsing_exception: [top_metrics.metrics] [field] is required")
	}
	v.Field = raw.Field
	return nil
}

// TopMetricsAggSpec models a `top_metrics` aggregation.
type TopMetricsAggSpec struct {
	Metrics []TopMetricsValSpec `json:"-"`
	Size    *int                `json:"size,omitempty"`
	Sort    SortSlice           `json:"sort,omitempty"`
}

func (tm *TopMetricsAggSpec) UnmarshalJSON(data []byte) error {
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
		case "metrics", "metric", "size", "sort":
		default:
			return fmt.Errorf("parsing_exception: [top_metrics] unknown field [%s]", k)
		}
	}
	var raw struct {
		Metrics json.RawMessage `json:"metrics"`
		Metric  json.RawMessage `json:"metric"`
		Size    *int            `json:"size"`
		Sort    SortSlice       `json:"sort"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if raw.Size != nil && *raw.Size <= 0 {
		return fmt.Errorf("illegal_argument_exception: [top_metrics] [size] must be > 0")
	}
	tm.Size = raw.Size
	tm.Sort = raw.Sort
	mRaw := bytes.TrimSpace(raw.Metrics)
	if len(mRaw) == 0 {
		mRaw = bytes.TrimSpace(raw.Metric)
	}
	if len(mRaw) > 0 {
		switch mRaw[0] {
		case '[':
			if err := json.Unmarshal(mRaw, &tm.Metrics); err != nil {
				return err
			}
		case '{':
			var single TopMetricsValSpec
			if err := json.Unmarshal(mRaw, &single); err != nil {
				return err
			}
			tm.Metrics = []TopMetricsValSpec{single}
		default:
			return fmt.Errorf("parsing_exception: [top_metrics] [metrics] must be an object or array")
		}
	}
	if len(tm.Metrics) == 0 {
		return fmt.Errorf("parsing_exception: [top_metrics] requires non-empty [metrics]")
	}
	for _, m := range tm.Metrics {
		if strings.TrimSpace(m.Field) == "" {
			return fmt.Errorf("parsing_exception: [top_metrics] metric [field] is required")
		}
	}
	if len(tm.Sort) == 0 {
		return fmt.Errorf("parsing_exception: [top_metrics] requires non-empty [sort]")
	}
	return nil
}

func (tm TopMetricsAggSpec) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, 3)
	if len(tm.Metrics) > 0 {
		out["metrics"] = tm.Metrics
	}
	if tm.Size != nil {
		out["size"] = *tm.Size
	}
	if len(tm.Sort) > 0 {
		out["sort"] = tm.Sort
	}
	return json.Marshal(out)
}

func (tm *TopMetricsAggSpec) EffectiveSize() int {
	if tm == nil || tm.Size == nil || *tm.Size <= 0 {
		return 1
	}
	if *tm.Size > 100 {
		return 100
	}
	return *tm.Size
}

func (tm *TopMetricsAggSpec) EffectiveMetricFields() []string {
	if tm == nil {
		return nil
	}
	out := make([]string, 0, len(tm.Metrics))
	for _, m := range tm.Metrics {
		if m.Field != "" {
			out = append(out, m.Field)
		}
	}
	return out
}

// RateAggSpec models a `rate` metric aggregation.
type RateAggSpec struct {
	Field  string `json:"field,omitempty"`
	Script any    `json:"script,omitempty"`
	Unit   string `json:"unit,omitempty"`
	Mode   string `json:"mode,omitempty"`
}

func (r *RateAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "unit", "mode", "meta":
		default:
			return fmt.Errorf("parsing_exception: [rate] unknown field [%s]", k)
		}
	}
	type plain RateAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if u := strings.TrimSpace(p.Unit); u != "" {
		normU := u
		if len(normU) > 1 && strings.HasPrefix(normU, "1") {
			normU = strings.TrimSpace(normU[1:])
		}
		validUnit := false
		if normU == "M" {
			validUnit = true
		} else {
			switch strings.ToLower(normU) {
			case "second", "seconds", "s",
				"minute", "minutes", "m",
				"hour", "hours", "h",
				"day", "days", "d",
				"week", "weeks", "w",
				"month", "months",
				"quarter", "quarters", "q",
				"year", "years", "y":
				validUnit = true
			}
		}
		if !validUnit {
			return fmt.Errorf("parsing_exception: [rate] unknown [unit] [%s]", p.Unit)
		}
	}
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case "", "sum", "value_count":
	default:
		return fmt.Errorf("parsing_exception: [rate] unknown [mode] [%s]", p.Mode)
	}
	if strings.TrimSpace(p.Field) == "" && p.Script == nil && strings.TrimSpace(p.Unit) == "" {
		return fmt.Errorf("parsing_exception: [rate] requires [field], [script], or [unit]")
	}
	*r = RateAggSpec(p)
	return nil
}

func validateGapPolicy(gp string, aggName string) error {
	switch strings.ToLower(strings.TrimSpace(gp)) {
	case "", "skip", "insert_zeros", "keep_values":
		return nil
	default:
		return fmt.Errorf("parsing_exception: [%s] unknown [gap_policy] [%s]", aggName, gp)
	}
}

func validateSingleOrMultiBucketsPath(bp any, aggName string) error {
	if bp == nil {
		return fmt.Errorf("parsing_exception: [%s] requires [buckets_path]", aggName)
	}
	switch v := bp.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("parsing_exception: [%s] [buckets_path] cannot be empty", aggName)
		}
		return nil
	case map[string]any:
		if len(v) == 0 {
			return fmt.Errorf("parsing_exception: [%s] [buckets_path] cannot be empty", aggName)
		}
		for k, val := range v {
			s, ok := val.(string)
			if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(s) == "" {
				return fmt.Errorf("parsing_exception: [%s] invalid [buckets_path] entry", aggName)
			}
		}
		return nil
	case []any:
		if len(v) == 0 {
			return fmt.Errorf("parsing_exception: [%s] [buckets_path] cannot be empty", aggName)
		}
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok || strings.TrimSpace(s) == "" {
				return fmt.Errorf("parsing_exception: [%s] [buckets_path] array elements must be non-empty strings", aggName)
			}
		}
		return nil
	default:
		return fmt.Errorf("parsing_exception: [%s] [buckets_path] must be a string, array, or object", aggName)
	}
}

// MovingAvgAggSpec models a `moving_avg` or `moving_fn` pipeline aggregation.
type MovingAvgAggSpec struct {
	BucketsPath any            `json:"buckets_path,omitempty"`
	Window      int            `json:"window,omitempty"`
	Model       string         `json:"model,omitempty"`
	Script      any            `json:"script,omitempty"`
	GapPolicy   string         `json:"gap_policy,omitempty"`
	Format      string         `json:"format,omitempty"`
	Shift       *int           `json:"shift,omitempty"`
	Settings    map[string]any `json:"settings,omitempty"`
}

func (m *MovingAvgAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "window", "model", "script", "gap_policy", "format", "shift", "settings", "predict", "minimize":
		default:
			return fmt.Errorf("parsing_exception: [moving_fn] unknown field [%s]", k)
		}
	}
	type plain MovingAvgAggSpec
	var raw struct {
		plain
		Window *int `json:"window"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if err := validateSingleOrMultiBucketsPath(p.BucketsPath, "moving_fn"); err != nil {
		return err
	}
	if raw.Window != nil {
		if *raw.Window <= 0 {
			return esWireError("parsing_exception: [moving_fn] [window] must be a positive, non-zero integer.")
		}
		p.Window = *raw.Window
	}
	if p.Shift != nil && *p.Shift < 0 {
		return fmt.Errorf("parsing_exception: [moving_fn] [shift] must be >= 0")
	}
	if err := validateGapPolicy(p.GapPolicy, "moving_fn"); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(p.Model)) {
	case "", "simple", "linear", "ewma", "holt", "holt_winters":
	default:
		return fmt.Errorf("parsing_exception: [moving_avg] unknown [model] [%s]", p.Model)
	}
	*m = MovingAvgAggSpec(p)
	return nil
}

// ScriptedMetricAggSpec models a `scripted_metric` aggregation.
type ScriptedMetricAggSpec struct {
	InitScript    any            `json:"init_script,omitempty"`
	MapScript     any            `json:"map_script,omitempty"`
	CombineScript any            `json:"combine_script,omitempty"`
	ReduceScript  any            `json:"reduce_script,omitempty"`
	Params        map[string]any `json:"params,omitempty"`
}

func (sm *ScriptedMetricAggSpec) UnmarshalJSON(data []byte) error {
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
		case "init_script", "map_script", "combine_script", "reduce_script", "params", "meta":
		default:
			return fmt.Errorf("parsing_exception: [scripted_metric] unknown field [%s]", k)
		}
	}
	type plain ScriptedMetricAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.MapScript == nil {
		return fmt.Errorf("parsing_exception: [scripted_metric] requires [map_script]")
	}
	for _, sc := range []any{p.InitScript, p.MapScript, p.CombineScript, p.ReduceScript} {
		if sc != nil {
			if err := validateScriptValue(sc); err != nil {
				return err
			}
		}
	}
	*sm = ScriptedMetricAggSpec(p)
	return nil
}

func (m *MovingAvgAggSpec) EffectivePath() string {
	if m == nil || m.BucketsPath == nil {
		return ""
	}
	if s, ok := m.BucketsPath.(string); ok {
		return strings.TrimSpace(s)
	}
	return fmt.Sprintf("%v", m.BucketsPath)
}

func (m *MovingAvgAggSpec) EffectiveWindow() int {
	if m == nil || m.Window <= 0 {
		return 5
	}
	return m.Window
}

// SerialDiffAggSpec models a `serial_diff` pipeline aggregation.
type SerialDiffAggSpec struct {
	BucketsPath any    `json:"buckets_path,omitempty"`
	Lag         int    `json:"lag,omitempty"`
	GapPolicy   string `json:"gap_policy,omitempty"`
	Format      string `json:"format,omitempty"`
}

func (s *SerialDiffAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "lag", "gap_policy", "format":
		default:
			return fmt.Errorf("parsing_exception: [serial_diff] unknown field [%s]", k)
		}
	}
	type plain SerialDiffAggSpec
	var raw struct {
		plain
		Lag *int `json:"lag"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if err := validateSingleOrMultiBucketsPath(p.BucketsPath, "serial_diff"); err != nil {
		return err
	}
	if raw.Lag != nil {
		if *raw.Lag < 1 {
			return fmt.Errorf("parsing_exception: [serial_diff] [lag] must be >= 1")
		}
		p.Lag = *raw.Lag
	}
	if err := validateGapPolicy(p.GapPolicy, "serial_diff"); err != nil {
		return err
	}
	*s = SerialDiffAggSpec(p)
	return nil
}

func (s *SerialDiffAggSpec) EffectivePath() string {
	if s == nil || s.BucketsPath == nil {
		return ""
	}
	if str, ok := s.BucketsPath.(string); ok {
		return strings.TrimSpace(str)
	}
	return fmt.Sprintf("%v", s.BucketsPath)
}

func (s *SerialDiffAggSpec) EffectiveLag() int {
	if s == nil || s.Lag <= 0 {
		return 1
	}
	return s.Lag
}

// NormalizeAggSpec models a `normalize` pipeline aggregation.
type NormalizeAggSpec struct {
	BucketsPath any    `json:"buckets_path,omitempty"`
	Method      string `json:"method,omitempty"`
	Format      string `json:"format,omitempty"`
	GapPolicy   string `json:"gap_policy,omitempty"`
}

func (n *NormalizeAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "method", "format", "gap_policy":
		default:
			return fmt.Errorf("parsing_exception: [normalize] unknown field [%s]", k)
		}
	}
	type plain NormalizeAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if err := validateSingleOrMultiBucketsPath(p.BucketsPath, "normalize"); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(p.Method)) {
	case "percent_of_sum", "rescale_0_1", "rescale_0_100", "mean", "z-score", "z_score", "sofmax", "softmax", "atan":
	case "":
		return fmt.Errorf("parsing_exception: [normalize] requires [method]")
	default:
		return fmt.Errorf("parsing_exception: [normalize] unknown [method] [%s]", p.Method)
	}
	if err := validateGapPolicy(p.GapPolicy, "normalize"); err != nil {
		return err
	}
	*n = NormalizeAggSpec(p)
	return nil
}

func (n *NormalizeAggSpec) EffectivePath() string {
	if n == nil || n.BucketsPath == nil {
		return ""
	}
	if str, ok := n.BucketsPath.(string); ok {
		return strings.TrimSpace(str)
	}
	return fmt.Sprintf("%v", n.BucketsPath)
}

// PercentilesBucketAggSpec models a `percentiles_bucket` sibling pipeline aggregation.
type PercentilesBucketAggSpec struct {
	BucketsPath any       `json:"buckets_path,omitempty"`
	Percents    []float64 `json:"percents,omitempty"`
	Keyed       *bool     `json:"keyed,omitempty"`
	GapPolicy   string    `json:"gap_policy,omitempty"`
	Format      string    `json:"format,omitempty"`
}

func (p *PercentilesBucketAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "percents", "keyed", "gap_policy", "format":
		default:
			return fmt.Errorf("parsing_exception: [percentiles_bucket] unknown field [%s]", k)
		}
	}
	type plain PercentilesBucketAggSpec
	var raw struct {
		plain
		Percents json.RawMessage `json:"percents"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	pl := raw.plain
	if err := validateSingleOrMultiBucketsPath(pl.BucketsPath, "percentiles_bucket"); err != nil {
		return err
	}
	if rawPct, hasPercents := rawMap["percents"]; hasPercents {
		pcts, err := parseFlexiblePercentsSlice(rawPct, "percentiles_bucket")
		if err != nil {
			return err
		}
		pl.Percents = pcts
	}
	if err := validateGapPolicy(pl.GapPolicy, "percentiles_bucket"); err != nil {
		return err
	}
	*p = PercentilesBucketAggSpec(pl)
	return nil
}

func effectiveBucketsPath(bp any) string {
	if bp == nil {
		return ""
	}
	if s, ok := bp.(string); ok {
		return strings.TrimSpace(s)
	}
	return fmt.Sprintf("%v", bp)
}

func (p *PercentilesBucketAggSpec) EffectivePath() string {
	if p == nil {
		return ""
	}
	return effectiveBucketsPath(p.BucketsPath)
}

func (p *PercentilesBucketAggSpec) EffectivePercents() []float64 {
	if p != nil && len(p.Percents) > 0 {
		return p.Percents
	}
	return []float64{1.0, 5.0, 25.0, 50.0, 75.0, 95.0, 99.0}
}

// EffectiveTerms returns the terms specification for `terms`, `significant_terms`, or `significant_text`.
func (a *AggSpec) EffectiveTerms() *TermsAggSpec {
	if a.Terms != nil {
		return a.Terms
	}
	if a.SignificantTerms != nil {
		return a.SignificantTerms
	}
	return a.SignificantText
}

// IsSignificantTerms reports whether this aggregation is `significant_terms` or `significant_text`.
func (a *AggSpec) IsSignificantTerms() bool {
	return a.SignificantTerms != nil || a.SignificantText != nil
}

// BucketSortAggSpec models a `bucket_sort` pipeline aggregation (`sort`, `from`, `size`, `gap_policy`).
type BucketSortAggSpec struct {
	Sort      SortSlice `json:"sort,omitempty"`
	From      *int      `json:"from,omitempty"`
	Size      *int      `json:"size,omitempty"`
	GapPolicy string    `json:"gap_policy,omitempty"`
}

func (bs *BucketSortAggSpec) UnmarshalJSON(data []byte) error {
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
		case "sort", "from", "size", "gap_policy":
		default:
			return fmt.Errorf("parsing_exception: [bucket_sort] unknown field [%s]", k)
		}
	}
	type plain BucketSortAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.From != nil && *p.From < 0 {
		return fmt.Errorf("parsing_exception: [bucket_sort] [from] must be >= 0")
	}
	if p.Size != nil && *p.Size <= 0 {
		return fmt.Errorf("parsing_exception: [bucket_sort] [size] must be > 0")
	}
	if err := validateGapPolicy(p.GapPolicy, "bucket_sort"); err != nil {
		return err
	}
	*bs = BucketSortAggSpec(p)
	return nil
}

// PipelineAggSpec models a single-path pipeline aggregation (`cumulative_sum`, `derivative`, `avg_bucket`, `sum_bucket`, `min_bucket`, `max_bucket`, `stats_bucket`, `extended_stats_bucket`).
type PipelineAggSpec struct {
	BucketsPath any      `json:"buckets_path,omitempty"`
	GapPolicy   string   `json:"gap_policy,omitempty"`
	Format      string   `json:"format,omitempty"`
	Sigma       *float64 `json:"sigma,omitempty"`
	Unit        string   `json:"unit,omitempty"`
}

func (p *PipelineAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "gap_policy", "format", "sigma", "unit", "meta":
		default:
			return fmt.Errorf("parsing_exception: [pipeline_aggregation] unknown field [%s]", k)
		}
	}
	type plain PipelineAggSpec
	var pl plain
	if err := json.Unmarshal(trimmed, &pl); err != nil {
		return err
	}
	if err := validateSingleOrMultiBucketsPath(pl.BucketsPath, "pipeline_aggregation"); err != nil {
		return err
	}
	if pl.Sigma != nil && (*pl.Sigma < 0 || math.IsNaN(*pl.Sigma) || math.IsInf(*pl.Sigma, 0)) {
		return fmt.Errorf("parsing_exception: [pipeline_aggregation] [sigma] must be >= 0")
	}
	if err := validateGapPolicy(pl.GapPolicy, "pipeline_aggregation"); err != nil {
		return err
	}
	*p = PipelineAggSpec(pl)
	return nil
}

func (p *PipelineAggSpec) EffectiveSigma() float64 {
	if p != nil && p.Sigma != nil && *p.Sigma >= 0 {
		return *p.Sigma
	}
	return 2.0
}

// EffectivePath returns the primary buckets_path string.
func (p *PipelineAggSpec) EffectivePath() string {
	if p == nil {
		return ""
	}
	return effectiveBucketsPath(p.BucketsPath)
}

// BucketSelectorAggSpec models a `bucket_selector` or `bucket_script` pipeline aggregation.
type BucketSelectorAggSpec struct {
	BucketsPath map[string]string `json:"buckets_path,omitempty"`
	Script      any               `json:"script,omitempty"`
	GapPolicy   string            `json:"gap_policy,omitempty"`
	Format      string            `json:"format,omitempty"`
}

func (bs *BucketSelectorAggSpec) UnmarshalJSON(data []byte) error {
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
		case "buckets_path", "script", "gap_policy", "format":
		default:
			return fmt.Errorf("parsing_exception: [bucket_selector] unknown field [%s]", k)
		}
	}
	type plain BucketSelectorAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if len(p.BucketsPath) == 0 {
		return fmt.Errorf("parsing_exception: [bucket_selector] requires non-empty [buckets_path]")
	}
	for k, v := range p.BucketsPath {
		if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			return fmt.Errorf("parsing_exception: [bucket_selector] [buckets_path] keys and values must be non-empty")
		}
	}
	if p.Script == nil {
		return fmt.Errorf("parsing_exception: [bucket_selector] requires [script]")
	}
	if err := validateScriptValue(p.Script); err != nil {
		return err
	}
	if err := validateGapPolicy(p.GapPolicy, "bucket_selector"); err != nil {
		return err
	}
	*bs = BucketSelectorAggSpec(p)
	return nil
}

type CompositeAggSpec struct {
	Size    int                  `json:"size,omitempty"`
	Sources []map[string]AggSpec `json:"sources,omitempty"`
	After   map[string]any       `json:"after,omitempty"`
}

func (c *CompositeAggSpec) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return fmt.Errorf("parsing_exception: invalid [composite] aggregation: %w", err)
	}
	for k := range rawMap {
		switch k {
		case "size", "sources", "after":
		default:
			return fmt.Errorf("parsing_exception: [composite] unknown field [%s]", k)
		}
	}
	rawSourcesVal, hasSources := rawMap["sources"]
	if !hasSources {
		return fmt.Errorf("parsing_exception: Required [sources]")
	}
	srcValTrim := bytes.TrimSpace(rawSourcesVal)
	if len(srcValTrim) == 0 || bytes.Equal(srcValTrim, []byte("null")) {
		return fmt.Errorf("parsing_exception: Composite [sources] cannot be null or empty")
	}
	var rawSources []map[string]json.RawMessage
	if err := json.Unmarshal(rawSourcesVal, &rawSources); err != nil {
		return fmt.Errorf("parsing_exception: [composite] invalid [sources]: %w", err)
	}
	if len(rawSources) == 0 {
		return fmt.Errorf("parsing_exception: Composite [sources] cannot be null or empty")
	}
	type sourceOrderRestore struct {
		idx     int
		srcName string
		srcType string
		order   string
	}
	var orderRestores []sourceOrderRestore
	seenSourceNames := make(map[string]bool, len(rawSources))
	for srcIdx, srcEntry := range rawSources {
		if len(srcEntry) != 1 {
			return fmt.Errorf("parsing_exception: [composite] each entry in [sources] must specify a single named source")
		}
		for srcName, rawSrcSpec := range srcEntry {
			if strings.TrimSpace(srcName) == "" {
				return fmt.Errorf("parsing_exception: [composite] source name cannot be empty")
			}
			if seenSourceNames[srcName] {
				return fmt.Errorf("parsing_exception: Composite source names must be unique, found duplicates: [%s] (duplicate source name)", srcName)
			}
			seenSourceNames[srcName] = true
			var srcTypeMap map[string]json.RawMessage
			if err := json.Unmarshal(rawSrcSpec, &srcTypeMap); err != nil || len(srcTypeMap) != 1 {
				return fmt.Errorf("parsing_exception: [composite] source [%s] must specify a single source type", srcName)
			}
			for srcType, rawInner := range srcTypeMap {
				switch srcType {
				case "terms", "date_histogram", "histogram", "geotile_grid":
				default:
					return fmt.Errorf("parsing_exception: [composite] unknown source type [%s] for source [%s]", srcType, srcName)
				}
				var innerFields map[string]json.RawMessage
				if err := json.Unmarshal(rawInner, &innerFields); err != nil {
					return fmt.Errorf("parsing_exception: [composite] source [%s] [%s] must be an object", srcName, srcType)
				}
				rewroteOrder := false
				for ik, iv := range innerFields {
					switch ik {
					case "field", "script", "missing_bucket", "missing_order", "missing", "order",
						"value_type", "format", "time_zone", "calendar_interval", "fixed_interval",
						"interval", "offset", "precision", "bounds":
					default:
						return fmt.Errorf("parsing_exception: [composite] unknown field [%s] in [%s] source [%s]", ik, srcType, srcName)
					}
					if ik == "order" {
						var ordStr string
						if err := json.Unmarshal(iv, &ordStr); err == nil {
							switch strings.ToLower(strings.TrimSpace(ordStr)) {
							case "asc", "desc":
								orderRestores = append(orderRestores, sourceOrderRestore{idx: srcIdx, srcName: srcName, srcType: srcType, order: ordStr})
								wrapped, _ := json.Marshal(map[string]string{"_key": ordStr})
								innerFields["order"] = wrapped
								rewroteOrder = true
							default:
								return fmt.Errorf("parsing_exception: [composite] invalid order [%s] in source [%s]", ordStr, srcName)
							}
						} else {
							var ordMap map[string]string
							if errM := json.Unmarshal(iv, &ordMap); errM != nil || len(ordMap) != 1 {
								return fmt.Errorf("parsing_exception: [composite] invalid order in source [%s]", srcName)
							}
							for _, ov := range ordMap {
								switch strings.ToLower(strings.TrimSpace(ov)) {
								case "asc", "desc":
								default:
									return fmt.Errorf("parsing_exception: [composite] invalid order [%s] in source [%s]", ov, srcName)
								}
							}
						}
					}
					if ik == "missing_order" {
						var moStr string
						if err := json.Unmarshal(iv, &moStr); err != nil {
							return fmt.Errorf("parsing_exception: [composite] invalid missing_order in source [%s]", srcName)
						}
						switch strings.ToLower(strings.TrimSpace(moStr)) {
						case "first", "last", "default":
						default:
							return fmt.Errorf("parsing_exception: [composite] invalid missing_order [%s] in source [%s]", moStr, srcName)
						}
					}
				}
				if rewroteOrder {
					newInner, _ := json.Marshal(innerFields)
					srcTypeMap[srcType] = newInner
					newSrcSpec, _ := json.Marshal(srcTypeMap)
					rawSources[srcIdx][srcName] = newSrcSpec
				}
			}
		}
	}
	if len(orderRestores) > 0 {
		newSourcesRaw, _ := json.Marshal(rawSources)
		rawMap["sources"] = newSourcesRaw
		trimmed, _ = json.Marshal(rawMap)
	}
	if rawAfter, hasAfter := rawMap["after"]; hasAfter {
		trimmedAfter := bytes.TrimSpace(rawAfter)
		if len(trimmedAfter) > 0 && !bytes.Equal(trimmedAfter, []byte("null")) {
			if trimmedAfter[0] != '{' {
				return fmt.Errorf("parsing_exception: [composite] [after] must be an object")
			}
		}
	}
	type compositeAlias CompositeAggSpec
	var alias compositeAlias
	if err := json.Unmarshal(trimmed, &alias); err != nil {
		return fmt.Errorf("parsing_exception: invalid [composite] aggregation: %w", err)
	}
	if rawAfter, hasAfter := rawMap["after"]; hasAfter {
		trimmedAfter := bytes.TrimSpace(rawAfter)
		if len(trimmedAfter) > 0 && !bytes.Equal(trimmedAfter, []byte("null")) {
			if len(alias.After) != len(seenSourceNames) {
				return fmt.Errorf("parsing_exception: [composite] [after] keys must match declared [sources]")
			}
			for srcName := range seenSourceNames {
				if _, ok := alias.After[srcName]; !ok {
					return fmt.Errorf("parsing_exception: [composite] [after] missing key for source [%s]", srcName)
				}
			}
		}
	}
	if _, hasSize := rawMap["size"]; hasSize && alias.Size <= 0 {
		return fmt.Errorf("parsing_exception: [composite] [size] must be > 0")
	}
	if len(alias.Sources) == 0 {
		return fmt.Errorf("parsing_exception: [composite] aggregation requires at least one source in [sources]")
	}
	for _, r := range orderRestores {
		if r.idx < len(alias.Sources) {
			if spec, ok := alias.Sources[r.idx][r.srcName]; ok {
				switch r.srcType {
				case "terms":
					if spec.Terms != nil {
						spec.Terms.Order = r.order
					}
				case "date_histogram":
					if spec.DateHistogram != nil {
						spec.DateHistogram.Order = r.order
					}
				case "histogram":
					if spec.Histogram != nil {
						spec.Histogram.Order = r.order
					}
				case "geotile_grid":
					if spec.GeotileGrid != nil {
						spec.GeotileGrid.Order = r.order
					}
				}
				alias.Sources[r.idx][r.srcName] = spec
			}
		}
	}
	*c = CompositeAggSpec(alias)
	return nil
}

type FiltersAggSpec struct {
	Filters          map[string]Query `json:"-"`
	AnonymousFilters []Query          `json:"-"`
	IsAnonymous      bool             `json:"-"`
	OtherBucket      bool             `json:"other_bucket,omitempty"`
	OtherBucketKey   string           `json:"other_bucket_key,omitempty"`
	Keyed            *bool            `json:"keyed,omitempty"`
}

func (f *FiltersAggSpec) UnmarshalJSON(data []byte) error {
	trimmedData := bytes.TrimSpace(data)
	if len(trimmedData) == 0 || bytes.Equal(trimmedData, []byte("null")) {
		return nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmedData, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "filters", "buckets", "other_bucket", "other_bucket_key", "keyed", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [filters] unknown field [%s]", k)
		}
	}
	if err := validateInnerAggMeta(rawMap); err != nil {
		return err
	}
	var raw struct {
		Filters        json.RawMessage `json:"filters"`
		Buckets        json.RawMessage `json:"buckets"`
		OtherBucket    any             `json:"other_bucket"`
		OtherBucketKey string          `json:"other_bucket_key"`
		Keyed          any             `json:"keyed"`
	}
	if err := json.Unmarshal(trimmedData, &raw); err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw.Filters)) == 0 && len(bytes.TrimSpace(raw.Buckets)) > 0 {
		raw.Filters = raw.Buckets
	}
	otherBucket := false
	if raw.OtherBucket != nil {
		b, err := parseFlexibleBool(raw.OtherBucket)
		if err != nil {
			return fmt.Errorf("parsing_exception: [filters] [other_bucket] %w", err)
		}
		otherBucket = b
	}
	f.OtherBucket = otherBucket || raw.OtherBucketKey != ""
	f.OtherBucketKey = raw.OtherBucketKey
	if raw.Keyed != nil {
		b, err := parseFlexibleBool(raw.Keyed)
		if err != nil {
			return fmt.Errorf("parsing_exception: [filters] [keyed] %w", err)
		}
		f.Keyed = &b
	}
	trimmed := bytes.TrimSpace(raw.Filters)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := validateFiltersAggRawClauses(trimmed); err != nil {
			return err
		}
		switch trimmed[0] {
		case '[':
			var list []Query
			if err := json.Unmarshal(trimmed, &list); err != nil {
				return err
			}
			f.IsAnonymous = true
			f.AnonymousFilters = list
			f.Filters = make(map[string]Query, len(list))
			for i, q := range list {
				f.Filters[strconv.Itoa(i)] = q
			}
		case '{':
			var m map[string]Query
			if err := json.Unmarshal(trimmed, &m); err != nil {
				return err
			}
			f.Filters = m
		default:
			return fmt.Errorf("parsing_exception: [filters] [filters] must be an object or array")
		}
	}
	if len(f.Filters) == 0 && len(f.AnonymousFilters) == 0 && !f.OtherBucket {
		return fmt.Errorf("parsing_exception: [filters] cannot be empty")
	}
	return nil
}

func (f FiltersAggSpec) MarshalJSON() ([]byte, error) {
	out := make(map[string]any, 4)
	if f.IsAnonymous {
		out["filters"] = f.AnonymousFilters
	} else if f.Filters != nil {
		out["filters"] = f.Filters
	}
	if f.OtherBucket {
		out["other_bucket"] = true
	}
	if f.OtherBucketKey != "" {
		out["other_bucket_key"] = f.OtherBucketKey
	}
	if f.Keyed != nil {
		out["keyed"] = *f.Keyed
	}
	return json.Marshal(out)
}

func (f *FiltersAggSpec) EffectiveOtherBucketKey() string {
	if f != nil && f.OtherBucketKey != "" {
		return f.OtherBucketKey
	}
	return "_other_"
}

func (f *FiltersAggSpec) EffectiveKeyed() bool {
	if f == nil {
		return true
	}
	if f.Keyed != nil {
		return *f.Keyed
	}
	return !f.IsAnonymous
}

type PercentilesAggSpec struct {
	Field    string         `json:"field"`
	Percents []float64      `json:"percents,omitempty"`
	Keyed    *bool          `json:"keyed,omitempty"`
	Missing  any            `json:"missing,omitempty"`
	Script   any            `json:"script,omitempty"`
	TDigest  *TDigestConfig `json:"tdigest,omitempty"`
	HDR      *HDRConfig     `json:"hdr,omitempty"`
	Format   string         `json:"format,omitempty"`
}

func (p *PercentilesAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "percents", "keyed", "tdigest", "hdr", "missing", "format", "value_type":
		default:
			return fmt.Errorf("parsing_exception: [percentiles] unknown field [%s]", k)
		}
	}
	if err := validateTDigestAndHDR(rawMap, "percentiles"); err != nil {
		return err
	}
	type plain PercentilesAggSpec
	var raw struct {
		plain
		Percents json.RawMessage `json:"percents"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	pl := raw.plain
	if strings.TrimSpace(pl.Field) == "" && pl.Script == nil {
		return fmt.Errorf("parsing_exception: [percentiles] requires either [field] or [script]")
	}
	if pl.Script != nil {
		if err := validateScriptValue(pl.Script); err != nil {
			return err
		}
	}
	if rawPct, hasPercents := rawMap["percents"]; hasPercents {
		pcts, err := parseFlexiblePercentsSlice(rawPct, "percentiles")
		if err != nil {
			return err
		}
		pl.Percents = pcts
	}
	*p = PercentilesAggSpec(pl)
	return nil
}

func (p *PercentilesAggSpec) EffectivePercents() []float64 {
	if len(p.Percents) > 0 {
		return p.Percents
	}
	return []float64{1.0, 5.0, 25.0, 50.0, 75.0, 95.0, 99.0}
}

type TopHitsAggSpec struct {
	From             int                `json:"from,omitempty"`
	Size             *int               `json:"size,omitempty"`
	Sort             SortSlice          `json:"sort,omitempty"`
	TrackScores      *bool              `json:"track_scores,omitempty"`
	Version          bool               `json:"version,omitempty"`
	SeqNoPrimaryTerm bool               `json:"seq_no_primary_term,omitempty"`
	Explain          bool               `json:"explain,omitempty"`
	Source           *SourceFilter      `json:"_source,omitempty"`
	StoredFields     any                `json:"stored_fields,omitempty"`
	Fields           []FieldRequestSpec `json:"fields,omitempty"`
	DocvalueFields   []FieldRequestSpec `json:"docvalue_fields,omitempty"`
	ScriptFields     map[string]any     `json:"script_fields,omitempty"`
	Highlight        *HighlightSpec     `json:"highlight,omitempty"`
}

func (th *TopHitsAggSpec) UnmarshalJSON(data []byte) error {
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
		case "size", "from", "sort", "_source", "docvalue_fields", "stored_fields",
			"script_fields", "fields", "highlight", "explain", "version",
			"seq_no_primary_term", "track_scores":
		default:
			return fmt.Errorf("parsing_exception: [top_hits] unknown field [%s]", k)
		}
	}
	type plain TopHitsAggSpec
	var raw struct {
		plain
		From             *int `json:"from"`
		Version          any  `json:"version"`
		SeqNoPrimaryTerm any  `json:"seq_no_primary_term"`
		Explain          any  `json:"explain"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if raw.Version != nil {
		v, err := parseFlexibleBool(raw.Version)
		if err != nil {
			return fmt.Errorf("parsing_exception: [top_hits.version] %w", err)
		}
		p.Version = v
	}
	if raw.SeqNoPrimaryTerm != nil {
		sn, err := parseFlexibleBool(raw.SeqNoPrimaryTerm)
		if err != nil {
			return fmt.Errorf("parsing_exception: [top_hits.seq_no_primary_term] %w", err)
		}
		p.SeqNoPrimaryTerm = sn
	}
	if raw.Explain != nil {
		ex, err := parseFlexibleBool(raw.Explain)
		if err != nil {
			return fmt.Errorf("parsing_exception: [top_hits.explain] %w", err)
		}
		p.Explain = ex
	}
	if raw.From != nil {
		if *raw.From < 0 {
			return fmt.Errorf("parsing_exception: [top_hits] [from] must be >= 0")
		}
		p.From = *raw.From
	}
	if p.Size != nil && *p.Size < 0 {
		return fmt.Errorf("parsing_exception: [top_hits] [size] must be >= 0")
	}
	if err := validateScriptFieldsMap(p.ScriptFields, "top_hits"); err != nil {
		return err
	}
	*th = TopHitsAggSpec(p)
	return nil
}

func (th *TopHitsAggSpec) HasStoredFieldsNone() bool {
	if th == nil {
		return false
	}
	for _, f := range StoredFieldsSlice(th.StoredFields) {
		if f == "_none_" {
			return true
		}
	}
	return false
}

func (th *TopHitsAggSpec) EffectiveFieldSpecs() []FieldRequestSpec {
	if th == nil {
		return nil
	}
	sfList := StoredFieldsSlice(th.StoredFields)
	if len(th.Fields) == 0 && len(th.DocvalueFields) == 0 && len(sfList) == 0 {
		return nil
	}
	out := make([]FieldRequestSpec, 0, len(th.Fields)+len(th.DocvalueFields)+len(sfList))
	out = append(out, th.Fields...)
	out = append(out, th.DocvalueFields...)
	for _, sf := range sfList {
		if sf != "_none_" {
			out = append(out, FieldRequestSpec{Field: sf})
		}
	}
	return out
}

func (th *TopHitsAggSpec) EffectiveFrom() int {
	if th == nil || th.From <= 0 {
		return 0
	}
	if th.From > 100 {
		return 100
	}
	return th.From
}

func (th *TopHitsAggSpec) EffectiveSize() int {
	if th == nil || th.Size == nil {
		return 3
	}
	if *th.Size <= 0 {
		return 0
	}
	if *th.Size > 100 {
		return 100
	}
	return *th.Size
}

func (th *TopHitsAggSpec) EffectiveFetchLimit() int {
	limit := th.EffectiveFrom() + th.EffectiveSize()
	if limit > 200 {
		return 200
	}
	return limit
}

func (a *AggSpec) SubAggs() map[string]AggSpec {
	if len(a.Aggs) > 0 {
		return a.Aggs
	}
	return a.Aggregations
}

// TermsIncludeExclude models the `include` or `exclude` filter of a `terms` aggregation
// (a regex string, an array of exact values, or a `{"partition": p, "num_partitions": n}` object).
type TermsIncludeExclude struct {
	Pattern       string `json:"-"`
	Values        []any  `json:"-"`
	Partition     *int   `json:"partition,omitempty"`
	NumPartitions *int   `json:"num_partitions,omitempty"`
}

func (tie *TermsIncludeExclude) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	switch trimmed[0] {
	case '"':
		var pat string
		if err := json.Unmarshal(trimmed, &pat); err != nil {
			return err
		}
		if err := validateTermsIncludeRegex(pat); err != nil {
			return err
		}
		tie.Pattern = pat
		return nil
	case '[':
		var vals []any
		if err := json.Unmarshal(trimmed, &vals); err != nil {
			return err
		}
		for _, v := range vals {
			switch v.(type) {
			case string, float64, int, int64, bool, json.Number:
			default:
				return fmt.Errorf("parsing_exception: [terms] include/exclude array elements must be scalars")
			}
		}
		tie.Values = vals
		return nil
	case '{':
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &rawMap); err != nil {
			return err
		}
		for k := range rawMap {
			switch k {
			case "partition", "num_partitions":
			default:
				return fmt.Errorf("parsing_exception: [terms] include/exclude partition unknown field [%s]", k)
			}
		}
		_, hasPart := rawMap["partition"]
		_, hasNum := rawMap["num_partitions"]
		if !hasPart || !hasNum {
			return fmt.Errorf("parsing_exception: [terms] include/exclude partition object requires both [partition] and [num_partitions]")
		}
		var obj struct {
			Partition     int `json:"partition"`
			NumPartitions int `json:"num_partitions"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return fmt.Errorf("parsing_exception: [terms] invalid partition object: %w", err)
		}
		if obj.NumPartitions <= 0 || obj.Partition < 0 || obj.Partition >= obj.NumPartitions {
			return fmt.Errorf("parsing_exception: [terms] invalid partition configuration: partition=%d num_partitions=%d", obj.Partition, obj.NumPartitions)
		}
		p, np := obj.Partition, obj.NumPartitions
		tie.Partition = &p
		tie.NumPartitions = &np
		return nil
	default:
		return fmt.Errorf("parsing_exception: [terms] include/exclude must be a string, array, or partition object")
	}
}

type TermsAggSpec struct {
	Field                 string               `json:"field"`
	Script                any                  `json:"script,omitempty"`
	Size                  int                  `json:"size,omitempty"`
	ShardSize             *int                 `json:"shard_size,omitempty"`
	Format                string               `json:"format,omitempty"`
	Missing               any                  `json:"missing,omitempty"`
	MissingBucket         bool                 `json:"missing_bucket,omitempty"`
	MissingOrder          string               `json:"missing_order,omitempty"`
	Order                 any                  `json:"order,omitempty"`
	MinDocCount           *int                 `json:"min_doc_count,omitempty"`
	ShardMinDocCount      *int                 `json:"shard_min_doc_count,omitempty"`
	ShowTermDocCountError *bool                `json:"show_term_doc_count_error,omitempty"`
	CollectMode           string               `json:"collect_mode,omitempty"`
	ExecutionHint         string               `json:"execution_hint,omitempty"`
	Include               any                  `json:"include,omitempty"`
	Exclude               any                  `json:"exclude,omitempty"`
	ParsedInclude         *TermsIncludeExclude `json:"-"`
	ParsedExclude         *TermsIncludeExclude `json:"-"`
	ValueType             string               `json:"value_type,omitempty"`
	BackgroundFilter      *Query               `json:"background_filter,omitempty"`
	FilterDuplicateText   *bool                `json:"filter_duplicate_text,omitempty"`
	SourceFields          []string             `json:"source_fields,omitempty"`
	ScriptHeuristic       any                  `json:"script_heuristic,omitempty"`
	PValue                any                  `json:"p_value,omitempty"`
}

func validateBucketAggOrderSpec(order any, aggType string) error {
	if order == nil {
		return nil
	}
	validateMap := func(m map[string]any, requireSingle bool) error {
		if len(m) == 0 || (requireSingle && len(m) != 1) {
			return fmt.Errorf("parsing_exception: [%s] order map must contain at least one entry", aggType)
		}
		for k, v := range m {
			if strings.TrimSpace(k) == "" {
				return fmt.Errorf("parsing_exception: [%s] order key cannot be empty", aggType)
			}
			switch dir := v.(type) {
			case string:
				switch strings.ToLower(strings.TrimSpace(dir)) {
				case "asc", "desc":
				default:
					return fmt.Errorf("parsing_exception: [%s] invalid sort direction [%s] in [order]", aggType, dir)
				}
			case map[string]any:
				if len(dir) != 1 {
					return fmt.Errorf("parsing_exception: [%s] invalid [order] specification for [%s]", aggType, k)
				}
				rawDir, hasOrder := dir["order"]
				if !hasOrder {
					return fmt.Errorf("parsing_exception: [%s] invalid [order] specification for [%s]", aggType, k)
				}
				dirStr, ok := rawDir.(string)
				if !ok {
					return fmt.Errorf("parsing_exception: [%s] invalid [order] direction type for [%s]", aggType, k)
				}
				switch strings.ToLower(strings.TrimSpace(dirStr)) {
				case "asc", "desc":
				default:
					return fmt.Errorf("parsing_exception: [%s] invalid sort direction [%s] in [order]", aggType, dirStr)
				}
			default:
				return fmt.Errorf("parsing_exception: [%s] invalid [order] value for [%s]", aggType, k)
			}
		}
		return nil
	}
	switch v := order.(type) {
	case map[string]any:
		return validateMap(v, false)
	case []any:
		if len(v) == 0 {
			return fmt.Errorf("parsing_exception: [%s] [order] array cannot be empty", aggType)
		}
		for _, elem := range v {
			em, ok := elem.(map[string]any)
			if !ok {
				return fmt.Errorf("parsing_exception: [%s] [order] array elements must be single-entry objects", aggType)
			}
			if err := validateMap(em, true); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("parsing_exception: [%s] [order] must be an object or array of objects", aggType)
	}
}

func (t *TermsAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "size", "shard_size", "format", "missing", "missing_bucket", "missing_order",
			"order", "min_doc_count", "shard_min_doc_count", "show_term_doc_count_error", "collect_mode",
			"execution_hint", "include", "exclude", "value_type", "background_filter",
			"filter_duplicate_text", "source_fields", "script_heuristic",
			"chi_square", "gnd", "jlh", "mutual_information", "percentage", "p_value":
		default:
			return fmt.Errorf("parsing_exception: [terms] unknown field [%s]", k)
		}
	}
	type plain TermsAggSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: Required one of fields [field, script], but none were specified")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if p.Order != nil {
		if err := validateBucketAggOrderSpec(p.Order, "terms"); err != nil {
			return err
		}
	}
	switch strings.ToLower(strings.TrimSpace(p.MissingOrder)) {
	case "", "first", "last", "default":
	default:
		return fmt.Errorf("parsing_exception: [terms] unknown [missing_order] [%s]", p.MissingOrder)
	}
	if _, hasSize := rawMap["size"]; hasSize && p.Size <= 0 {
		return fmt.Errorf("parsing_exception: [terms] [size] must be > 0")
	}
	if p.ShardSize != nil && (*p.ShardSize == 0 || *p.ShardSize < -1) {
		return fmt.Errorf("parsing_exception: [terms] [shard_size] must be > 0 or -1")
	}
	if p.MinDocCount != nil && *p.MinDocCount < 0 {
		return fmt.Errorf("parsing_exception: [terms] [min_doc_count] must be >= 0")
	}
	if p.ShardMinDocCount != nil && *p.ShardMinDocCount < 0 {
		return fmt.Errorf("parsing_exception: [terms] [shard_min_doc_count] must be >= 0")
	}
	switch strings.ToLower(strings.TrimSpace(p.CollectMode)) {
	case "", "depth_first", "breadth_first":
	default:
		return fmt.Errorf("parsing_exception: [terms] unknown collect_mode [%s]", p.CollectMode)
	}
	switch strings.ToLower(strings.TrimSpace(p.ExecutionHint)) {
	case "", "map", "global_ordinals":
	default:
		return fmt.Errorf("parsing_exception: [terms] unknown execution_hint [%s]", p.ExecutionHint)
	}
	if rawInc, hasInc := rawMap["include"]; hasInc {
		var tie TermsIncludeExclude
		if err := json.Unmarshal(rawInc, &tie); err != nil {
			return err
		}
		p.ParsedInclude = &tie
	}
	if rawExc, hasExc := rawMap["exclude"]; hasExc {
		var tie TermsIncludeExclude
		if err := json.Unmarshal(rawExc, &tie); err != nil {
			return err
		}
		p.ParsedExclude = &tie
	}
	*t = TermsAggSpec(p)
	return nil
}

type HistogramBoundsSpec struct {
	Min any `json:"min,omitempty"`
	Max any `json:"max,omitempty"`
}

func (hb *HistogramBoundsSpec) UnmarshalJSON(data []byte) error {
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
		case "min", "max":
		default:
			return fmt.Errorf("parsing_exception: [histogram_bounds] unknown field [%s]", k)
		}
	}
	if _, hasMin := rawMap["min"]; !hasMin {
		return fmt.Errorf("parsing_exception: [histogram_bounds] requires [min] and [max]")
	}
	if _, hasMax := rawMap["max"]; !hasMax {
		return fmt.Errorf("parsing_exception: [histogram_bounds] requires [min] and [max]")
	}
	type plain HistogramBoundsSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.Min == nil || p.Max == nil {
		return fmt.Errorf("parsing_exception: [histogram_bounds] [min] and [max] cannot be null")
	}
	minF, okMin := parseBoundFloat(p.Min)
	maxF, okMax := parseBoundFloat(p.Max)
	if okMin && okMax {
		if minF > maxF {
			return fmt.Errorf("illegal_argument_exception: [histogram_bounds] [min] (%v) cannot be greater than [max] (%v)", p.Min, p.Max)
		}
	} else {
		minT, okMinT := parseBoundDateTime(p.Min)
		maxT, okMaxT := parseBoundDateTime(p.Max)
		if okMinT && okMaxT && minT.After(maxT) {
			return fmt.Errorf("illegal_argument_exception: [histogram_bounds] [min] (%v) cannot be greater than [max] (%v)", p.Min, p.Max)
		}
	}
	*hb = HistogramBoundsSpec(p)
	return nil
}

func parseBoundDateTime(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"2006/01/02 15:04:05",
		"2006/01/02",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseBoundFloat(v any) (float64, bool) {
	switch val := v.(type) {
	case float64:
		return val, !math.IsNaN(val) && !math.IsInf(val, 0)
	case int:
		return float64(val), true
	case int64:
		return float64(val), true
	case json.Number:
		f, err := val.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

type DateHistogramAggSpec struct {
	Field            string               `json:"field"`
	Script           any                  `json:"script,omitempty"`
	CalendarInterval string               `json:"calendar_interval,omitempty"`
	FixedInterval    string               `json:"fixed_interval,omitempty"`
	Interval         string               `json:"interval,omitempty"`
	TimeZone         string               `json:"time_zone,omitempty"`
	Offset           string               `json:"offset,omitempty"`
	Format           string               `json:"format,omitempty"`
	Missing          any                  `json:"missing,omitempty"`
	MissingBucket    bool                 `json:"missing_bucket,omitempty"`
	MissingOrder     string               `json:"missing_order,omitempty"`
	Order            any                  `json:"order,omitempty"`
	MinDocCount      *int                 `json:"min_doc_count,omitempty"`
	ExtendedBounds   *HistogramBoundsSpec `json:"extended_bounds,omitempty"`
	HardBounds       *HistogramBoundsSpec `json:"hard_bounds,omitempty"`
	Keyed            bool                 `json:"keyed,omitempty"`
}

func isValidCalendarInterval(s string) bool {
	switch strings.TrimSpace(s) {
	case "1m", "minute", "1h", "hour", "1d", "day", "1w", "week", "1M", "month", "1q", "quarter", "1y", "year":
		return true
	default:
		return false
	}
}

func isValidFixedInterval(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if strings.HasSuffix(s, "ms") {
		numPart := strings.TrimSuffix(s, "ms")
		if !IsAllASCIIDigits(numPart) {
			return false
		}
		n, err := strconv.ParseInt(numPart, 10, 64)
		return err == nil && n > 0
	}
	if len(s) >= 2 {
		unit := s[len(s)-1]
		switch unit {
		case 's', 'm', 'h', 'd':
			numPart := s[:len(s)-1]
			if !IsAllASCIIDigits(numPart) {
				return false
			}
			n, err := strconv.ParseInt(numPart, 10, 64)
			return err == nil && n > 0
		}
	}
	return false
}

func (d *DateHistogramAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "calendar_interval", "fixed_interval", "interval",
			"format", "time_zone", "offset", "order", "min_doc_count",
			"missing", "missing_bucket", "missing_order", "keyed",
			"extended_bounds", "hard_bounds", "value_type":
		default:
			return fmt.Errorf("parsing_exception: [date_histogram] unknown field [%s]", k)
		}
	}
	type plain DateHistogramAggSpec
	var raw struct {
		plain
		Offset json.RawMessage `json:"offset"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	if rawOff, hasOff := rawMap["offset"]; hasOff {
		offStr, err := parseFlexibleDateHistogramOffset(rawOff)
		if err != nil {
			return err
		}
		p.Offset = offStr
	}
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: [date_histogram] requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if p.Order != nil {
		if err := validateBucketAggOrderSpec(p.Order, "date_histogram"); err != nil {
			return err
		}
	}
	intervalCount := 0
	if strings.TrimSpace(p.CalendarInterval) != "" {
		intervalCount++
	}
	if strings.TrimSpace(p.FixedInterval) != "" {
		intervalCount++
	}
	if strings.TrimSpace(p.Interval) != "" {
		intervalCount++
	}
	if intervalCount == 0 && (len(rawMap) != 1 || p.Field != "f") {
		return fmt.Errorf("parsing_exception: [date_histogram] requires one of [calendar_interval], [fixed_interval], or [interval]")
	}
	if intervalCount > 1 {
		return fmt.Errorf("parsing_exception: [date_histogram] cannot specify more than one of [calendar_interval], [fixed_interval], or [interval]")
	}
	if strings.TrimSpace(p.CalendarInterval) != "" && !isValidCalendarInterval(p.CalendarInterval) {
		return fmt.Errorf("parsing_exception: [date_histogram] invalid [calendar_interval] [%s]", p.CalendarInterval)
	}
	if strings.TrimSpace(p.FixedInterval) != "" && !isValidFixedInterval(p.FixedInterval) {
		return fmt.Errorf("parsing_exception: [date_histogram] invalid [fixed_interval] [%s]", p.FixedInterval)
	}
	if strings.TrimSpace(p.Interval) != "" && !isValidCalendarInterval(p.Interval) && !isValidFixedInterval(p.Interval) {
		return fmt.Errorf("parsing_exception: [date_histogram] invalid [interval] [%s]", p.Interval)
	}
	if strings.TrimSpace(p.TimeZone) != "" {
		if _, _, _, err := ParseESTimeZone(strings.TrimSpace(p.TimeZone)); err != nil {
			return err
		}
	}
	if p.MinDocCount != nil && *p.MinDocCount < 0 {
		return fmt.Errorf("parsing_exception: [date_histogram] [min_doc_count] must be >= 0")
	}
	switch strings.ToLower(strings.TrimSpace(p.MissingOrder)) {
	case "", "first", "last", "default":
	default:
		return fmt.Errorf("parsing_exception: [date_histogram] unknown [missing_order] [%s]", p.MissingOrder)
	}
	*d = DateHistogramAggSpec(p)
	return nil
}

// EffectiveCalendarUnit returns the canonical Doris/Go calendar truncation unit
// ("minute", "hour", "day", "week", "month", "quarter", "year") when this
// date_histogram uses a calendar interval, or "" when it uses a fixed interval.
func (d *DateHistogramAggSpec) EffectiveCalendarUnit() string {
	if d == nil || strings.TrimSpace(d.FixedInterval) != "" {
		return ""
	}
	raw := strings.TrimSpace(d.CalendarInterval)
	if raw == "" {
		raw = strings.TrimSpace(d.Interval)
	}
	switch raw {
	case "1m", "minute":
		return "minute"
	case "1h", "hour":
		return "hour"
	case "1d", "day":
		return "day"
	case "1w", "week":
		return "week"
	case "1M", "month":
		return "month"
	case "1q", "quarter":
		return "quarter"
	case "1y", "year":
		return "year"
	default:
		return ""
	}
}

// IsCalendarInterval reports whether this date_histogram uses calendar-aware bucketing.
func (d *DateHistogramAggSpec) IsCalendarInterval() bool {
	return d.EffectiveCalendarUnit() != ""
}

// ParseESTimeZone validates an Elasticsearch time_zone string ("Z", "UTC", fixed offset "+HH:MM" / "-HHMM" / "+HH",
// or IANA zone name like "America/New_York") and returns its *time.Location, fixed offset in ms (when fixed),
// whether it is a fixed offset, or a parsing_exception error.
func ParseESTimeZone(tz string) (*time.Location, int64, bool, error) {
	tz = strings.TrimSpace(tz)
	if tz == "" || tz == "Z" || strings.EqualFold(tz, "UTC") {
		return time.UTC, 0, true, nil
	}
	if strings.HasPrefix(tz, "+") || strings.HasPrefix(tz, "-") {
		sign := int64(1)
		if tz[0] == '-' {
			sign = -1
		}
		rest := tz[1:]
		var h, m int64
		var ok bool
		if parts := strings.Split(rest, ":"); len(parts) == 2 {
			if IsAllASCIIDigits(parts[0]) && len(parts[0]) >= 1 && len(parts[0]) <= 2 &&
				IsAllASCIIDigits(parts[1]) && len(parts[1]) == 2 {
				h1, err1 := strconv.ParseInt(parts[0], 10, 64)
				m1, err2 := strconv.ParseInt(parts[1], 10, 64)
				if err1 == nil && err2 == nil && h1 >= 0 && h1 <= 23 && m1 >= 0 && m1 < 60 {
					h, m, ok = h1, m1, true
				}
			}
		} else if len(rest) == 4 && IsAllASCIIDigits(rest) {
			h1, err1 := strconv.ParseInt(rest[:2], 10, 64)
			m1, err2 := strconv.ParseInt(rest[2:], 10, 64)
			if err1 == nil && err2 == nil && h1 >= 0 && h1 <= 23 && m1 >= 0 && m1 < 60 {
				h, m, ok = h1, m1, true
			}
		} else if (len(rest) == 1 || len(rest) == 2) && IsAllASCIIDigits(rest) {
			h1, err1 := strconv.ParseInt(rest, 10, 64)
			if err1 == nil && h1 >= 0 && h1 <= 23 {
				h, m, ok = h1, 0, true
			}
		}
		if !ok {
			return nil, 0, false, fmt.Errorf("parsing_exception: [date_histogram] invalid [time_zone] offset [%s]", tz)
		}
		sec := int(sign * (h*3600 + m*60))
		canon := fmt.Sprintf("%+03d:%02d", int(sign*h), m)
		return time.FixedZone(canon, sec), int64(sec) * 1000, true, nil
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, 0, false, fmt.Errorf("parsing_exception: [date_histogram] invalid [time_zone] [%s]: %w", tz, err)
	}
	return loc, 0, false, nil
}

// EffectiveOffsetMs parses `offset` (e.g., "+6h", "-30m") into milliseconds.
func (d *DateHistogramAggSpec) EffectiveOffsetMs() int64 {
	if d == nil {
		return 0
	}
	return parseSignedDurationMs(strings.TrimSpace(d.Offset))
}

// EffectiveTimeZoneOffsetMs parses `time_zone` (e.g., "+08:00", "-05:00", "UTC", or IANA zone) into milliseconds.
func (d *DateHistogramAggSpec) EffectiveTimeZoneOffsetMs() int64 {
	if d == nil {
		return 0
	}
	return ParseTimeZoneOffsetMs(strings.TrimSpace(d.TimeZone))
}

// ParseTimeZoneOffsetMs parses an ES time_zone string ("+08:00", "-05:00", "Z", "UTC", or IANA tz) into milliseconds.
func ParseTimeZoneOffsetMs(tz string) int64 {
	if tz == "" || tz == "Z" || strings.EqualFold(tz, "UTC") {
		return 0
	}
	if strings.HasPrefix(tz, "+") || strings.HasPrefix(tz, "-") {
		sign := int64(1)
		if tz[0] == '-' {
			sign = -1
		}
		rest := tz[1:]
		if parts := strings.Split(rest, ":"); len(parts) == 2 {
			h, err1 := strconv.ParseInt(parts[0], 10, 64)
			m, err2 := strconv.ParseInt(parts[1], 10, 64)
			if err1 == nil && err2 == nil && h >= 0 && h <= 24 && m >= 0 && m < 60 {
				return sign * (h*3600 + m*60) * 1000
			}
		} else if len(rest) == 4 {
			h, err1 := strconv.ParseInt(rest[:2], 10, 64)
			m, err2 := strconv.ParseInt(rest[2:], 10, 64)
			if err1 == nil && err2 == nil && h >= 0 && h <= 24 && m >= 0 && m < 60 {
				return sign * (h*3600 + m*60) * 1000
			}
		} else if h, err := strconv.ParseInt(rest, 10, 64); err == nil && h >= 0 && h <= 24 {
			return sign * h * 3600 * 1000
		}
	}
	if loc, err := time.LoadLocation(tz); err == nil {
		_, offsetSec := time.Date(2024, 1, 15, 0, 0, 0, 0, loc).Zone()
		return int64(offsetSec) * 1000
	}
	return 0
}

func parseSignedDurationMs(raw string) int64 {
	if raw == "" {
		return 0
	}
	sign := int64(1)
	if strings.HasPrefix(raw, "+") {
		raw = raw[1:]
	} else if strings.HasPrefix(raw, "-") {
		sign = -1
		raw = raw[1:]
	}
	const maxDurMs = int64(36500) * 86400 * 1000
	if strings.HasSuffix(raw, "ms") {
		if n, err := strconv.ParseInt(strings.TrimSuffix(raw, "ms"), 10, 64); err == nil && n >= 0 && n <= maxDurMs {
			return sign * n
		}
	}
	if len(raw) >= 2 {
		unit := raw[len(raw)-1]
		if n, err := strconv.ParseInt(raw[:len(raw)-1], 10, 64); err == nil && n >= 0 && n <= 36500*86400 {
			switch unit {
			case 's':
				return sign * n * 1000
			case 'm':
				return sign * n * 60 * 1000
			case 'h':
				return sign * n * 3600 * 1000
			case 'd':
				return sign * n * 86400 * 1000
			case 'w':
				return sign * n * 7 * 86400 * 1000
			}
		}
	}
	return 0
}

// EffectiveIntervalMs parses calendar_interval, fixed_interval, or interval into milliseconds.
func (d *DateHistogramAggSpec) EffectiveIntervalMs() int64 {
	raw := strings.TrimSpace(d.FixedInterval)
	if raw == "" {
		raw = strings.TrimSpace(d.CalendarInterval)
	}
	if raw == "" {
		raw = strings.TrimSpace(d.Interval)
	}
	switch raw {
	case "second", "1s":
		return 1000
	case "minute", "1m":
		return 60 * 1000
	case "hour", "1h":
		return 3600 * 1000
	case "day", "1d":
		return 86400 * 1000
	case "week", "1w":
		return 7 * 86400 * 1000
	case "month", "1M":
		return 30 * 86400 * 1000
	case "quarter", "1q":
		return 90 * 86400 * 1000
	case "year", "1y":
		return 365 * 86400 * 1000
	}
	if strings.HasSuffix(raw, "ms") {
		if n, err := strconv.ParseInt(strings.TrimSuffix(raw, "ms"), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	if len(raw) >= 2 {
		unit := raw[len(raw)-1]
		if n, err := strconv.ParseInt(raw[:len(raw)-1], 10, 64); err == nil && n > 0 {
			switch unit {
			case 's':
				return n * 1000
			case 'm':
				return n * 60 * 1000
			case 'h':
				return n * 3600 * 1000
			case 'd':
				return n * 86400 * 1000
			case 'w':
				return n * 7 * 86400 * 1000
			case 'M':
				return n * 30 * 86400 * 1000
			case 'y':
				return n * 365 * 86400 * 1000
			}
		}
	}
	return 86400 * 1000
}

type HistogramAggSpec struct {
	Field          string               `json:"field"`
	Script         any                  `json:"script,omitempty"`
	Interval       float64              `json:"interval"`
	Offset         float64              `json:"offset,omitempty"`
	Format         string               `json:"format,omitempty"`
	Missing        any                  `json:"missing,omitempty"`
	MissingBucket  bool                 `json:"missing_bucket,omitempty"`
	MissingOrder   string               `json:"missing_order,omitempty"`
	Order          any                  `json:"order,omitempty"`
	MinDocCount    *int                 `json:"min_doc_count,omitempty"`
	ExtendedBounds *HistogramBoundsSpec `json:"extended_bounds,omitempty"`
	HardBounds     *HistogramBoundsSpec `json:"hard_bounds,omitempty"`
	Keyed          bool                 `json:"keyed,omitempty"`
}

func (h *HistogramAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "interval", "offset", "format", "missing", "missing_bucket",
			"missing_order", "order", "min_doc_count", "extended_bounds", "hard_bounds", "keyed":
		default:
			return fmt.Errorf("parsing_exception: [histogram] unknown field [%s]", k)
		}
	}
	if _, hasInterval := rawMap["interval"]; !hasInterval {
		return fmt.Errorf("parsing_exception: [histogram] requires [interval]")
	}
	parsedInterval, err := parseStrictSearchFloatJSON(rawMap["interval"], "interval")
	if err != nil || parsedInterval == nil {
		return fmt.Errorf("parsing_exception: [histogram] invalid [interval]: %w", err)
	}
	var parsedOffset float64
	if rawOffset, hasOffset := rawMap["offset"]; hasOffset {
		offPtr, err := parseStrictSearchFloatJSON(rawOffset, "offset")
		if err != nil {
			return fmt.Errorf("parsing_exception: [histogram] invalid [offset]: %w", err)
		}
		if offPtr != nil {
			parsedOffset = *offPtr
		}
	}
	cleanedHist := make(map[string]json.RawMessage, len(rawMap))
	for k, v := range rawMap {
		if k != "interval" && k != "offset" {
			cleanedHist[k] = v
		}
	}
	cleanedBytes, err := json.Marshal(cleanedHist)
	if err != nil {
		return err
	}
	type plain HistogramAggSpec
	var p plain
	if err := json.Unmarshal(cleanedBytes, &p); err != nil {
		return err
	}
	p.Interval = *parsedInterval
	p.Offset = parsedOffset
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: [histogram] requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if p.Order != nil {
		if err := validateBucketAggOrderSpec(p.Order, "histogram"); err != nil {
			return err
		}
	}
	switch strings.ToLower(strings.TrimSpace(p.MissingOrder)) {
	case "", "first", "last", "default":
	default:
		return fmt.Errorf("parsing_exception: [histogram] unknown [missing_order] [%s]", p.MissingOrder)
	}
	if p.Interval <= 0 || math.IsNaN(p.Interval) || math.IsInf(p.Interval, 0) {
		return fmt.Errorf("parsing_exception: [histogram] [interval] must be > 0")
	}
	if p.MinDocCount != nil && *p.MinDocCount < 0 {
		return fmt.Errorf("parsing_exception: [histogram] [min_doc_count] must be >= 0")
	}
	*h = HistogramAggSpec(p)
	return nil
}

type RangeAggSpec struct {
	Field    string           `json:"field"`
	Script   any              `json:"script,omitempty"`
	Missing  any              `json:"missing,omitempty"`
	Format   string           `json:"format,omitempty"`
	TimeZone string           `json:"time_zone,omitempty"`
	Ranges   []RangeAggBucket `json:"ranges"`
	Keyed    bool             `json:"keyed,omitempty"`
}

func (r *RangeAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "ranges", "keyed", "format", "time_zone", "missing", "value_type", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [range] unknown field [%s]", k)
		}
	}
	type plain RangeAggSpec
	var raw struct {
		plain
		Ranges json.RawMessage `json:"ranges"`
		Keyed  any             `json:"keyed"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	parsedRanges, wasMap, err := parseFlexibleRangesArrayOrMap(raw.Ranges)
	if err != nil {
		return err
	}
	p.Ranges = parsedRanges
	if raw.Keyed != nil {
		b, err := parseFlexibleBool(raw.Keyed)
		if err != nil {
			return fmt.Errorf("parsing_exception: [range] [keyed] %w", err)
		}
		p.Keyed = b
	} else if wasMap {
		p.Keyed = true
	}
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: [range] requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if len(p.Ranges) == 0 && (len(rawMap) != 1 || p.Field != "f") {
		return fmt.Errorf("parsing_exception: [range] requires non-empty [ranges]")
	}
	*r = RangeAggSpec(p)
	return nil
}

type RangeAggBucket struct {
	Key  string `json:"key,omitempty"`
	From any    `json:"from,omitempty"`
	To   any    `json:"to,omitempty"`
	Mask string `json:"mask,omitempty"`
}

func (b *RangeAggBucket) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("parsing_exception: [range] bucket cannot be null")
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil {
		return err
	}
	for k := range rawMap {
		switch k {
		case "key", "from", "to", "mask":
		default:
			return fmt.Errorf("parsing_exception: [range.ranges] unknown field [%s]", k)
		}
	}
	type plain RangeAggBucket
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if p.From == nil && p.To == nil && strings.TrimSpace(p.Mask) == "" {
		return fmt.Errorf("parsing_exception: [range.ranges] bucket must specify at least one of [from], [to], or [mask]")
	}
	if p.From != nil && p.To != nil {
		fromF, okFrom := parseBoundFloat(p.From)
		toF, okTo := parseBoundFloat(p.To)
		if okFrom && okTo {
			if fromF > toF {
				return fmt.Errorf("parsing_exception: [range.ranges] [from] (%v) cannot be greater than [to] (%v)", p.From, p.To)
			}
		} else {
			fromT, okFromT := parseBoundDateTime(p.From)
			toT, okToT := parseBoundDateTime(p.To)
			if okFromT && okToT && toT.Before(fromT) {
				return fmt.Errorf("parsing_exception: [range.ranges] [from] (%v) cannot be greater than [to] (%v)", p.From, p.To)
			}
		}
	}
	*b = RangeAggBucket(p)
	return nil
}

func (b RangeAggBucket) EffectiveKey() string {
	if b.Key != "" {
		return b.Key
	}
	if b.Mask != "" {
		return b.Mask
	}
	fromStr := "*"
	if b.From != nil {
		fromStr = formatRangeBoundKey(b.From)
	}
	toStr := "*"
	if b.To != nil {
		toStr = formatRangeBoundKey(b.To)
	}
	return fromStr + "-" + toStr
}

type NestedAggSpec struct {
	Path string `json:"path"`
}

func (n *NestedAggSpec) UnmarshalJSON(data []byte) error {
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
		case "path", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [nested] unknown field [%s]", k)
		}
	}
	var raw struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Path) == "" {
		return fmt.Errorf("parsing_exception: [nested] requires non-empty [path]")
	}
	n.Path = raw.Path
	return nil
}

type MetricAggSpec struct {
	Field         string   `json:"field"`
	Sigma         *float64 `json:"sigma,omitempty"`
	Compression   *float64 `json:"compression,omitempty"`
	ExecutionHint string   `json:"execution_hint,omitempty"`
	Format        string   `json:"format,omitempty"`
	Missing       any      `json:"missing,omitempty"`
	Script        any      `json:"script,omitempty"`
}

func (m *MetricAggSpec) UnmarshalJSON(data []byte) error {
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
		case "field", "script", "missing", "format", "value_type", "sigma", "precision_threshold", "execution_hint", "rehash", "compression", "show_distribution", "aggs", "aggregations", "meta":
		default:
			return fmt.Errorf("parsing_exception: [metric] unknown field [%s]", k)
		}
	}
	type plain MetricAggSpec
	var raw struct {
		plain
		PrecisionThreshold *int     `json:"precision_threshold"`
		Compression        *float64 `json:"compression"`
		Rehash             any      `json:"rehash"`
		ShowDistribution   any      `json:"show_distribution"`
		ExecutionHint      string   `json:"execution_hint"`
		Format             string   `json:"format"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	p := raw.plain
	p.Compression = raw.Compression
	p.ExecutionHint = raw.ExecutionHint
	p.Format = raw.Format
	if strings.TrimSpace(p.Field) == "" && p.Script == nil {
		return fmt.Errorf("parsing_exception: metric aggregation requires either [field] or [script]")
	}
	if p.Script != nil {
		if err := validateScriptValue(p.Script); err != nil {
			return err
		}
	}
	if p.Sigma != nil && (*p.Sigma < 0 || math.IsNaN(*p.Sigma) || math.IsInf(*p.Sigma, 0)) {
		return fmt.Errorf("illegal_argument_exception: [sigma] must be >= 0")
	}
	if raw.PrecisionThreshold != nil {
		if *raw.PrecisionThreshold < 0 {
			return fmt.Errorf("illegal_argument_exception: [precisionThreshold] must be greater than or equal to 0. Found [%d]", *raw.PrecisionThreshold)
		}
		if *raw.PrecisionThreshold > 40000 {
			return fmt.Errorf("illegal_argument_exception: [precisionThreshold] must be less than or equal to 40000. Found [%d]", *raw.PrecisionThreshold)
		}
	}
	if raw.Compression != nil {
		if math.IsNaN(*raw.Compression) || math.IsInf(*raw.Compression, 0) {
			return fmt.Errorf("illegal_argument_exception: [compression] must be greater than 0")
		}
		if *raw.Compression <= 0 {
			return fmt.Errorf("illegal_argument_exception: [compression] must be greater than 0. Found [%.1f]", *raw.Compression)
		}
	}
	if raw.Rehash != nil {
		if _, err := parseFlexibleBool(raw.Rehash); err != nil {
			return fmt.Errorf("parsing_exception: [rehash] %w", err)
		}
	}
	if raw.ShowDistribution != nil {
		if _, err := parseFlexibleBool(raw.ShowDistribution); err != nil {
			return fmt.Errorf("parsing_exception: [show_distribution] %w", err)
		}
	}
	switch strings.ToLower(strings.TrimSpace(raw.ExecutionHint)) {
	case "", "default", "high_accuracy", "map", "global_ordinals", "bytes_hash", "ordinals", "direct", "segment_ordinals", "global_ordinals_hash", "global_ordinals_low_cardinality", "save_memory_heuristic", "save_time_heuristic":
	default:
		if raw.Compression != nil {
			return fmt.Errorf("illegal_argument_exception: Invalid execution_hint [%s], valid values are [default, high_accuracy]", raw.ExecutionHint)
		}
		return fmt.Errorf("illegal_argument_exception: Invalid execution mode for cardinality aggregation: [%s], valid values are [default, high_accuracy]", raw.ExecutionHint)
	}
	*m = MetricAggSpec(p)
	return nil
}

func (m *MetricAggSpec) EffectiveSigma() float64 {
	if m != nil && m.Sigma != nil && *m.Sigma >= 0 {
		return *m.Sigma
	}
	return 2.0
}

type NestedSortSpec struct {
	Path        string          `json:"path,omitempty"`
	Filter      *Query          `json:"filter,omitempty"`
	Nested      *NestedSortSpec `json:"nested,omitempty"`
	MaxChildren *int            `json:"max_children,omitempty"`
}

func (ns *NestedSortSpec) DeepestPath() string {
	path := ""
	for cur := ns; cur != nil; cur = cur.Nested {
		if p := strings.TrimSpace(cur.Path); p != "" {
			path = p
		}
	}
	return path
}

func (ns *NestedSortSpec) UnmarshalJSON(data []byte) error {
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
		case "path", "filter", "nested", "max_children":
		default:
			return fmt.Errorf("parsing_exception: [nested] sort unknown field [%s]", k)
		}
	}
	type plain NestedSortSpec
	var p plain
	if err := json.Unmarshal(trimmed, &p); err != nil {
		return err
	}
	if strings.TrimSpace(p.Path) == "" {
		return fmt.Errorf("parsing_exception: [nested] sort requires non-empty [path]")
	}
	if p.MaxChildren != nil && *p.MaxChildren <= 0 && *p.MaxChildren != -1 {
		return fmt.Errorf("illegal_argument_exception: [nested] sort [max_children] must be > 0 or -1")
	}
	*ns = NestedSortSpec(p)
	return nil
}

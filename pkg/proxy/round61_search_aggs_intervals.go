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
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// ============================================================================
// F15 & F16: Exact Quantiles (`__raw_vals__`), Pipeline `buckets_path` Guards,
// `moving_fn`, `typed_keys` Normalization, Nested `top_hits` & Deprecation Warnings
// ============================================================================

// stripAndApplyExactQuantilesR61Search separates internal `__raw_vals__` companion rows from `aggRows`
// so they never leak into user-visible aggregations, and overwrites top-level and nested bucket sub-aggregations
// in `builtAggs` for `percentiles`, `percentile_ranks`, `boxplot`, and `median_absolute_deviation`.
func stripAndApplyExactQuantilesR61Search(
	aggRows []AggRow,
	aggs map[string]esast.AggSpec,
	builtAggs map[string]any,
	isES8 bool,
) ([]AggRow, error) {
	if len(aggRows) == 0 {
		return aggRows, nil
	}
	filtered := make([]AggRow, 0, len(aggRows))
	// rawByAggAndBucket[aggPath][parentBucketKey] = merged []float64 across shards/indices
	rawByAggAndBucket := make(map[string]map[string][]float64)
	rawBucketSeen := make(map[string]map[string]bool)

	for _, row := range aggRows {
		if !strings.HasPrefix(row.AggName, transpiler.RawValuesAggPrefix) {
			filtered = append(filtered, row)
			continue
		}
		aggPath := strings.TrimPrefix(row.AggName, transpiler.RawValuesAggPrefix)
		parentKey, vals, ok := transpiler.ParseCollectedFloatValues(row.BucketKey)
		if !ok {
			spec := resolveAggSpecByPath(aggs, aggPath)
			if !strings.Contains(row.BucketKey, "_vals:") && spec.Boxplot != nil {
				parentKey = row.BucketKey
				vals = []float64{row.Value}
			} else {
				continue
			}
		}
		if rawByAggAndBucket[aggPath] == nil {
			rawByAggAndBucket[aggPath] = make(map[string][]float64)
			rawBucketSeen[aggPath] = make(map[string]bool)
		}
		rawBucketSeen[aggPath][parentKey] = true
		if len(vals) > 0 {
			rawByAggAndBucket[aggPath][parentKey] = append(rawByAggAndBucket[aggPath][parentKey], vals...)
		}
	}

	if len(rawByAggAndBucket) == 0 || len(aggs) == 0 || len(builtAggs) == 0 {
		return filtered, nil
	}

	if err := applyExactQuantilesWalkR61Search("", "", aggs, builtAggs, rawByAggAndBucket, rawBucketSeen, isES8); err != nil {
		return filtered, err
	}
	return filtered, nil
}

func lookupRawValuesForBucketR61Search(
	valsByParent map[string][]float64,
	seenByParent map[string]bool,
	parentBucketKey string,
	bucketMap map[string]any,
) ([]float64, bool) {
	if len(seenByParent) == 0 {
		return nil, false
	}
	if seenByParent[parentBucketKey] {
		return valsByParent[parentBucketKey], true
	}
	var cands []string
	if bucketMap != nil {
		if k, hasK := bucketMap["key"]; hasK && k != nil {
			cands = append(cands, fmt.Sprintf("%v", k))
		}
		if kas, okS := bucketMap["key_as_string"].(string); okS && kas != "" {
			cands = append(cands, kas)
		}
	}
	for _, cand := range cands {
		if seenByParent[cand] {
			return valsByParent[cand], true
		}
		for pk := range seenByParent {
			if bucketKeysEquivalent(pk, cand) {
				return valsByParent[pk], true
			}
			if strings.HasSuffix(pk, "\x1f"+cand) {
				return valsByParent[pk], true
			}
		}
	}
	return nil, false
}

func lookupBuiltAggEntryR61Search(container map[string]any, aggName string) (string, map[string]any, bool) {
	if container == nil {
		return "", nil, false
	}
	if m, ok := container[aggName].(map[string]any); ok {
		return aggName, m, true
	}
	suffix := "#" + aggName
	for k, v := range container {
		if strings.HasSuffix(k, suffix) {
			if m, ok := v.(map[string]any); ok {
				return k, m, true
			}
		}
	}
	return "", nil, false
}

func applyExactQuantilesWalkR61Search(
	aggPrefix string,
	parentBucketKey string,
	aggs map[string]esast.AggSpec,
	container map[string]any,
	rawByAggAndBucket map[string]map[string][]float64,
	rawBucketSeen map[string]map[string]bool,
	isES8 bool,
) error {
	if len(aggs) == 0 || container == nil {
		return nil
	}
	aggNames := make([]string, 0, len(aggs))
	for k := range aggs {
		aggNames = append(aggNames, k)
	}
	sort.Strings(aggNames)

	for _, aggName := range aggNames {
		spec := aggs[aggName]
		fullPath := aggName
		if aggPrefix != "" {
			fullPath = aggPrefix + "." + aggName
		}
		outKey, aggObj, hasObj := lookupBuiltAggEntryR61Search(container, aggName)
		if !hasObj {
			continue
		}

		if seenMap := rawBucketSeen[fullPath]; len(seenMap) > 0 {
			vals, matched := lookupRawValuesForBucketR61Search(rawByAggAndBucket[fullPath], seenMap, parentBucketKey, container)
			if matched {
				updated, err := buildExactQuantileMetricObjectR61Search(spec, vals, isES8)
				if err != nil {
					return err
				}
				if updated != nil {
					container[outKey] = updated
					aggObj = updated
				}
			}
		} else if parentBucketKey != "" {
			// If parent bucket had 0 docs, SQL GROUP BY emitted no row for `parentBucketKey`; overwrite with empty exact structure!
			if dc, okDC := toFloat64(container["doc_count"]); okDC && dc == 0 {
				if _, hasAny := rawBucketSeen[fullPath]; hasAny {
					updated, err := buildExactQuantileMetricObjectR61Search(spec, nil, isES8)
					if err != nil {
						return err
					}
					if updated != nil {
						container[outKey] = updated
						aggObj = updated
					}
				}
			}
		}

		subAggs := spec.SubAggs()
		if len(subAggs) == 0 {
			continue
		}

		switch rawBuckets := aggObj["buckets"].(type) {
		case []map[string]any:
			for _, bMap := range rawBuckets {
				bKey := fmt.Sprintf("%v", bMap["key"])
				nextParentKey := bKey
				if parentBucketKey != "" {
					nextParentKey = parentBucketKey + "\x1f" + bKey
				}
				if err := applyExactQuantilesWalkR61Search(fullPath, nextParentKey, subAggs, bMap, rawByAggAndBucket, rawBucketSeen, isES8); err != nil {
					return err
				}
			}
			applyMovingPercentilesFromRawBucketsR65(fullPath, parentBucketKey, subAggs, rawBuckets, rawByAggAndBucket, rawBucketSeen, isES8)
		case []any:
			var mapBuckets []map[string]any
			for _, elem := range rawBuckets {
				bMap, okB := elem.(map[string]any)
				if !okB {
					continue
				}
				mapBuckets = append(mapBuckets, bMap)
				bKey := fmt.Sprintf("%v", bMap["key"])
				nextParentKey := bKey
				if parentBucketKey != "" {
					nextParentKey = parentBucketKey + "\x1f" + bKey
				}
				if err := applyExactQuantilesWalkR61Search(fullPath, nextParentKey, subAggs, bMap, rawByAggAndBucket, rawBucketSeen, isES8); err != nil {
					return err
				}
			}
			applyMovingPercentilesFromRawBucketsR65(fullPath, parentBucketKey, subAggs, mapBuckets, rawByAggAndBucket, rawBucketSeen, isES8)
		case map[string]any:
			bKeys := make([]string, 0, len(rawBuckets))
			for k := range rawBuckets {
				bKeys = append(bKeys, k)
			}
			sort.Strings(bKeys)
			for _, k := range bKeys {
				bMap, okB := rawBuckets[k].(map[string]any)
				if !okB {
					continue
				}
				nextParentKey := k
				if parentBucketKey != "" {
					nextParentKey = parentBucketKey + "\x1f" + k
				}
				if err := applyExactQuantilesWalkR61Search(fullPath, nextParentKey, subAggs, bMap, rawByAggAndBucket, rawBucketSeen, isES8); err != nil {
					return err
				}
			}
		default:
			// Single-bucket wrapper (`filter`, `global`, `nested`, `reverse_nested`, `sampler`, `diversified_sampler`, `missing`)
			if err := applyExactQuantilesWalkR61Search(fullPath, parentBucketKey, subAggs, aggObj, rawByAggAndBucket, rawBucketSeen, isES8); err != nil {
				return err
			}
		}
	}
	return nil
}

func applyMovingPercentilesFromRawBucketsR65(
	fullPath string,
	parentBucketKey string,
	subAggs map[string]esast.AggSpec,
	buckets []map[string]any,
	rawByAggAndBucket map[string]map[string][]float64,
	rawBucketSeen map[string]map[string]bool,
	isES8 bool,
) {
	if len(buckets) == 0 || len(subAggs) == 0 {
		return
	}
	subNames := make([]string, 0, len(subAggs))
	for k := range subAggs {
		subNames = append(subNames, k)
	}
	sort.Strings(subNames)
	for _, mpName := range subNames {
		spec := subAggs[mpName]
		mp := spec.MovingPercentiles
		if mp == nil {
			continue
		}
		targetName := firstBucketsPathSeg(mp.EffectivePath())
		targetPath := targetName
		if fullPath != "" {
			targetPath = fullPath + "." + targetName
		}
		seenMap := rawBucketSeen[targetPath]
		if len(seenMap) == 0 {
			continue
		}
		rawMap := rawByAggAndBucket[targetPath]
		targetPctSpec := subAggs[targetName].Percentiles
		percents := mp.EffectivePercents()
		if len(percents) == 0 && targetPctSpec != nil {
			percents = targetPctSpec.EffectivePercents()
		}
		if len(percents) == 0 {
			percents = []float64{1, 5, 25, 50, 75, 95, 99}
		}
		keyed := true
		if mp.Keyed != nil {
			keyed = *mp.Keyed
		} else if targetPctSpec != nil && targetPctSpec.Keyed != nil {
			keyed = *targetPctSpec.Keyed
		}
		win := mp.EffectiveWindow()
		shift := mp.EffectiveShift()
		bucketVals := make([][]float64, len(buckets))
		bucketValid := make([]bool, len(buckets))
		for i, bMap := range buckets {
			bKey := fmt.Sprintf("%v", bMap["key"])
			curPK := bKey
			if parentBucketKey != "" {
				curPK = parentBucketKey + "\x1f" + bKey
			}
			vals, matched := lookupRawValuesForBucketR61Search(rawMap, seenMap, curPK, bMap)
			if matched && len(vals) > 0 {
				bucketVals[i] = vals
				bucketValid[i] = true
			}
		}
		synthPct := &esast.PercentilesAggSpec{
			Percents: percents,
			Keyed:    &keyed,
			Format:   mp.Format,
		}
		if targetPctSpec != nil {
			synthPct.TDigest = targetPctSpec.TDigest
			synthPct.HDR = targetPctSpec.HDR
		}
		for i, bMap := range buckets {
			delete(bMap, mpName)
			endIdx := i - 1 + shift
			if endIdx >= len(buckets) {
				endIdx = len(buckets) - 1
			}
			if endIdx < 0 {
				continue
			}
			startIdx := endIdx + 1 - win
			if startIdx < 0 {
				startIdx = 0
			}
			var combined []float64
			for j := startIdx; j <= endIdx; j++ {
				if bucketValid[j] {
					combined = append(combined, bucketVals[j]...)
				}
			}
			if len(combined) == 0 {
				continue
			}
			if outObj, err := buildExactQuantileMetricObjectR61Search(esast.AggSpec{Percentiles: synthPct}, combined, isES8); err == nil && outObj != nil {
				bMap[mpName] = outObj
			}
		}
	}
}

func buildExactQuantileMetricObjectR61Search(spec esast.AggSpec, vals []float64, isES8 bool) (map[string]any, error) {
	switch {
	case spec.Percentiles != nil:
		pSpec := spec.Percentiles
		comp := 100.0
		if pSpec.TDigest != nil && pSpec.TDigest.Compression != nil && *pSpec.TDigest.Compression > 0 {
			comp = *pSpec.TDigest.Compression
		}
		useHDR := pSpec.HDR != nil
		sigDigits := pSpec.HDR.EffectiveSignificantDigits()
		percents := pSpec.EffectivePercents()
		pctMap, err := transpiler.ComputeESPercentilesWithVersion(vals, percents, comp, useHDR, sigDigits, isES8)
		if err != nil {
			if strings.Contains(err.Error(), "cannot be negative") {
				return nil, fmt.Errorf("illegal_argument_exception: %s", strings.TrimPrefix(err.Error(), "array_index_out_of_bounds_exception: "))
			}
			return nil, err
		}
		keyed := pSpec.Keyed == nil || *pSpec.Keyed
		if !keyed {
			arr := make([]map[string]any, 0, len(percents))
			for _, p := range percents {
				kStr := formatPercentileKeyStringR61Search(p)
				vAny := pctMap[kStr]
				entry := map[string]any{
					"key":   p,
					"value": vAny,
				}
				if pSpec.Format != "" && vAny != nil {
					if fv, ok := toFloat64(vAny); ok {
						entry["value_as_string"] = formatNumericWithDecimalPatternR61Search(fv, pSpec.Format)
					}
				}
				arr = append(arr, entry)
			}
			return map[string]any{"values": arr}, nil
		}
		if pSpec.Format != "" {
			strMap := make(map[string]any, len(pctMap))
			for k, v := range pctMap {
				if fv, ok := toFloat64(v); ok {
					strMap[k] = formatNumericWithDecimalPatternR61Search(fv, pSpec.Format)
				} else {
					strMap[k] = nil
				}
			}
			return map[string]any{
				"values":           pctMap,
				"values_as_string": strMap,
			}, nil
		}
		return map[string]any{"values": pctMap}, nil

	case spec.PercentileRanks != nil:
		prSpec := spec.PercentileRanks
		keyed := prSpec.Keyed == nil || *prSpec.Keyed
		res, err := transpiler.ComputeESPercentileRanks(vals, prSpec.Values, prSpec.HDR, keyed)
		if err != nil {
			if strings.Contains(err.Error(), "cannot be negative") {
				return nil, fmt.Errorf("illegal_argument_exception: %s", strings.TrimPrefix(err.Error(), "array_index_out_of_bounds_exception: "))
			}
			return nil, err
		}
		return map[string]any{"values": res}, nil

	case spec.Boxplot != nil:
		comp := 100.0
		if spec.Boxplot.Compression != nil && *spec.Boxplot.Compression > 0 {
			comp = *spec.Boxplot.Compression
		}
		bp := transpiler.ComputeESBoxplotWithExecutionHint(vals, comp, isES8, spec.Boxplot.ExecutionHint)
		ptrOrEmpty := func(p *float64) any {
			if p == nil {
				if isES8 {
					return "NaN"
				}
				return nil
			}
			return *p
		}
		return map[string]any{
			"min":   ptrOrEmpty(bp.Min),
			"max":   ptrOrEmpty(bp.Max),
			"q1":    ptrOrEmpty(bp.Q1),
			"q2":    ptrOrEmpty(bp.Q2),
			"q3":    ptrOrEmpty(bp.Q3),
			"lower": ptrOrEmpty(bp.Lower),
			"upper": ptrOrEmpty(bp.Upper),
		}, nil

	case spec.MedianAbsoluteDeviation != nil:
		comp := 1000.0
		if spec.MedianAbsoluteDeviation.Compression != nil && *spec.MedianAbsoluteDeviation.Compression > 0 {
			comp = *spec.MedianAbsoluteDeviation.Compression
		}
		mad := transpiler.ComputeESMedianAbsoluteDeviationWithVersion(vals, comp, isES8)
		if mad == nil {
			return map[string]any{"value": nil}, nil
		}
		return map[string]any{"value": *mad}, nil
	}
	return nil, nil
}

func formatPercentileKeyStringR61Search(p float64) string {
	s := strconv.FormatFloat(p, 'f', -1, 64)
	if !strings.Contains(s, ".") && !strings.ContainsAny(s, "eE") {
		s += ".0"
	}
	return s
}

func isSingleBucketAggSpecR61Search(spec esast.AggSpec) (string, bool) {
	switch {
	case spec.Filter != nil:
		return "filter", true
	case spec.Global != nil:
		return "global", true
	case spec.Nested != nil:
		return "nested", true
	case spec.ReverseNested != nil:
		return "reverse_nested", true
	case spec.Sampler != nil:
		return "sampler", true
	case spec.DiversifiedSampler != nil:
		return "diversified_sampler", true
	case spec.Missing != nil:
		return "missing", true
	}
	return "", false
}

func isMultiBucketParentAggSpecR61Search(spec esast.AggSpec) bool {
	return spec.Terms != nil || spec.CountedTerms != nil || spec.MultiTerms != nil || spec.RareTerms != nil ||
		spec.SignificantTerms != nil || spec.SignificantText != nil ||
		spec.Histogram != nil || spec.DateHistogram != nil ||
		spec.AutoDateHistogram != nil || spec.VariableWidthHistogram != nil ||
		spec.Range != nil || spec.DateRange != nil || spec.IPRange != nil ||
		spec.Filters != nil || spec.AdjacencyMatrix != nil || spec.Composite != nil ||
		spec.GeoDistance != nil || spec.GeohashGrid != nil || spec.GeotileGrid != nil ||
		spec.GeoHexGrid != nil || spec.CategorizeText != nil
}

func isChildMultiBucketPipelineAggSpecR61Search(spec esast.AggSpec) (string, bool) {
	switch {
	case spec.Derivative != nil:
		return "derivative", true
	case spec.MovingAvg != nil:
		return "moving_avg", true
	case spec.MovingFn != nil:
		return "moving_fn", true
	case spec.MovingPercentiles != nil:
		return "moving_percentiles", true
	case spec.CumulativeSum != nil:
		return "cumulative_sum", true
	case spec.CumulativeCardinality != nil:
		return "cumulative_cardinality", true
	case spec.SerialDiff != nil:
		return "serial_diff", true
	case spec.Normalize != nil:
		return "normalize", true
	case spec.BucketSort != nil:
		return "bucket_sort", true
	case spec.BucketSelector != nil:
		return "bucket_selector", true
	case spec.BucketScript != nil:
		return "bucket_script", true
	}
	return "", false
}

func isSiblingMultiBucketPipelineAggSpecR61Search(spec esast.AggSpec) (string, bool) {
	switch {
	case spec.AvgBucket != nil:
		return "avg_bucket", true
	case spec.SumBucket != nil:
		return "sum_bucket", true
	case spec.MinBucket != nil:
		return "min_bucket", true
	case spec.MaxBucket != nil:
		return "max_bucket", true
	case spec.StatsBucket != nil:
		return "stats_bucket", true
	case spec.ExtendedStatsBucket != nil:
		return "extended_stats_bucket", true
	case spec.PercentilesBucket != nil:
		return "percentiles_bucket", true
	}
	return "", false
}

func isMultiValueMetricAggSpecR61Search(spec esast.AggSpec) (string, bool) {
	switch {
	case spec.Stats != nil:
		return "stats", true
	case spec.ExtendedStats != nil:
		return "extended_stats", true
	case spec.MatrixStats != nil:
		return "matrix_stats", true
	case spec.Percentiles != nil:
		if len(spec.Percentiles.EffectivePercents()) != 1 {
			return "percentiles", true
		}
	case spec.PercentileRanks != nil:
		return "percentile_ranks", true
	case spec.Boxplot != nil:
		return "boxplot", true
	case spec.StatsBucket != nil:
		return "stats_bucket", true
	case spec.ExtendedStatsBucket != nil:
		return "extended_stats_bucket", true
	case spec.PercentilesBucket != nil:
		return "percentiles_bucket", true
	case spec.StringStats != nil:
		return "string_stats", true
	case spec.GeoBounds != nil:
		return "geo_bounds", true
	case spec.GeoCentroid != nil:
		return "geo_centroid", true
	case spec.TopHits != nil:
		return "top_hits", true
	}
	return "", false
}

func extractAllBucketsPathsFromSpecR61Search(spec esast.AggSpec) []string {
	var paths []string
	addAny := func(raw any) {
		switch v := raw.(type) {
		case string:
			if strings.TrimSpace(v) != "" {
				paths = append(paths, strings.TrimSpace(v))
			}
		case map[string]string:
			for _, p := range v {
				if strings.TrimSpace(p) != "" {
					paths = append(paths, strings.TrimSpace(p))
				}
			}
		case map[string]any:
			for _, p := range v {
				if s := strings.TrimSpace(fmt.Sprintf("%v", p)); s != "" {
					paths = append(paths, s)
				}
			}
		}
	}
	switch {
	case spec.Derivative != nil:
		addAny(spec.Derivative.BucketsPath)
	case spec.CumulativeSum != nil:
		addAny(spec.CumulativeSum.BucketsPath)
	case spec.CumulativeCardinality != nil:
		addAny(spec.CumulativeCardinality.BucketsPath)
	case spec.MovingAvg != nil:
		addAny(spec.MovingAvg.BucketsPath)
	case spec.MovingFn != nil:
		addAny(spec.MovingFn.BucketsPath)
	case spec.MovingPercentiles != nil:
		addAny(spec.MovingPercentiles.BucketsPath)
	case spec.SerialDiff != nil:
		addAny(spec.SerialDiff.BucketsPath)
	case spec.Normalize != nil:
		addAny(spec.Normalize.BucketsPath)
	case spec.BucketSelector != nil:
		addAny(spec.BucketSelector.BucketsPath)
	case spec.BucketScript != nil:
		addAny(spec.BucketScript.BucketsPath)
	case spec.AvgBucket != nil:
		addAny(spec.AvgBucket.BucketsPath)
	case spec.SumBucket != nil:
		addAny(spec.SumBucket.BucketsPath)
	case spec.MinBucket != nil:
		addAny(spec.MinBucket.BucketsPath)
	case spec.MaxBucket != nil:
		addAny(spec.MaxBucket.BucketsPath)
	case spec.StatsBucket != nil:
		addAny(spec.StatsBucket.BucketsPath)
	case spec.ExtendedStatsBucket != nil:
		addAny(spec.ExtendedStatsBucket.BucketsPath)
	case spec.PercentilesBucket != nil:
		addAny(spec.PercentilesBucket.BucketsPath)
	}
	return paths
}

// validatePipelineAndSamplerAggsR61Search enforces ES pipeline parent/path rules, `moving_fn` window/script rules,
// and `diversified_sampler.max_docs_per_value > 0`.
func validatePipelineAndSamplerAggsR61Search(aggs map[string]esast.AggSpec) (int, string, string) {
	if len(aggs) == 0 {
		return 0, "", ""
	}
	return validatePipelineAggTreeR61Search(aggs, "root", false, false, false)
}

func validatePipelineAggTreeR61Search(
	aggs map[string]esast.AggSpec,
	parentKind string,
	parentIsSingleBucket bool,
	parentIsMultiBucket bool,
	hasAncestorMultiBucket bool,
) (int, string, string) {
	names := make([]string, 0, len(aggs))
	for k := range aggs {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		spec := aggs[name]

		// Validate `random_sampler`: cannot sample `time_series` sub-aggregation
		if spec.RandomSampler != nil {
			for subName, subSpec := range spec.SubAggs() {
				if subSpec.TimeSeries != nil {
					return http.StatusBadRequest,
						"illegal_argument_exception",
						fmt.Sprintf("[random_sampler] aggregation [%s] does not support sampling [time_series] aggregation [%s]", name, subName)
				}
			}
		}

		// Validate `moving_fn`: requires `window > 0` and non-empty `script`
		if spec.MovingFn != nil {
			if spec.MovingFn.Window <= 0 {
				return http.StatusBadRequest,
					"illegal_argument_exception",
					fmt.Sprintf("[window] must be a positive, non-zero integer in moving_fn aggregation [%s]", name)
			}
			src, _ := extractScriptSourceAndParams(spec.MovingFn.Script)
			if src == "" {
				if id, okID := extractStoredScriptIDRound61(spec.MovingFn.Script); !okID || id == "" {
					return http.StatusBadRequest,
						"illegal_argument_exception",
						fmt.Sprintf("[script] must be non-empty in moving_fn aggregation [%s]", name)
				}
			}
		}

		// Validate `diversified_sampler`: `max_docs_per_value` must be > 0 (0 in programmatic struct means omitted -> default 1)
		if spec.DiversifiedSampler != nil {
			if spec.DiversifiedSampler.MaxDocsPerValue < 0 {
				return http.StatusBadRequest,
					"illegal_argument_exception",
					fmt.Sprintf("[max_docs_per_value] must be positive in diversified_sampler aggregation [%s]", name)
			}
		}

		// Reject single-bucket parent (`filter`, `global`, `nested`, `reverse_nested`, `sampler`, `diversified_sampler`, `missing`)
		// when child is ANY multi-bucket pipeline agg (child OR sibling pipeline agg directly targeting single bucket!).
		if pipeType, isChildPipe := isChildMultiBucketPipelineAggSpecR61Search(spec); isChildPipe {
			allowSiblingBucketScript := false
			if pipeType == "bucket_script" {
				bps := extractAllBucketsPathsFromSpecR61Search(spec)
				if len(bps) > 0 {
					allSiblingPipe := true
					for _, bp := range bps {
						head := firstSegmentOfBucketsPathR61Search(bp)
						targetSpec, ok := aggs[head]
						if !ok {
							allSiblingPipe = false
							break
						}
						if _, isSib := isSiblingMultiBucketPipelineAggSpecR61Search(targetSpec); !isSib && targetSpec.BucketScript == nil {
							allSiblingPipe = false
							break
						}
					}
					allowSiblingBucketScript = allSiblingPipe
				}
			}
			if pipeType != "bucket_script" || (!allowSiblingBucketScript && !parentIsMultiBucket && !hasAncestorMultiBucket) {
				if parentKind == "root" {
					if pipeType == "derivative" || pipeType == "moving_fn" || pipeType == "moving_percentiles" || pipeType == "moving_avg" {
						return http.StatusBadRequest,
							"action_request_validation_exception",
							fmt.Sprintf("Validation Failed: 1: %s aggregation [%s] must have a histogram, date_histogram or auto_date_histogram as parent but doesn't have a parent;", pipeType, name)
					}
					return http.StatusBadRequest,
						"action_request_validation_exception",
						fmt.Sprintf("Validation Failed: 1: %s aggregation [%s] must be declared inside of another aggregation;", pipeType, name)
				}
				if parentIsSingleBucket || !parentIsMultiBucket {
					return http.StatusBadRequest,
						"action_request_validation_exception",
						fmt.Sprintf("Validation Failed: 1: %s aggregation [%s] must have a multi-bucket aggregation as parent, not [%s];", pipeType, name, parentKind)
				}
				if pipeType == "moving_percentiles" && parentKind != "histogram" && parentKind != "date_histogram" && parentKind != "auto_date_histogram" {
					return http.StatusBadRequest,
						"action_request_validation_exception",
						fmt.Sprintf("Validation Failed: 1: moving_percentiles aggregation [%s] must have a histogram, date_histogram or auto_date_histogram as parent, got [%s];", name, parentKind)
				}
			}
		}
		if spec.BucketSort != nil {
			if len(spec.BucketSort.Sort) == 0 && spec.BucketSort.Size == nil && spec.BucketSort.From == nil {
				return http.StatusBadRequest,
					"illegal_argument_exception",
					fmt.Sprintf("[%s] is configured to perform nothing. Please set either of [sort, size, from] to use bucket_sort", name)
			}
			for _, sSpec := range spec.BucketSort.Sort {
				sf := strings.TrimSpace(sSpec.Entry.Field)
				if sf == "" || sf == "_key" || sf == "key" || sf == "_count" || sf == "doc_count" ||
					strings.HasPrefix(sf, "_key.") || strings.HasPrefix(sf, "key.") {
					continue
				}
				head := firstSegmentOfBucketsPathR61Search(sf)
				if _, ok := aggs[head]; !ok {
					return http.StatusBadRequest,
						"action_request_validation_exception",
						fmt.Sprintf("Validation Failed: 1: No aggregation found for path [%s];", sf)
				}
			}
		}
		if sibPipeType, isSibPipe := isSiblingMultiBucketPipelineAggSpecR61Search(spec); isSibPipe {
			if parentIsSingleBucket {
				// Sibling pipeline agg inside a single-bucket agg is ONLY valid if its `buckets_path` starts with a sibling multi-bucket agg!
				bps := extractAllBucketsPathsFromSpecR61Search(spec)
				for _, bp := range bps {
					head := firstSegmentOfBucketsPathR61Search(bp)
					if targetSpec, ok := aggs[head]; !ok || !isMultiBucketParentAggSpecR61Search(targetSpec) {
						return http.StatusBadRequest,
							"action_request_validation_exception",
							fmt.Sprintf("Validation Failed: 1: %s aggregation [%s] inside single-bucket [%s] must reference a multi-bucket aggregation in buckets_path [%s];", sibPipeType, name, parentKind, bp)
					}
				}
			}
		}

		// Validate `buckets_path` against referencing a multi-value metric (`stats`, `extended_stats`, `matrix_stats`, `percentiles`, `percentile_ranks`, `boxplot`) without a sub-metric selector!
		if spec.BucketScript == nil && spec.BucketSelector == nil && spec.MovingPercentiles == nil {
			for _, bp := range extractAllBucketsPathsFromSpecR61Search(spec) {
				if invalidMetric, bad := bucketsPathTargetsWholeMultiValueMetricR61Search(aggs, bp); bad {
					return http.StatusBadRequest,
						"illegal_argument_exception",
						fmt.Sprintf("buckets_path must reference either a number value or a single value numeric metric aggregation, but [%s] contains multiple values. Please specify which to use.", invalidMetric)
				}
			}
		}

		subAggs := spec.SubAggs()
		if len(subAggs) > 0 {
			sbKind, isSB := isSingleBucketAggSpecR61Search(spec)
			isMB := isMultiBucketParentAggSpecR61Search(spec)
			childParentKind := name
			switch {
			case isSB:
				childParentKind = sbKind
			case spec.Histogram != nil:
				childParentKind = "histogram"
			case spec.DateHistogram != nil:
				childParentKind = "date_histogram"
			case spec.AutoDateHistogram != nil:
				childParentKind = "auto_date_histogram"
			case spec.VariableWidthHistogram != nil:
				childParentKind = "variable_width_histogram"
			case spec.EffectiveTerms() != nil:
				childParentKind = "terms"
			case spec.CountedTerms != nil:
				childParentKind = "counted_terms"
			case spec.RareTerms != nil:
				childParentKind = "rare_terms"
			case spec.MultiTerms != nil:
				childParentKind = "multi_terms"
			case spec.Range != nil:
				childParentKind = "range"
			case spec.DateRange != nil:
				childParentKind = "date_range"
			case spec.IPRange != nil:
				childParentKind = "ip_range"
			case spec.Filters != nil:
				childParentKind = "filters"
			case spec.AdjacencyMatrix != nil:
				childParentKind = "adjacency_matrix"
			case spec.Composite != nil:
				childParentKind = "composite"
			case spec.GeoDistance != nil:
				childParentKind = "geo_distance"
			case spec.GeohashGrid != nil:
				childParentKind = "geohash_grid"
			case spec.GeotileGrid != nil:
				childParentKind = "geotile_grid"
			case spec.GeoHexGrid != nil:
				childParentKind = "geo_hex_grid"
			case spec.IPPrefix != nil:
				childParentKind = "ip_prefix"
			case spec.TimeSeries != nil:
				childParentKind = "time_series"
			}
			if status, errT, errR := validatePipelineAggTreeR61Search(subAggs, childParentKind, isSB, isMB, hasAncestorMultiBucket || isMB); status != 0 {
				return status, errT, errR
			}
		}
	}
	return 0, "", ""
}

func firstSegmentOfBucketsPathR61Search(bp string) string {
	return firstBucketsPathSeg(bp)
}

func bucketsPathTargetsWholeMultiValueMetricR61Search(siblingAggs map[string]esast.AggSpec, bp string) (string, bool) {
	s := strings.TrimSpace(bp)
	if s == "" || s == "_count" || s == "_key" || s == "doc_count" {
		return "", false
	}
	// Walk path segments separated by `>` or `.` while keeping `[99.0]` sub-metric selectors attached or split.
	// If we reach a multi-value metric agg AND there are NO remaining sub-metric segments (`avg`, `50.0`, `[50.0]`, etc.), it is invalid!
	currAggs := siblingAggs
	rawSegs := normalizeBucketsPath(s)
	for idx, seg := range rawSegs {
		spec, exists := currAggs[seg]
		if !exists {
			// Might be a keyed bucket key on a `filters`/`range` agg; continue if previous container had subAggs
			continue
		}
		if _, isMV := isMultiValueMetricAggSpecR61Search(spec); isMV {
			if idx == len(rawSegs)-1 {
				return seg, true
			}
			return "", false
		}
		sub := spec.SubAggs()
		if len(sub) > 0 {
			currAggs = sub
		} else {
			break
		}
	}
	return "", false
}

var reMovingFunctionsCallR61Search = regexp.MustCompile(`MovingFunctions\s*\.\s*([A-Za-z0-9_]+)\s*\(`)

// evalMovingFnWindowR61Search evaluates an Elasticsearch `moving_fn` window (`MovingFunctions.*` or Painless `values` script),
// returning `nil` (`null` in JSON) on empty `windowVals` for `min`, `max`, `unweightedAvg`, `linearWeightedAvg`, `ewma`, `holt`, `holtWinters`, `stdDev`
// (and `0.0` for `MovingFunctions.sum([])`), matching `MovingFunctions.java` and `moving_fn.yml`.
func evalMovingFnWindowR61Search(windowVals []float64, spec *esast.MovingAvgAggSpec) (any, error) {
	if spec == nil {
		return nil, fmt.Errorf("illegal_argument_exception: [moving_fn] specification is nil")
	}
	src, params := extractScriptSourceAndParams(spec.Script)
	if strings.TrimSpace(src) == "" {
		return nil, fmt.Errorf("illegal_argument_exception: [moving_fn] requires non-empty [script]")
	}

	rewritten, deferredErr, err := rewriteMovingFunctionsCallsR61Search(src, windowVals, params)
	if err != nil {
		return nil, err
	}

	// Fast-path: if the entire expression reduced to a single literal or `NaN`
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rewritten), ";"))
	trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "return "))
	if trimmed == "(__MOVING_FN_DEFERRED_ERR__)" || trimmed == "__MOVING_FN_DEFERRED_ERR__" {
		if deferredErr != nil {
			return nil, deferredErr
		}
		return nil, fmt.Errorf("illegal_argument_exception: invalid moving_fn evaluation")
	}
	if trimmed == "__MOVING_FN_NAN__" || trimmed == "(__MOVING_FN_NAN__)" || trimmed == "Double.NaN" || trimmed == "Float.NaN" {
		return nil, nil
	}
	if fv, parseErr := strconv.ParseFloat(trimmed, 64); parseErr == nil {
		if math.IsNaN(fv) || math.IsInf(fv, 0) {
			return nil, nil
		}
		return fv, nil
	}

	// Evaluate via Painless runtime with `values` bound as `[]any` (`values.length` / `values.size()` / indexing)
	evalParams := make(map[string]any, len(params)+3)
	for k, v := range params {
		evalParams[k] = v
	}
	valsAny := make([]any, len(windowVals))
	for i, v := range windowVals {
		valsAny[i] = v
	}
	evalParams["values"] = valsAny
	evalParams["__MOVING_FN_NAN__"] = math.NaN()
	evalParams["__MOVING_FN_DEFERRED_ERR__"] = "__MOVING_FN_DEFERRED_ERR_SENTINEL__"

	scriptToRun := injectImplicitReturnInIfBlockR61Search(rewritten)
	res, evalErr := painless.Eval(map[string]any{}, scriptToRun, evalParams)
	if evalErr != nil {
		if deferredErr != nil {
			return nil, deferredErr
		}
		return nil, evalErr
	}
	if sVal, isStr := res.(string); isStr && sVal == "__MOVING_FN_DEFERRED_ERR_SENTINEL__" {
		if deferredErr != nil {
			return nil, deferredErr
		}
		return nil, fmt.Errorf("illegal_argument_exception: invalid moving_fn evaluation")
	}
	if res == nil {
		// In Java MovingFunctionScript, an `if (...) { ... }` block with no `else` returns `0.0` (`moving_fn.yml:445-452`) unless script explicitly returned `null`.
		if strings.HasPrefix(strings.TrimSpace(src), "if") && !strings.Contains(src, "return null") {
			return 0.0, nil
		}
		return nil, nil
	}
	switch tv := res.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return nil, nil
		}
		return tv, nil
	case float32:
		f := float64(tv)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, nil
		}
		return f, nil
	case int:
		return float64(tv), nil
	case int64:
		return float64(tv), nil
	case json.Number:
		if fv, errF := tv.Float64(); errF == nil {
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				return nil, nil
			}
			return fv, nil
		}
	}
	return nil, nil
}

func injectImplicitReturnInIfBlockR61Search(script string) string {
	s := strings.TrimSpace(script)
	if strings.Contains(s, "return") || !strings.HasPrefix(s, "if") || !strings.HasSuffix(s, "}") {
		return script
	}
	openBrace := strings.IndexByte(s, '{')
	closeBrace := strings.LastIndexByte(s, '}')
	if openBrace < 0 || closeBrace <= openBrace {
		return script
	}
	inner := strings.TrimSpace(s[openBrace+1 : closeBrace])
	if inner == "" || strings.ContainsAny(inner, "{}") {
		return script
	}
	if semiIdx := strings.LastIndexByte(inner, ';'); semiIdx >= 0 && semiIdx < len(inner)-1 {
		prefix := inner[:semiIdx+1]
		lastExpr := strings.TrimSpace(inner[semiIdx+1:])
		if lastExpr != "" {
			return s[:openBrace+1] + " " + prefix + " return " + lastExpr + "; }"
		}
	}
	inner = strings.TrimSuffix(inner, ";")
	return s[:openBrace+1] + " return " + inner + "; }"
}

func rewriteMovingFunctionsCallsR61Search(src string, windowVals []float64, params map[string]any) (string, error, error) {
	cur := src
	var deferredErr error
	for iter := 0; iter < 32; iter++ {
		locs := reMovingFunctionsCallR61Search.FindAllStringSubmatchIndex(cur, -1)
		if len(locs) == 0 {
			return cur, deferredErr, nil
		}
		// Replace innermost call first (rightmost match so nested calls like `stdDev(values, unweightedAvg(values))` resolve cleanly!)
		loc := locs[len(locs)-1]
		callStart := loc[0]
		openParen := loc[1] - 1
		fnName := cur[loc[2]:loc[3]]
		closeParen := findMatchingParenInScriptR61Search(cur, openParen)
		if closeParen < 0 {
			return "", nil, fmt.Errorf("script_exception: unbalanced parentheses in MovingFunctions.%s", fnName)
		}
		argStr := cur[openParen+1 : closeParen]
		args := splitTopLevelArgs(argStr)
		val, err := evalSingleMovingFunctionsBuiltinR61Search(fnName, args, windowVals, params)
		var repl string
		if err != nil {
			// If call is guarded by an `if (...)` condition (e.g. `if (values.length > 4) { MovingFunctions.holtWinters(...) }`),
			// defer the window-length runtime error until Painless actually enters the branch!
			if strings.Contains(err.Error(), "HoltWinters requires at least") && strings.Contains(cur, "if") {
				deferredErr = err
				repl = "__MOVING_FN_DEFERRED_ERR__"
			} else {
				return "", nil, err
			}
		} else if math.IsNaN(val) || math.IsInf(val, 0) {
			repl = "__MOVING_FN_NAN__"
		} else {
			repl = strconv.FormatFloat(val, 'g', 17, 64)
			if !strings.ContainsAny(repl, ".eE") {
				repl += ".0"
			}
		}
		cur = cur[:callStart] + "(" + repl + ")" + cur[closeParen+1:]
	}
	return cur, deferredErr, nil
}

func findMatchingParenInScriptR61Search(s string, openIdx int) int {
	depth := 0
	inQuote := byte(0)
	for i := openIdx; i < len(s); i++ {
		ch := s[i]
		if inQuote != 0 {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			inQuote = ch
			continue
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func resolveMovingFnNumericArgR61Search(raw string, params map[string]any) (float64, error) {
	s := strings.TrimSpace(raw)
	for strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			break
		}
		s = inner
	}
	if s == "__MOVING_FN_NAN__" || s == "Double.NaN" {
		return math.NaN(), nil
	}
	sClean := strings.TrimSuffix(strings.TrimSuffix(s, "f"), "F")
	sClean = strings.TrimSuffix(strings.TrimSuffix(sClean, "d"), "D")
	if fv, err := strconv.ParseFloat(strings.TrimSpace(sClean), 64); err == nil {
		return fv, nil
	}
	if params != nil {
		pKey := strings.TrimPrefix(s, "params.")
		pKey = strings.Trim(strings.TrimSuffix(strings.TrimPrefix(pKey, "params["), "]"), "'\"")
		if v, ok := params[pKey]; ok {
			if fv, okF := toFloat64(v); okF {
				return fv, nil
			}
		}
	}
	// Evaluate simple arithmetic expression via Painless
	if fv, ok, err := painless.EvalNumber(map[string]any{}, s, params); err == nil && ok {
		return fv, nil
	}
	return 0, fmt.Errorf("illegal_argument_exception: invalid numeric argument [%s] in MovingFunctions", raw)
}

func resolveMovingFnBoolArgR61Search(raw string, params map[string]any) (bool, error) {
	s := strings.TrimSpace(raw)
	switch strings.ToLower(s) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	if params != nil {
		pKey := strings.TrimPrefix(s, "params.")
		if b, ok := params[pKey].(bool); ok {
			return b, nil
		}
	}
	return false, fmt.Errorf("illegal_argument_exception: invalid boolean argument [%s] in MovingFunctions", raw)
}

func evalSingleMovingFunctionsBuiltinR61Search(fnName string, args []string, values []float64, params map[string]any) (float64, error) {
	switch fnName {
	case "sum":
		var sum float64
		for _, v := range values {
			sum += v
		}
		return sum, nil

	case "min":
		if len(values) == 0 {
			return math.NaN(), nil
		}
		res := values[0]
		for _, v := range values[1:] {
			if v < res {
				res = v
			}
		}
		return res, nil

	case "max":
		if len(values) == 0 {
			return math.NaN(), nil
		}
		res := values[0]
		for _, v := range values[1:] {
			if v > res {
				res = v
			}
		}
		return res, nil

	case "unweightedAvg":
		if len(values) == 0 {
			return math.NaN(), nil
		}
		var sum float64
		for _, v := range values {
			sum += v
		}
		return sum / float64(len(values)), nil

	case "linearWeightedAvg":
		if len(values) == 0 {
			return math.NaN(), nil
		}
		// Matches ES `MovingFunctions.linearWeightedAvg`: `int total = 1; for (i=0..n-1) { total += i+1; sum += values[i]*(i+1); } return sum / total;`
		total := 1.0
		var sum float64
		for i, v := range values {
			w := float64(i + 1)
			sum += v * w
			total += w
		}
		return sum / total, nil

	case "stdDev":
		if len(args) < 2 {
			return 0, fmt.Errorf("illegal_argument_exception: MovingFunctions.stdDev requires (values, avg)")
		}
		if len(values) == 0 {
			return math.NaN(), nil
		}
		avg, err := resolveMovingFnNumericArgR61Search(args[1], params)
		if err != nil {
			return 0, err
		}
		if math.IsNaN(avg) {
			return math.NaN(), nil
		}
		var variance float64
		for _, v := range values {
			d := v - avg
			variance += d * d
		}
		return math.Sqrt(variance / float64(len(values))), nil

	case "ewma":
		if len(args) < 2 {
			return 0, fmt.Errorf("illegal_argument_exception: MovingFunctions.ewma requires (values, alpha)")
		}
		alpha, err := resolveMovingFnNumericArgR61Search(args[1], params)
		if err != nil {
			return 0, err
		}
		if alpha < 0.0 || alpha > 1.0 {
			return 0, fmt.Errorf("illegal_argument_exception: alpha must be in [0.0, 1.0], got [%v]", alpha)
		}
		if len(values) == 0 {
			return math.NaN(), nil
		}
		s := values[0]
		for i := 1; i < len(values); i++ {
			s = alpha*values[i] + (1.0-alpha)*s
		}
		return s, nil

	case "holt":
		if len(args) < 3 {
			return 0, fmt.Errorf("illegal_argument_exception: MovingFunctions.holt requires (values, alpha, beta)")
		}
		alpha, err := resolveMovingFnNumericArgR61Search(args[1], params)
		if err != nil {
			return 0, err
		}
		beta, err := resolveMovingFnNumericArgR61Search(args[2], params)
		if err != nil {
			return 0, err
		}
		if alpha < 0.0 || alpha > 1.0 || beta < 0.0 || beta > 1.0 {
			return 0, fmt.Errorf("illegal_argument_exception: alpha and beta must be in [0.0, 1.0]")
		}
		if len(values) == 0 {
			return math.NaN(), nil
		}
		s := values[0]
		b := 0.0
		for i := 1; i < len(values); i++ {
			oldS := s
			s = alpha*values[i] + (1.0-alpha)*(oldS+b)
			b = beta*(s-oldS) + (1.0-beta)*b
		}
		return s, nil

	case "holtWinters":
		if len(args) < 6 {
			return 0, fmt.Errorf("illegal_argument_exception: MovingFunctions.holtWinters requires (values, alpha, beta, gamma, period, mult)")
		}
		alpha, err := resolveMovingFnNumericArgR61Search(args[1], params)
		if err != nil {
			return 0, err
		}
		beta, err := resolveMovingFnNumericArgR61Search(args[2], params)
		if err != nil {
			return 0, err
		}
		gamma, err := resolveMovingFnNumericArgR61Search(args[3], params)
		if err != nil {
			return 0, err
		}
		periodF, err := resolveMovingFnNumericArgR61Search(args[4], params)
		if err != nil {
			return 0, err
		}
		mult, err := resolveMovingFnBoolArgR61Search(args[5], params)
		if err != nil {
			return 0, err
		}
		period := int(periodF)
		if period <= 0 {
			return 0, fmt.Errorf("illegal_argument_exception: period must be > 0 in MovingFunctions.holtWinters")
		}
		if len(values) == 0 {
			return math.NaN(), nil
		}
		if len(values) < 2*period {
			return 0, fmt.Errorf("illegal_argument_exception: HoltWinters requires at least [2 * period] = [%d] values, got [%d]", 2*period, len(values))
		}
		return computeESHoltWintersR61Search(values, alpha, beta, gamma, period, mult), nil

	default:
		return 0, fmt.Errorf("illegal_argument_exception: unknown MovingFunctions method [%s]", fnName)
	}
}

func computeESHoltWintersR61Search(values []float64, alpha, beta, gamma float64, period int, mult bool) float64 {
	// Matches Elasticsearch `MovingFunctions.singleHoltWinters` (`moving_fn.yml:425-454`):
	var sumTwoPeriods float64
	for i := 0; i < 2*period; i++ {
		sumTwoPeriods += values[i]
	}
	level := sumTwoPeriods / float64(2*period)

	var trendSum float64
	for i := 0; i < period; i++ {
		trendSum += (values[period+i] - values[i]) / float64(period)
	}
	trend := trendSum / float64(period)

	numPeriods := (len(values) + period - 1) / period
	periodAvgs := make([]float64, numPeriods)
	for j := 0; j < numPeriods; j++ {
		var ps float64
		for i := 0; i < period; i++ {
			idx := j*period + i
			if idx < len(values) {
				ps += values[idx]
			}
		}
		periodAvgs[j] = ps / float64(period)
	}
	seasonal := make([]float64, period)
	for i := 0; i < period; i++ {
		var ss float64
		for j := 0; j < numPeriods; j++ {
			idx := j*period + i
			var v float64
			if idx < len(values) {
				v = values[idx]
			}
			if mult {
				if periodAvgs[j] != 0 {
					ss += v / periodAvgs[j]
				} else {
					ss += 1.0
				}
			} else {
				ss += v - periodAvgs[j]
			}
		}
		seasonal[i] = ss / float64(numPeriods)
	}

	for i := 1; i < len(values); i++ {
		seasonIdx := i % period
		oldLevel := level
		oldSeason := seasonal[seasonIdx]
		if mult {
			denom := oldSeason
			if denom == 0 {
				denom = 1.0
			}
			level = alpha*(values[i]/denom) + (1.0-alpha)*(oldLevel+trend)
			trend = beta*(level-oldLevel) + (1.0-beta)*trend
			if level != 0 {
				seasonal[seasonIdx] = gamma*(values[i]/level) + (1.0-gamma)*oldSeason
			}
		} else {
			level = alpha*(values[i]-oldSeason) + (1.0-alpha)*(oldLevel+trend)
			trend = beta*(level-oldLevel) + (1.0-beta)*trend
			seasonal[seasonIdx] = gamma*(values[i]-level) + (1.0-gamma)*oldSeason
		}
	}
	return level
}

// normalizeTypedKeysForPipelineLookupR61Search recursively returns a view of `aggsOut` with `<type>#`
// aggregation key prefixes stripped so pipeline `buckets_path` lookups succeed even when `typed_keys` is active.
func normalizeTypedKeysForPipelineLookupR61Search(aggsOut map[string]any) map[string]any {
	if aggsOut == nil {
		return nil
	}
	out := make(map[string]any, len(aggsOut))
	for k, v := range aggsOut {
		cleanKey := k
		if hashIdx := strings.IndexByte(k, '#'); hashIdx > 0 {
			cleanKey = k[hashIdx+1:]
		}
		out[cleanKey] = normalizeTypedKeysValueR61Search(v)
	}
	return out
}

func normalizeTypedKeysValueR61Search(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		// Do NOT strip `#` inside `buckets` map keys (which are user bucket keys, not typed agg names!)
		out := make(map[string]any, len(tv))
		for k, sub := range tv {
			if k == "buckets" {
				switch bv := sub.(type) {
				case []map[string]any:
					nb := make([]map[string]any, len(bv))
					for i, bm := range bv {
						nb[i] = normalizeTypedKeysForPipelineLookupR61Search(bm)
					}
					out["buckets"] = nb
				case []any:
					nb := make([]any, len(bv))
					for i, item := range bv {
						if bm, ok := item.(map[string]any); ok {
							nb[i] = normalizeTypedKeysForPipelineLookupR61Search(bm)
						} else {
							nb[i] = item
						}
					}
					out["buckets"] = nb
				case map[string]any:
					nb := make(map[string]any, len(bv))
					for bk, bItem := range bv {
						if bm, ok := bItem.(map[string]any); ok {
							nb[bk] = normalizeTypedKeysForPipelineLookupR61Search(bm)
						} else {
							nb[bk] = bItem
						}
					}
					out["buckets"] = nb
				default:
					out["buckets"] = sub
				}
				continue
			}
			if k == "hits" || k == "values" || k == "values_as_string" || k == "meta" {
				out[k] = sub
				continue
			}
			cleanK := k
			if hashIdx := strings.IndexByte(k, '#'); hashIdx > 0 {
				cleanK = k[hashIdx+1:]
			}
			out[cleanK] = normalizeTypedKeysValueR61Search(sub)
		}
		return out
	default:
		return v
	}
}

// evaluateNestedTopHitsAggR61Search evaluates a `top_hits` sub-aggregation inside a `nested` aggregation
// over matched child objects (`_nested: {"field": nestedPath, "offset": childIdx}`) rather than whole parent documents.
func evaluateNestedTopHitsAggR61Search(
	nestedPath string,
	parentHits []HitRow,
	parentFilter *esast.Query,
	topHitsSpec *esast.TopHitsAggSpec,
	idxSchema *schema.IndexSchema,
) map[string]any {
	if topHitsSpec == nil {
		topHitsSpec = &esast.TopHitsAggSpec{}
	}
	nestedPath = strings.TrimSpace(nestedPath)
	nestedSegs := strings.Split(nestedPath, ".")
	nestedEvalSchema := deriveNestedEvalSchema(idxSchema, nestedPath)

	type nestedChildCandR61Search struct {
		parent HitRow
		child  map[string]any
		offset int
		score  float64
	}

	var cands []nestedChildCandR61Search
	for _, ph := range parentHits {
		var pDoc map[string]any
		src := ph.EffectiveSource()
		if len(src) > 0 {
			dec := json.NewDecoder(bytes.NewReader(src))
			dec.UseNumber()
			_ = dec.Decode(&pDoc)
		}
		if pDoc == nil {
			continue
		}
		pSchema := ph.Schema
		if pSchema == nil {
			pSchema = idxSchema
		}
		nSchema := nestedEvalSchema
		if ph.Schema != nil && ph.Schema != idxSchema {
			nSchema = deriveNestedEvalSchema(ph.Schema, nestedPath)
		}

		children := extractNestedChildMapsPreservingOffsetsR61Search(pDoc, nestedPath)
		for offset, ch := range children {
			if ch == nil {
				continue
			}
			elemDoc := buildSingleNestedElementDoc(nestedSegs, ch)
			if parentFilter != nil && !evalBranchMatchesDoc(nSchema, elemDoc, parentFilter) {
				continue
			}
			sc := ph.Score
			if parentFilter != nil {
				sc = scoreNonScriptClauseOnDoc(nSchema, elemDoc, parentFilter)
				if sc == 0 {
					sc = 1.0
				}
			} else if sc == 0 && ph.Query == nil {
				sc = 1.0
			}
			cands = append(cands, nestedChildCandR61Search{
				parent: ph,
				child:  ch,
				offset: offset,
				score:  sc,
			})
			_ = pSchema
		}
	}

	if len(cands) > 1 {
		if len(topHitsSpec.Sort) > 0 {
			sort.SliceStable(cands, func(i, j int) bool {
				bI, _ := json.Marshal(buildSingleNestedElementDoc(nestedSegs, cands[i].child))
				bJ, _ := json.Marshal(buildSingleNestedElementDoc(nestedSegs, cands[j].child))
				hrI := HitRow{ID: cands[i].parent.ID, Index: cands[i].parent.Index, Score: cands[i].score, Source: bI, Schema: nestedEvalSchema}
				hrJ := HitRow{ID: cands[j].parent.ID, Index: cands[j].parent.Index, Score: cands[j].score, Source: bJ, Schema: nestedEvalSchema}
				if cmp := compareHitRowsBySortWithSchemas(hrI, hrJ, topHitsSpec.Sort, nestedEvalSchema, nestedEvalSchema); cmp != 0 {
					return cmp < 0
				}
				if cands[i].parent.ID != cands[j].parent.ID {
					return cands[i].parent.ID < cands[j].parent.ID
				}
				return cands[i].offset < cands[j].offset
			})
		} else {
			sort.SliceStable(cands, func(i, j int) bool {
				if cands[i].score != cands[j].score {
					return cands[i].score > cands[j].score
				}
				if cands[i].parent.ID != cands[j].parent.ID {
					return cands[i].parent.ID < cands[j].parent.ID
				}
				return cands[i].offset < cands[j].offset
			})
		}
	}

	totalMatched := int64(len(cands))
	trackScores := topHitsSpec.TrackScores != nil && *topHitsSpec.TrackScores
	nullifyScore := len(topHitsSpec.Sort) > 0 && !sortSpecsUseScore(topHitsSpec.Sort) && !trackScores

	var maxScoreAny any
	if !nullifyScore && len(cands) > 0 {
		best := cands[0].score
		for _, c := range cands[1:] {
			if c.score > best {
				best = c.score
			}
		}
		maxScoreAny = best
	}

	from := topHitsSpec.EffectiveFrom()
	size := topHitsSpec.EffectiveSize()
	var paged []nestedChildCandR61Search
	if from < len(cands) {
		end := from + size
		if end > len(cands) {
			end = len(cands)
		}
		paged = cands[from:end]
	}

	defaultIdx := ""
	if idxSchema != nil {
		defaultIdx = idxSchema.IndexName
	}

	hitMaps := make([]map[string]any, 0, len(paged))
	for _, c := range paged {
		hitIdx := c.parent.Index
		if hitIdx == "" {
			hitIdx = defaultIdx
		}
		var scoreVal any = c.score
		if nullifyScore {
			scoreVal = nil
		}
		hm := map[string]any{
			"_index": hitIdx,
			"_id":    c.parent.ID,
			"_nested": map[string]any{
				"field":  nestedPath,
				"offset": c.offset,
			},
			"_score": scoreVal,
		}
		if c.parent.Routing != "" {
			hm["_routing"] = c.parent.Routing
		}
		thFlags := extractTopHitsFlagsFromScopeR63(c.parent.SearchScope)
		if thFlags.version {
			ver := c.parent.Version
			if ver <= 0 {
				ver = 1
			}
			hm["_version"] = ver
		}
		if thFlags.seqNoPrimaryTerm {
			seqNo := c.parent.SeqNo
			if !c.parent.HasSeqNo {
				if c.parent.Version > 0 {
					seqNo = c.parent.Version - 1
				} else {
					seqNo = 0
				}
			}
			hm["_seq_no"] = seqNo
			hm["_primary_term"] = 1
		}

		elemFullBytes, _ := json.Marshal(buildSingleNestedElementDoc(nestedSegs, c.child))
		childBytes, _ := json.Marshal(c.child)

		includeSource := !isIndexSourceDisabledRound59(idxSchema) && (topHitsSpec.Source == nil || !topHitsSpec.Source.Disabled) && (!topHitsSpec.HasStoredFieldsNone() || topHitsSpec.Source != nil)
		if includeSource {
			if topHitsSpec.Source != nil && (len(topHitsSpec.Source.Includes) > 0 || len(topHitsSpec.Source.Excludes) > 0) {
				relFilter := stripNestedPrefixSourceFilterR61Search(topHitsSpec.Source, nestedPath)
				filteredBytes := filterSourceJSON(childBytes, relFilter)
				var srcMap map[string]any
				dec := json.NewDecoder(bytes.NewReader(filteredBytes))
				dec.UseNumber()
				if dec.Decode(&srcMap) == nil && srcMap != nil {
					hm["_source"] = srcMap
				} else {
					hm["_source"] = map[string]any{}
				}
			} else {
				hm["_source"] = deepCloneDocMap(c.child)
			}
		}

		if len(topHitsSpec.Sort) > 0 {
			hrChild := HitRow{ID: c.parent.ID, Index: hitIdx, Score: c.score, Source: elemFullBytes, Schema: nestedEvalSchema}
			hm["sort"] = extractHitSortValues(hrChild, topHitsSpec.Sort, nestedEvalSchema)
		}

		if len(topHitsSpec.Fields) > 0 || len(topHitsSpec.DocvalueFields) > 0 || topHitsSpec.StoredFields != nil {
			ihProxy := &esast.InnerHitsSpec{
				Fields:         topHitsSpec.Fields,
				DocvalueFields: topHitsSpec.DocvalueFields,
				StoredFields:   topHitsSpec.StoredFields,
			}
			if cf := extractNestedChildInnerHitFieldsR61Search(c.parent.ID, hitIdx, nestedPath, c.child, elemFullBytes, ihProxy, idxSchema); len(cf) > 0 {
				hm["fields"] = cf
			}
		}
		hitMaps = append(hitMaps, hm)
	}

	return map[string]any{
		"hits": map[string]any{
			"total":     map[string]any{"value": totalMatched, "relation": "eq"},
			"max_score": maxScoreAny,
			"hits":      hitMaps,
		},
	}
}

// collectAggDeprecationWarningsR61Search emits ES 7 deprecation warnings when `terms` uses `"order": {"_term": ...}`
// (or `histogram` / `date_histogram` uses `"order": {"_time": ...}`).
func collectAggDeprecationWarningsR61Search(aggs map[string]esast.AggSpec, isES8 bool) []string {
	if isES8 || len(aggs) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var warnings []string
	addWarn := func(msg string) {
		if !seen[msg] {
			seen[msg] = true
			warnings = append(warnings, msg)
		}
	}
	var walk func(m map[string]esast.AggSpec)
	walk = func(m map[string]esast.AggSpec) {
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			spec := m[k]
			if spec.Terms != nil && orderContainsKeyR61Search(spec.Terms.Order, "_term") {
				addWarn("Deprecated aggregation order key [_term] used, replaced by [_key]")
			}
			if spec.Histogram != nil && orderContainsKeyR61Search(spec.Histogram.Order, "_time") {
				addWarn("Deprecated aggregation order key [_time] used, replaced by [_key]")
			}
			if spec.DateHistogram != nil {
				if orderContainsKeyR61Search(spec.DateHistogram.Order, "_time") {
					addWarn("Deprecated aggregation order key [_time] used, replaced by [_key]")
				}
				if strings.TrimSpace(spec.DateHistogram.Interval) != "" {
					addWarn("[interval] on [date_histogram] is deprecated, use [fixed_interval] or [calendar_interval] in the future.")
				}
			}
			if spec.Composite != nil {
				for _, srcMap := range spec.Composite.Sources {
					for _, srcSpec := range srcMap {
						if srcSpec.DateHistogram != nil && strings.TrimSpace(srcSpec.DateHistogram.Interval) != "" {
							addWarn("[interval] on [date_histogram] is deprecated, use [fixed_interval] or [calendar_interval] in the future.")
						}
					}
				}
			}
			if len(spec.SubAggs()) > 0 {
				walk(spec.SubAggs())
			}
		}
	}
	walk(aggs)
	return warnings
}

func orderContainsKeyR61Search(order any, targetKey string) bool {
	switch ov := order.(type) {
	case map[string]any:
		_, ok := ov[targetKey]
		return ok
	case map[string]string:
		_, ok := ov[targetKey]
		return ok
	case []any:
		for _, elem := range ov {
			if orderContainsKeyR61Search(elem, targetKey) {
				return true
			}
		}
	}
	return false
}

// ============================================================================
// F17: Route All `intervals` Queries Through `EvaluateIntervalsRuleWithFieldLookup` & `ScoreIntervalsSpans`
// ============================================================================

// queryNeedsIntervalsEvalR61Search reports whether `q` contains any `intervals` query clause.
func queryNeedsIntervalsEvalR61Search(q *esast.Query) bool {
	return transpiler.QueryHasIntervals(q)
}

// evalAndScoreIntervalsQueryOnDocR61Search evaluates `q` (including `q.Intervals` and recursive compound queries
// containing `intervals`) using `transpiler.EvaluateIntervalsRuleWithFieldLookup` (`use_field` resolution +
// `PrepareDocForRuntimeScriptRound61` for `filter.script`) and computes Lucene `IntervalScorer` saturation scores.
func evalAndScoreIntervalsQueryOnDocR61Search(
	idxSchema *schema.IndexSchema,
	doc map[string]any,
	q *esast.Query,
	isES8 bool,
) (matched bool, score float64, err error) {
	return evalAndScoreIntervalsQueryOnDocWithServerR77(nil, idxSchema, doc, q, isES8)
}

func evalAndScoreIntervalsQueryOnDocWithServerR77(
	srv *Server,
	idxSchema *schema.IndexSchema,
	doc map[string]any,
	q *esast.Query,
	isES8 bool,
) (matched bool, score float64, err error) {
	if q == nil {
		return true, 1.0, nil
	}
	return evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, q, isES8, true)
}

func evalIntervalsCompoundQueryR61Search(
	idxSchema *schema.IndexSchema,
	doc map[string]any,
	q *esast.Query,
	isES8 bool,
	inScoring bool,
) (bool, float64, error) {
	return evalIntervalsCompoundQueryWithServerR77(nil, idxSchema, doc, q, isES8, inScoring)
}

func evalIntervalsCompoundQueryWithServerR77(
	srv *Server,
	idxSchema *schema.IndexSchema,
	doc map[string]any,
	q *esast.Query,
	isES8 bool,
	inScoring bool,
) (bool, float64, error) {
	if q == nil {
		return true, 1.0, nil
	}

	if len(q.Intervals) > 0 {
		fieldNames := make([]string, 0, len(q.Intervals))
		for f := range q.Intervals {
			fieldNames = append(fieldNames, f)
		}
		sort.Strings(fieldNames)

		var preparedDoc map[string]any
		lookup := func(targetField string) ([]string, string) {
			analyzer := "standard"
			var segs []string
			if idxSchema != nil {
				b := idxSchema.ResolveField(targetField)
				if b.SearchAnalyzer != "" {
					analyzer = b.SearchAnalyzer
				} else if b.Analyzer != "" {
					analyzer = b.Analyzer
				} else if strings.EqualFold(b.ESType, "keyword") || strings.EqualFold(b.ESType, "constant_keyword") || strings.EqualFold(b.ESType, "wildcard") {
					analyzer = "keyword"
				}
				if len(b.SourceJSONPath) > 0 {
					segs = b.SourceJSONPath
				} else if b.AliasTarget != "" {
					segs = strings.Split(strings.TrimSuffix(strings.TrimSuffix(b.AliasTarget, ".keyword"), ".ngram"), ".")
				}
			}
			if len(segs) == 0 {
				segs = strings.Split(strings.TrimSuffix(strings.TrimSuffix(targetField, ".keyword"), ".ngram"), ".")
			}
			rawVals := collectSchemaAwareScalarValues(doc, targetField, segs, idxSchema)
			texts := make([]string, 0, len(rawVals))
			for _, rv := range rawVals {
				if rv == nil {
					continue
				}
				s := formatRawScalarStringR61Search(rv)
				if idxSchema != nil {
					b := idxSchema.ResolveField(targetField)
					if b.LowercaseNormalizer {
						s = strings.ToLower(s)
					}
				}
				texts = append(texts, s)
			}
			return texts, analyzer
		}

		scriptEval := func(sc *esast.ScriptSpec, span transpiler.IntervalsSpan) (bool, error) {
			if sc == nil {
				return true, nil
			}
			src := sc.Source
			params := sc.Params
			if strings.TrimSpace(src) == "" && strings.TrimSpace(sc.ID) != "" {
				effSrv := srv
				if effSrv == nil {
					activeStoredScriptsServerMu.RLock()
					effSrv = activeStoredScriptsServer
					activeStoredScriptsServerMu.RUnlock()
				}
				if effSrv != nil {
					if stored, ok := effSrv.lookupStoredScript(sc.ID); ok {
						if sStr, okS := stored["source"].(string); okS {
							src = sStr
						}
					}
				}
			}
			if preparedDoc == nil {
				preparedDoc = PrepareDocForRuntimeScriptRound61(idxSchema, doc, isES8)
			}
			evalParams := make(map[string]any, len(params)+1)
			for k, v := range params {
				evalParams[k] = v
			}
			evalParams["interval"] = map[string]any{
				"start": span.Start,
				"end":   span.End,
				"gaps":  span.Gaps,
			}
			return painless.EvalFilter(preparedDoc, src, evalParams)
		}

		var idxAnCfg *analysis.IndexAnalysisConfig
		var idxAnOpts analysis.Options
		if idxSchema != nil && idxSchema.IndexName != "" {
			effSrv := srv
			if effSrv == nil {
				activeStoredScriptsServerMu.RLock()
				effSrv = activeStoredScriptsServer
				activeStoredScriptsServerMu.RUnlock()
			}
			if effSrv != nil {
				idxAnCfg, idxAnOpts = effSrv.buildIndexAnalysisConfigR62Admin(idxSchema.IndexName)
			}
		}

		var totalScore float64
		for _, field := range fieldNames {
			rule := q.Intervals[field]
			spans, okSpan, evalErr := transpiler.EvaluateIntervalsRuleWithAnalysis(field, &rule, lookup, idxAnCfg, idxAnOpts, scriptEval)
			if evalErr != nil {
				return false, 0, evalErr
			}
			if !okSpan || len(spans) == 0 {
				return false, 0, nil
			}
			if inScoring {
				boost := 1.0
				if rule.Boost != nil {
					boost = *rule.Boost
				}
				scoringSpans := spans
				if rule.AllOf != nil && rule.AllOf.MaxGaps != nil && *rule.AllOf.MaxGaps == 0 {
					minExt := intervalsRuleMinExtentR63(&rule)
					if minExt > 0 {
						scoringSpans = make([]transpiler.IntervalsSpan, len(spans))
						copy(scoringSpans, spans)
						for si := range scoringSpans {
							extGap := (scoringSpans[si].End - scoringSpans[si].Start + 1) - minExt
							if extGap > scoringSpans[si].Gaps {
								scoringSpans[si].Gaps = extGap
							}
						}
					}
				}
				totalScore += transpiler.ScoreIntervalsSpans(scoringSpans, boost)
			}
		}
		return true, totalScore, nil
	}

	if q.Bool != nil {
		for i := range q.Bool.MustNot {
			m, _, evalErr := evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, &q.Bool.MustNot[i], isES8, false)
			if evalErr != nil {
				return false, 0, evalErr
			}
			if m {
				return false, 0, nil
			}
		}
		for i := range q.Bool.Filter {
			m, _, evalErr := evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, &q.Bool.Filter[i], isES8, false)
			if evalErr != nil {
				return false, 0, evalErr
			}
			if !m {
				return false, 0, nil
			}
		}
		var totalScore float64
		hasScored := false
		for i := range q.Bool.Must {
			m, sc, evalErr := evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, &q.Bool.Must[i], isES8, inScoring)
			if evalErr != nil {
				return false, 0, evalErr
			}
			if !m {
				return false, 0, nil
			}
			totalScore += sc
			hasScored = true
		}
		matchedShould := 0
		for i := range q.Bool.Should {
			m, sc, evalErr := evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, &q.Bool.Should[i], isES8, inScoring)
			if evalErr != nil {
				return false, 0, evalErr
			}
			if m {
				matchedShould++
				totalScore += sc
				hasScored = true
			}
		}
		minShould := resolveBoolMinShouldMatchR61Search(q.Bool, len(q.Bool.Should))
		if matchedShould < minShould {
			return false, 0, nil
		}
		boost := 1.0
		if q.Bool.Boost != nil {
			boost = *q.Bool.Boost
		}
		if !inScoring {
			return true, 0, nil
		}
		if !hasScored {
			return true, boost, nil
		}
		return true, totalScore * boost, nil
	}

	if q.ConstantScore != nil {
		m, _, evalErr := evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, &q.ConstantScore.Filter, isES8, false)
		if evalErr != nil || !m {
			return false, 0, evalErr
		}
		boost := 1.0
		if q.ConstantScore.Boost != nil {
			boost = *q.ConstantScore.Boost
		}
		if !inScoring {
			return true, 0, nil
		}
		return true, boost, nil
	}

	if q.Boosting != nil {
		posM, posScore, evalErr := evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, &q.Boosting.Positive, isES8, inScoring)
		if evalErr != nil || !posM {
			return false, 0, evalErr
		}
		negM, _, negErr := evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, &q.Boosting.Negative, isES8, false)
		if negErr != nil {
			return false, 0, negErr
		}
		sc := posScore
		if negM {
			sc *= q.Boosting.EffectiveNegativeBoost()
		}
		if q.Boosting.Boost != nil {
			sc *= *q.Boosting.Boost
		}
		return true, sc, nil
	}

	if q.DisMax != nil {
		var scores []float64
		for i := range q.DisMax.Queries {
			m, sc, evalErr := evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, &q.DisMax.Queries[i], isES8, inScoring)
			if evalErr != nil {
				return false, 0, evalErr
			}
			if m {
				scores = append(scores, sc)
			}
		}
		if len(scores) == 0 {
			return false, 0, nil
		}
		if !inScoring {
			return true, 0, nil
		}
		sort.Float64s(scores)
		best := scores[len(scores)-1]
		var rest float64
		for _, s := range scores[:len(scores)-1] {
			rest += s
		}
		res := best + q.DisMax.TieBreaker*rest
		if q.DisMax.Boost != nil {
			res *= *q.DisMax.Boost
		}
		return true, res, nil
	}

	if q.Nested != nil {
		nestedSegs := strings.Split(q.Nested.Path, ".")
		nestedSchema := deriveNestedEvalSchema(idxSchema, q.Nested.Path)
		children := extractNestedChildMapsPreservingOffsetsR61Search(doc, q.Nested.Path)
		var elemScores []float64
		for _, ch := range children {
			if ch == nil {
				continue
			}
			elemDoc := buildSingleNestedElementDoc(nestedSegs, ch)
			m, sc, evalErr := evalIntervalsCompoundQueryWithServerR77(srv, nestedSchema, elemDoc, &q.Nested.Query, isES8, inScoring)
			if evalErr != nil {
				return false, 0, evalErr
			}
			if m {
				elemScores = append(elemScores, sc)
			}
		}
		if len(elemScores) == 0 {
			return false, 0, nil
		}
		if !inScoring || strings.EqualFold(q.Nested.ScoreMode, "none") {
			return true, 0, nil
		}
		var agg float64
		switch strings.ToLower(strings.TrimSpace(q.Nested.ScoreMode)) {
		case "sum":
			for _, s := range elemScores {
				agg += s
			}
		case "max":
			agg = elemScores[0]
			for _, s := range elemScores[1:] {
				if s > agg {
					agg = s
				}
			}
		case "min":
			agg = elemScores[0]
			for _, s := range elemScores[1:] {
				if s < agg {
					agg = s
				}
			}
		default: // avg
			for _, s := range elemScores {
				agg += s
			}
			agg /= float64(len(elemScores))
		}
		if q.Nested.Boost != nil {
			agg *= *q.Nested.Boost
		}
		return true, agg, nil
	}

	if q.FunctionScore != nil && q.FunctionScore.Query != nil && queryNeedsIntervalsEvalR61Search(q.FunctionScore.Query) {
		m, baseSc, evalErr := evalIntervalsCompoundQueryWithServerR77(srv, idxSchema, doc, q.FunctionScore.Query, isES8, true)
		if evalErr != nil || !m {
			return false, 0, evalErr
		}
		// Delegate function combination to `evalQueryScriptScoreOnDocWithSchema` using `baseSc`!
		matchAllQ := *q
		fsCopy := *q.FunctionScore
		fsCopy.Query = &esast.Query{MatchAll: map[string]any{}}
		matchAllQ.FunctionScore = &fsCopy
		finalSc := evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, &matchAllQ, baseSc)
		return true, finalSc, nil
	}

	// Non-intervals leaf query fallback
	if !evalBranchMatchesDoc(idxSchema, doc, q) {
		return false, 0, nil
	}
	if !inScoring {
		return true, 0, nil
	}
	sc := scoreNonScriptClauseOnDoc(idxSchema, doc, q)
	if queryHasRuntimeScript(q) || queryHasNestedScoring(q) || q.FunctionScore != nil {
		sc = evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q, sc)
	}
	return true, sc, nil
}

func intervalsRuleMinExtentR63(r *esast.IntervalsRule) int {
	if r == nil {
		return 0
	}
	switch {
	case r.Match != nil:
		toks := transpiler.TokenizeByAnalyzer(r.Match.Query, r.Match.Analyzer)
		if len(toks) > 0 {
			return len(toks)
		}
		return 1
	case r.Prefix != nil, r.Wildcard != nil, r.Fuzzy != nil:
		return 1
	case r.AllOf != nil:
		sum := 0
		for i := range r.AllOf.Intervals {
			sum += intervalsRuleMinExtentR63(&r.AllOf.Intervals[i])
		}
		return sum
	case r.AnyOf != nil:
		minExt := 0
		for i := range r.AnyOf.Intervals {
			ext := intervalsRuleMinExtentR63(&r.AnyOf.Intervals[i])
			if ext > 0 && (minExt == 0 || ext < minExt) {
				minExt = ext
			}
		}
		return minExt
	}
	return 0
}

func resolveBoolMinShouldMatchR61Search(bq *esast.BoolQuery, numShould int) int {
	if bq == nil || numShould == 0 {
		return 0
	}
	hasPos := len(bq.Must) > 0 || len(bq.Filter) > 0
	if bq.MinimumShouldMatch == nil {
		if !hasPos {
			return 1
		}
		return 0
	}
	switch v := bq.MinimumShouldMatch.(type) {
	case int:
		if v < 0 {
			return max(0, numShould+v)
		}
		return v
	case int64:
		if v < 0 {
			return max(0, numShould+int(v))
		}
		return int(v)
	case float64:
		iv := int(v)
		if iv < 0 {
			return max(0, numShould+iv)
		}
		return iv
	case string:
		s := strings.TrimSpace(v)
		if strings.HasSuffix(s, "%") {
			if pct, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64); err == nil {
				if pct < 0 {
					return max(0, numShould-int(math.Floor(float64(numShould)*(-pct)/100.0)))
				}
				return int(math.Floor(float64(numShould) * pct / 100.0))
			}
		}
		if iv, err := strconv.Atoi(s); err == nil {
			if iv < 0 {
				return max(0, numShould+iv)
			}
			return iv
		}
	}
	return 0
}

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
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type subAggDistEntryR72 struct {
	char     string
	byParent map[string][]AggRow
}

// subAggBucketIndexR72 pre-indexes bucketsByAgg once per aggregation response so nested
// sub-agg attachment resolves exact, child-prefix, scripted_metric, and string_stats
// distribution rows in O(1) per parent bucket instead of rescanning O(B*S) rows.
type subAggBucketIndexR72 struct {
	exact        map[string]map[string][]AggRow
	children     map[string]map[string][]AggRow
	scriptedLeft map[string]map[string][]AggRow
	sstatsDist   map[string][]subAggDistEntryR72
}

func newSubAggBucketIndexR72(bucketsByAgg map[string][]AggRow) *subAggBucketIndexR72 {
	idx := &subAggBucketIndexR72{
		exact:        make(map[string]map[string][]AggRow, len(bucketsByAgg)),
		children:     make(map[string]map[string][]AggRow, len(bucketsByAgg)),
		scriptedLeft: make(map[string]map[string][]AggRow),
		sstatsDist:   make(map[string][]subAggDistEntryR72),
	}
	for aggKey, rows := range bucketsByAgg {
		if len(rows) > 0 {
			exactMap := make(map[string][]AggRow, len(rows))
			var childMap map[string][]AggRow
			var smMap map[string][]AggRow
			for _, r := range rows {
				exactMap[r.BucketKey] = append(exactMap[r.BucketKey], r)
				bk := r.BucketKey
				for i := 0; i < len(bk); i++ {
					if bk[i] == '\x1f' {
						parent := bk[:i]
						if childMap == nil {
							childMap = make(map[string][]AggRow)
						}
						cp := r
						cp.BucketKey = bk[i+1:]
						childMap[parent] = append(childMap[parent], cp)
					} else if bk[i] == '\\' && i+3 < len(bk) && bk[i+1] == 'x' && bk[i+2] == '1' && bk[i+3] == 'f' {
						parent := bk[:i]
						if childMap == nil {
							childMap = make(map[string][]AggRow)
						}
						cp := r
						cp.BucketKey = bk[i+4:]
						childMap[parent] = append(childMap[parent], cp)
					}
				}
				if lb, _, _, ok := parseScriptedMetricBucketKey(r.BucketKey); ok {
					if smMap == nil {
						smMap = make(map[string][]AggRow)
					}
					smMap[lb] = append(smMap[lb], r)
				}
			}
			idx.exact[aggKey] = exactMap
			if len(childMap) > 0 {
				idx.children[aggKey] = childMap
			}
			if len(smMap) > 0 {
				idx.scriptedLeft[aggKey] = smMap
			}
		}
		if distIdx := strings.Index(aggKey, "._sstats_dist:"); distIdx >= 0 {
			baseAgg := aggKey[:distIdx]
			ch := aggKey[distIdx+len("._sstats_dist:"):]
			byParent := make(map[string][]AggRow, len(rows))
			for _, r := range rows {
				byParent[r.BucketKey] = append(byParent[r.BucketKey], r)
			}
			idx.sstatsDist[baseAgg] = append(idx.sstatsDist[baseAgg], subAggDistEntryR72{
				char:     ch,
				byParent: byParent,
			})
		}
	}
	return idx
}

func (idx *subAggBucketIndexR72) exactRows(aggKey, parentBucketKey string) []AggRow {
	if idx == nil {
		return nil
	}
	if m := idx.exact[aggKey]; m != nil {
		return m[parentBucketKey]
	}
	return nil
}

func (idx *subAggBucketIndexR72) childRows(aggKey, parentBucketKey string) []AggRow {
	if idx == nil {
		return nil
	}
	if m := idx.children[aggKey]; m != nil {
		return m[parentBucketKey]
	}
	return nil
}

func (idx *subAggBucketIndexR72) scriptedRows(aggKey, parentBucketKey string) []AggRow {
	if idx == nil {
		return nil
	}
	if m := idx.scriptedLeft[aggKey]; m != nil {
		return m[parentBucketKey]
	}
	return nil
}

func collectSubAggChildRowsR72(subRows []AggRow, subFullKey, parentBucketKey string, subIdx *subAggBucketIndexR72) []AggRow {
	if subIdx != nil {
		return append([]AggRow(nil), subIdx.childRows(subFullKey, parentBucketKey)...)
	}
	var matchingRows []AggRow
	for _, r := range subRows {
		if childKey, ok := trimSubAggBucketPrefix(r.BucketKey, parentBucketKey); ok {
			cp := r
			cp.BucketKey = childKey
			matchingRows = append(matchingRows, cp)
		}
	}
	return matchingRows
}

func findSubAggExactRowR72(subRows []AggRow, subFullKey, parentBucketKey string, subIdx *subAggBucketIndexR72) (AggRow, bool) {
	if subIdx != nil {
		if rows := subIdx.exactRows(subFullKey, parentBucketKey); len(rows) > 0 {
			return rows[0], true
		}
		return AggRow{}, false
	}
	for _, r := range subRows {
		if r.BucketKey == parentBucketKey {
			return r, true
		}
	}
	return AggRow{}, false
}

func buildAggsMapWithSchema(
	indexName string,
	prefix string,
	aggs map[string]esast.AggSpec,
	bucketsByAgg map[string][]AggRow,
	totalHits int64,
	docLookup func(string) *HitRow,
	idxSchema *schema.IndexSchema,
) map[string]any {
	return buildAggsMapIndexedWithSchemaR72(indexName, prefix, aggs, bucketsByAgg, nil, totalHits, docLookup, idxSchema)
}

func buildAggsMapIndexedWithSchemaR72(
	indexName string,
	prefix string,
	aggs map[string]esast.AggSpec,
	bucketsByAgg map[string][]AggRow,
	subIdx *subAggBucketIndexR72,
	totalHits int64,
	docLookup func(string) *HitRow,
	idxSchema *schema.IndexSchema,
) map[string]any {
	if prefix == "" {
		preScaleRateAggRows(aggs, "", nil, bucketsByAgg, idxSchema)
	}
	if subIdx == nil {
		subIdx = newSubAggBucketIndexR72(bucketsByAgg)
	}
	aggsOut := make(map[string]any)
	for aggName, spec := range aggs {
		fullKey := aggName
		if prefix != "" {
			fullKey = prefix + "." + aggName
		}
		rows := bucketsByAgg[fullKey]
		switch {
		case spec.EffectiveTerms() != nil || spec.CountedTerms != nil:
			termsSpec := spec.EffectiveTerms()
			if termsSpec == nil {
				termsSpec = spec.CountedTerms
			}
			isSig := spec.IsSignificantTerms()
			isSigText := spec.SignificantText != nil
			subAggs := spec.SubAggs()
			var sumOtherDocCount int64
			if !isSigText {
				rows, sumOtherDocCount = filterAndSortTermsRowsWithSubAggsIndexedR72(rows, termsSpec, fullKey, "", bucketsByAgg, subIdx, subAggs, indexName, docLookup, idxSchema)
			}
			b := make([]map[string]any, 0, len(rows))
			sigTotal := totalHits
			sigBGTotal := totalHits
			bgRows := bucketsByAgg[fullKey+".__sig_bg"]
			hasSigBG := len(bgRows) > 0
			if hasSigBG {
				sigBGTotal = bgRows[0].effectiveCount()
			}
			for _, r := range rows {
				if dc := r.effectiveCount(); dc > sigTotal {
					sigTotal = dc
				}
			}
			if !isSigText && !hasSigBG {
				sigBGTotal = sigTotal
			}
			bgDenom := float64(sigBGTotal)
			if bgDenom < 1 {
				bgDenom = 1
			}
			for _, r := range rows {
				docCnt := r.effectiveCount()
				keyVal, keyAsStr, hasKeyAsStr := formatTermsBucketKeyAndStringWithScopeR63(scopeFromDocLookupR63(docLookup), r.BucketKey, termsSpec, idxSchema)
				bucketMap := map[string]any{
					"key":       keyVal,
					"doc_count": docCnt,
				}
				if hasKeyAsStr {
					bucketMap["key_as_string"] = keyAsStr
				}
				if isSigText || hasSigBG {
					bgCnt := int64(r.Weight)
					if !hasSigBG && bgCnt <= 0 {
						bgCnt = docCnt
					}
					bucketMap["score"] = r.Value
					bucketMap["bg_count"] = bgCnt
				} else if isSig {
					fgProb := float64(docCnt) / bgDenom
					score := math.Round(fgProb*float64(docCnt)*10000) / 10000
					if math.IsNaN(score) || math.IsInf(score, 0) {
						score = 0
					}
					bucketMap["score"] = score
					bucketMap["bg_count"] = docCnt
				}
				if len(subAggs) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, bucketMap, fullKey, r.BucketKey, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
					evaluateSiblingPipelineAggs(subAggs, bucketMap)
				}
				b = append(b, bucketMap)
			}
			if len(subAggs) > 0 {
				b = evaluateChildPipelineAggs(b, subAggs)
			}
			if isSig {
				aggsOut[aggName] = map[string]any{
					"doc_count": sigTotal,
					"bg_count":  sigBGTotal,
					"buckets":   b,
				}
			} else {
				aggsOut[aggName] = map[string]any{
					"doc_count_error_upper_bound": 0,
					"sum_other_doc_count":         sumOtherDocCount,
					"buckets":                     b,
				}
			}
		case spec.Nested != nil:
			nestedCnt := totalHits
			for _, r := range rows {
				if r.BucketKey == "_nested_doc_count" {
					nestedCnt = r.effectiveCount()
					break
				}
			}
			nestedObj := map[string]any{"doc_count": nestedCnt}
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				directSubAggs := make(map[string]esast.AggSpec)
				groupedSubAggs := make(map[string]esast.AggSpec)
				for sn, ss := range subAggs {
					switch {
					case ss.EffectiveTerms() != nil, ss.CountedTerms != nil, ss.Cardinality != nil, ss.ValueCount != nil,
						ss.Avg != nil, ss.Sum != nil, ss.Min != nil, ss.Max != nil,
						ss.EffectiveStats() != nil, ss.StringStats != nil, ss.Percentiles != nil,
						ss.PercentileRanks != nil, ss.Boxplot != nil, ss.ReverseNested != nil,
						ss.ScriptedMetric != nil, ss.CartesianBounds != nil, ss.CartesianCentroid != nil, ss.GeoLine != nil:
						directSubAggs[sn] = ss
					default:
						groupedSubAggs[sn] = ss
					}
				}
				if len(directSubAggs) > 0 {
					for sk, sv := range buildAggsMapIndexedWithSchemaR72(indexName, fullKey, directSubAggs, bucketsByAgg, subIdx, nestedCnt, docLookup, idxSchema) {
						nestedObj[sk] = sv
					}
				}
				if len(groupedSubAggs) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, nestedObj, fullKey, "_nested_doc_count", groupedSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
				}
				evaluateSiblingPipelineAggs(subAggs, nestedObj)
				_ = evaluateChildPipelineAggs([]map[string]any{nestedObj}, subAggs)
			}
			aggsOut[aggName] = nestedObj
		case spec.Global != nil || spec.ReverseNested != nil || spec.EffectiveSampler() != nil || spec.RandomSampler != nil:
			cnt := totalHits
			if len(rows) > 0 {
				cnt = rows[0].effectiveCount()
			}
			containerObj := map[string]any{"doc_count": cnt}
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				var directSub, groupedNestedSub, groupedRNSub map[string]esast.AggSpec
				for k, v := range subAggs {
					subFull := fullKey + "." + k
					hasNestedPrefix := false
					hasRNPrefix := false
					if len(subIdx.exact[subFull]["_nested_doc_count"]) > 0 || len(subIdx.children[subFull]["_nested_doc_count"]) > 0 {
						hasNestedPrefix = true
					} else if len(subIdx.exact[subFull]["_reverse_nested"]) > 0 || len(subIdx.children[subFull]["_reverse_nested"]) > 0 {
						hasRNPrefix = true
					}
					if hasNestedPrefix {
						if groupedNestedSub == nil {
							groupedNestedSub = make(map[string]esast.AggSpec)
						}
						groupedNestedSub[k] = v
					} else if hasRNPrefix {
						if groupedRNSub == nil {
							groupedRNSub = make(map[string]esast.AggSpec)
						}
						groupedRNSub[k] = v
					} else {
						if directSub == nil {
							directSub = make(map[string]esast.AggSpec)
						}
						directSub[k] = v
					}
				}
				if len(directSub) > 0 {
					for sk, sv := range buildAggsMapIndexedWithSchemaR72(indexName, fullKey, directSub, bucketsByAgg, subIdx, cnt, docLookup, idxSchema) {
						containerObj[sk] = sv
					}
				}
				if len(groupedNestedSub) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, containerObj, fullKey, "_nested_doc_count", groupedNestedSub, bucketsByAgg, subIdx, docLookup, idxSchema)
				}
				if len(groupedRNSub) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, containerObj, fullKey, "_reverse_nested", groupedRNSub, bucketsByAgg, subIdx, docLookup, idxSchema)
				}
				evaluateSiblingPipelineAggs(subAggs, containerObj)
				_ = evaluateChildPipelineAggs([]map[string]any{containerObj}, subAggs)
			}
			aggsOut[aggName] = containerObj
		case spec.Filter != nil || spec.Missing != nil || spec.Children != nil || spec.Parent != nil:
			var cnt int64
			if len(rows) > 0 {
				cnt = rows[0].effectiveCount()
			}
			filterObj := map[string]any{"doc_count": cnt}
			if subAggs := spec.SubAggs(); len(subAggs) > 0 {
				for sk, sv := range buildAggsMapIndexedWithSchemaR72(indexName, fullKey, subAggs, bucketsByAgg, subIdx, cnt, docLookup, idxSchema) {
					filterObj[sk] = sv
				}
				evaluateSiblingPipelineAggs(subAggs, filterObj)
				_ = evaluateChildPipelineAggs([]map[string]any{filterObj}, subAggs)
			}
			aggsOut[aggName] = filterObj
		case spec.Filters != nil:
			byKey := make(map[string]int64, len(rows))
			for _, r := range rows {
				byKey[r.BucketKey] = r.effectiveCount()
			}
			subAggs := spec.SubAggs()
			if spec.Filters.IsAnonymous {
				ordered := make([]map[string]any, 0, len(spec.Filters.AnonymousFilters)+1)
				for i := range spec.Filters.AnonymousFilters {
					fk := strconv.Itoa(i)
					bMap := map[string]any{"doc_count": byKey[fk]}
					if len(subAggs) > 0 {
						attachSubAggsToBucketIndexedWithSchemaR72(indexName, bMap, fullKey, fk, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
						evaluateSiblingPipelineAggs(subAggs, bMap)
					}
					ordered = append(ordered, bMap)
				}
				if spec.Filters.OtherBucket {
					otherKey := spec.Filters.EffectiveOtherBucketKey()
					bMap := map[string]any{"doc_count": byKey[otherKey]}
					if len(subAggs) > 0 {
						attachSubAggsToBucketIndexedWithSchemaR72(indexName, bMap, fullKey, otherKey, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
						evaluateSiblingPipelineAggs(subAggs, bMap)
					}
					ordered = append(ordered, bMap)
				}
				if len(subAggs) > 0 {
					ordered = evaluateChildPipelineAggs(ordered, subAggs)
				}
				aggsOut[aggName] = map[string]any{"buckets": ordered}
			} else {
				bucketsMap := make(map[string]any, len(spec.Filters.Filters)+1)
				for fk := range spec.Filters.Filters {
					bMap := map[string]any{
						"doc_count": byKey[fk],
					}
					if len(subAggs) > 0 {
						attachSubAggsToBucketIndexedWithSchemaR72(indexName, bMap, fullKey, fk, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
						evaluateSiblingPipelineAggs(subAggs, bMap)
					}
					bucketsMap[fk] = bMap
				}
				if spec.Filters.OtherBucket {
					otherKey := spec.Filters.EffectiveOtherBucketKey()
					bMap := map[string]any{
						"doc_count": byKey[otherKey],
					}
					if len(subAggs) > 0 {
						attachSubAggsToBucketIndexedWithSchemaR72(indexName, bMap, fullKey, otherKey, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
						evaluateSiblingPipelineAggs(subAggs, bMap)
					}
					bucketsMap[otherKey] = bMap
				}
				if len(subAggs) > 0 {
					keys := sortedFilterBucketKeys(spec.Filters, bucketsMap)
					ordered := make([]map[string]any, 0, len(keys))
					for _, fk := range keys {
						if bm, ok := bucketsMap[fk].(map[string]any); ok {
							bm["__filter_key"] = fk
							bm["key"] = fk
							ordered = append(ordered, bm)
						}
					}
					ordered = evaluateChildPipelineAggs(ordered, subAggs)
					if spec.Filters.Keyed != nil && !*spec.Filters.Keyed {
						for _, bm := range ordered {
							delete(bm, "__filter_key")
						}
						aggsOut[aggName] = map[string]any{"buckets": ordered}
					} else {
						newBucketsMap := make(map[string]any, len(ordered))
						for _, bm := range ordered {
							fk, _ := bm["__filter_key"].(string)
							delete(bm, "__filter_key")
							delete(bm, "key")
							newBucketsMap[fk] = bm
						}
						aggsOut[aggName] = map[string]any{"buckets": newBucketsMap}
					}
				} else if spec.Filters.Keyed != nil && !*spec.Filters.Keyed {
					keys := sortedFilterBucketKeys(spec.Filters, bucketsMap)
					arr := make([]map[string]any, 0, len(keys))
					for _, fk := range keys {
						if bm, ok := bucketsMap[fk].(map[string]any); ok {
							bm["key"] = fk
							arr = append(arr, bm)
						}
					}
					aggsOut[aggName] = map[string]any{"buckets": arr}
				} else {
					aggsOut[aggName] = map[string]any{"buckets": bucketsMap}
				}
			}
		case spec.Cardinality != nil || spec.ValueCount != nil:
			var cnt int64
			if len(rows) > 0 {
				cnt = rows[0].effectiveCount()
			}
			aggsOut[aggName] = map[string]any{"value": cnt}
		case spec.Avg != nil || spec.Sum != nil || spec.Min != nil || spec.Max != nil:
			if (len(rows) == 0 || rows[0].Weight < 0) && (spec.Avg != nil || spec.Min != nil || spec.Max != nil) {
				aggsOut[aggName] = map[string]any{"value": nil}
				continue
			}
			var val float64
			if len(rows) > 0 && rows[0].Weight >= 0 {
				val = rows[0].effectiveValue()
			}
			mObj := map[string]any{"value": val}
			var mSpec *esast.MetricAggSpec
			switch {
			case spec.Avg != nil:
				mSpec = spec.Avg
			case spec.Sum != nil:
				mSpec = spec.Sum
			case spec.Min != nil:
				mSpec = spec.Min
			case spec.Max != nil:
				mSpec = spec.Max
			}
			if mSpec != nil && mSpec.Field != "" {
				b := resolveFieldAcrossDocLookupAndSchemaR65(mSpec.Field, idxSchema, docLookup)
				if b.ESType == "date" || b.ESType == "date_nanos" {
					fmtS := mSpec.Format
					if fmtS == "" {
						fmtS = strings.TrimSpace(strings.Split(b.Format, "||")[0])
					}
					mObj["value_as_string"] = formatDateHistogramKeyAsStringRound59(int64(math.Round(val)), &esast.DateHistogramAggSpec{Format: fmtS})
				} else if mSpec.Format != "" {
					mObj["value_as_string"] = formatHistogramKeyWithPatternR62Search(val, mSpec.Format)
				}
			}
			aggsOut[aggName] = mObj
		case spec.ScriptedMetric != nil:
			var smVal any
			if len(rows) > 0 {
				if _, rv, _, ok := parseScriptedMetricBucketKey(rows[0].BucketKey); ok {
					smVal = rv
				}
			} else {
				smVal, _ = evalScriptedMetricCombineAndReduce(spec.ScriptedMetric, nil)
			}
			aggsOut[aggName] = map[string]any{"value": smVal}
		case spec.Rate != nil:
			if len(rows) > 0 && rows[0].Weight < 0 {
				aggsOut[aggName] = map[string]any{"value": nil}
				continue
			}
			var val float64
			if len(rows) > 0 {
				val = rows[0].effectiveValue()
			}
			aggsOut[aggName] = map[string]any{"value": val}
		case spec.EffectiveStats() != nil:
			aggsOut[aggName] = buildStatsAggObject(rows, spec.ExtendedStats)
		case spec.StringStats != nil:
			var cntVal int64
			var minLen, maxLen, avgLen, entropyVal float64
			var totalChars int64
			charCounts := make(map[string]int64)
			for _, r := range rows {
				switch {
				case r.BucketKey == "_stats_count" || r.BucketKey == "_sstats_count":
					cntVal = r.effectiveCount()
				case r.BucketKey == "_stats_min" || r.BucketKey == "_sstats_min":
					minLen = r.effectiveValue()
				case r.BucketKey == "_stats_max" || r.BucketKey == "_sstats_max":
					maxLen = r.effectiveValue()
				case r.BucketKey == "_stats_avg" || r.BucketKey == "_sstats_avg":
					avgLen = r.effectiveValue()
				case r.BucketKey == "_stats_entropy" || r.BucketKey == "_sstats_entropy":
					entropyVal = r.effectiveValue()
				case r.BucketKey == "_sstats_total_chars":
					totalChars = r.effectiveCount()
				case strings.HasPrefix(r.BucketKey, "_sstats_dist:"):
					ch := strings.TrimPrefix(r.BucketKey, "_sstats_dist:")
					charCounts[ch] = r.effectiveCount()
				}
			}
			showDist := aggHasShowDistributionFromRawR65(scopeRawBodyR63(scopeFromDocLookupR63(docLookup)), fullKey)
			if cntVal == 0 {
				ssObj := map[string]any{
					"count":      int64(0),
					"min_length": nil,
					"max_length": nil,
					"avg_length": nil,
					"entropy":    0.0,
				}
				if showDist {
					ssObj["distribution"] = map[string]any{}
				}
				aggsOut[aggName] = ssObj
			} else {
				ssObj := map[string]any{
					"count":      cntVal,
					"min_length": int64(minLen),
					"max_length": int64(maxLen),
					"avg_length": avgLen,
					"entropy":    entropyVal,
				}
				if showDist {
					distMap := make(map[string]any, len(charCounts))
					if totalChars > 0 {
						for ch, c := range charCounts {
							distMap[ch] = float64(c) / float64(totalChars)
						}
					}
					ssObj["distribution"] = distMap
				}
				aggsOut[aggName] = ssObj
			}
		case spec.Boxplot != nil:
			hasValidBox := false
			var minVal, maxVal, q1, q2, q3 float64
			for _, r := range rows {
				if r.Weight >= 0 {
					hasValidBox = true
				}
				switch r.BucketKey {
				case "0.0", "_box_min":
					minVal = r.effectiveValue()
				case "100.0", "_box_max":
					maxVal = r.effectiveValue()
				case "25.0", "_box_q1":
					q1 = r.effectiveValue()
				case "50.0", "_box_q2":
					q2 = r.effectiveValue()
				case "75.0", "_box_q3":
					q3 = r.effectiveValue()
				}
			}
			if !hasValidBox {
				emptyVal := emptyBoxplotFillValueR66(idxSchema, docLookup)
				aggsOut[aggName] = map[string]any{
					"min":   emptyVal,
					"max":   emptyVal,
					"q1":    emptyVal,
					"q2":    emptyVal,
					"q3":    emptyVal,
					"lower": emptyVal,
					"upper": emptyVal,
				}
			} else {
				iqr := q3 - q1
				lower := math.Max(minVal, q1-1.5*iqr)
				upper := math.Min(maxVal, q3+1.5*iqr)
				aggsOut[aggName] = map[string]any{
					"min":   minVal,
					"max":   maxVal,
					"q1":    q1,
					"q2":    q2,
					"q3":    q3,
					"lower": lower,
					"upper": upper,
				}
			}
		case spec.Percentiles != nil:
			if len(rows) == 0 {
				for _, pct := range spec.Percentiles.EffectivePercents() {
					pctKey := strconv.FormatFloat(pct, 'f', -1, 64)
					if !strings.Contains(pctKey, ".") {
						pctKey += ".0"
					}
					rows = append(rows, AggRow{BucketKey: pctKey, Weight: -1})
				}
			}
			if spec.Percentiles.Keyed != nil && !*spec.Percentiles.Keyed {
				valuesArr := make([]map[string]any, 0, len(rows))
				for _, r := range rows {
					kFloat, _ := parseFiniteFloat(r.BucketKey)
					var valAny any
					if r.Weight >= 0 {
						valAny = r.effectiveValue()
					}
					valuesArr = append(valuesArr, map[string]any{
						"key":   kFloat,
						"value": valAny,
					})
				}
				aggsOut[aggName] = map[string]any{"values": valuesArr}
			} else {
				valuesMap := make(map[string]any, len(rows))
				for _, r := range rows {
					if r.Weight >= 0 {
						valuesMap[r.BucketKey] = r.effectiveValue()
					} else {
						valuesMap[r.BucketKey] = nil
					}
				}
				aggsOut[aggName] = map[string]any{"values": valuesMap}
			}
		case spec.PercentileRanks != nil:
			if len(rows) == 0 {
				for _, v := range spec.PercentileRanks.Values {
					valKey := strconv.FormatFloat(v, 'f', -1, 64)
					if !strings.Contains(valKey, ".") {
						valKey += ".0"
					}
					rows = append(rows, AggRow{BucketKey: valKey, Weight: -1})
				}
			}
			if spec.PercentileRanks.Keyed != nil && !*spec.PercentileRanks.Keyed {
				valuesArr := make([]map[string]any, 0, len(rows))
				for _, r := range rows {
					kFloat, _ := parseFiniteFloat(r.BucketKey)
					var valAny any
					if r.Weight >= 0 {
						valAny = r.effectiveValue()
					}
					valuesArr = append(valuesArr, map[string]any{
						"key":   kFloat,
						"value": valAny,
					})
				}
				aggsOut[aggName] = map[string]any{"values": valuesArr}
			} else {
				valuesMap := make(map[string]any, len(rows))
				for _, r := range rows {
					if r.Weight >= 0 {
						valuesMap[r.BucketKey] = r.effectiveValue()
					} else {
						valuesMap[r.BucketKey] = nil
					}
				}
				aggsOut[aggName] = map[string]any{"values": valuesMap}
			}
		case spec.DateHistogram != nil:
			dhEff := resolveDateHistogramWithSchemaFormatR65(spec.DateHistogram, idxSchema, docLookup)
			var dsResultsOffset bool
			dhEff, dsResultsOffset = resolveDownsampledDateHistogramSpecR66(dhEff, idxSchema)
			histBudget := histBudgetFromDocLookupR67(docLookup)
			rows = synthesizeDateHistogramBucketsWithBudgetR67(rows, dhEff, histBudget)
			if histBudget != nil && histBudget.exceeded {
				return aggsOut
			}
			if len(rows) > 1 {
				sort.SliceStable(rows, func(i, j int) bool {
					ki, _ := strconv.ParseInt(rows[i].BucketKey, 10, 64)
					kj, _ := strconv.ParseInt(rows[j].BucketKey, 10, 64)
					return ki < kj
				})
			}
			b := make([]map[string]any, 0, len(rows))
			subAggs := spec.SubAggs()
			for _, r := range rows {
				epochMs, _ := strconv.ParseInt(r.BucketKey, 10, 64)
				keyStr := formatDateHistogramKeyAsStringRound59(epochMs, dhEff)
				bucketMap := map[string]any{
					"key_as_string": keyStr,
					"key":           epochMs,
					"doc_count":     r.effectiveCount(),
				}
				if len(subAggs) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, bucketMap, fullKey, r.BucketKey, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
					evaluateSiblingPipelineAggs(subAggs, bucketMap)
				}
				b = append(b, bucketMap)
			}
			if len(subAggs) > 0 {
				b = evaluateChildPipelineAggsWithoutBucketSort(b, subAggs)
			}
			if spec.DateHistogram.Order != nil && len(b) > 1 {
				b = sortHistogramBucketsR62Search(b, spec.DateHistogram.Order)
			}
			if len(subAggs) > 0 {
				b = evaluateBucketSortPipelineAggs(b, subAggs)
			}
			dhOut := formatKeyedBuckets(b, spec.DateHistogram.Keyed, "key_as_string")
			if dsResultsOffset {
				dhOut["downsampled_results_offset"] = true
			}
			aggsOut[aggName] = dhOut
		case spec.Histogram != nil:
			histBudget := histBudgetFromDocLookupR67(docLookup)
			rows = synthesizeHistogramBucketsWithBudgetR67(rows, spec.Histogram, histBudget)
			if histBudget != nil && histBudget.exceeded {
				return aggsOut
			}
			if len(rows) > 1 {
				sort.SliceStable(rows, func(i, j int) bool {
					ki, _ := parseFiniteFloat(rows[i].BucketKey)
					kj, _ := parseFiniteFloat(rows[j].BucketKey)
					return ki < kj
				})
			}
			b := make([]map[string]any, 0, len(rows))
			subAggs := spec.SubAggs()
			for _, r := range rows {
				numKey, _ := parseFiniteFloat(r.BucketKey)
				bucketMap := map[string]any{
					"key":       formatHistogramBucketKeyAnyR65(r.BucketKey, numKey, spec.Histogram, idxSchema),
					"doc_count": r.effectiveCount(),
				}
				if spec.Histogram.Format != "" {
					bucketMap["key_as_string"] = formatHistogramKeyWithPatternR62Search(numKey, spec.Histogram.Format)
				}
				if len(subAggs) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, bucketMap, fullKey, r.BucketKey, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
					evaluateSiblingPipelineAggs(subAggs, bucketMap)
				}
				b = append(b, bucketMap)
			}
			if len(subAggs) > 0 {
				b = evaluateChildPipelineAggsWithoutBucketSort(b, subAggs)
			}
			if spec.Histogram.Order != nil && len(b) > 1 {
				b = sortHistogramBucketsR62Search(b, spec.Histogram.Order)
			}
			if len(subAggs) > 0 {
				b = evaluateBucketSortPipelineAggs(b, subAggs)
			}
			histKeyField := "key"
			if spec.Histogram.Format != "" {
				histKeyField = "key_as_string"
			}
			aggsOut[aggName] = formatKeyedBuckets(b, spec.Histogram.Keyed, histKeyField)
		case spec.EffectiveRange() != nil:
			rngSpec := spec.EffectiveRange()
			isDateRange := spec.DateRange != nil
			if !isDateRange && spec.Range != nil {
				fieldClean := strings.TrimSpace(rngSpec.Field)
				fieldIsDate := fieldClean == "@timestamp"
				if !fieldIsDate && idxSchema != nil && fieldClean != "" {
					if b, ok := idxSchema.Fields[fieldClean]; ok && (b.ESType == "date" || b.ESType == "date_nanos") {
						fieldIsDate = true
					} else if strings.HasSuffix(fieldClean, ".keyword") {
						if b, ok := idxSchema.Fields[strings.TrimSuffix(fieldClean, ".keyword")]; ok && (b.ESType == "date" || b.ESType == "date_nanos") {
							fieldIsDate = true
						}
					}
				}
				if fieldIsDate {
					if rngSpec.Format != "" {
						isDateRange = true
					} else {
						for _, r := range rngSpec.Ranges {
							if _, ok := r.From.(string); ok {
								isDateRange = true
								break
							}
							if _, ok := r.To.(string); ok {
								isDateRange = true
								break
							}
						}
					}
				}
			}
			isIPRange := spec.IPRange != nil
			if isDateRange && rngSpec.Format == "" && idxSchema != nil && rngSpec.Field != "" {
				if b := idxSchema.ResolveField(rngSpec.Field); b.Format != "" {
					cpRng := *rngSpec
					cpRng.Format = strings.TrimSpace(strings.Split(b.Format, "||")[0])
					rngSpec = &cpRng
				}
			}
			nowUTC := time.Now().UTC()
			byKey := make(map[string]int64, len(rows))
			for _, r := range rows {
				byKey[r.BucketKey] = r.effectiveCount()
			}
			b := make([]map[string]any, 0, len(rngSpec.Ranges))
			subAggs := spec.SubAggs()
			for _, rIdx := range sortedRuntimeRangeAggIndicesAscR63(rngSpec, isDateRange, isIPRange, nowUTC) {
				rng := rngSpec.Ranges[rIdx]
				ek := rng.EffectiveKey()
				entry := map[string]any{
					"key":       ek,
					"doc_count": byKey[ek],
				}
				if rng.Mask != "" && isIPRange {
					entry["mask"] = rng.Mask
					sc := scopeFromDocLookupR63(docLookup)
					applyIPRangeCIDRMaskWithStrictR63(sc != nil && sc.strictConformance, rng.Mask, entry)
				}
				if rng.From != nil {
					entry["from"] = rng.From
					if isDateRange {
						if ms, ok := parseRuntimeDateRangeBoundMillis(rng.From, rngSpec, nowUTC); ok {
							entry["from"] = float64(ms)
							entry["from_as_string"] = formatDateHistogramKeyAsStringRound59(ms, &esast.DateHistogramAggSpec{
								Format:   rngSpec.Format,
								TimeZone: rngSpec.TimeZone,
							})
						}
					} else if !isIPRange {
						if f, ok := toFloat(rng.From); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
							entry["from"] = f
						}
					}
				}
				if rng.To != nil {
					entry["to"] = rng.To
					if isDateRange {
						if ms, ok := parseRuntimeDateRangeBoundMillis(rng.To, rngSpec, nowUTC); ok {
							entry["to"] = float64(ms)
							entry["to_as_string"] = formatDateHistogramKeyAsStringRound59(ms, &esast.DateHistogramAggSpec{
								Format:   rngSpec.Format,
								TimeZone: rngSpec.TimeZone,
							})
						}
					} else if !isIPRange {
						if f, ok := toFloat(rng.To); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
							entry["to"] = f
						}
					}
				}
				if isDateRange && rng.Key == "" {
					fromStr, _ := entry["from_as_string"].(string)
					if fromStr == "" {
						fromStr = "*"
					}
					toStr, _ := entry["to_as_string"].(string)
					if toStr == "" {
						toStr = "*"
					}
					entry["key"] = fromStr + "-" + toStr
				}
				if len(subAggs) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, entry, fullKey, ek, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
					evaluateSiblingPipelineAggs(subAggs, entry)
				}
				b = append(b, entry)
			}
			if len(subAggs) > 0 {
				b = evaluateChildPipelineAggs(b, subAggs)
			}
			aggsOut[aggName] = formatKeyedBuckets(b, rngSpec.Keyed, "key")
		case spec.TopHits != nil:
			aggsOut[aggName] = buildTopHitsEnvelope(indexName, rows, spec.TopHits, totalHits, docLookup)
		case spec.TopMetrics != nil:
			aggsOut[aggName] = buildTopMetricsObject(rows, spec.TopMetrics, docLookup)
		case spec.Composite != nil:
			aggsOut[aggName] = buildCompositeAggObjectIndexedWithSchemaR72(indexName, fullKey, "", spec.Composite, spec.SubAggs(), rows, bucketsByAgg, subIdx, docLookup, idxSchema)
		case spec.IPPrefix != nil:
			aggsOut[aggName] = buildIPPrefixAggObjectR62Search(indexName, fullKey, "", spec.IPPrefix, spec.SubAggs(), rows, bucketsByAgg, docLookup, idxSchema)
		case spec.TimeSeries != nil:
			aggsOut[aggName] = buildTimeSeriesAggObjectR62Search(indexName, fullKey, "", spec.TimeSeries, spec.SubAggs(), rows, bucketsByAgg, docLookup, idxSchema)
		case spec.RareTerms != nil || spec.MultiTerms != nil || spec.AutoDateHistogram != nil || spec.VariableWidthHistogram != nil ||
			spec.CategorizeText != nil || spec.FrequentItemSets != nil ||
			spec.GeoDistance != nil || spec.GeohashGrid != nil || spec.GeotileGrid != nil || spec.GeoHexGrid != nil || spec.AdjacencyMatrix != nil:
			aggsOut[aggName] = formatRuntimeBucketAggObjectWithSchema(indexName, fullKey, "", spec, rows, bucketsByAgg, docLookup, idxSchema)
		case spec.WeightedAvg != nil || spec.MedianAbsoluteDeviation != nil || spec.GeoBounds != nil ||
			spec.GeoCentroid != nil || spec.CartesianBounds != nil || spec.CartesianCentroid != nil ||
			spec.GeoLine != nil || spec.MatrixStats != nil || spec.TTest != nil:
			aggsOut[aggName] = formatRuntimeJSONMetricAggObject("", spec, rows)
		}
	}
	evaluateSiblingPipelineAggs(aggs, aggsOut)
	_ = evaluateChildPipelineAggs([]map[string]any{aggsOut}, aggs)
	attachAllAggMetasRound60(aggsOut, aggs)
	attachEmptyAggMetasR62Search(aggsOut, aggs)
	return aggsOut
}

func buildCompositeAggObjectIndexedWithSchemaR72(
	indexName string,
	fullKey string,
	parentBucketKey string,
	comp *esast.CompositeAggSpec,
	subAggs map[string]esast.AggSpec,
	rows []AggRow,
	bucketsByAgg map[string][]AggRow,
	subIdx *subAggBucketIndexR72,
	docLookup func(string) *HitRow,
	idxSchema *schema.IndexSchema,
) map[string]any {
	if len(subAggs) > 0 && subIdx == nil {
		subIdx = newSubAggBucketIndexR72(bucketsByAgg)
	}
	type compSrcMeta struct {
		name  string
		entry esast.AggSpec
	}
	var srcMetas []compSrcMeta
	for _, srcMap := range comp.Sources {
		var ks []string
		for k := range srcMap {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			entry := srcMap[k]
			if entry.Terms != nil && strings.TrimSpace(entry.Terms.ValueType) == "" && idxSchema != nil {
				fName := strings.TrimSpace(entry.Terms.Field)
				b := idxSchema.ResolveField(fName)
				if b.Kind != schema.StorageDynamicVariant || b.ESType != "" {
					tCopy := *entry.Terms
					switch b.ESType {
					case "unsigned_long":
						tCopy.ValueType = "unsigned_long"
					case "long", "integer", "short", "byte":
						tCopy.ValueType = "long"
					case "date", "date_nanos":
						tCopy.ValueType = "date"
					case "double", "float", "half_float", "scaled_float":
						tCopy.ValueType = "double"
					case "boolean":
						tCopy.ValueType = "boolean"
					case "ip":
						tCopy.ValueType = "ip"
					default:
						switch b.DorisType {
						case schema.DorisLargeInt, schema.DorisLargeIntArray:
							tCopy.ValueType = "unsigned_long"
						case schema.DorisBigInt, schema.DorisInt:
							tCopy.ValueType = "long"
						case schema.DorisDouble:
							tCopy.ValueType = "double"
						case schema.DorisBoolean:
							tCopy.ValueType = "boolean"
						}
					}
					if tCopy.ValueType != "" {
						entry.Terms = &tCopy
					}
				}
			}
			srcMetas = append(srcMetas, compSrcMeta{name: k, entry: entry})
		}
	}
	type decodedCompRow struct {
		row    AggRow
		keyObj map[string]any
	}
	decoded := make([]decodedCompRow, 0, len(rows))
	for _, r := range rows {
		parts := splitCompositeBucketKey(r.BucketKey)
		keyObj := make(map[string]any, len(srcMetas))
		for i, sm := range srcMetas {
			if i < len(parts) {
				if parts[i] == "__ES_MISSING_BUCKET__" {
					keyObj[sm.name] = nil
					continue
				}
				partVal := any(parts[i])
				if sm.entry.DateHistogram != nil {
					if iv, err := strconv.ParseInt(parts[i], 10, 64); err == nil {
						if strings.TrimSpace(sm.entry.DateHistogram.Format) != "" {
							partVal = formatDateHistogramKeyAsStringRound59(iv, sm.entry.DateHistogram)
						} else {
							partVal = iv
						}
					}
				} else if sm.entry.Histogram != nil {
					if iv, err := strconv.ParseInt(parts[i], 10, 64); err == nil {
						partVal = iv
					} else if fv, ok := parseFiniteFloat(parts[i]); ok {
						partVal = fv
					}
				} else if sm.entry.Terms != nil && strings.TrimSpace(sm.entry.Terms.ValueType) != "" {
					switch strings.ToLower(strings.TrimSpace(sm.entry.Terms.ValueType)) {
					case "unsigned_long":
						trimmedPart := strings.TrimSpace(parts[i])
						if uv, errU := strconv.ParseUint(trimmedPart, 10, 64); errU == nil {
							partVal = uv
						} else if iv, errI := strconv.ParseInt(trimmedPart, 10, 64); errI == nil {
							partVal = iv
						} else if fv, ok := parseFiniteFloat(parts[i]); ok && fv >= 0 && fv < 18446744073709551616.0 {
							partVal = uint64(fv)
						}
					case "long", "integer", "short", "byte", "date":
						trimmedPart := strings.TrimSpace(parts[i])
						if iv, err := strconv.ParseInt(trimmedPart, 10, 64); err == nil {
							partVal = iv
						} else if fv, ok := parseFiniteFloat(parts[i]); ok && fv >= -9223372036854775808.0 && fv < 9223372036854775808.0 {
							partVal = int64(fv)
						} else if strings.EqualFold(strings.TrimSpace(sm.entry.Terms.ValueType), "date") {
							if ms, ok := schema.ParseESDateToEpochMillis(trimmedPart, time.Now().UTC()); ok {
								partVal = ms
							}
						}
					case "double", "float", "half_float", "scaled_float", "number":
						if fv, ok := parseFiniteFloat(parts[i]); ok {
							partVal = fv
						}
					case "boolean":
						switch strings.ToLower(strings.TrimSpace(parts[i])) {
						case "true", "1":
							partVal = true
						case "false", "0":
							partVal = false
						}
					}
				}
				keyObj[sm.name] = partVal
			}
		}
		if len(comp.After) > 0 {
			cmpAfter := 0
			for _, sm := range srcMetas {
				afterVal, ok := comp.After[sm.name]
				if !ok {
					continue
				}
				cmpAfter = compareCompositeSourceValWithSchema(keyObj[sm.name], afterVal, sm.entry, idxSchema)
				if cmpAfter != 0 {
					break
				}
			}
			if cmpAfter <= 0 {
				continue
			}
		}
		decoded = append(decoded, decodedCompRow{row: r, keyObj: keyObj})
	}
	if len(decoded) > 1 {
		sort.SliceStable(decoded, func(i, j int) bool {
			for _, sm := range srcMetas {
				cmp := compareCompositeSourceValWithSchema(decoded[i].keyObj[sm.name], decoded[j].keyObj[sm.name], sm.entry, idxSchema)
				if cmp != 0 {
					return cmp < 0
				}
			}
			return decoded[i].row.BucketKey < decoded[j].row.BucketKey
		})
	}
	compLimit := comp.Size
	if compLimit <= 0 {
		compLimit = 10
	}
	if compLimit > transpiler.DefaultMaxAggBuckets {
		compLimit = transpiler.DefaultMaxAggBuckets
	}
	if len(decoded) > compLimit {
		decoded = decoded[:compLimit]
	}
	buckets := make([]map[string]any, 0, len(decoded))
	var afterKey map[string]any
	for _, d := range decoded {
		afterKey = d.keyObj
		bucketMap := map[string]any{
			"key":       d.keyObj,
			"doc_count": d.row.effectiveCount(),
		}
		if len(subAggs) > 0 {
			childParentKey := d.row.BucketKey
			if parentBucketKey != "" {
				childParentKey = parentBucketKey + "\x1f" + d.row.BucketKey
			}
			attachSubAggsToBucketIndexedWithSchemaR72(indexName, bucketMap, fullKey, childParentKey, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
			evaluateSiblingPipelineAggs(subAggs, bucketMap)
		}
		buckets = append(buckets, bucketMap)
	}
	if len(subAggs) > 0 {
		buckets = evaluateChildPipelineAggs(buckets, subAggs)
	}
	compObj := map[string]any{"buckets": buckets}
	if afterKey != nil {
		compObj["after_key"] = afterKey
	}
	return compObj
}

func extractCompositeSourceOrder(order any) string {
	switch v := order.(type) {
	case string:
		return v
	case map[string]any:
		for _, dir := range v {
			if s, ok := dir.(string); ok {
				return s
			}
		}
	}
	return ""
}

func compareCompositeSourceValWithSchema(a, b any, entry esast.AggSpec, idxSchema *schema.IndexSchema) int {
	if a == nil && b == nil {
		return 0
	}
	var orderStr, missingOrder string
	switch {
	case entry.Terms != nil:
		orderStr = extractCompositeSourceOrder(entry.Terms.Order)
		missingOrder = entry.Terms.MissingOrder
	case entry.DateHistogram != nil:
		orderStr = extractCompositeSourceOrder(entry.DateHistogram.Order)
		missingOrder = entry.DateHistogram.MissingOrder
	case entry.Histogram != nil:
		orderStr = extractCompositeSourceOrder(entry.Histogram.Order)
		missingOrder = entry.Histogram.MissingOrder
	case entry.GeotileGrid != nil:
		orderStr = extractCompositeSourceOrder(entry.GeotileGrid.Order)
		missingOrder = entry.GeotileGrid.MissingOrder
	}
	desc := strings.EqualFold(orderStr, "desc")
	nullFirst := true
	if strings.EqualFold(missingOrder, "last") {
		nullFirst = false
	} else if strings.EqualFold(missingOrder, "first") {
		nullFirst = true
	} else if desc {
		nullFirst = false
	}
	if a == nil {
		if nullFirst {
			return -1
		}
		return 1
	}
	if b == nil {
		if nullFirst {
			return 1
		}
		return -1
	}
	if entry.GeotileGrid != nil {
		cmp := compareGeotileStringsR62Search(fmt.Sprintf("%v", a), fmt.Sprintf("%v", b))
		if desc {
			return -cmp
		}
		return cmp
	}
	if cmpVer, okVer := compareCompositeVersionValuesRound59(a, b, entry, desc, idxSchema); okVer {
		return cmpVer
	}
	if entry.Terms != nil && strings.EqualFold(strings.TrimSpace(entry.Terms.ValueType), "unsigned_long") {
		if cmpInt, okInt := compareBucketKeyExact64(fmt.Sprintf("%v", a), fmt.Sprintf("%v", b)); okInt {
			if desc {
				return -cmpInt
			}
			return cmpInt
		}
	}
	if entry.DateHistogram != nil {
		nowUTC := time.Now().UTC()
		if msA, okA := parseCompositeDateBoundWithTZR63(a, entry.DateHistogram, nowUTC); okA {
			if msB, okB := parseCompositeDateBoundWithTZR63(b, entry.DateHistogram, nowUTC); okB {
				a = msA
				b = msB
			}
		}
	} else if entry.Terms != nil && strings.EqualFold(strings.TrimSpace(entry.Terms.ValueType), "date") {
		nowUTC := time.Now().UTC()
		if sa, okA := a.(string); okA {
			if msA, ok := schema.ParseESDateToEpochMillis(strings.TrimSpace(sa), nowUTC); ok {
				a = msA
			}
		}
		if sb, okB := b.(string); okB {
			if msB, ok := schema.ParseESDateToEpochMillis(strings.TrimSpace(sb), nowUTC); ok {
				b = msB
			}
		}
	}
	if bv, isBool := b.(bool); isBool {
		if bv {
			b = "true"
		} else {
			b = "false"
		}
		if strA, okA := a.(string); okA {
			switch strings.ToLower(strings.TrimSpace(strA)) {
			case "true", "1":
				a = "true"
			case "false", "0":
				a = "false"
			}
		}
	} else if av, isBool := a.(bool); isBool {
		if av {
			a = "true"
		} else {
			a = "false"
		}
		if strB, okB := b.(string); okB {
			switch strings.ToLower(strings.TrimSpace(strB)) {
			case "true", "1":
				b = "true"
			case "false", "0":
				b = "false"
			}
		}
	}
	if strA, okA := a.(string); okA {
		if strB, okB := b.(string); okB {
			if (strA == "true" || strA == "false") && (strB == "1" || strB == "0") {
				if strB == "1" {
					strB = "true"
				} else {
					strB = "false"
				}
				b = strB
			} else if (strB == "true" || strB == "false") && (strA == "1" || strA == "0") {
				if strA == "1" {
					strA = "true"
				} else {
					strA = "false"
				}
				a = strA
			}
			if cmp, okIP := compareCanonicalIPValuesRound58(strA, strB); okIP {
				if desc {
					return -cmp
				}
				return cmp
			}
			if entry.Terms != nil && strings.TrimSpace(entry.Terms.ValueType) != "" {
				vt := strings.ToLower(strings.TrimSpace(entry.Terms.ValueType))
				if vt == "long" || vt == "integer" || vt == "short" || vt == "byte" || vt == "double" || vt == "float" || vt == "half_float" || vt == "scaled_float" || vt == "number" || vt == "date" {
					if fa, okFA := parseFiniteFloat(strA); okFA {
						if fb, okFB := parseFiniteFloat(strB); okFB {
							var cmp int
							if fa < fb {
								cmp = -1
							} else if fa > fb {
								cmp = 1
							}
							if desc {
								return -cmp
							}
							return cmp
						}
					}
				}
			}
		}
	}
	if _, aIsStr := a.(string); aIsStr != func() bool { _, ok := b.(string); return ok }() {
		if fa, okFA := toFloat64(a); okFA {
			if fb, okFB := toFloat64(b); okFB {
				var cmp int
				if fa < fb {
					cmp = -1
				} else if fa > fb {
					cmp = 1
				}
				if desc {
					return -cmp
				}
				return cmp
			}
		}
		if strA, okA := a.(string); okA {
			if fa, okFA := parseFiniteFloat(strA); okFA {
				if fb, okFB := toFloat64(b); okFB {
					var cmp int
					if fa < fb {
						cmp = -1
					} else if fa > fb {
						cmp = 1
					}
					if desc {
						return -cmp
					}
					return cmp
				}
			}
		} else if strB, okB := b.(string); okB {
			if fb, okFB := parseFiniteFloat(strB); okFB {
				if fa, okFA := toFloat64(a); okFA {
					var cmp int
					if fa < fb {
						cmp = -1
					} else if fa > fb {
						cmp = 1
					}
					if desc {
						return -cmp
					}
					return cmp
				}
			}
		}
	}
	cmp := compareAny(a, b)
	if desc {
		return -cmp
	}
	return cmp
}

func sortedFilterBucketKeys(fSpec *esast.FiltersAggSpec, bucketsMap map[string]any) []string {
	var otherKey string
	hasOther := false
	if fSpec != nil && fSpec.OtherBucket {
		otherKey = fSpec.EffectiveOtherBucketKey()
		_, hasOther = bucketsMap[otherKey]
	}
	keys := make([]string, 0, len(bucketsMap))
	for fk := range bucketsMap {
		if hasOther && fk == otherKey {
			continue
		}
		keys = append(keys, fk)
	}
	sort.Strings(keys)
	if hasOther {
		keys = append(keys, otherKey)
	}
	return keys
}

func formatKeyedBuckets(buckets []map[string]any, keyed bool, keyField string) map[string]any {
	if keyed {
		bMap := make(map[string]any, len(buckets))
		for _, bm := range buckets {
			kStr := fmt.Sprintf("%v", bm[keyField])
			if kStr == "<nil>" || kStr == "" {
				kStr = fmt.Sprintf("%v", bm["key"])
			}
			bMap[kStr] = bm
		}
		return map[string]any{"buckets": bMap}
	}
	return map[string]any{"buckets": buckets}
}

func rateUnitToMs(unit string) int64 {
	trimmed := strings.TrimSpace(unit)
	if trimmed == "M" || trimmed == "1M" {
		return 2629746 * 1000
	}
	switch strings.ToLower(trimmed) {
	case "ms", "millisecond", "milliseconds", "1ms":
		return 1
	case "s", "sec", "second", "seconds", "1s":
		return 1000
	case "m", "min", "minute", "minutes", "1m":
		return 60 * 1000
	case "h", "hr", "hour", "hours", "1h":
		return 3600 * 1000
	case "d", "day", "days", "1d":
		return 86400 * 1000
	case "w", "wk", "week", "weeks", "1w":
		return 7 * 86400 * 1000
	case "month", "months":
		return 2629746 * 1000
	case "q", "quarter", "quarters", "1q":
		return 7889238 * 1000
	case "y", "yr", "year", "years", "1y":
		return 31556952 * 1000
	default:
		if trimmed == "" {
			return 0
		}
		dh := esast.DateHistogramAggSpec{FixedInterval: trimmed}
		return dh.EffectiveIntervalMs()
	}
}

func calendarRateUnitRatioR98(bucketUnit, rateUnit string) (float64, bool) {
	norm := func(u string) string {
		t := strings.TrimSpace(u)
		if t == "M" || t == "1M" {
			return "month"
		}
		switch strings.ToLower(t) {
		case "s", "sec", "second", "seconds", "1s":
			return "second"
		case "m", "min", "minute", "minutes", "1m":
			return "minute"
		case "h", "hr", "hour", "hours", "1h":
			return "hour"
		case "d", "day", "days", "1d":
			return "day"
		case "w", "wk", "week", "weeks", "1w":
			return "week"
		case "month", "months":
			return "month"
		case "q", "quarter", "quarters", "1q":
			return "quarter"
		case "y", "yr", "year", "years", "1y":
			return "year"
		default:
			return ""
		}
	}
	bu, ru := norm(bucketUnit), norm(rateUnit)
	if bu == "" || ru == "" {
		return 0, false
	}
	if bu == ru {
		return 1.0, true
	}
	switch bu + "->" + ru {
	case "month->year":
		return 12.0, true
	case "year->month":
		return 1.0 / 12.0, true
	case "quarter->year":
		return 4.0, true
	case "year->quarter":
		return 0.25, true
	case "month->quarter":
		return 3.0, true
	case "quarter->month":
		return 1.0 / 3.0, true
	case "second->minute":
		return 60.0, true
	case "minute->second":
		return 1.0 / 60.0, true
	case "minute->hour":
		return 60.0, true
	case "hour->minute":
		return 1.0 / 60.0, true
	case "second->hour":
		return 3600.0, true
	case "hour->second":
		return 1.0 / 3600.0, true
	case "hour->day":
		return 24.0, true
	case "day->hour":
		return 1.0 / 24.0, true
	case "day->week":
		return 7.0, true
	case "week->day":
		return 1.0 / 7.0, true
	default:
		return 0, false
	}
}

func rateScaleFactor(rateSpec *esast.RateAggSpec, histSpec *esast.AggSpec) float64 {
	if rateSpec == nil || histSpec == nil {
		return 1.0
	}
	if histSpec.DateHistogram != nil {
		if calUnit := histSpec.DateHistogram.EffectiveCalendarUnit(); calUnit != "" {
			if ratio, ok := calendarRateUnitRatioR98(calUnit, rateSpec.Unit); ok {
				return ratio
			}
		}
		bucketMs := histSpec.DateHistogram.EffectiveIntervalMs()
		if bucketMs <= 0 {
			bucketMs = 86400000
		}
		unitMs := rateUnitToMs(rateSpec.Unit)
		if unitMs <= 0 {
			return 1.0
		}
		return float64(unitMs) / float64(bucketMs)
	}
	if histSpec.Histogram != nil && histSpec.Histogram.Interval > 0 {
		return 1.0 / histSpec.Histogram.Interval
	}
	return 1.0
}

func buildStatsAggObject(rows []AggRow, extSpec *esast.MetricAggSpec) map[string]any {
	statsMap := map[string]any{
		"count": int64(0),
		"min":   nil,
		"max":   nil,
		"avg":   nil,
		"sum":   0.0,
	}
	var cntVal int64
	var minVal, maxVal, sumVal, avgVal, sumSqVal, stdVal float64
	var hasMin, hasMax, hasSum, hasAvg, hasSumSq, hasStd bool
	for _, r := range rows {
		switch r.BucketKey {
		case "_stats_count":
			cntVal = r.effectiveCount()
			statsMap["count"] = cntVal
		case "_stats_min":
			minVal = r.effectiveValue()
			hasMin = true
		case "_stats_max":
			maxVal = r.effectiveValue()
			hasMax = true
		case "_stats_avg":
			avgVal = r.effectiveValue()
			hasAvg = true
		case "_stats_sum":
			sumVal = r.effectiveValue()
			hasSum = true
			statsMap["sum"] = sumVal
		case "_stats_sum_sq":
			sumSqVal = r.effectiveValue()
			hasSumSq = true
		case "_stats_std":
			stdVal = r.effectiveValue()
			hasStd = true
		}
	}
	if cntVal > 0 {
		if hasMin {
			statsMap["min"] = minVal
		} else {
			statsMap["min"] = 0.0
		}
		if hasMax {
			statsMap["max"] = maxVal
		} else {
			statsMap["max"] = 0.0
		}
		if hasSum {
			avgVal = sumVal / float64(cntVal)
			statsMap["avg"] = avgVal
		} else if hasAvg {
			statsMap["avg"] = avgVal
		} else {
			statsMap["avg"] = 0.0
		}
	}
	if extSpec != nil {
		if cntVal == 0 {
			statsMap["sum_of_squares"] = nil
			statsMap["variance"] = nil
			statsMap["variance_population"] = nil
			statsMap["variance_sampling"] = nil
			statsMap["std_deviation"] = nil
			statsMap["std_deviation_population"] = nil
			statsMap["std_deviation_sampling"] = nil
			statsMap["std_deviation_bounds"] = map[string]any{
				"upper":            nil,
				"lower":            nil,
				"upper_population": nil,
				"lower_population": nil,
				"upper_sampling":   nil,
				"lower_sampling":   nil,
			}
			return statsMap
		}
		var variancePop, varianceSampling float64
		if hasSumSq {
			variancePop = math.Max(0, (sumSqVal/float64(cntVal))-(avgVal*avgVal))
			if cntVal > 1 {
				varianceSampling = variancePop * float64(cntVal) / float64(cntVal-1)
			}
		} else if hasStd {
			variancePop = stdVal * stdVal
			if cntVal > 1 {
				varianceSampling = variancePop * float64(cntVal) / float64(cntVal-1)
			}
		}
		if !hasSumSq {
			sumSqVal = float64(cntVal) * (variancePop + avgVal*avgVal)
		}
		if !hasStd || hasSumSq {
			stdVal = math.Sqrt(variancePop)
		}
		var varSampOut, stdSampOut, upperSampOut, lowerSampOut any
		sigma := extSpec.EffectiveSigma()
		upperPop := avgVal + sigma*stdVal
		lowerPop := avgVal - sigma*stdVal
		if cntVal > 1 {
			stdSampling := math.Sqrt(varianceSampling)
			varSampOut = varianceSampling
			stdSampOut = stdSampling
			upperSampOut = avgVal + sigma*stdSampling
			lowerSampOut = avgVal - sigma*stdSampling
		}
		statsMap["sum_of_squares"] = sumSqVal
		statsMap["variance"] = variancePop
		statsMap["variance_population"] = variancePop
		statsMap["variance_sampling"] = varSampOut
		statsMap["std_deviation"] = stdVal
		statsMap["std_deviation_population"] = stdVal
		statsMap["std_deviation_sampling"] = stdSampOut
		statsMap["std_deviation_bounds"] = map[string]any{
			"upper":            upperPop,
			"lower":            lowerPop,
			"upper_population": upperPop,
			"lower_population": lowerPop,
			"upper_sampling":   upperSampOut,
			"lower_sampling":   lowerSampOut,
		}
	}
	return statsMap
}

func buildTopMetricsObject(rows []AggRow, spec *esast.TopMetricsAggSpec, docLookup func(string) *HitRow) map[string]any {
	if spec == nil {
		return map[string]any{"top": []any{}}
	}
	limit := spec.EffectiveSize()
	type candidate struct {
		docID string
		hit   *HitRow
	}
	candidates := make([]candidate, 0, len(rows))
	seenDocID := make(map[string]bool, len(rows))
	for _, r := range rows {
		var h *HitRow
		if docLookup != nil {
			h = docLookup(r.BucketKey)
		}
		docID := r.BucketKey
		var hitIdx string
		if sep := strings.LastIndex(docID, "\x1f"); sep >= 0 {
			docID = docID[sep+1:]
		}
		if nul := strings.IndexByte(docID, '\x00'); nul >= 0 {
			hitIdx = docID[:nul]
			docID = docID[nul+1:]
		}
		if h != nil && h.Index != "" {
			hitIdx = h.Index
		}
		dedupKey := hitIdx + "\x00" + docID
		if seenDocID[dedupKey] {
			continue
		}
		seenDocID[dedupKey] = true
		candidates = append(candidates, candidate{docID: docID, hit: h})
	}
	if len(candidates) > 1 && len(spec.Sort) > 0 {
		sort.SliceStable(candidates, func(i, j int) bool {
			var ha, hb HitRow
			ha.ID = candidates[i].docID
			hb.ID = candidates[j].docID
			if candidates[i].hit != nil {
				ha = *candidates[i].hit
			}
			if candidates[j].hit != nil {
				hb = *candidates[j].hit
			}
			if cmp := compareHitRowsBySortWithSchemas(ha, hb, spec.Sort, ha.Schema, hb.Schema); cmp != 0 {
				return cmp < 0
			}
			return ha.ID < hb.ID
		})
	} else if len(candidates) > 1 {
		sort.SliceStable(candidates, func(i, j int) bool {
			return candidates[i].docID < candidates[j].docID
		})
	}
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	metricFields := spec.EffectiveMetricFields()
	topList := make([]map[string]any, 0, len(candidates))
	for _, c := range candidates {
		metricsMap := make(map[string]any, len(metricFields))
		var sortVals []any
		if c.hit != nil && len(c.hit.EffectiveSource()) > 0 {
			var doc map[string]any
			dec := json.NewDecoder(bytes.NewReader(c.hit.EffectiveSource()))
			dec.UseNumber()
			if err := dec.Decode(&doc); err == nil {
				for _, mf := range metricFields {
					cleanF := strings.TrimSuffix(strings.TrimSuffix(mf, ".keyword"), ".ngram")
					pathSegs := strings.Split(cleanF, ".")
					if c.hit.Schema != nil {
						b := c.hit.Schema.ResolveField(mf)
						if len(b.SourceJSONPath) > 0 {
							pathSegs = b.SourceJSONPath
						}
					}
					vals := collectSchemaAwareScalarValues(doc, mf, pathSegs, c.hit.Schema)
					var v any
					if len(vals) > 0 {
						v = vals[0]
					}
					if jn, ok := v.(json.Number); ok {
						if iv, err := jn.Int64(); err == nil {
							v = iv
						} else if fv, err := jn.Float64(); err == nil {
							v = fv
						}
					}
					if v != nil && c.hit.Schema != nil {
						b := c.hit.Schema.ResolveField(mf)
						if b.ESType == "date" || b.ESType == "date_nanos" {
							if ms, okMs := parseAnyDateValueMillisR65(v, b.Format); okMs {
								v = formatDateHistogramKeyAsStringRound59(ms, &esast.DateHistogramAggSpec{Format: b.Format})
							}
						}
					}
					metricsMap[mf] = v
				}
			}
			if len(spec.Sort) > 0 {
				sortVals = extractHitSortValues(*c.hit, spec.Sort, c.hit.Schema)
				for idx, sp := range spec.Sort {
					if idx >= len(sortVals) || sortVals[idx] == nil || c.hit.Schema == nil {
						continue
					}
					sf := resolveSortEntryField(sp, c.hit.Schema)
					if sf == "" || sf == "_score" || sf == "_id" || sf == "_index" || sf == "_script" || sf == "_geo_distance" {
						continue
					}
					b := c.hit.Schema.ResolveField(sf)
					nt := strings.ToLower(strings.TrimSpace(sp.Entry.NumericType))
					if (b.ESType == "date" || b.ESType == "date_nanos") && nt != "long" && nt != "double" {
						if ms, okMs := toInt64(sortVals[idx]); okMs {
							sortVals[idx] = formatDateHistogramKeyAsStringRound59(ms, &esast.DateHistogramAggSpec{Format: b.Format})
						}
					}
				}
			}
		}
		entry := map[string]any{
			"metrics": metricsMap,
		}
		if len(sortVals) > 0 {
			entry["sort"] = sortVals
		} else {
			entry["sort"] = []any{c.docID}
		}
		topList = append(topList, entry)
	}
	return map[string]any{"top": topList}
}

func filterAndSortTermsRowsWithSubAggsIndexedR72(
	rows []AggRow,
	spec *esast.TermsAggSpec,
	fullKey string,
	parentBucketKey string,
	bucketsByAgg map[string][]AggRow,
	subIdx *subAggBucketIndexR72,
	subAggs map[string]esast.AggSpec,
	indexName string,
	docLookup func(string) *HitRow,
	idxSchema *schema.IndexSchema,
) ([]AggRow, int64) {
	if spec == nil {
		return rows, 0
	}
	cpRows := append([]AggRow(nil), rows...)
	minDocCount := int64(1)
	if spec.MinDocCount != nil {
		minDocCount = int64(*spec.MinDocCount)
	}
	var incRe, excRe *regexp.Regexp
	if s, ok := spec.Include.(string); ok {
		incRe, _ = painless.CompileBoundedRawRegex("^(?:" + s + ")$")
	}
	if s, ok := spec.Exclude.(string); ok {
		excRe, _ = painless.CompileBoundedRawRegex("^(?:" + s + ")$")
	}
	if spec.Include != nil || spec.Exclude != nil || minDocCount > 0 {
		tFieldType := termsFieldTypeRound60(spec, idxSchema)
		filtered := make([]AggRow, 0, len(cpRows))
		for _, r := range cpRows {
			if minDocCount > 0 && r.effectiveCount() < minDocCount {
				continue
			}
			if r.BucketKey != "__ES_MISSING_BUCKET__" {
				if spec.Include != nil && !matchesTermsFilterPrecompiledWithSchemaR62Search(r.BucketKey, spec.Include, incRe, tFieldType) {
					continue
				}
				if spec.Exclude != nil && matchesTermsFilterPrecompiledWithSchemaR62Search(r.BucketKey, spec.Exclude, excRe, tFieldType) {
					continue
				}
			}
			filtered = append(filtered, r)
		}
		cpRows = filtered
	}
	if len(cpRows) > 1 {
		sort.SliceStable(cpRows, func(i, j int) bool {
			ci, cj := cpRows[i].effectiveCount(), cpRows[j].effectiveCount()
			if ci != cj {
				return ci > cj
			}
			return cpRows[i].BucketKey < cpRows[j].BucketKey
		})
	}
	type termsOrderCriterion struct {
		field          string
		desc           bool
		metricByKey    map[string]float64
		metricAnyByKey map[string]any
		isAnyMetric    bool
	}
	var criteria []termsOrderCriterion
	var lazyTmpBuckets []map[string]any
	addCriterion := func(field string, v any) {
		dirStr := extractCompositeSourceOrder(v)
		desc := !strings.EqualFold(dirStr, "asc")
		var metricByKey map[string]float64
		var metricAnyByKey map[string]any
		var isAnyMetric bool
		if field != "_count" && field != "_key" && field != "_term" {
			_, _, targetIsTopMetrics, resolvedTarget := resolveTermsOrderTargetSubAggR65(subAggs, field)
			normField := strings.ReplaceAll(strings.TrimSpace(field), ">", ".")
			var keyedBucketKey string
			for {
				openIdx := strings.IndexByte(normField, '[')
				if openIdx < 0 {
					break
				}
				closeIdx := strings.IndexByte(normField[openIdx:], ']')
				if closeIdx < 0 {
					break
				}
				closeIdx += openIdx
				inner := strings.Trim(normField[openIdx+1:closeIdx], "'\"")
				rem := normField[closeIdx+1:]
				if strings.HasPrefix(rem, ".") && keyedBucketKey == "" {
					keyedBucketKey = inner
					normField = normField[:openIdx] + rem
				} else {
					normField = normField[:openIdx] + "." + inner + rem
				}
			}
			subName := normField
			prop := "value"
			var rowKey string
			if _, ok := bucketsByAgg[fullKey+"."+normField]; ok {
				rowKey = fullKey + "." + normField
			} else if _, ok := bucketsByAgg[fullKey+"."+normField+".0"]; ok {
				rowKey = fullKey + "." + normField + ".0"
			} else {
				if strings.HasSuffix(normField, ".std_deviation_bounds.upper") || strings.HasSuffix(normField, ".std_deviation_bounds.upper_population") {
					subName = strings.TrimSuffix(strings.TrimSuffix(normField, ".std_deviation_bounds.upper_population"), ".std_deviation_bounds.upper")
					prop = "std_deviation_bounds.upper"
				} else if strings.HasSuffix(normField, ".std_deviation_bounds.lower") || strings.HasSuffix(normField, ".std_deviation_bounds.lower_population") {
					subName = strings.TrimSuffix(strings.TrimSuffix(normField, ".std_deviation_bounds.lower_population"), ".std_deviation_bounds.lower")
					prop = "std_deviation_bounds.lower"
				} else if strings.HasSuffix(normField, ".std_deviation_bounds.upper_sampling") {
					subName = strings.TrimSuffix(normField, ".std_deviation_bounds.upper_sampling")
					prop = "std_deviation_bounds.upper_sampling"
				} else if strings.HasSuffix(normField, ".std_deviation_bounds.lower_sampling") {
					subName = strings.TrimSuffix(normField, ".std_deviation_bounds.lower_sampling")
					prop = "std_deviation_bounds.lower_sampling"
				} else if dot := strings.LastIndexByte(normField, '.'); dot > 0 {
					if prevDot := strings.LastIndexByte(normField[:dot], '.'); prevDot > 0 && isSignedASCIIDigits(normField[prevDot+1:dot]) && esast.IsAllASCIIDigits(normField[dot+1:]) {
						subName = normField[:prevDot]
						prop = normField[prevDot+1:]
					} else {
						subName = normField[:dot]
						prop = normField[dot+1:]
					}
				}
				if keyedBucketKey == "" && strings.IndexByte(subName, '.') >= 0 {
					_, existsProp := bucketsByAgg[fullKey+"."+subName+"."+prop]
					_, existsDirect := bucketsByAgg[fullKey+"."+subName]
					if !existsProp && !existsDirect {
						if firstDot := strings.IndexByte(subName, '.'); firstDot > 0 {
							candAgg := subName[:firstDot]
							candKey := subName[firstDot+1:]
							if _, existsKeyed := bucketsByAgg[fullKey+"."+candAgg+"."+prop]; existsKeyed {
								subName = candAgg
								keyedBucketKey = candKey
							} else if (prop == "_count" || prop == "doc_count") && !strings.Contains(candKey, ".") {
								if _, existsCand := bucketsByAgg[fullKey+"."+candAgg]; existsCand {
									subName = candAgg
									keyedBucketKey = candKey
								}
							}
						}
					}
				}
				rowKey = fullKey + "." + subName
				isStringStatsSub := false
				if subSpec, ok := subAggs[subName]; ok && subSpec.StringStats != nil {
					isStringStatsSub = true
				}
				switch prop {
				case "", "value", "_count", "doc_count":
				case "count":
					if len(bucketsByAgg[fullKey+"."+subName+"._sstats_count"]) > 0 || (isStringStatsSub && len(bucketsByAgg[fullKey+"."+subName+"._stats_count"]) == 0) {
						rowKey = fullKey + "." + subName + "._sstats_count"
					} else {
						rowKey = fullKey + "." + subName + "._stats_count"
					}
				case "min", "min_length":
					if _, ok := bucketsByAgg[fullKey+"."+subName+".0.0"]; ok && len(bucketsByAgg[fullKey+"."+subName+"._stats_min"]) == 0 {
						rowKey = fullKey + "." + subName + ".0.0"
					} else if len(bucketsByAgg[fullKey+"."+subName+"._sstats_min"]) > 0 || (isStringStatsSub && len(bucketsByAgg[fullKey+"."+subName+"._stats_min"]) == 0) {
						rowKey = fullKey + "." + subName + "._sstats_min"
					} else {
						rowKey = fullKey + "." + subName + "._stats_min"
					}
				case "max", "max_length":
					if _, ok := bucketsByAgg[fullKey+"."+subName+".100.0"]; ok && len(bucketsByAgg[fullKey+"."+subName+"._stats_max"]) == 0 {
						rowKey = fullKey + "." + subName + ".100.0"
					} else if len(bucketsByAgg[fullKey+"."+subName+"._sstats_max"]) > 0 || (isStringStatsSub && len(bucketsByAgg[fullKey+"."+subName+"._stats_max"]) == 0) {
						rowKey = fullKey + "." + subName + "._sstats_max"
					} else {
						rowKey = fullKey + "." + subName + "._stats_max"
					}
				case "avg", "avg_length":
					if len(bucketsByAgg[fullKey+"."+subName+"._sstats_avg"]) > 0 || (isStringStatsSub && len(bucketsByAgg[fullKey+"."+subName+"._stats_avg"]) == 0) {
						rowKey = fullKey + "." + subName + "._sstats_avg"
					} else {
						rowKey = fullKey + "." + subName + "._stats_avg"
					}
				case "entropy":
					if len(bucketsByAgg[fullKey+"."+subName+"._sstats_entropy"]) > 0 || (isStringStatsSub && len(bucketsByAgg[fullKey+"."+subName+"._stats_entropy"]) == 0) {
						rowKey = fullKey + "." + subName + "._sstats_entropy"
					} else {
						rowKey = fullKey + "." + subName + "._stats_entropy"
					}
				case "sum":
					rowKey = fullKey + "." + subName + "._stats_sum"
				case "sum_of_squares":
					rowKey = fullKey + "." + subName + "._stats_sum_sq"
				case "std_deviation", "std_deviation_population", "variance", "variance_population", "variance_sampling", "std_deviation_sampling", "std_deviation_bounds.upper", "std_deviation_bounds.lower", "std_deviation_bounds.upper_sampling", "std_deviation_bounds.lower_sampling":
					rowKey = fullKey + "." + subName + "._stats_std"
				case "q1":
					rowKey = fullKey + "." + subName + ".25.0"
				case "q2", "median":
					rowKey = fullKey + "." + subName + ".50.0"
				case "q3":
					rowKey = fullKey + "." + subName + ".75.0"
				case "lower":
					rowKey = fullKey + "." + subName + ".0.0"
				case "upper":
					rowKey = fullKey + "." + subName + ".100.0"
				default:
					if _, ok := bucketsByAgg[fullKey+"."+subName+"."+prop]; ok {
						rowKey = fullKey + "." + subName + "." + prop
					} else if _, ok := bucketsByAgg[fullKey+"."+subName+"."+prop+".0"]; ok {
						rowKey = fullKey + "." + subName + "." + prop + ".0"
					} else if _, ok := bucketsByAgg[fullKey+"."+normField]; ok {
						rowKey = fullKey + "." + normField
					}
				}
			}
			trimRowKey := func(raw string) (string, bool) {
				k := raw
				if parentBucketKey != "" {
					trimmed, ok := trimSubAggBucketPrefix(k, parentBucketKey)
					if !ok {
						return "", false
					}
					k = trimmed
				}
				if keyedBucketKey != "" {
					sepIdx := strings.LastIndex(k, "\x1f")
					if sepIdx < 0 || !bucketKeysEquivalent(k[sepIdx+1:], keyedBucketKey) {
						return "", false
					}
					k = k[:sepIdx]
				}
				return k, true
			}
			readSubSeries := func(rk string, asCount bool) map[string]float64 {
				rows := bucketsByAgg[rk]
				useIndexedChildren := subIdx != nil && parentBucketKey != "" && keyedBucketKey == ""
				if useIndexedChildren {
					rows = subIdx.childRows(rk, parentBucketKey)
				}
				m := make(map[string]float64, len(rows))
				for _, sr := range rows {
					var k string
					if useIndexedChildren {
						k = sr.BucketKey
						if nulIdx := strings.IndexByte(k, '\x00'); nulIdx >= 0 {
							k = k[:nulIdx]
						}
					} else {
						rawBK := sr.BucketKey
						if nulIdx := strings.IndexByte(rawBK, '\x00'); nulIdx >= 0 {
							rawBK = rawBK[:nulIdx]
						}
						var ok bool
						k, ok = trimRowKey(rawBK)
						if !ok {
							continue
						}
					}
					if asCount {
						m[k] = float64(sr.effectiveCount())
					} else if sr.Weight < 0 {
						continue
					} else if prop != "" && prop != "value" && prop != "_count" && prop != "doc_count" {
						if _, rv, _, okSM := parseScriptedMetricBucketKey(sr.BucketKey); okSM {
							if rvMap, okM := rv.(map[string]any); okM {
								if fv, okF := extractBucketMetricBySegs(rvMap, strings.Split(prop, ".")); okF {
									m[k] = fv
									continue
								}
							}
						}
						m[k] = sr.effectiveValue()
					} else {
						m[k] = sr.effectiveValue()
					}
				}
				return m
			}
			basePath := fullKey + "." + subName
			if !resolvedTarget || !targetIsTopMetrics {
				switch prop {
				case "variance", "variance_population":
					stds := readSubSeries(basePath+"._stats_std", false)
					metricByKey = make(map[string]float64, len(stds))
					for k, std := range stds {
						metricByKey[k] = std * std
					}
				case "variance_sampling", "std_deviation_sampling":
					stds := readSubSeries(basePath+"._stats_std", false)
					cnts := readSubSeries(basePath+"._stats_count", true)
					metricByKey = make(map[string]float64, len(stds))
					for k, std := range stds {
						if cnt := cnts[k]; cnt > 1 {
							vs := (std * std * cnt) / (cnt - 1.0)
							if prop == "std_deviation_sampling" {
								metricByKey[k] = math.Sqrt(vs)
							} else {
								metricByKey[k] = vs
							}
						}
					}
				case "std_deviation_bounds.upper", "std_deviation_bounds.lower", "std_deviation_bounds.upper_sampling", "std_deviation_bounds.lower_sampling":
					sigma := 2.0
					if subSpec, ok := subAggs[subName]; ok {
						if st := subSpec.EffectiveStats(); st != nil {
							sigma = st.EffectiveSigma()
						}
					}
					stds := readSubSeries(basePath+"._stats_std", false)
					avgs := readSubSeries(basePath+"._stats_avg", false)
					isSampling := strings.HasSuffix(prop, "_sampling")
					var cnts map[string]float64
					if isSampling {
						cnts = readSubSeries(basePath+"._stats_count", true)
					}
					isUpper := strings.Contains(prop, ".upper")
					metricByKey = make(map[string]float64, len(avgs))
					for k, avg := range avgs {
						std := stds[k]
						if isSampling {
							if cnt := cnts[k]; cnt > 1 {
								std = math.Sqrt((std * std * cnt) / (cnt - 1.0))
							} else {
								std = 0
							}
						}
						if isUpper {
							metricByKey[k] = avg + sigma*std
						} else {
							metricByKey[k] = avg - sigma*std
						}
					}
				case "sum_of_squares":
					metricByKey = readSubSeries(rowKey, false)
					if len(metricByKey) == 0 {
						stds := readSubSeries(basePath+"._stats_std", false)
						avgs := readSubSeries(basePath+"._stats_avg", false)
						cnts := readSubSeries(basePath+"._stats_count", true)
						metricByKey = make(map[string]float64, len(cnts))
						for k, cnt := range cnts {
							avg := avgs[k]
							std := stds[k]
							metricByKey[k] = cnt * (std*std + avg*avg)
						}
					}
				case "lower", "upper":
					mins := readSubSeries(basePath+".0.0", false)
					maxs := readSubSeries(basePath+".100.0", false)
					q1s := readSubSeries(basePath+".25.0", false)
					q3s := readSubSeries(basePath+".75.0", false)
					metricByKey = make(map[string]float64, len(q1s))
					for k, q1 := range q1s {
						q3 := q3s[k]
						iqr := q3 - q1
						if prop == "lower" {
							metricByKey[k] = math.Max(mins[k], q1-1.5*iqr)
						} else {
							metricByKey[k] = math.Min(maxs[k], q3+1.5*iqr)
						}
					}
				default:
					metricByKey = readSubSeries(rowKey, prop == "_count" || prop == "doc_count" || prop == "count")
				}
			}
			if (len(metricByKey) == 0 || (resolvedTarget && targetIsTopMetrics)) && len(subAggs) > 0 {
				if lazyTmpBuckets == nil {
					if subIdx == nil {
						subIdx = newSubAggBucketIndexR72(bucketsByAgg)
					}
					lazyTmpBuckets = make([]map[string]any, 0, len(cpRows))
					for _, r := range cpRows {
						tmpB := map[string]any{
							"key":       r.BucketKey,
							"doc_count": r.effectiveCount(),
						}
						childParentKey := r.BucketKey
						if parentBucketKey != "" {
							childParentKey = parentBucketKey + "\x1f" + r.BucketKey
						}
						attachSubAggsToBucketIndexedWithSchemaR72(indexName, tmpB, fullKey, childParentKey, subAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
						evaluateSiblingPipelineAggs(subAggs, tmpB)
						lazyTmpBuckets = append(lazyTmpBuckets, tmpB)
					}
					lazyTmpBuckets = evaluateChildPipelineAggsWithoutBucketSort(lazyTmpBuckets, subAggs)
				}
				if resolvedTarget && targetIsTopMetrics {
					isAnyMetric = true
					metricAnyByKey = make(map[string]any, len(cpRows))
					segs := normalizeBucketsPath(field)
					for i, r := range cpRows {
						if i < len(lazyTmpBuckets) {
							if av, okA := extractBucketAnyValueBySegsR65(lazyTmpBuckets[i], segs); okA && av != nil {
								metricAnyByKey[r.BucketKey] = av
							}
						}
					}
				} else {
					metricByKey = make(map[string]float64, len(cpRows))
					for i, r := range cpRows {
						if i < len(lazyTmpBuckets) {
							if fv, okF := extractBucketMetricByPath(lazyTmpBuckets[i], field); okF && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
								metricByKey[r.BucketKey] = fv
							}
						}
					}
				}
			}
		}
		criteria = append(criteria, termsOrderCriterion{
			field:          field,
			desc:           desc,
			metricByKey:    metricByKey,
			metricAnyByKey: metricAnyByKey,
			isAnyMetric:    isAnyMetric,
		})
	}
	if spec.Order != nil {
		switch ov := spec.Order.(type) {
		case map[string]any:
			for _, k := range sortedOrderMapKeys(ov) {
				addCriterion(k, ov[k])
			}
		case []any:
			for _, elem := range ov {
				if m, ok := elem.(map[string]any); ok {
					for _, k := range sortedOrderMapKeys(m) {
						addCriterion(k, m[k])
					}
				}
			}
		}
	}
	if len(criteria) == 0 {
		criteria = []termsOrderCriterion{{field: "_count", desc: true}}
	}
	vt := strings.ToLower(strings.TrimSpace(spec.ValueType))
	bucketESType := vt
	if bucketESType == "" && strings.EqualFold(strings.TrimSpace(spec.Field), "_tsid") {
		bucketESType = "_tsid"
	} else if bucketESType == "" && idxSchema != nil && spec.Field != "" {
		bucketESType = strings.ToLower(strings.TrimSpace(idxSchema.ResolveField(spec.Field).ESType))
	}
	isNumericValueType := vt == "long" || vt == "integer" || vt == "short" || vt == "byte" || vt == "unsigned_long" ||
		vt == "double" || vt == "float" || vt == "half_float" || vt == "scaled_float" ||
		vt == "number" || vt == "date"
	if !isNumericValueType && vt == "" && idxSchema != nil && spec.Field != "" {
		b := idxSchema.ResolveField(spec.Field)
		switch b.ESType {
		case "long", "integer", "short", "byte", "unsigned_long",
			"double", "float", "half_float", "scaled_float",
			"date", "date_nanos":
			isNumericValueType = true
		}
		if b.DorisType == schema.DorisLargeInt || b.DorisType == schema.DorisLargeIntArray || b.DorisType == schema.DorisBigInt || b.DorisType == schema.DorisInt || b.DorisType == schema.DorisDouble {
			isNumericValueType = true
		}
	}
	missOrd := strings.ToLower(strings.TrimSpace(spec.MissingOrder))
	if len(cpRows) > 1 {
		sort.SliceStable(cpRows, func(i, j int) bool {
			for _, c := range criteria {
				switch c.field {
				case "_key", "_term":
					if cpRows[i].BucketKey != cpRows[j].BucketKey {
						if cpRows[i].BucketKey == "__ES_MISSING_BUCKET__" || cpRows[j].BucketKey == "__ES_MISSING_BUCKET__" {
							missingFirst := !c.desc
							switch missOrd {
							case "first":
								missingFirst = true
							case "last":
								missingFirst = false
							}
							if cpRows[i].BucketKey == "__ES_MISSING_BUCKET__" {
								return missingFirst
							}
							return !missingFirst
						}
						if isNumericValueType {
							if cmpInt, okInt := compareBucketKeyExact64(cpRows[i].BucketKey, cpRows[j].BucketKey); okInt {
								if cmpInt != 0 {
									if c.desc {
										return cmpInt > 0
									}
									return cmpInt < 0
								}
							} else if fi, okI := parseFiniteFloat(cpRows[i].BucketKey); okI {
								if fj, okJ := parseFiniteFloat(cpRows[j].BucketKey); okJ && fi != fj {
									if c.desc {
										return fi > fj
									}
									return fi < fj
								}
							}
						}
						if c.desc {
							return compareTermsKeysSchemaAwareR62Search(cpRows[j].BucketKey, cpRows[i].BucketKey, bucketESType)
						}
						return compareTermsKeysSchemaAwareR62Search(cpRows[i].BucketKey, cpRows[j].BucketKey, bucketESType)
					}
				case "_count":
					ci, cj := cpRows[i].effectiveCount(), cpRows[j].effectiveCount()
					if ci != cj {
						if c.desc {
							return ci > cj
						}
						return ci < cj
					}
				default:
					if c.isAnyMetric {
						vi, okI := c.metricAnyByKey[cpRows[i].BucketKey]
						vj, okJ := c.metricAnyByKey[cpRows[j].BucketKey]
						if okI != okJ {
							return okI
						}
						if okI {
							if cmp := compareTermsAnyOrderValR65(vi, vj); cmp != 0 {
								if c.desc {
									return cmp > 0
								}
								return cmp < 0
							}
						}
					} else {
						vi, okI := c.metricByKey[cpRows[i].BucketKey]
						vj, okJ := c.metricByKey[cpRows[j].BucketKey]
						if okI != okJ {
							return okI
						}
						if okI && vi != vj {
							if c.desc {
								return vi > vj
							}
							return vi < vj
						}
					}
				}
			}
			return compareTermsKeysSchemaAwareR62Search(cpRows[i].BucketKey, cpRows[j].BucketKey, bucketESType)
		})
	}
	limit := spec.Size
	if limit <= 0 {
		limit = 10
	}
	if limit > transpiler.DefaultMaxAggBuckets {
		limit = transpiler.DefaultMaxAggBuckets
	}
	var sumOtherDocCount int64
	if len(cpRows) > limit {
		for _, dropped := range cpRows[limit:] {
			sumOtherDocCount += dropped.effectiveCount()
		}
		cpRows = cpRows[:limit]
	}
	return cpRows, sumOtherDocCount
}

func compareBucketKeyExact64(a, b string) (int, bool) {
	sa := strings.TrimSpace(a)
	sb := strings.TrimSpace(b)
	ia, errA := strconv.ParseInt(sa, 10, 64)
	ib, errB := strconv.ParseInt(sb, 10, 64)
	if errA == nil && errB == nil {
		if ia < ib {
			return -1, true
		}
		if ia > ib {
			return 1, true
		}
		return 0, true
	}
	if errA == nil {
		ub, errUB := strconv.ParseUint(sb, 10, 64)
		if errUB != nil {
			return 0, false
		}
		if ia < 0 || uint64(ia) < ub {
			return -1, true
		}
		if uint64(ia) > ub {
			return 1, true
		}
		return 0, true
	}
	ua, errUA := strconv.ParseUint(sa, 10, 64)
	if errUA != nil {
		return 0, false
	}
	if errB == nil {
		if ib < 0 || ua > uint64(ib) {
			return 1, true
		}
		if ua < uint64(ib) {
			return -1, true
		}
		return 0, true
	}
	ub, errUB := strconv.ParseUint(sb, 10, 64)
	if errUB != nil {
		return 0, false
	}
	if ua < ub {
		return -1, true
	}
	if ua > ub {
		return 1, true
	}
	return 0, true
}

func matchesTermsFilterPrecompiled(key string, filter any, precompiled *regexp.Regexp) bool {
	switch fv := filter.(type) {
	case string:
		if precompiled != nil {
			return precompiled.MatchString(key)
		}
		if re, err := painless.CompileBoundedRawRegex("^(?:" + fv + ")$"); err == nil {
			return re.MatchString(key)
		}
		return matchWildcardPattern(fv, key)
	case []any:
		for _, item := range fv {
			if fmt.Sprintf("%v", item) == key {
				return true
			}
		}
		return false
	case []string:
		for _, item := range fv {
			if item == key {
				return true
			}
		}
		return false
	case map[string]any:
		numPart, okNP := toInt64(fv["num_partitions"])
		part, okP := toInt64(fv["partition"])
		if okNP && okP && numPart > 0 && part >= 0 && part < numPart {
			var h uint32 = 2166136261
			for i := 0; i < len(key); i++ {
				h ^= uint32(key[i])
				h *= 16777619
			}
			return int64(h)%numPart == part
		}
		return false
	}
	return false
}

func isBucketAggSpec(spec esast.AggSpec) bool {
	return spec.EffectiveTerms() != nil || spec.CountedTerms != nil || spec.RareTerms != nil || spec.MultiTerms != nil || spec.Histogram != nil ||
		spec.DateHistogram != nil || spec.AutoDateHistogram != nil || spec.VariableWidthHistogram != nil ||
		spec.CategorizeText != nil || spec.FrequentItemSets != nil ||
		spec.Filters != nil || spec.AdjacencyMatrix != nil || spec.Range != nil || spec.DateRange != nil ||
		spec.IPRange != nil || spec.IPPrefix != nil || spec.TimeSeries != nil ||
		spec.GeoDistance != nil || spec.GeohashGrid != nil || spec.GeotileGrid != nil || spec.GeoHexGrid != nil ||
		spec.Composite != nil || spec.Filter != nil || spec.Missing != nil || spec.Nested != nil ||
		spec.ReverseNested != nil || spec.Global != nil || spec.EffectiveSampler() != nil ||
		spec.RandomSampler != nil || spec.Children != nil || spec.Parent != nil
}

func isMultiBucketAggSpec(spec esast.AggSpec) bool {
	return spec.EffectiveTerms() != nil || spec.CountedTerms != nil || spec.RareTerms != nil || spec.MultiTerms != nil || spec.Histogram != nil ||
		spec.DateHistogram != nil || spec.AutoDateHistogram != nil || spec.VariableWidthHistogram != nil ||
		spec.CategorizeText != nil || spec.FrequentItemSets != nil ||
		spec.Filters != nil || spec.AdjacencyMatrix != nil || spec.Range != nil || spec.DateRange != nil ||
		spec.IPRange != nil || spec.IPPrefix != nil || spec.TimeSeries != nil ||
		spec.GeoDistance != nil || spec.GeohashGrid != nil || spec.GeotileGrid != nil || spec.GeoHexGrid != nil ||
		spec.Composite != nil
}

func isKeyedBucketAggSpec(spec esast.AggSpec) bool {
	if spec.Filters != nil {
		return spec.Filters.EffectiveKeyed()
	}
	if spec.Range != nil {
		return spec.Range.Keyed
	}
	if spec.DateRange != nil {
		return spec.DateRange.Keyed
	}
	if spec.IPRange != nil {
		return spec.IPRange.Keyed
	}
	if spec.IPPrefix != nil {
		return spec.IPPrefix.EffectiveKeyed()
	}
	if spec.TimeSeries != nil {
		return spec.TimeSeries.EffectiveKeyed()
	}
	if spec.GeoDistance != nil {
		return spec.GeoDistance.Keyed
	}
	if spec.AdjacencyMatrix != nil {
		return spec.AdjacencyMatrix.Keyed
	}
	if spec.Histogram != nil {
		return spec.Histogram.Keyed
	}
	if spec.DateHistogram != nil {
		return spec.DateHistogram.Keyed
	}
	return false
}

func isSiblingPipelineAggSpec(spec esast.AggSpec) bool {
	return spec.AvgBucket != nil || spec.SumBucket != nil || spec.MinBucket != nil ||
		spec.MaxBucket != nil || spec.StatsBucket != nil || spec.ExtendedStatsBucket != nil ||
		spec.PercentilesBucket != nil || isMLSiblingPipelineAggSpecR71(spec)
}

func isSignedASCIIDigits(s string) bool {
	return esast.IsAllASCIIDigits(strings.TrimPrefix(s, "-"))
}

// normalizeBucketsPath tokenizes an Elasticsearch pipeline aggregation `buckets_path`
// into canonical path segments, handling `>` and `.` separators, bracketed keys (`['95.0']`,
// `[avg]`), and unbracketed decimal percentile keys (`95.0`).
func normalizeBucketsPath(raw string) []string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	type rawToken struct {
		val       string
		bracketed bool
	}
	// Split on `>` outside `[...]` first so dots inside bucket aggregation names (e.g. `@time.stamp>v`) are preserved.
	var aggParts []string
	{
		var part strings.Builder
		inBracket := false
		for i := 0; i < len(s); i++ {
			ch := s[i]
			if inBracket {
				part.WriteByte(ch)
				if ch == ']' {
					inBracket = false
				}
				continue
			}
			if ch == '[' {
				inBracket = true
				part.WriteByte(ch)
				continue
			}
			if ch == '>' {
				aggParts = append(aggParts, strings.TrimSpace(part.String()))
				part.Reset()
				continue
			}
			part.WriteByte(ch)
		}
		aggParts = append(aggParts, strings.TrimSpace(part.String()))
	}

	var tokens []rawToken
	for pIdx, partStr := range aggParts {
		if partStr == "" {
			continue
		}
		splitDots := pIdx == len(aggParts)-1
		var cur strings.Builder
		flush := func() {
			if cur.Len() > 0 {
				tok := strings.TrimSpace(cur.String())
				if tok != "" {
					tokens = append(tokens, rawToken{val: tok})
				}
				cur.Reset()
			}
		}
		for i := 0; i < len(partStr); i++ {
			ch := partStr[i]
			if splitDots && ch == '.' {
				flush()
				continue
			}
			if ch == '[' {
				flush()
				closeIdx := strings.IndexByte(partStr[i+1:], ']')
				if closeIdx >= 0 {
					inner := strings.TrimSpace(partStr[i+1 : i+1+closeIdx])
					inner = strings.Trim(inner, "'\"")
					if inner != "" {
						tokens = append(tokens, rawToken{val: inner, bracketed: true})
					}
					i += closeIdx + 1
					continue
				}
			}
			cur.WriteByte(ch)
		}
		flush()
	}

	out := make([]string, 0, len(tokens))
	for i := 0; i < len(tokens); i++ {
		if !tokens[i].bracketed && i+1 < len(tokens) && !tokens[i+1].bracketed &&
			isSignedASCIIDigits(tokens[i].val) && esast.IsAllASCIIDigits(tokens[i+1].val) {
			out = append(out, tokens[i].val+"."+tokens[i+1].val)
			i++
			continue
		}
		out = append(out, tokens[i].val)
	}
	return out
}

func firstBucketsPathSeg(raw string) string {
	segs := normalizeBucketsPath(raw)
	if len(segs) > 0 {
		return segs[0]
	}
	return ""
}

func isRuntimeBucketContainer(m map[string]any) bool {
	if m == nil {
		return false
	}
	if _, hasBuckets := m["buckets"]; hasBuckets {
		return true
	}
	if _, hasDocCount := m["doc_count"]; hasDocCount {
		return true
	}
	return false
}

func validateChildBucketMetricDep(parentAggName, childAggName, pathStr string, subAggs map[string]esast.AggSpec) string {
	segs := normalizeBucketsPath(pathStr)
	if len(segs) == 0 {
		return fmt.Sprintf("buckets_path must be provided for pipeline aggregation [%s] under [%s]", childAggName, parentAggName)
	}
	if len(segs) == 1 && (segs[0] == "_count" || segs[0] == "doc_count" || segs[0] == "_key" || segs[0] == "key") {
		return ""
	}
	currMap := subAggs
	var lastSpec esast.AggSpec
	for i := 0; i < len(segs); i++ {
		seg := segs[i]
		targetSpec, exists := currMap[seg]
		if !exists {
			if greedyKey, greedySpec, newIdx, okG := resolveGreedyAggInMapR63(currMap, segs, i); okG {
				seg = greedyKey
				targetSpec = greedySpec
				i = newIdx
				exists = true
			}
		}
		if !exists {
			if i > 0 && !isBucketAggSpec(lastSpec) {
				if lastSpec.TopMetrics != nil {
					remProp := strings.Join(segs[i:], ".")
					if !topMetricsHasMetricFieldR65(lastSpec.TopMetrics, strings.TrimPrefix(remProp, "metrics.")) {
						return fmt.Sprintf("path not supported for [%s]: [%s].", segs[i-1], remProp)
					}
				}
				if lastSpec.TopHits != nil {
					if lastSpec.TopHits.EffectiveSize() != 1 {
						return fmt.Sprintf("property paths for top_hits [%s] require configuring it with size to 1", segs[i-1])
					}
					remProp := strings.Join(segs[i:], ".")
					if remProp != "_sort" && remProp != "_score" && remProp != "_count" && remProp != "doc_count" && !strings.HasPrefix(remProp, "_source.") {
						return fmt.Sprintf("path not supported for [%s]: [%s].", segs[i-1], remProp)
					}
				}
				// Property access on a multi-value or single-value metric (e.g. the_stats.avg, v.v.value, top_hits._count)
				return ""
			}
			if i == len(segs)-1 && isBucketAggSpec(lastSpec) && (seg == "_count" || seg == "doc_count") {
				return ""
			}
			return fmt.Sprintf("Validation Failed: 1: No aggregation found for path [%s];", pathStr)
		}
		if isMultiBucketAggSpec(targetSpec) {
			if i+1 >= len(segs) {
				return fmt.Sprintf("buckets_path [%s] for pipeline aggregation [%s] must specify a bucket key for multi-bucket aggregation [%s]", pathStr, childAggName, seg)
			}
			nextSeg := segs[i+1]
			_, nextIsSub := targetSpec.SubAggs()[nextSeg]
			if !isKeyedBucketAggSpec(targetSpec) && !strings.Contains(pathStr, "[") && (nextIsSub || nextSeg == "_count" || nextSeg == "doc_count") {
				return fmt.Sprintf("buckets_path [%s] for pipeline aggregation [%s] must reference a single value or single bucket, found [Object[]] on multi-bucket aggregation [%s]", pathStr, childAggName, seg)
			}
			i++ // consume bucket key segment
			for i+1 < len(segs) {
				candNext := segs[i+1]
				if _, isSub := targetSpec.SubAggs()[candNext]; isSub || candNext == "_count" || candNext == "doc_count" {
					break
				}
				i++
			}
			if i == len(segs)-1 {
				return fmt.Sprintf("buckets_path [%s] for pipeline aggregation [%s] must reference a numeric metric or _count, not a bucket aggregation directly", pathStr, childAggName)
			}
		}
		lastSpec = targetSpec
		currMap = targetSpec.SubAggs()
	}
	if isBucketAggSpec(lastSpec) {
		return fmt.Sprintf("buckets_path [%s] for pipeline aggregation [%s] must reference a numeric metric or _count, not a bucket aggregation directly", pathStr, childAggName)
	}
	return ""
}

func validatePipelineAggs(aggs map[string]esast.AggSpec) string {
	for aggName, spec := range aggs {
		var pSpec *esast.PipelineAggSpec
		switch {
		case spec.AvgBucket != nil:
			pSpec = spec.AvgBucket
		case spec.SumBucket != nil:
			pSpec = spec.SumBucket
		case spec.MinBucket != nil:
			pSpec = spec.MinBucket
		case spec.MaxBucket != nil:
			pSpec = spec.MaxBucket
		case spec.StatsBucket != nil:
			pSpec = spec.StatsBucket
		case spec.ExtendedStatsBucket != nil:
			pSpec = spec.ExtendedStatsBucket
		case spec.PercentilesBucket != nil:
			pSpec = &esast.PipelineAggSpec{
				BucketsPath: spec.PercentilesBucket.BucketsPath,
				GapPolicy:   spec.PercentilesBucket.GapPolicy,
				Format:      spec.PercentilesBucket.Format,
			}
		case spec.EffectiveCumulativeSum() != nil:
			if errMsg := validateChildBucketMetricDep("root", aggName, spec.EffectiveCumulativeSum().EffectivePath(), aggs); errMsg != "" {
				return errMsg
			}
		case spec.IsCumulativeCardinality():
			if errMsg := validateChildBucketMetricDep("root", aggName, spec.EffectiveCumulativeCardinality().EffectivePath(), aggs); errMsg != "" {
				return errMsg
			}
		case spec.Derivative != nil:
			if errMsg := validateChildBucketMetricDep("root", aggName, spec.Derivative.EffectivePath(), aggs); errMsg != "" {
				return errMsg
			}
		case spec.EffectiveMovingAvg() != nil:
			if errMsg := validateChildBucketMetricDep("root", aggName, spec.EffectiveMovingAvg().EffectivePath(), aggs); errMsg != "" {
				return errMsg
			}
		case spec.MovingPercentiles != nil:
			if errMsg := validateChildBucketMetricDep("root", aggName, spec.MovingPercentiles.EffectivePath(), aggs); errMsg != "" {
				return errMsg
			}
		case spec.SerialDiff != nil:
			if errMsg := validateChildBucketMetricDep("root", aggName, spec.SerialDiff.EffectivePath(), aggs); errMsg != "" {
				return errMsg
			}
		case spec.Normalize != nil:
			if errMsg := validateChildBucketMetricDep("root", aggName, spec.Normalize.EffectivePath(), aggs); errMsg != "" {
				return errMsg
			}
		case spec.BucketScript != nil:
			if len(spec.BucketScript.BucketsPath) == 0 {
				return fmt.Sprintf("buckets_path must be provided for pipeline aggregation [%s]", aggName)
			}
			for _, p := range spec.BucketScript.BucketsPath {
				if errMsg := validateChildBucketMetricDep("root", aggName, p, aggs); errMsg != "" {
					return errMsg
				}
			}
		case spec.BucketSelector != nil:
			if len(spec.BucketSelector.BucketsPath) == 0 {
				return fmt.Sprintf("buckets_path must be provided for pipeline aggregation [%s]", aggName)
			}
			for _, p := range spec.BucketSelector.BucketsPath {
				if errMsg := validateChildBucketMetricDep("root", aggName, p, aggs); errMsg != "" {
					return errMsg
				}
			}
		case isMLSiblingPipelineAggSpecR71(spec):
			if errMsg := validateMLPipelineAggsR71(aggName, spec, aggs); errMsg != "" {
				return errMsg
			}
		}
		if pSpec != nil {
			pathStr := strings.TrimSpace(pSpec.EffectivePath())
			segs := normalizeBucketsPath(pathStr)
			if len(segs) == 0 {
				return fmt.Sprintf("buckets_path must be provided for pipeline aggregation [%s]", aggName)
			}
			currMap := aggs
			var lastSpec esast.AggSpec
			var lastSegName string
			hasBucket := false
			multiBucketCount := 0
			for i := 0; i < len(segs); i++ {
				seg := segs[i]
				if i == 0 && seg == aggName {
					return fmt.Sprintf("cyclic dependency in pipeline aggregation [%s]", aggName)
				}
				targetSpec, exists := currMap[seg]
				if !exists {
					if i > 0 && !isBucketAggSpec(lastSpec) {
						lastSpec = esast.AggSpec{}
						break
					}
					if i == len(segs)-1 && isBucketAggSpec(lastSpec) && (seg == "_count" || seg == "doc_count") {
						lastSpec = esast.AggSpec{}
						break
					}
					if i > 0 && isKeyedBucketAggSpec(lastSpec) {
						if i == len(segs)-1 {
							return fmt.Sprintf("buckets_path [%s] for pipeline aggregation [%s] must reference a numeric metric or _count, not a bucket aggregation directly", pathStr, aggName)
						}
						continue
					}
					if i == 0 {
						return fmt.Sprintf("buckets_path [%s] for pipeline aggregation [%s] references non-existent aggregation [%s]", pathStr, aggName, seg)
					}
					return fmt.Sprintf("Validation Failed: 1: No aggregation [%s] found for path [%s];", seg, pathStr)
				}
				if isBucketAggSpec(targetSpec) || isSiblingPipelineAggSpec(targetSpec) {
					hasBucket = true
				}
				consumedKeyedSeg := false
				if isMultiBucketAggSpec(targetSpec) && (isKeyedBucketAggSpec(targetSpec) || strings.Contains(pathStr, "[")) {
					if i+1 < len(segs) {
						nextSeg := segs[i+1]
						_, nextIsSubAgg := targetSpec.SubAggs()[nextSeg]
						nextIsKeyCollision := false
						if nextIsSubAgg && i+2 < len(segs) {
							if _, afterIsSub := targetSpec.SubAggs()[segs[i+2]]; afterIsSub || segs[i+2] == "_count" || segs[i+2] == "doc_count" {
								nextIsKeyCollision = true
							}
						}
						if (!nextIsSubAgg && nextSeg != "_count" && nextSeg != "doc_count") || nextIsKeyCollision {
							consumedKeyedSeg = true
							i++ // consume keyed bucket key segment
							for i+1 < len(segs) {
								candNext := segs[i+1]
								if _, isSub := targetSpec.SubAggs()[candNext]; isSub || candNext == "_count" || candNext == "doc_count" {
									break
								}
								i++
							}
							if i == len(segs)-1 {
								return fmt.Sprintf("buckets_path [%s] for pipeline aggregation [%s] must reference a numeric metric or _count, not a bucket aggregation directly", pathStr, aggName)
							}
						}
					}
				}
				if isMultiBucketAggSpec(targetSpec) && !consumedKeyedSeg {
					multiBucketCount++
					if multiBucketCount > 1 && i < len(segs)-1 {
						return fmt.Sprintf("buckets_path must reference either a number value or a single value numeric metric aggregation, got: [Object[]] at aggregation [%s]", seg)
					}
				}
				lastSpec = targetSpec
				lastSegName = seg
				currMap = targetSpec.SubAggs()
			}
			if !hasBucket || isBucketAggSpec(lastSpec) || lastSpec.StatsBucket != nil || lastSpec.ExtendedStatsBucket != nil || lastSpec.PercentilesBucket != nil {
				if isBucketAggSpec(lastSpec) && lastSpec.Terms != nil {
					return fmt.Sprintf("buckets_path must reference either a number value or a single value numeric metric aggregation, got: [LongTerms] at aggregation [%s]", lastSegName)
				}
				return fmt.Sprintf("buckets_path [%s] for pipeline aggregation [%s] must reference a numeric metric or _count, not a bucket aggregation directly", pathStr, aggName)
			}
		}
		if subAggs := spec.SubAggs(); len(subAggs) > 0 {
			childDeps := make(map[string][]string)
			for subName, subSpec := range subAggs {
				switch {
				case subSpec.EffectiveCumulativeSum() != nil:
					p := subSpec.EffectiveCumulativeSum().EffectivePath()
					if errMsg := validateChildBucketMetricDep(aggName, subName, p, subAggs); errMsg != "" {
						return errMsg
					}
					childDeps[subName] = []string{firstBucketsPathSeg(p)}
				case subSpec.IsCumulativeCardinality():
					p := subSpec.EffectiveCumulativeCardinality().EffectivePath()
					if errMsg := validateChildBucketMetricDep(aggName, subName, p, subAggs); errMsg != "" {
						return errMsg
					}
					childDeps[subName] = []string{firstBucketsPathSeg(p)}
				case subSpec.Derivative != nil:
					p := subSpec.Derivative.EffectivePath()
					if errMsg := validateChildBucketMetricDep(aggName, subName, p, subAggs); errMsg != "" {
						return errMsg
					}
					childDeps[subName] = []string{firstBucketsPathSeg(p)}
				case subSpec.EffectiveMovingAvg() != nil:
					p := subSpec.EffectiveMovingAvg().EffectivePath()
					if errMsg := validateChildBucketMetricDep(aggName, subName, p, subAggs); errMsg != "" {
						return errMsg
					}
					childDeps[subName] = []string{firstBucketsPathSeg(p)}
				case subSpec.MovingPercentiles != nil:
					p := subSpec.MovingPercentiles.EffectivePath()
					if errMsg := validateChildBucketMetricDep(aggName, subName, p, subAggs); errMsg != "" {
						return errMsg
					}
					childDeps[subName] = []string{firstBucketsPathSeg(p)}
				case subSpec.SerialDiff != nil:
					p := subSpec.SerialDiff.EffectivePath()
					if errMsg := validateChildBucketMetricDep(aggName, subName, p, subAggs); errMsg != "" {
						return errMsg
					}
					childDeps[subName] = []string{firstBucketsPathSeg(p)}
				case subSpec.Normalize != nil:
					p := subSpec.Normalize.EffectivePath()
					if errMsg := validateChildBucketMetricDep(aggName, subName, p, subAggs); errMsg != "" {
						return errMsg
					}
					method := strings.ToLower(strings.TrimSpace(subSpec.Normalize.Method))
					switch method {
					case "", "percent_of_sum", "rescale_0_1", "rescale_0_100", "mean", "z-score", "z_score", "softmax", "atan":
					default:
						return fmt.Sprintf("unknown normalize method [%s] for pipeline aggregation [%s] under [%s]", subSpec.Normalize.Method, subName, aggName)
					}
					childDeps[subName] = []string{firstBucketsPathSeg(p)}
				case subSpec.BucketScript != nil:
					if len(subSpec.BucketScript.BucketsPath) == 0 {
						return fmt.Sprintf("buckets_path must be provided for pipeline aggregation [%s] under [%s]", subName, aggName)
					}
					var deps []string
					for _, p := range subSpec.BucketScript.BucketsPath {
						if errMsg := validateChildBucketMetricDep(aggName, subName, p, subAggs); errMsg != "" {
							return errMsg
						}
						deps = append(deps, firstBucketsPathSeg(p))
					}
					childDeps[subName] = deps
				case subSpec.BucketSelector != nil:
					if len(subSpec.BucketSelector.BucketsPath) == 0 {
						return fmt.Sprintf("buckets_path must be provided for pipeline aggregation [%s] under [%s]", subName, aggName)
					}
					for _, p := range subSpec.BucketSelector.BucketsPath {
						if errMsg := validateChildBucketMetricDep(aggName, subName, p, subAggs); errMsg != "" {
							return errMsg
						}
					}
				}
			}
			for startNode := range childDeps {
				visiting := make(map[string]bool)
				var hasCycle func(string) bool
				hasCycle = func(curr string) bool {
					if visiting[curr] {
						return true
					}
					deps, ok := childDeps[curr]
					if !ok {
						return false
					}
					visiting[curr] = true
					for _, d := range deps {
						if hasCycle(d) {
							return true
						}
					}
					visiting[curr] = false
					return false
				}
				if hasCycle(startNode) {
					return fmt.Sprintf("cyclic pipeline aggregation dependency detected involving [%s] under [%s]", startNode, aggName)
				}
			}
			if errMsg := validatePipelineAggs(subAggs); errMsg != "" {
				return errMsg
			}
		}
	}
	return ""
}

func evaluateChildPipelineAggs(buckets []map[string]any, subAggs map[string]esast.AggSpec) []map[string]any {
	return evaluateBucketSortPipelineAggs(evaluateChildPipelineAggsWithoutBucketSort(buckets, subAggs), subAggs)
}

func evaluateChildPipelineAggsWithoutBucketSort(buckets []map[string]any, subAggs map[string]esast.AggSpec) []map[string]any {
	if len(buckets) == 0 || len(subAggs) == 0 {
		return buckets
	}
	subNames := make([]string, 0, len(subAggs))
	for k := range subAggs {
		subNames = append(subNames, k)
	}
	sort.Strings(subNames)

	isChildMetricPipeline := func(spec esast.AggSpec) bool {
		return spec.EffectiveCumulativeSum() != nil || spec.IsCumulativeCardinality() ||
			spec.Derivative != nil || spec.EffectiveMovingAvg() != nil || spec.MovingPercentiles != nil ||
			spec.SerialDiff != nil || spec.Normalize != nil || spec.BucketScript != nil
	}
	depsForSpec := func(spec esast.AggSpec) []string {
		switch {
		case spec.EffectiveCumulativeSum() != nil:
			return []string{firstBucketsPathSeg(spec.EffectiveCumulativeSum().EffectivePath())}
		case spec.IsCumulativeCardinality():
			return []string{firstBucketsPathSeg(spec.EffectiveCumulativeCardinality().EffectivePath())}
		case spec.Derivative != nil:
			return []string{firstBucketsPathSeg(spec.Derivative.EffectivePath())}
		case spec.EffectiveMovingAvg() != nil:
			return []string{firstBucketsPathSeg(spec.EffectiveMovingAvg().EffectivePath())}
		case spec.MovingPercentiles != nil:
			return []string{firstBucketsPathSeg(spec.MovingPercentiles.EffectivePath())}
		case spec.SerialDiff != nil:
			return []string{firstBucketsPathSeg(spec.SerialDiff.EffectivePath())}
		case spec.Normalize != nil:
			return []string{firstBucketsPathSeg(spec.Normalize.EffectivePath())}
		case spec.BucketScript != nil:
			var deps []string
			for _, p := range spec.BucketScript.BucketsPath {
				deps = append(deps, firstBucketsPathSeg(p))
			}
			return deps
		}
		return nil
	}

	evaluated := make(map[string]bool, len(subNames))
	for pass := 0; pass <= len(subNames); pass++ {
		progressed := false
		for _, subName := range subNames {
			if evaluated[subName] {
				continue
			}
			spec := subAggs[subName]
			if !isChildMetricPipeline(spec) {
				evaluated[subName] = true
				continue
			}
			if pass < len(subNames) {
				ready := true
				for _, dep := range depsForSpec(spec) {
					if depSpec, exists := subAggs[dep]; exists && isChildMetricPipeline(depSpec) && !evaluated[dep] {
						ready = false
						break
					}
				}
				if !ready {
					continue
				}
			}
			switch {
			case spec.EffectiveCumulativeSum() != nil:
				cumSpec := spec.EffectiveCumulativeSum()
				pathStr := cumSpec.EffectivePath()
				insertZeros := strings.EqualFold(cumSpec.GapPolicy, "insert_zeros")
				keepValues := strings.EqualFold(cumSpec.GapPolicy, "keep_values")
				var running float64
				hasAny := false
				for _, b := range buckets {
					v, ok := extractBucketMetricByPath(b, pathStr)
					if !ok {
						if insertZeros {
							v = 0
						} else if keepValues && hasAny {
							b[subName] = makePipelineMetricObj(running, cumSpec.Format)
							continue
						} else {
							continue
						}
					}
					hasAny = true
					running += v
					b[subName] = makePipelineMetricObj(running, cumSpec.Format)
				}
			case spec.IsCumulativeCardinality():
				cumSpec := spec.EffectiveCumulativeCardinality()
				hasPrecomputed := false
				for _, b := range buckets {
					if _, exists := b[subName]; exists {
						hasPrecomputed = true
						break
					}
				}
				if !hasPrecomputed {
					pathStr := cumSpec.EffectivePath()
					insertZeros := strings.EqualFold(cumSpec.GapPolicy, "insert_zeros")
					keepValues := strings.EqualFold(cumSpec.GapPolicy, "keep_values")
					var running float64
					hasAny := false
					for _, b := range buckets {
						v, ok := extractBucketMetricByPath(b, pathStr)
						if !ok {
							if insertZeros {
								v = 0
							} else if keepValues && hasAny {
								b[subName] = makePipelineMetricObj(running, cumSpec.Format)
								continue
							} else {
								continue
							}
						}
						hasAny = true
						running += v
						b[subName] = makePipelineMetricObj(running, cumSpec.Format)
					}
				}
			case spec.MovingPercentiles != nil:
				mp := spec.MovingPercentiles
				hasPrecomputed := false
				for _, b := range buckets {
					if _, exists := b[subName]; exists {
						hasPrecomputed = true
						break
					}
				}
				if !hasPrecomputed {
					targetName := firstBucketsPathSeg(mp.EffectivePath())
					evalMovingPercentilesFallbackWithTargetR65(buckets, subName, mp, subAggs[targetName].Percentiles)
				}
			case spec.Derivative != nil:
				pathStr := spec.Derivative.EffectivePath()
				insertZeros := strings.EqualFold(spec.Derivative.GapPolicy, "insert_zeros")
				unitStr := strings.TrimSpace(spec.Derivative.Unit)
				var unitVal float64
				if unitStr != "" {
					if ms := rateUnitToMs(unitStr); ms > 0 {
						unitVal = float64(ms)
					} else if nv, nErr := strconv.ParseFloat(unitStr, 64); nErr == nil && nv > 0 {
						unitVal = nv
					}
				}
				var prev, prevX float64
				hasPrev, hasPrevX := false, false
				for _, b := range buckets {
					curr, ok := extractBucketMetricByPath(b, pathStr)
					if !ok {
						if insertZeros {
							curr = 0
						} else {
							hasPrev = false
							hasPrevX = false
							continue
						}
					}
					currX, okX := toFloat64(b["key"])
					if hasPrev {
						obj := makePipelineMetricObj(curr-prev, spec.Derivative.Format)
						if unitVal > 0 && hasPrevX && okX && currX != prevX {
							normVal := (curr - prev) * unitVal / (currX - prevX)
							obj["normalized_value"] = normVal
							if spec.Derivative.Format != "" {
								if ns := formatPipelineMetricValueWithMode(normVal, spec.Derivative.Format, false); ns != "" {
									obj["normalized_value_as_string"] = ns
								}
							}
						}
						b[subName] = obj
					}
					prev = curr
					hasPrev = true
					prevX, hasPrevX = currX, okX
				}
			case spec.EffectiveMovingAvg() != nil:
				maSpec := spec.EffectiveMovingAvg()
				isMovingFn := spec.MovingFn != nil
				pathStr := maSpec.EffectivePath()
				insertZeros := strings.EqualFold(maSpec.GapPolicy, "insert_zeros")
				win := maSpec.EffectiveWindow()
				shift := 1
				if maSpec.Shift != nil {
					shift = *maSpec.Shift
				} else if isMovingFn {
					shift = 0
				}
				// Pass 1: collect non-gap values so shift >= 2 can inspect lookahead buckets.
				values := make([]float64, 0, len(buckets))
				valIdx := make([]int, len(buckets))
				for bi, b := range buckets {
					curr, ok := extractBucketMetricByPath(b, pathStr)
					if !ok {
						if insertZeros {
							curr = 0
						} else {
							valIdx[bi] = -1
							if isMovingFn {
								b[subName] = map[string]any{"value": nil}
							}
							continue
						}
					}
					valIdx[bi] = len(values)
					values = append(values, curr)
				}
				// Pass 2: compute shifted window [lo:hi) with right-edge shrinkage.
				for bi, b := range buckets {
					pos := valIdx[bi]
					if pos < 0 {
						continue
					}
					hi := pos + shift
					if hi > len(values) {
						hi = len(values)
					}
					lo := pos + shift - win
					if lo < 0 {
						lo = 0
					}
					var slice []float64
					if lo < hi {
						slice = values[lo:hi]
					}
					if isMovingFn {
						if valAny, errFn := evalMovingFnWindowR61Search(slice, maSpec); errFn == nil && valAny != nil {
							if val, okVal := toFloat64(valAny); okVal {
								b[subName] = makePipelineMetricObj(val, maSpec.Format)
							} else {
								b[subName] = map[string]any{"value": nil}
							}
						} else {
							b[subName] = map[string]any{"value": nil}
						}
						continue
					}
					if len(slice) == 0 {
						continue
					}
					b[subName] = makePipelineMetricObj(evalMovingWindow(slice, maSpec), maSpec.Format)
				}
			case spec.SerialDiff != nil:
				sdSpec := spec.SerialDiff
				pathStr := sdSpec.EffectivePath()
				insertZeros := strings.EqualFold(sdSpec.GapPolicy, "insert_zeros")
				lag := sdSpec.EffectiveLag()
				vals := make([]float64, len(buckets))
				valid := make([]bool, len(buckets))
				for i, b := range buckets {
					curr, ok := extractBucketMetricByPath(b, pathStr)
					if !ok && insertZeros {
						curr = 0
						ok = true
					}
					vals[i] = curr
					valid[i] = ok
					if i >= lag && valid[i] && valid[i-lag] {
						b[subName] = makePipelineMetricObj(vals[i]-vals[i-lag], sdSpec.Format)
					}
				}
			case spec.Normalize != nil:
				evalNormalizeOnBuckets(buckets, subName, spec.Normalize)
			case spec.BucketScript != nil:
				for _, b := range buckets {
					if val, ok := evalBucketScript(b, spec.BucketScript); ok && !math.IsNaN(val) && !math.IsInf(val, 0) {
						b[subName] = makePipelineMetricObj(val, spec.BucketScript.Format)
					}
				}
			}
			evaluated[subName] = true
			progressed = true
		}
		if !progressed {
			break
		}
	}

	preSelectLen := len(buckets)
	for _, subName := range subNames {
		spec := subAggs[subName]
		if spec.BucketSelector != nil {
			filtered := make([]map[string]any, 0, len(buckets))
			for _, b := range buckets {
				if evalBucketSelector(b, spec.BucketSelector) {
					filtered = append(filtered, b)
				}
			}
			buckets = filtered
		}
	}
	if len(buckets) < preSelectLen && len(buckets) > 0 {
		for _, subName := range subNames {
			spec := subAggs[subName]
			if spec.Normalize != nil {
				evalNormalizeOnBuckets(buckets, subName, spec.Normalize)
			}
		}
	}
	return buckets
}

func evaluateBucketSortPipelineAggs(buckets []map[string]any, subAggs map[string]esast.AggSpec) []map[string]any {
	if len(buckets) == 0 || len(subAggs) == 0 {
		return buckets
	}
	subNames := make([]string, 0, len(subAggs))
	for k := range subAggs {
		subNames = append(subNames, k)
	}
	sort.Strings(subNames)
	for _, subName := range subNames {
		spec := subAggs[subName]
		if spec.BucketSort != nil {
			bs := spec.BucketSort
			if !strings.EqualFold(bs.GapPolicy, "insert_zeros") && len(bs.Sort) > 0 && len(buckets) > 0 {
				filtered := make([]map[string]any, 0, len(buckets))
				for _, b := range buckets {
					allGaps := true
					for _, sSpec := range bs.Sort {
						field := sSpec.Entry.Field
						if field == "" || field == "_key" || field == "key" || field == "_count" || field == "doc_count" ||
							strings.HasPrefix(field, "_key.") || strings.HasPrefix(field, "key.") {
							allGaps = false
							break
						}
						if sSpec.Entry.Missing != "" {
							allGaps = false
							break
						}
						if _, ok := extractBucketMetricByPath(b, field); ok {
							allGaps = false
							break
						}
					}
					if !allGaps {
						filtered = append(filtered, b)
					}
				}
				buckets = filtered
			}
			if len(bs.Sort) > 0 && len(buckets) > 1 {
				sort.SliceStable(buckets, func(i, j int) bool {
					for _, sSpec := range bs.Sort {
						field := sSpec.Entry.Field
						desc := strings.EqualFold(sSpec.Entry.Order, "desc")
						if field == "_key" || field == "key" || strings.HasPrefix(field, "_key.") || strings.HasPrefix(field, "key.") {
							rawKI := buckets[i]["key"]
							rawKJ := buckets[j]["key"]
							if strings.HasPrefix(field, "_key.") || strings.HasPrefix(field, "key.") {
								subKey := strings.TrimPrefix(strings.TrimPrefix(field, "_key."), "key.")
								if kmI, okMI := rawKI.(map[string]any); okMI {
									rawKI = kmI[subKey]
								}
								if kmJ, okMJ := rawKJ.(map[string]any); okMJ {
									rawKJ = kmJ[subKey]
								}
							} else if kmI, okMI := rawKI.(map[string]any); okMI {
								if kmJ, okMJ := rawKJ.(map[string]any); okMJ {
									ks := make([]string, 0, len(kmI))
									for k := range kmI {
										ks = append(ks, k)
									}
									sort.Strings(ks)
									for _, k := range ks {
										if cmp := compareAny(kmI[k], kmJ[k]); cmp != 0 {
											if desc {
												return cmp > 0
											}
											return cmp < 0
										}
									}
									continue
								}
							}
							if cmp := compareAny(rawKI, rawKJ); cmp != 0 {
								if desc {
									return cmp > 0
								}
								return cmp < 0
							}
							continue
						}
						vi, okI := extractBucketMetricByPath(buckets[i], field)
						vj, okJ := extractBucketMetricByPath(buckets[j], field)
						if strings.EqualFold(bs.GapPolicy, "insert_zeros") {
							if !okI {
								vi, okI = 0, true
							}
							if !okJ {
								vj, okJ = 0, true
							}
						}
						if sSpec.Entry.Missing != "" && !strings.EqualFold(sSpec.Entry.Missing, "_first") && !strings.EqualFold(sSpec.Entry.Missing, "_last") {
							if mf, okM := parseFiniteFloat(sSpec.Entry.Missing); okM {
								if !okI {
									vi, okI = mf, true
								}
								if !okJ {
									vj, okJ = mf, true
								}
							}
						}
						if !okI && !okJ {
							if si, okSI := buckets[i][field]; okSI || buckets[j][field] != nil {
								if cmp := compareAny(si, buckets[j][field]); cmp != 0 {
									if desc {
										return cmp > 0
									}
									return cmp < 0
								}
							}
							continue
						}
						missingFirst := strings.EqualFold(sSpec.Entry.Missing, "_first")
						if !okI {
							return missingFirst
						}
						if !okJ {
							return !missingFirst
						}
						if vi != vj {
							if desc {
								return vi > vj
							}
							return vi < vj
						}
					}
					return false
				})
			}
			from := 0
			if bs.From != nil && *bs.From > 0 {
				from = *bs.From
			}
			if from >= len(buckets) {
				buckets = []map[string]any{}
			} else {
				buckets = buckets[from:]
				if bs.Size != nil && *bs.Size >= 0 && len(buckets) > *bs.Size {
					buckets = buckets[:*bs.Size]
				}
			}
		}
	}
	return buckets
}

func evalMovingWindow(slice []float64, maSpec *esast.MovingAvgAggSpec) float64 {
	if len(slice) == 0 {
		return 0
	}
	if maSpec != nil {
		alpha := 0.3
		if maSpec.Settings != nil {
			if aVal, ok := toFloat64(maSpec.Settings["alpha"]); ok && aVal > 0 && aVal <= 1 {
				alpha = aVal
			}
		}
		src, params := extractScriptSourceAndParams(maSpec.Script)
		switch {
		case strings.Contains(src, "MovingFunctions.max"):
			res := slice[0]
			for _, v := range slice[1:] {
				if v > res {
					res = v
				}
			}
			return res
		case strings.Contains(src, "MovingFunctions.min"):
			res := slice[0]
			for _, v := range slice[1:] {
				if v < res {
					res = v
				}
			}
			return res
		case strings.Contains(src, "MovingFunctions.sum"):
			var sum float64
			for _, v := range slice {
				sum += v
			}
			return sum
		case strings.Contains(src, "MovingFunctions.stdDev"):
			var sum float64
			for _, v := range slice {
				sum += v
			}
			mean := sum / float64(len(slice))
			var sqDiff float64
			for _, v := range slice {
				d := v - mean
				sqDiff += d * d
			}
			return math.Sqrt(sqDiff / float64(len(slice)))
		case strings.Contains(src, "MovingFunctions.linearWeightedAvg"):
			var wSum, wTotal float64
			for idx, v := range slice {
				w := float64(idx + 1)
				wSum += v * w
				wTotal += w
			}
			return wSum / wTotal
		case strings.Contains(src, "MovingFunctions.ewma"):
			if idx := strings.Index(src, "MovingFunctions.ewma("); idx >= 0 {
				rest := src[idx+len("MovingFunctions.ewma("):]
				if closeIdx := strings.IndexByte(rest, ')'); closeIdx >= 0 {
					args := strings.Split(rest[:closeIdx], ",")
					if len(args) >= 2 {
						argStr := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(args[1]), "f"))
						argStr = strings.TrimSuffix(argStr, "d")
						if aVal, err := strconv.ParseFloat(argStr, 64); err == nil && aVal > 0 && aVal <= 1 {
							alpha = aVal
						} else if params != nil {
							pKey := strings.TrimPrefix(strings.TrimSpace(args[1]), "params.")
							if aVal, ok := toFloat64(params[pKey]); ok && aVal > 0 && aVal <= 1 {
								alpha = aVal
							}
						}
					}
				}
			}
			ewma := slice[0]
			for idx := 1; idx < len(slice); idx++ {
				ewma = alpha*slice[idx] + (1-alpha)*ewma
			}
			return ewma
		case strings.Contains(src, "MovingFunctions.unweightedAvg"):
			var sum float64
			for _, v := range slice {
				sum += v
			}
			return sum / float64(len(slice))
		case src != "":
			evalParams := make(map[string]any, len(params)+1)
			for k, v := range params {
				evalParams[k] = v
			}
			valsAny := make([]any, len(slice))
			for i, v := range slice {
				valsAny[i] = v
			}
			evalParams["values"] = valsAny
			if fv, ok, err := painless.EvalNumber(map[string]any{}, src, evalParams); err == nil && ok {
				return fv
			}
		}
		switch strings.ToLower(strings.TrimSpace(maSpec.Model)) {
		case "linear":
			var wSum, wTotal float64
			for idx, v := range slice {
				w := float64(idx + 1)
				wSum += v * w
				wTotal += w
			}
			return wSum / wTotal
		case "ewma":
			ewma := slice[0]
			for idx := 1; idx < len(slice); idx++ {
				ewma = alpha*slice[idx] + (1-alpha)*ewma
			}
			return ewma
		}
	}
	var sum float64
	for _, hv := range slice {
		sum += hv
	}
	return sum / float64(len(slice))
}

func evaluateSiblingPipelineAggs(aggs map[string]esast.AggSpec, aggsOut map[string]any) {
	evaluateSiblingPipelineAggsWithStrict(false, aggs, aggsOut)
}

func evaluateSiblingPipelineAggsWithStrict(strictConformance bool, aggs map[string]esast.AggSpec, aggsOut map[string]any) {
	// First evaluate any nested sibling pipeline aggregations inside single-bucket or multi-bucket containers,
	// then evaluate avg_bucket / sum_bucket / min_bucket / max_bucket / stats_bucket / extended_stats_bucket / percentiles_bucket.
	for aggName, spec := range aggs {
		if subMap, ok := aggsOut[aggName].(map[string]any); ok && len(spec.SubAggs()) > 0 {
			switch rawBuckets := subMap["buckets"].(type) {
			case []map[string]any:
				for _, b := range rawBuckets {
					evaluateSiblingPipelineAggsWithStrict(strictConformance, spec.SubAggs(), b)
				}
			case []any:
				for _, item := range rawBuckets {
					if b, okB := item.(map[string]any); okB {
						evaluateSiblingPipelineAggsWithStrict(strictConformance, spec.SubAggs(), b)
					}
				}
			case map[string]any:
				for _, v := range rawBuckets {
					if b, okB := v.(map[string]any); okB {
						evaluateSiblingPipelineAggsWithStrict(strictConformance, spec.SubAggs(), b)
					}
				}
			default:
				evaluateSiblingPipelineAggsWithStrict(strictConformance, spec.SubAggs(), subMap)
			}
		}
	}
	evaluateMLSiblingPipelineAggsR71(aggs, aggsOut)
	var pipeNames []string
	for aggName, spec := range aggs {
		if spec.AvgBucket != nil || spec.SumBucket != nil || spec.MinBucket != nil || spec.MaxBucket != nil ||
			spec.StatsBucket != nil || spec.ExtendedStatsBucket != nil || spec.PercentilesBucket != nil {
			pipeNames = append(pipeNames, aggName)
		}
	}
	sort.Strings(pipeNames)
	// Order sibling pipeline aggs topologically so chained sibling pipeline aggs evaluate after their dependencies.
	orderedNames := make([]string, 0, len(pipeNames))
	placed := make(map[string]bool, len(pipeNames))
	for pass := 0; pass < len(pipeNames); pass++ {
		progress := false
		for _, aggName := range pipeNames {
			if placed[aggName] {
				continue
			}
			spec := aggs[aggName]
			var bp string
			switch {
			case spec.AvgBucket != nil:
				bp = spec.AvgBucket.EffectivePath()
			case spec.SumBucket != nil:
				bp = spec.SumBucket.EffectivePath()
			case spec.MinBucket != nil:
				bp = spec.MinBucket.EffectivePath()
			case spec.MaxBucket != nil:
				bp = spec.MaxBucket.EffectivePath()
			case spec.StatsBucket != nil:
				bp = spec.StatsBucket.EffectivePath()
			case spec.ExtendedStatsBucket != nil:
				bp = spec.ExtendedStatsBucket.EffectivePath()
			case spec.PercentilesBucket != nil:
				pTmp := esast.PipelineAggSpec{BucketsPath: spec.PercentilesBucket.BucketsPath}
				bp = pTmp.EffectivePath()
			}
			segs := normalizeBucketsPath(bp)
			depReady := true
			for _, other := range pipeNames {
				if other != aggName && !placed[other] {
					for _, seg := range segs {
						cleanSeg := seg
						if brIdx := strings.IndexByte(cleanSeg, '['); brIdx > 0 {
							cleanSeg = cleanSeg[:brIdx]
						}
						if cleanSeg == other {
							depReady = false
							break
						}
					}
					if !depReady {
						break
					}
				}
			}
			if depReady || pass == len(pipeNames)-1 {
				placed[aggName] = true
				orderedNames = append(orderedNames, aggName)
				progress = true
			}
		}
		if !progress || len(orderedNames) == len(pipeNames) {
			break
		}
	}
	for _, aggName := range orderedNames {
		spec := aggs[aggName]
		var pSpec *esast.PipelineAggSpec
		var mode string
		switch {
		case spec.AvgBucket != nil:
			pSpec, mode = spec.AvgBucket, "avg"
		case spec.SumBucket != nil:
			pSpec, mode = spec.SumBucket, "sum"
		case spec.MinBucket != nil:
			pSpec, mode = spec.MinBucket, "min"
		case spec.MaxBucket != nil:
			pSpec, mode = spec.MaxBucket, "max"
		case spec.StatsBucket != nil:
			pSpec, mode = spec.StatsBucket, "stats"
		case spec.ExtendedStatsBucket != nil:
			pSpec, mode = spec.ExtendedStatsBucket, "extended_stats"
		case spec.PercentilesBucket != nil:
			pSpec = &esast.PipelineAggSpec{
				BucketsPath: spec.PercentilesBucket.BucketsPath,
				GapPolicy:   spec.PercentilesBucket.GapPolicy,
				Format:      spec.PercentilesBucket.Format,
			}
			mode = "percentiles"
		}
		if pSpec == nil {
			continue
		}
		pathStr := pSpec.EffectivePath()
		policy := pSpec.GapPolicy
		if (policy == "" || strings.EqualFold(policy, "skip")) && isChildPipelineTargetInAggs(aggs, pathStr) {
			policy = "allow_zero_doc_count"
		}
		vals, valKeys := collectSiblingBucketKeyedValuesWithPolicy(aggsOut, pathStr, policy)
		var sumVal, sumSqVal, minVal, maxVal, avgVal float64
		for i, v := range vals {
			sumVal += v
			sumSqVal += v * v
			if i == 0 || v < minVal {
				minVal = v
			}
			if i == 0 || v > maxVal {
				maxVal = v
			}
		}
		if len(vals) > 0 {
			avgVal = sumVal / float64(len(vals))
		}
		switch mode {
		case "avg":
			if len(vals) == 0 {
				aggsOut[aggName] = map[string]any{"value": nil}
			} else {
				aggsOut[aggName] = makePipelineMetricObj(avgVal, pSpec.Format)
			}
		case "sum":
			aggsOut[aggName] = makePipelineMetricObj(sumVal, pSpec.Format)
		case "min":
			if len(vals) == 0 {
				aggsOut[aggName] = map[string]any{"value": nil, "keys": []string{}}
			} else {
				winKeys := make([]string, 0, 1)
				for i, v := range vals {
					if v == minVal && i < len(valKeys) && valKeys[i] != "" {
						winKeys = append(winKeys, valKeys[i])
					}
				}
				obj := makePipelineMetricObj(minVal, pSpec.Format)
				obj["keys"] = winKeys
				aggsOut[aggName] = obj
			}
		case "max":
			if len(vals) == 0 {
				aggsOut[aggName] = map[string]any{"value": nil, "keys": []string{}}
			} else {
				winKeys := make([]string, 0, 1)
				for i, v := range vals {
					if v == maxVal && i < len(valKeys) && valKeys[i] != "" {
						winKeys = append(winKeys, valKeys[i])
					}
				}
				obj := makePipelineMetricObj(maxVal, pSpec.Format)
				obj["keys"] = winKeys
				aggsOut[aggName] = obj
			}
		case "stats":
			if len(vals) == 0 {
				aggsOut[aggName] = map[string]any{
					"count": int64(0),
					"min":   nil,
					"max":   nil,
					"avg":   nil,
					"sum":   0.0,
				}
			} else {
				statsObj := map[string]any{
					"count": int64(len(vals)),
					"min":   minVal,
					"max":   maxVal,
					"avg":   avgVal,
					"sum":   sumVal,
				}
				if pSpec.Format != "" {
					statsObj["min_as_string"] = formatPipelineMetricValue(minVal, pSpec.Format)
					statsObj["max_as_string"] = formatPipelineMetricValue(maxVal, pSpec.Format)
					statsObj["avg_as_string"] = formatPipelineMetricValue(avgVal, pSpec.Format)
					statsObj["sum_as_string"] = formatPipelineMetricValue(sumVal, pSpec.Format)
				}
				aggsOut[aggName] = statsObj
			}
		case "extended_stats":
			cnt := len(vals)
			if cnt == 0 {
				aggsOut[aggName] = map[string]any{
					"count":                    int64(0),
					"min":                      nil,
					"max":                      nil,
					"avg":                      nil,
					"sum":                      0.0,
					"sum_of_squares":           nil,
					"variance":                 nil,
					"variance_population":      nil,
					"variance_sampling":        nil,
					"std_deviation":            nil,
					"std_deviation_population": nil,
					"std_deviation_sampling":   nil,
					"std_deviation_bounds": map[string]any{
						"upper":            nil,
						"lower":            nil,
						"upper_population": nil,
						"lower_population": nil,
						"upper_sampling":   nil,
						"lower_sampling":   nil,
					},
				}
				continue
			}
			var variancePop, varianceSampling float64
			if cnt > 0 {
				var sumDiffSq float64
				for _, v := range vals {
					d := v - avgVal
					sumDiffSq += d * d
				}
				variancePop = math.Max(0, sumDiffSq/float64(cnt))
				if cnt > 1 {
					varianceSampling = variancePop * float64(cnt) / float64(cnt-1)
				}
			}
			stdPop := math.Sqrt(variancePop)
			sigma := pSpec.EffectiveSigma()
			upperPop := avgVal + sigma*stdPop
			lowerPop := avgVal - sigma*stdPop
			var varSampOut, stdSampOut, upperSampOut, lowerSampOut any
			var stdSampling float64
			if cnt > 1 {
				stdSampling = math.Sqrt(varianceSampling)
				varSampOut = varianceSampling
				stdSampOut = stdSampling
				upperSampOut = avgVal + sigma*stdSampling
				lowerSampOut = avgVal - sigma*stdSampling
			}
			boundsObj := map[string]any{
				"upper":            upperPop,
				"lower":            lowerPop,
				"upper_population": upperPop,
				"lower_population": lowerPop,
				"upper_sampling":   upperSampOut,
				"lower_sampling":   lowerSampOut,
			}
			extObj := map[string]any{
				"count":                    int64(cnt),
				"min":                      minVal,
				"max":                      maxVal,
				"avg":                      avgVal,
				"sum":                      sumVal,
				"sum_of_squares":           sumSqVal,
				"variance":                 variancePop,
				"variance_population":      variancePop,
				"variance_sampling":        varSampOut,
				"std_deviation":            stdPop,
				"std_deviation_population": stdPop,
				"std_deviation_sampling":   stdSampOut,
				"std_deviation_bounds":     boundsObj,
			}
			if pSpec.Format != "" {
				extObj["min_as_string"] = formatPipelineMetricValue(minVal, pSpec.Format)
				extObj["max_as_string"] = formatPipelineMetricValue(maxVal, pSpec.Format)
				extObj["avg_as_string"] = formatPipelineMetricValue(avgVal, pSpec.Format)
				extObj["sum_as_string"] = formatPipelineMetricValue(sumVal, pSpec.Format)
				extObj["sum_of_squares_as_string"] = formatPipelineMetricValue(sumSqVal, pSpec.Format)
				extObj["variance_as_string"] = formatPipelineMetricValue(variancePop, pSpec.Format)
				extObj["variance_population_as_string"] = formatPipelineMetricValue(variancePop, pSpec.Format)
				extObj["std_deviation_as_string"] = formatPipelineMetricValue(stdPop, pSpec.Format)
				extObj["std_deviation_population_as_string"] = formatPipelineMetricValue(stdPop, pSpec.Format)
				boundsStr := map[string]any{
					"upper":            formatPipelineMetricValue(upperPop, pSpec.Format),
					"lower":            formatPipelineMetricValue(lowerPop, pSpec.Format),
					"upper_population": formatPipelineMetricValue(upperPop, pSpec.Format),
					"lower_population": formatPipelineMetricValue(lowerPop, pSpec.Format),
				}
				if cnt > 1 {
					extObj["variance_sampling_as_string"] = formatPipelineMetricValue(varianceSampling, pSpec.Format)
					extObj["std_deviation_sampling_as_string"] = formatPipelineMetricValue(stdSampling, pSpec.Format)
					boundsStr["upper_sampling"] = formatPipelineMetricValue(avgVal+sigma*stdSampling, pSpec.Format)
					boundsStr["lower_sampling"] = formatPipelineMetricValue(avgVal-sigma*stdSampling, pSpec.Format)
				}
				extObj["std_deviation_bounds_as_string"] = boundsStr
			}
			aggsOut[aggName] = extObj
		case "percentiles":
			sortedVals := append([]float64(nil), vals...)
			sort.Float64s(sortedVals)
			percents := spec.PercentilesBucket.EffectivePercents()
			computePct := func(p float64) float64 {
				if len(sortedVals) == 0 {
					return 0
				}
				if p <= 0 {
					return sortedVals[0]
				}
				if p >= 100 {
					return sortedVals[len(sortedVals)-1]
				}
				if !strictConformance {
					pos := (p / 100.0) * float64(len(sortedVals)-1)
					lo := int(math.Floor(pos))
					hi := int(math.Ceil(pos))
					if lo == hi {
						return sortedVals[lo]
					}
					frac := pos - float64(lo)
					return sortedVals[lo] + frac*(sortedVals[hi]-sortedVals[lo])
				}
				// ES `percentiles_bucket` uses nearest-rank empirical index:
				// round((p / 100.0) * (N - 1)), clamped to `[0, N-1]`.
				rank := int(math.Floor((p/100.0)*float64(len(sortedVals)-1) + 0.5))
				if rank < 0 {
					rank = 0
				}
				if rank >= len(sortedVals) {
					rank = len(sortedVals) - 1
				}
				return sortedVals[rank]
			}
			if spec.PercentilesBucket.Keyed != nil && !*spec.PercentilesBucket.Keyed {
				arr := make([]map[string]any, 0, len(percents))
				for _, p := range percents {
					if len(sortedVals) == 0 {
						arr = append(arr, map[string]any{
							"key":   p,
							"value": nil,
						})
						continue
					}
					pctVal := computePct(p)
					item := map[string]any{
						"key":   p,
						"value": pctVal,
					}
					if spec.PercentilesBucket.Format != "" {
						item["value_as_string"] = formatPipelineMetricValue(pctVal, spec.PercentilesBucket.Format)
					}
					arr = append(arr, item)
				}
				aggsOut[aggName] = map[string]any{"values": arr}
			} else {
				vMap := make(map[string]any, len(percents)*2)
				strMap := make(map[string]any, len(percents))
				for _, p := range percents {
					kStr := strconv.FormatFloat(p, 'f', -1, 64)
					if !strings.Contains(kStr, ".") {
						kStr += ".0"
					}
					if len(sortedVals) == 0 {
						vMap[kStr] = nil
						continue
					}
					pctVal := computePct(p)
					vMap[kStr] = pctVal
					if spec.PercentilesBucket.Format != "" {
						formatted := formatPipelineMetricValue(pctVal, spec.PercentilesBucket.Format)
						if strictConformance {
							vMap[kStr+"_as_string"] = formatted
						} else {
							strMap[kStr] = formatted
						}
					}
				}
				outBucket := map[string]any{"values": vMap}
				if !strictConformance && len(strMap) > 0 {
					outBucket["values_as_string"] = strMap
				}
				aggsOut[aggName] = outBucket
			}
		}
	}
}

func formatPipelineMetricValue(val float64, format string) string {
	return formatPipelineMetricValueWithMode(val, format, false)
}

func formatPipelineMetricValueWithMode(val float64, format string, es8DecimalPercent bool) string {
	format = strings.TrimSpace(format)
	if format == "" {
		return ""
	}
	if !es8DecimalPercent && strings.HasSuffix(format, "%") {
		return fmt.Sprintf("%.2f%%", val)
	}
	return formatNumericWithDecimalPatternR61Search(val, format)
}

func makePipelineMetricObj(val float64, format string) map[string]any {
	return makePipelineMetricObjWithMode(val, format, false)
}

func makePipelineMetricObjWithMode(val float64, format string, es8DecimalPercent bool) map[string]any {
	out := map[string]any{"value": val}
	if s := formatPipelineMetricValueWithMode(val, format, es8DecimalPercent); s != "" {
		out["value_as_string"] = s
	}
	return out
}

func evalNormalizeOnBuckets(buckets []map[string]any, subName string, normSpec *esast.NormalizeAggSpec) {
	evalNormalizeOnBucketsWithMode(buckets, subName, normSpec, false)
}

func evalNormalizeOnBucketsWithMode(buckets []map[string]any, subName string, normSpec *esast.NormalizeAggSpec, es8FractionMode bool) {
	if normSpec == nil || len(buckets) == 0 {
		return
	}
	pathStr := normSpec.EffectivePath()
	insertZeros := strings.EqualFold(normSpec.GapPolicy, "insert_zeros")
	vals := make([]float64, len(buckets))
	valid := make([]bool, len(buckets))
	var sumVal, minVal, maxVal float64
	validCount := 0
	for i, b := range buckets {
		v, ok := extractBucketMetricByPath(b, pathStr)
		if !ok && insertZeros {
			v = 0
			ok = true
		}
		if ok {
			vals[i] = v
			valid[i] = true
			sumVal += v
			if validCount == 0 || v < minVal {
				minVal = v
			}
			if validCount == 0 || v > maxVal {
				maxVal = v
			}
			validCount++
		}
	}
	if validCount == 0 {
		return
	}
	meanVal := sumVal / float64(validCount)
	var sqDiffSum float64
	for i := range buckets {
		if valid[i] {
			d := vals[i] - meanVal
			sqDiffSum += d * d
		}
	}
	stdPop := math.Sqrt(sqDiffSum / float64(validCount))
	var softmaxDenom float64
	method := strings.ToLower(strings.TrimSpace(normSpec.Method))
	if method == "softmax" {
		for i := range buckets {
			if valid[i] {
				softmaxDenom += math.Exp(vals[i] - maxVal)
			}
		}
	}
	for i, b := range buckets {
		if !valid[i] {
			continue
		}
		v := vals[i]
		var normVal float64
		switch method {
		case "", "percent_of_sum":
			if sumVal != 0 {
				if es8FractionMode {
					normVal = v / sumVal
				} else {
					normVal = (v / sumVal) * 100.0
				}
			}
		case "rescale_0_1":
			if maxVal > minVal {
				normVal = (v - minVal) / (maxVal - minVal)
			}
		case "rescale_0_100":
			if maxVal > minVal {
				normVal = ((v - minVal) / (maxVal - minVal)) * 100.0
			}
		case "mean":
			if maxVal > minVal {
				normVal = (v - meanVal) / (maxVal - minVal)
			}
		case "z-score", "z_score":
			if stdPop > 0 {
				normVal = (v - meanVal) / stdPop
			}
		case "softmax":
			if softmaxDenom > 0 {
				normVal = math.Exp(v-maxVal) / softmaxDenom
			}
		case "atan":
			normVal = math.Atan(v)
		}
		b[subName] = makePipelineMetricObjWithMode(normVal, normSpec.Format, es8FractionMode)
	}
}

func reEvaluateES8NormalizeInAggsTreeR65(aggs map[string]esast.AggSpec, container map[string]any) {
	if len(aggs) == 0 || len(container) == 0 {
		return
	}
	for aggName, spec := range aggs {
		subAggs := spec.SubAggs()
		if len(subAggs) == 0 {
			continue
		}
		_, aggObj, ok := lookupBuiltAggEntryR61Search(container, aggName)
		if !ok {
			continue
		}
		switch rawB := aggObj["buckets"].(type) {
		case []map[string]any:
			for _, b := range rawB {
				reEvaluateES8NormalizeInAggsTreeR65(subAggs, b)
			}
			for subName, ss := range subAggs {
				if ss.Normalize != nil {
					evalNormalizeOnBucketsWithMode(rawB, subName, ss.Normalize, true)
				}
			}
		case []any:
			conv := make([]map[string]any, 0, len(rawB))
			for _, item := range rawB {
				if m, okM := item.(map[string]any); okM {
					reEvaluateES8NormalizeInAggsTreeR65(subAggs, m)
					conv = append(conv, m)
				}
			}
			for subName, ss := range subAggs {
				if ss.Normalize != nil {
					evalNormalizeOnBucketsWithMode(conv, subName, ss.Normalize, true)
				}
			}
		case map[string]any:
			for _, item := range rawB {
				if m, okM := item.(map[string]any); okM {
					reEvaluateES8NormalizeInAggsTreeR65(subAggs, m)
				}
			}
		default:
			reEvaluateES8NormalizeInAggsTreeR65(subAggs, aggObj)
		}
	}
}

func isChildPipelineTargetInAggs(aggs map[string]esast.AggSpec, bucketsPath string) bool {
	segs := normalizeBucketsPath(bucketsPath)
	curr := aggs
	for _, seg := range segs {
		spec, ok := curr[seg]
		if !ok {
			continue
		}
		if spec.EffectiveCumulativeSum() != nil || spec.IsCumulativeCardinality() ||
			spec.Derivative != nil || spec.EffectiveMovingAvg() != nil || spec.MovingPercentiles != nil ||
			spec.SerialDiff != nil || spec.Normalize != nil || spec.BucketScript != nil {
			return true
		}
		curr = spec.SubAggs()
	}
	return false
}

func bucketKeysEquivalent(a, b string) bool {
	if a == b {
		return true
	}
	if fa, okA := parseFiniteFloat(a); okA {
		if fb, okB := parseFiniteFloat(b); okB && math.Abs(fa-fb) < 1e-9 {
			return true
		}
	}
	nowUTC := time.Now().UTC()
	if msA, okA := schema.ParseESDateToEpochMillis(a, nowUTC); okA {
		if msB, okB := schema.ParseESDateToEpochMillis(b, nowUTC); okB && msA == msB {
			return true
		}
	}
	return false
}

func lookupKeyedBucketMap(rawBuckets map[string]any, candKey string) (map[string]any, bool) {
	if rawBuckets == nil {
		return nil, false
	}
	if b, ok := rawBuckets[candKey].(map[string]any); ok {
		return b, true
	}
	if strings.HasSuffix(candKey, ".0") {
		if b, ok := rawBuckets[strings.TrimSuffix(candKey, ".0")].(map[string]any); ok {
			return b, true
		}
	} else if !strings.Contains(candKey, ".") {
		if b, ok := rawBuckets[candKey+".0"].(map[string]any); ok {
			return b, true
		}
	}
	for k, v := range rawBuckets {
		b, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if bucketKeysEquivalent(k, candKey) {
			return b, true
		}
		if keyVal, hasK := b["key"]; hasK && keyVal != nil && bucketKeysEquivalent(fmt.Sprintf("%v", keyVal), candKey) {
			return b, true
		}
		if kas, okS := b["key_as_string"].(string); okS && kas != "" && bucketKeysEquivalent(kas, candKey) {
			return b, true
		}
	}
	return nil, false
}

func collectSiblingBucketKeyedValuesWithPolicy(aggsOut map[string]any, bucketsPath, gapPolicy string) ([]float64, []string) {
	insertZeros := strings.EqualFold(gapPolicy, "insert_zeros")
	allowZeroDocCount := insertZeros || strings.EqualFold(gapPolicy, "allow_zero_doc_count")
	segs := normalizeBucketsPath(bucketsPath)
	if len(segs) == 0 {
		return nil, nil
	}
	targetAgg, ok := aggsOut[segs[0]].(map[string]any)
	if !ok {
		return nil, nil
	}
	rest := segs[1:]
	if len(rest) == 0 {
		if v, okV := toFloat64(targetAgg["value"]); okV {
			return []float64{v}, []string{segs[0]}
		}
		if _, hasVal := targetAgg["value"]; hasVal {
			return nil, nil
		}
		rest = []string{"_count"}
	}
	var out []float64
	var outKeys []string
	collectKeyedValuesFromAggContainerWithZeroPolicy(targetAgg, rest, insertZeros, allowZeroDocCount, "", &out, &outKeys)
	return out, outKeys
}

func formatSiblingBucketKeyString(b map[string]any, fallbackKey string) string {
	if b != nil {
		if kas, ok := b["key_as_string"].(string); ok && kas != "" {
			return kas
		}
		if kv, exists := b["key"]; exists && kv != nil {
			return fmt.Sprintf("%v", kv)
		}
	}
	return fallbackKey
}

func collectKeyedValuesFromAggContainerWithZeroPolicy(container map[string]any, segs []string, insertZeros, allowZeroDocCount bool, fallbackKey string, out *[]float64, outKeys *[]string) {
	if container == nil || len(segs) == 0 {
		return
	}
	isCountTarget := len(segs) == 1 && (segs[0] == "_count" || segs[0] == "doc_count")

	traverseBucket := func(b map[string]any, rem []string, bKey string) {
		if b == nil || len(rem) == 0 {
			return
		}
		remIsCount := len(rem) == 1 && (rem[0] == "_count" || rem[0] == "doc_count")
		if dc, hasDC := toFloat64(b["doc_count"]); hasDC && dc == 0 && !allowZeroDocCount && !remIsCount {
			return
		}
		effKey := formatSiblingBucketKeyString(b, bKey)
		if len(rem) > 1 {
			if sub, ok := b[rem[0]].(map[string]any); ok && isRuntimeBucketContainer(sub) {
				collectKeyedValuesFromAggContainerWithZeroPolicy(sub, rem[1:], insertZeros, allowZeroDocCount, effKey, out, outKeys)
				return
			}
		}
		if v, ok := extractBucketMetricBySegs(b, rem); ok {
			*out = append(*out, v)
			*outKeys = append(*outKeys, effKey)
		} else if insertZeros {
			*out = append(*out, 0)
			*outKeys = append(*outKeys, effKey)
		}
	}

	rawBucketsVal := container["buckets"]
	if anySlice, okAny := rawBucketsVal.([]any); okAny {
		converted := make([]map[string]any, 0, len(anySlice))
		for _, item := range anySlice {
			if m, okM := item.(map[string]any); okM {
				converted = append(converted, m)
			}
		}
		rawBucketsVal = converted
	}
	switch rawBuckets := rawBucketsVal.(type) {
	case []map[string]any:
		if len(segs) >= 1 && segs[0] != "_count" && segs[0] != "doc_count" && segs[0] != "_key" && segs[0] != "key" {
			for k := 1; k <= len(segs); k++ {
				candKey := strings.Join(segs[:k], ".")
				for _, b := range rawBuckets {
					if _, isChildProp := b[candKey]; !isChildProp && (fmt.Sprintf("%v", b["key"]) == candKey || (b["key_as_string"] != nil && fmt.Sprintf("%v", b["key_as_string"]) == candKey)) {
						rem := segs[k:]
						if len(rem) == 0 {
							rem = []string{"_count"}
						}
						traverseBucket(b, rem, candKey)
						return
					}
				}
			}
		}
		for _, b := range rawBuckets {
			traverseBucket(b, segs, fallbackKey)
		}
	case map[string]any:
		if len(segs) >= 1 {
			for k := 1; k <= len(segs); k++ {
				candKey := strings.Join(segs[:k], ".")
				if specificBucket, ok := lookupKeyedBucketMap(rawBuckets, candKey); ok {
					rem := segs[k:]
					if len(rem) == 0 {
						rem = []string{"_count"}
					}
					traverseBucket(specificBucket, rem, candKey)
					return
				}
			}
		}
		var ks []string
		for k := range rawBuckets {
			ks = append(ks, k)
		}
		sort.SliceStable(ks, func(i, j int) bool {
			bi, okI := rawBuckets[ks[i]].(map[string]any)
			bj, okJ := rawBuckets[ks[j]].(map[string]any)
			if okI && okJ {
				fi, okFI := toFloat64(bi["key"])
				fj, okFJ := toFloat64(bj["key"])
				if !okFI || !okFJ {
					fi, okFI = toFloat64(bi["from"])
					fj, okFJ = toFloat64(bj["from"])
					if okFI != okFJ {
						return !okFI
					}
					if !okFI && !okFJ {
						fi, okFI = toFloat64(bi["to"])
						fj, okFJ = toFloat64(bj["to"])
					}
				}
				if okFI && okFJ && fi != fj {
					return fi < fj
				}
			}
			return ks[i] < ks[j]
		})
		for _, k := range ks {
			if b, ok := rawBuckets[k].(map[string]any); ok {
				traverseBucket(b, segs, k)
			}
		}
	default:
		if dc, hasDC := toFloat64(container["doc_count"]); hasDC && dc == 0 && !allowZeroDocCount && !isCountTarget {
			return
		}
		effKey := formatSiblingBucketKeyString(container, fallbackKey)
		if len(segs) > 1 {
			if sub, ok := container[segs[0]].(map[string]any); ok && isRuntimeBucketContainer(sub) {
				collectKeyedValuesFromAggContainerWithZeroPolicy(sub, segs[1:], insertZeros, allowZeroDocCount, effKey, out, outKeys)
				return
			}
		}
		if v, ok := extractBucketMetricBySegs(container, segs); ok {
			*out = append(*out, v)
			*outKeys = append(*outKeys, effKey)
		} else if insertZeros {
			*out = append(*out, 0)
			*outKeys = append(*outKeys, effKey)
		}
	}
}

func extractBucketMetricByPath(b map[string]any, metricPath string) (float64, bool) {
	return extractBucketMetricBySegs(b, normalizeBucketsPath(metricPath))
}

func extractBucketMetricBySegs(b map[string]any, segs []string) (float64, bool) {
	if b == nil || len(segs) == 0 {
		return 0, false
	}
	if len(segs) == 1 {
		seg := segs[0]
		switch seg {
		case "_count", "doc_count":
			return toFloat64(b["doc_count"])
		case "_key", "key":
			return toFloat64(b["key"])
		}
		if subMap, ok := b[seg].(map[string]any); ok {
			if v, okV := toFloat64(subMap["value"]); okV {
				return v, true
			}
			switch sv := subMap["values"].(type) {
			case []map[string]any:
				if len(sv) == 1 {
					return toFloat64(sv[0]["value"])
				}
			case []any:
				if len(sv) == 1 {
					if m0, okM := sv[0].(map[string]any); okM {
						return toFloat64(m0["value"])
					}
				}
			case map[string]any:
				var singleVal any
				cnt := 0
				for k, v := range sv {
					if !strings.HasSuffix(k, "_as_string") {
						singleVal = v
						cnt++
					}
				}
				if cnt == 1 {
					return toFloat64(singleVal)
				}
			}
			return 0, false
		}
		return toFloat64(b[seg])
	}

	head := segs[0]
	tail := segs[1:]
	subMap, ok := b[head].(map[string]any)
	if !ok {
		for end := len(segs); end >= 2; end-- {
			cand := strings.Join(segs[:end], ".")
			if mCand, okCand := b[cand].(map[string]any); okCand {
				subMap = mCand
				tail = segs[end:]
				ok = true
				if len(tail) == 0 {
					return extractBucketMetricBySegs(b, []string{cand})
				}
				break
			}
		}
	}
	if !ok {
		if rawBuckets, okB := b["buckets"].(map[string]any); okB {
			for k := 1; k <= len(segs); k++ {
				candKey := strings.Join(segs[:k], ".")
				if keyedBucket, okKB := lookupKeyedBucketMap(rawBuckets, candKey); okKB {
					rem := segs[k:]
					if len(rem) == 0 {
						rem = []string{"_count"}
					}
					tailIsCount := len(rem) == 1 && (rem[0] == "_count" || rem[0] == "doc_count")
					if dc, hasDC := toFloat64(keyedBucket["doc_count"]); hasDC && dc == 0 && !tailIsCount {
						return 0, false
					}
					return extractBucketMetricBySegs(keyedBucket, rem)
				}
			}
		} else if rawSlice, okS := b["buckets"].([]map[string]any); okS {
			for k := 1; k <= len(segs); k++ {
				candKey := strings.Join(segs[:k], ".")
				for _, sb := range rawSlice {
					if fmt.Sprintf("%v", sb["key"]) == candKey || (sb["key_as_string"] != nil && fmt.Sprintf("%v", sb["key_as_string"]) == candKey) {
						rem := segs[k:]
						if len(rem) == 0 {
							rem = []string{"_count"}
						}
						tailIsCount := len(rem) == 1 && (rem[0] == "_count" || rem[0] == "doc_count")
						if dc, hasDC := toFloat64(sb["doc_count"]); hasDC && dc == 0 && !tailIsCount {
							return 0, false
						}
						return extractBucketMetricBySegs(sb, rem)
					}
				}
			}
		}
		return 0, false
	}

	if len(tail) == 1 && tail[0] == "p_value" {
		if pv, okPV := extractChangePointPValueFromMapR71(subMap); okPV {
			return pv, true
		}
	}
	if len(tail) >= 2 {
		if rawFields, hasFields := subMap["fields"].([]map[string]any); hasFields {
			if v, okV := extractMatrixStatsFieldMetricR66(rawFields, tail); okV {
				return v, true
			}
		} else if rawFieldsAny, hasFieldsAny := subMap["fields"].([]any); hasFieldsAny {
			asMaps := make([]map[string]any, 0, len(rawFieldsAny))
			for _, elem := range rawFieldsAny {
				if em, okEM := elem.(map[string]any); okEM {
					asMaps = append(asMaps, em)
				}
			}
			if v, okV := extractMatrixStatsFieldMetricR66(asMaps, tail); okV {
				return v, true
			}
		}
	}

	if isRuntimeBucketContainer(subMap) {
		if rawBuckets, okB := subMap["buckets"].(map[string]any); okB && len(tail) > 0 {
			for k := 1; k <= len(tail); k++ {
				candKey := strings.Join(tail[:k], ".")
				if keyedBucket, okKB := lookupKeyedBucketMap(rawBuckets, candKey); okKB {
					nextTail := tail[k:]
					if len(nextTail) == 0 {
						nextTail = []string{"_count"}
					}
					tailIsCount := len(nextTail) == 1 && (nextTail[0] == "_count" || nextTail[0] == "doc_count")
					if dc, hasDC := toFloat64(keyedBucket["doc_count"]); hasDC && dc == 0 && !tailIsCount {
						return 0, false
					}
					return extractBucketMetricBySegs(keyedBucket, nextTail)
				}
			}
		} else if rawSlice, okS := subMap["buckets"].([]map[string]any); okS && len(tail) > 0 {
			for k := 1; k <= len(tail); k++ {
				candKey := strings.Join(tail[:k], ".")
				for _, sb := range rawSlice {
					if fmt.Sprintf("%v", sb["key"]) == candKey || (sb["key_as_string"] != nil && fmt.Sprintf("%v", sb["key_as_string"]) == candKey) {
						nextTail := tail[k:]
						if len(nextTail) == 0 {
							nextTail = []string{"_count"}
						}
						tailIsCount := len(nextTail) == 1 && (nextTail[0] == "_count" || nextTail[0] == "doc_count")
						if dc, hasDC := toFloat64(sb["doc_count"]); hasDC && dc == 0 && !tailIsCount {
							return 0, false
						}
						return extractBucketMetricBySegs(sb, nextTail)
					}
				}
			}
		}
		tailIsCount := len(tail) == 1 && (tail[0] == "_count" || tail[0] == "doc_count")
		if dc, hasDC := toFloat64(subMap["doc_count"]); hasDC && dc == 0 && !tailIsCount {
			return 0, false
		}
		return extractBucketMetricBySegs(subMap, tail)
	}

	prop := strings.Join(tail, ".")
	if cnt, hasCnt := toFloat64(subMap["count"]); hasCnt && cnt == 0 && prop != "count" && prop != "sum" {
		return 0, false
	}
	if dc, hasDC := toFloat64(b["doc_count"]); hasDC && dc == 0 && prop != "_count" && prop != "doc_count" && prop != "count" {
		if _, hasVals := subMap["values"]; hasVals {
			return 0, false
		}
		if _, hasQ1 := subMap["q1"]; hasQ1 {
			return 0, false
		}
	}
	if len(tail) == 1 {
		if prop == "_count" || prop == "doc_count" {
			if v, okV := toFloat64(subMap["doc_count"]); okV {
				return v, true
			}
			if hitsEnv, okH := subMap["hits"].(map[string]any); okH {
				if totObj, okT := hitsEnv["total"].(map[string]any); okT {
					if v, okV := toFloat64(totObj["value"]); okV {
						return v, true
					}
				}
				if v, okV := toFloat64(hitsEnv["total"]); okV {
					return v, true
				}
			}
		}
		if v, okV := toFloat64(subMap[prop]); okV {
			return v, true
		}
	}
	if v, okV := extractTopHitsSourceMetricR63(subMap, tail); okV {
		return v, true
	}
	if v, okV := extractTopMetricsNumericMetricR65(subMap, tail); okV {
		return v, true
	}
	if valMap, okVM := subMap["value"].(map[string]any); okVM {
		valTail := tail
		if len(valTail) > 1 && valTail[0] == "value" {
			valTail = valTail[1:]
		}
		if v, okV := extractBucketMetricBySegs(valMap, valTail); okV {
			return v, true
		}
	}
	if valsMap, okVals := subMap["values"].(map[string]float64); okVals {
		if v, exists := valsMap[prop]; exists {
			return v, true
		}
		if !strings.Contains(prop, ".") {
			if v, exists := valsMap[prop+".0"]; exists {
				return v, true
			}
		}
	}
	if valsMapAny, okVals := subMap["values"].(map[string]any); okVals {
		if v, okV := toFloat64(valsMapAny[prop]); okV {
			return v, true
		}
		if !strings.Contains(prop, ".") {
			if v, okV := toFloat64(valsMapAny[prop+".0"]); okV {
				return v, true
			}
		}
	}
	if valsArr, okVals := subMap["values"].([]map[string]any); okVals {
		targetKey, hasFloatKey := parseFiniteFloat(prop)
		for _, item := range valsArr {
			if fmt.Sprintf("%v", item["key"]) == prop {
				if v, okV := toFloat64(item["value"]); okV {
					return v, true
				}
			}
			if hasFloatKey {
				if kf, okK := toFloat64(item["key"]); okK && math.Abs(kf-targetKey) < 1e-9 {
					if v, okV := toFloat64(item["value"]); okV {
						return v, true
					}
				}
			}
		}
	}
	if len(tail) > 1 {
		if nextMap, okNM := subMap[tail[0]].(map[string]any); okNM {
			if v, okV := extractBucketMetricBySegs(nextMap, tail[1:]); okV {
				return v, true
			}
		}
	}
	return extractBucketMetricBySegs(subMap, tail)
}

func extractMatrixStatsFieldMetricR66(fields []map[string]any, tail []string) (float64, bool) {
	if len(fields) == 0 || len(tail) < 2 {
		return 0, false
	}
	targetField := tail[0]
	metricKey := strings.ToLower(strings.TrimSpace(tail[1]))
	switch metricKey {
	case "counts":
		metricKey = "count"
	case "means":
		metricKey = "mean"
	case "variances":
		metricKey = "variance"
	}
	for _, fObj := range fields {
		if fmt.Sprintf("%v", fObj["name"]) != targetField {
			continue
		}
		if metricKey == "covariance" || metricKey == "correlation" {
			subName := targetField
			if len(tail) >= 3 && strings.TrimSpace(tail[2]) != "" {
				subName = tail[2]
			}
			if mMap, ok := fObj[metricKey].(map[string]any); ok {
				if v, okV := toFloat64(mMap[subName]); okV {
					return v, true
				}
			}
			return 0, false
		}
		if v, okV := toFloat64(fObj[metricKey]); okV {
			return v, true
		}
	}
	return 0, false
}

func toFloat64(v any) (float64, bool) {
	switch tv := v.(type) {
	case float64:
		if math.IsNaN(tv) || math.IsInf(tv, 0) {
			return 0, false
		}
		return tv, true
	case float32:
		f := float64(tv)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case int64:
		return float64(tv), true
	case int32:
		return float64(tv), true
	case int:
		return float64(tv), true
	case json.Number:
		if f, err := tv.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	}
	return 0, false
}

func extractBucketMetricMapByPath(b map[string]any, metricPath string) (map[string]any, bool) {
	segs := normalizeBucketsPath(metricPath)
	if b == nil || len(segs) == 0 {
		return nil, false
	}
	cur := b
	for i, seg := range segs {
		subMap, ok := cur[seg].(map[string]any)
		if !ok {
			if rawBuckets, okB := cur["buckets"].(map[string]any); okB {
				if kb, okKB := lookupKeyedBucketMap(rawBuckets, seg); okKB {
					subMap = kb
					ok = true
				}
			} else if rawSlice, okS := cur["buckets"].([]map[string]any); okS {
				for _, sb := range rawSlice {
					if fmt.Sprintf("%v", sb["key"]) == seg || (sb["key_as_string"] != nil && fmt.Sprintf("%v", sb["key_as_string"]) == seg) {
						subMap = sb
						ok = true
						break
					}
				}
			}
		}
		if !ok {
			return nil, false
		}
		if i < len(segs)-1 {
			cur = subMap
			continue
		}
		if isRuntimeBucketContainer(subMap) {
			return nil, false
		}
		if val, hasVal := subMap["value"]; hasVal {
			if _, isValMap := val.(map[string]any); !isValMap {
				return nil, false
			}
		}
		if cnt, hasCnt := toFloat64(subMap["count"]); hasCnt && cnt == 0 {
			if _, hasAvg := subMap["avg"]; hasAvg && subMap["avg"] == nil {
				return nil, false
			}
		}
		if dc, hasDC := toFloat64(b["doc_count"]); hasDC && dc == 0 {
			if _, hasVals := subMap["values"]; hasVals {
				return nil, false
			}
		}
		out := make(map[string]any, len(subMap)+4)
		for mk, mv := range subMap {
			out[mk] = mv
		}
		if valMap, okVM := subMap["value"].(map[string]any); okVM {
			for mk, mv := range valMap {
				out[mk] = mv
			}
		}
		if valsF, okVF := subMap["values"].(map[string]float64); okVF {
			valsAny := make(map[string]any, len(valsF))
			for vk, vv := range valsF {
				valsAny[vk] = vv
				out[vk] = vv
				if strings.HasSuffix(vk, ".0") {
					out[strings.TrimSuffix(vk, ".0")] = vv
				}
			}
			out["values"] = valsAny
		} else if valsAny, okVA := subMap["values"].(map[string]any); okVA {
			for vk, vv := range valsAny {
				out[vk] = vv
				if strings.HasSuffix(vk, ".0") {
					out[strings.TrimSuffix(vk, ".0")] = vv
				}
			}
		}
		return out, true
	}
	return nil, false
}

func bindNestedPainlessParam(params map[string]any, key string, val any) {
	params[key] = val
	if !strings.Contains(key, ".") {
		return
	}
	parts := strings.Split(key, ".")
	cur := params
	for i := 0; i < len(parts)-1; i++ {
		sub, ok := cur[parts[i]].(map[string]any)
		if !ok {
			sub = make(map[string]any)
			cur[parts[i]] = sub
		}
		cur = sub
	}
	cur[parts[len(parts)-1]] = val
}

func evalBucketScript(b map[string]any, spec *esast.BucketSelectorAggSpec) (float64, bool) {
	if spec == nil {
		return 0, false
	}
	src, scriptParams := extractScriptSourceAndParams(spec.Script)
	if src == "" {
		return 0, false
	}
	insertZeros := strings.EqualFold(spec.GapPolicy, "insert_zeros")
	vars := make(map[string]float64, len(spec.BucketsPath)+len(scriptParams))
	mapVars := make(map[string]map[string]any)
	for k, v := range scriptParams {
		if fv, ok := toFloat64(v); ok {
			vars[k] = fv
		}
	}
	for k, v := range spec.BucketsPath {
		val, ok := extractBucketMetricByPath(b, v)
		if !ok {
			if mVal, okMap := extractBucketMetricMapByPath(b, v); okMap {
				mapVars[k] = mVal
				for mk, mv := range mVal {
					if fv, okF := toFloat64(mv); okF {
						vars[k+"."+mk] = fv
					}
				}
				continue
			}
			if insertZeros {
				val = 0
			} else {
				return 0, false
			}
		}
		vars[k] = val
	}
	if !strings.ContainsAny(src, ";{}") && !strings.Contains(src, "def ") && !strings.Contains(src, "if ") && !strings.Contains(src, "if(") {
		if fv, ok := evalBucketArithmeticExprDepth(src, vars, 0); ok {
			if math.IsNaN(fv) || math.IsInf(fv, 0) {
				return 0, false
			}
			return fv, true
		}
	}
	painlessParams := make(map[string]any, len(vars)+len(scriptParams)+len(mapVars))
	for k, v := range scriptParams {
		bindNestedPainlessParam(painlessParams, k, v)
	}
	for k, mVal := range mapVars {
		bindNestedPainlessParam(painlessParams, k, mVal)
	}
	for k, v := range vars {
		bindNestedPainlessParam(painlessParams, k, v)
	}
	if res, err := painless.Eval(map[string]any{}, src, painlessParams); err == nil && res != nil {
		return toFloat64(res)
	}
	return 0, false
}

func extractScriptSourceAndParams(script any) (string, map[string]any) {
	var src string
	var params map[string]any
	switch sv := script.(type) {
	case *esast.ScriptSpec:
		if sv != nil {
			src = sv.Source
			params = sv.Params
		}
	case esast.ScriptSpec:
		src = sv.Source
		params = sv.Params
	case string:
		src = sv
	case map[string]any:
		if inner, ok := sv["script"]; ok && inner != nil {
			return extractScriptSourceAndParams(inner)
		}
		if s, ok := sv["source"].(string); ok {
			src = s
		} else if s, ok := sv["inline"].(string); ok {
			src = s
		}
		if pm, ok := sv["params"].(map[string]any); ok {
			params = pm
		}
	}
	return strings.TrimSpace(src), params
}

func evalBucketSelector(b map[string]any, spec *esast.BucketSelectorAggSpec) bool {
	if spec == nil {
		return true
	}
	src, scriptParams := extractScriptSourceAndParams(spec.Script)
	if src == "" {
		return true
	}
	insertZeros := strings.EqualFold(spec.GapPolicy, "insert_zeros")
	vars := make(map[string]float64, len(spec.BucketsPath)+len(scriptParams))
	mapVars := make(map[string]map[string]any)
	for k, v := range scriptParams {
		if fv, ok := toFloat64(v); ok {
			vars[k] = fv
		}
	}
	for k, v := range spec.BucketsPath {
		val, ok := extractBucketMetricByPath(b, v)
		if !ok {
			if mVal, okMap := extractBucketMetricMapByPath(b, v); okMap {
				mapVars[k] = mVal
				for mk, mv := range mVal {
					if fv, okF := toFloat64(mv); okF {
						vars[k+"."+mk] = fv
					}
				}
				continue
			}
			if insertZeros {
				val = 0
			} else {
				return false
			}
		}
		vars[k] = val
	}
	painlessParams := make(map[string]any, len(vars)+len(scriptParams)+len(mapVars))
	for k, v := range scriptParams {
		bindNestedPainlessParam(painlessParams, k, v)
	}
	for k, mVal := range mapVars {
		bindNestedPainlessParam(painlessParams, k, mVal)
	}
	for k, v := range vars {
		bindNestedPainlessParam(painlessParams, k, v)
	}
	if strings.ContainsAny(src, ";{") || strings.Contains(src, "def ") || strings.Contains(src, "return ") || strings.Contains(src, "Math.") {
		if ok, err := painless.EvalFilter(map[string]any{}, src, painlessParams); err == nil {
			return ok
		}
	}
	if res, ok := evalBucketSelectorExpr(src, vars); ok {
		return res
	}
	if ok, err := painless.EvalFilter(map[string]any{}, src, painlessParams); err == nil {
		return ok
	}
	return false
}

func findMatchingTernaryColon(s string) int {
	depth := 0
	ternaryDepth := 0
	inQuotes := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuotes {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inQuotes = false
			}
			continue
		}
		if c == '\'' {
			inQuotes = true
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '?':
			if depth == 0 {
				ternaryDepth++
			}
		case ':':
			if depth == 0 {
				if ternaryDepth == 0 {
					return i
				}
				ternaryDepth--
			}
		}
	}
	return -1
}

func evalBucketSelectorExpr(expr string, vars map[string]float64) (bool, bool) {
	return evalBucketSelectorExprDepth(expr, vars, 0)
}

func evalBucketSelectorExprDepth(expr string, vars map[string]float64, depth int) (bool, bool) {
	if depth > 64 {
		return false, false
	}
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "return ") || strings.HasPrefix(expr, "return\t") || strings.HasPrefix(expr, "return(") {
		expr = strings.TrimSpace(strings.TrimPrefix(expr, "return"))
	}
	expr = strings.TrimSpace(strings.TrimSuffix(expr, ";"))
	expr = trimOuterParens(expr)
	if expr == "" {
		return true, true
	}
	if strings.EqualFold(expr, "true") {
		return true, true
	}
	if strings.EqualFold(expr, "false") {
		return false, true
	}
	if qIdx := findTopLevelOp(expr, "?"); qIdx > 0 {
		rest := expr[qIdx+1:]
		if cIdx := findMatchingTernaryColon(rest); cIdx > 0 {
			condVal, okCond := evalBucketSelectorExprDepth(expr[:qIdx], vars, depth+1)
			if !okCond {
				return false, false
			}
			if condVal {
				return evalBucketSelectorExprDepth(rest[:cIdx], vars, depth+1)
			}
			return evalBucketSelectorExprDepth(rest[cIdx+1:], vars, depth+1)
		}
	}
	if parts := splitTopLevelLogicalOp(expr, "||"); len(parts) > 1 {
		for _, p := range parts {
			val, ok := evalBucketSelectorExprDepth(p, vars, depth+1)
			if !ok {
				return false, false
			}
			if val {
				return true, true
			}
		}
		return false, true
	}
	if parts := splitTopLevelLogicalOp(expr, "&&"); len(parts) > 1 {
		for _, p := range parts {
			val, ok := evalBucketSelectorExprDepth(p, vars, depth+1)
			if !ok {
				return false, false
			}
			if !val {
				return false, true
			}
		}
		return true, true
	}
	if strings.HasPrefix(expr, "!") && !strings.HasPrefix(expr, "!=") {
		val, ok := evalBucketSelectorExprDepth(expr[1:], vars, depth+1)
		if !ok {
			return false, false
		}
		return !val, true
	}
	for _, op := range []string{">=", "<=", "!=", "==", ">", "<"} {
		if idx := findTopLevelOp(expr, op); idx > 0 {
			lVal, okL := evalBucketArithmeticExprDepth(expr[:idx], vars, depth+1)
			rVal, okR := evalBucketArithmeticExprDepth(expr[idx+len(op):], vars, depth+1)
			if !okL || !okR {
				return false, false
			}
			switch op {
			case ">=":
				return lVal >= rVal, true
			case "<=":
				return lVal <= rVal, true
			case "!=":
				return lVal != rVal, true
			case "==":
				return lVal == rVal, true
			case ">":
				return lVal > rVal, true
			case "<":
				return lVal < rVal, true
			}
		}
	}
	return false, false
}

func evalBucketArithmeticExprDepth(expr string, vars map[string]float64, depth int) (float64, bool) {
	if depth > 64 {
		return 0, false
	}
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "return ") || strings.HasPrefix(expr, "return\t") || strings.HasPrefix(expr, "return(") {
		expr = strings.TrimSpace(strings.TrimPrefix(expr, "return"))
	}
	expr = strings.TrimSpace(strings.TrimSuffix(expr, ";"))
	expr = trimOuterParens(expr)
	if expr == "" {
		return 0, false
	}
	if qIdx := findTopLevelOp(expr, "?"); qIdx > 0 {
		rest := expr[qIdx+1:]
		if cIdx := findMatchingTernaryColon(rest); cIdx > 0 {
			condVal, okCond := evalBucketSelectorExprDepth(expr[:qIdx], vars, depth+1)
			if !okCond {
				return 0, false
			}
			if condVal {
				return evalBucketArithmeticExprDepth(rest[:cIdx], vars, depth+1)
			}
			return evalBucketArithmeticExprDepth(rest[cIdx+1:], vars, depth+1)
		}
	}
	if parts := splitTopLevelBinaryMath(expr, '+'); len(parts) > 1 {
		sum := 0.0
		for _, p := range parts {
			v, ok := evalBucketArithmeticExprDepth(p, vars, depth+1)
			if !ok {
				return 0, false
			}
			sum += v
		}
		return sum, true
	}
	if parts := splitTopLevelBinaryMath(expr, '-'); len(parts) > 1 {
		res, ok := evalBucketArithmeticExprDepth(parts[0], vars, depth+1)
		if !ok {
			return 0, false
		}
		for _, p := range parts[1:] {
			v, okP := evalBucketArithmeticExprDepth(p, vars, depth+1)
			if !okP {
				return 0, false
			}
			res -= v
		}
		return res, true
	}
	if parts := splitTopLevelBinaryMath(expr, '*'); len(parts) > 1 {
		prod := 1.0
		for _, p := range parts {
			v, ok := evalBucketArithmeticExprDepth(p, vars, depth+1)
			if !ok {
				return 0, false
			}
			prod *= v
		}
		return prod, true
	}
	if parts := splitTopLevelBinaryMath(expr, '/'); len(parts) >= 2 {
		res, ok := evalBucketArithmeticExprDepth(parts[0], vars, depth+1)
		if !ok {
			return 0, false
		}
		for _, p := range parts[1:] {
			denom, okD := evalBucketArithmeticExprDepth(p, vars, depth+1)
			if !okD {
				return 0, false
			}
			if denom == 0 {
				return math.NaN(), true
			}
			res /= denom
		}
		return res, true
	}
	for _, fn := range []struct {
		prefix string
		name   string
	}{
		{"Math.min(", "min"},
		{"Math.max(", "max"},
		{"Math.abs(", "abs"},
		{"Math.round(", "round"},
		{"Math.floor(", "floor"},
		{"Math.ceil(", "ceil"},
	} {
		if strings.HasPrefix(expr, fn.prefix) && strings.HasSuffix(expr, ")") {
			inner := expr[len(fn.prefix) : len(expr)-1]
			args := splitTopLevelArgs(inner)
			switch fn.name {
			case "min":
				if len(args) == 2 {
					a, okA := evalBucketArithmeticExprDepth(args[0], vars, depth+1)
					b, okB := evalBucketArithmeticExprDepth(args[1], vars, depth+1)
					if okA && okB {
						return math.Min(a, b), true
					}
				}
			case "max":
				if len(args) == 2 {
					a, okA := evalBucketArithmeticExprDepth(args[0], vars, depth+1)
					b, okB := evalBucketArithmeticExprDepth(args[1], vars, depth+1)
					if okA && okB {
						return math.Max(a, b), true
					}
				}
			case "abs":
				if v, ok := evalBucketArithmeticExprDepth(inner, vars, depth+1); ok {
					return math.Abs(v), true
				}
			case "round":
				if v, ok := evalBucketArithmeticExprDepth(inner, vars, depth+1); ok {
					return math.Round(v), true
				}
			case "floor":
				if v, ok := evalBucketArithmeticExprDepth(inner, vars, depth+1); ok {
					return math.Floor(v), true
				}
			case "ceil":
				if v, ok := evalBucketArithmeticExprDepth(inner, vars, depth+1); ok {
					return math.Ceil(v), true
				}
			}
			return 0, false
		}
	}
	if strings.HasPrefix(expr, "-") {
		if v, ok := evalBucketArithmeticExprDepth(expr[1:], vars, depth+1); ok {
			return -v, true
		}
	}
	if f, ok := parseFiniteFloat(expr); ok {
		return f, true
	}
	varKey := normalizeBucketParamRef(expr)
	if v, exists := vars[varKey]; exists {
		return v, true
	}
	return 0, false
}

func normalizeBucketParamRef(expr string) string {
	s := strings.TrimSpace(expr)
	for strings.Contains(s, "[") {
		openIdx := strings.IndexByte(s, '[')
		closeIdx := strings.IndexByte(s[openIdx:], ']')
		if closeIdx <= 0 {
			break
		}
		closeIdx += openIdx
		inner := strings.TrimSpace(s[openIdx+1 : closeIdx])
		inner = strings.Trim(inner, "'\"")
		prefix := s[:openIdx]
		if prefix != "" && !strings.HasSuffix(prefix, ".") {
			prefix += "."
		}
		s = prefix + inner + s[closeIdx+1:]
	}
	return strings.TrimPrefix(s, "params.")
}

func parseFiniteFloat(s string) (float64, bool) {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func schemasHaveDocCountOrDownsampleR66(schemas []*schema.IndexSchema) bool {
	if schemasHaveDocCountFieldR63(schemas) {
		return true
	}
	for _, sc := range schemas {
		if sc == nil || sc.RawMapping == nil || len(sc.RawMapping.Properties) == 0 {
			continue
		}
		if tsProp, ok := sc.RawMapping.Properties["@timestamp"]; ok && tsProp.Meta != nil && strings.TrimSpace(tsProp.Meta["fixed_interval"]) != "" {
			return true
		}
	}
	return false
}

func resolveDownsampledDateHistogramSpecR66(dh *esast.DateHistogramAggSpec, idxSchema *schema.IndexSchema) (*esast.DateHistogramAggSpec, bool) {
	if dh == nil || idxSchema == nil || dh.IsCalendarInterval() || idxSchema.RawMapping == nil || len(idxSchema.RawMapping.Properties) == 0 {
		return dh, false
	}
	tsProp, ok := idxSchema.RawMapping.Properties["@timestamp"]
	if !ok || tsProp.Meta == nil {
		return dh, false
	}
	dsFI := strings.TrimSpace(tsProp.Meta["fixed_interval"])
	if dsFI == "" {
		return dh, false
	}
	fieldName := strings.TrimSpace(dh.Field)
	if fieldName == "" {
		fieldName = "@timestamp"
	}
	if fieldName != "@timestamp" {
		return dh, false
	}
	dsIntervalMs := (&esast.DateHistogramAggSpec{FixedInterval: dsFI}).EffectiveIntervalMs()
	if dsIntervalMs <= 0 {
		return dh, false
	}
	tzRaw := strings.TrimSpace(dh.TimeZone)
	var refTzOffMs int64
	if tzRaw != "" && tzRaw != "Z" && !strings.EqualFold(tzRaw, "UTC") {
		loc, fixedOffMs, isFixed, err := esast.ParseESTimeZone(tzRaw)
		if err != nil || loc == nil {
			return dh, false
		}
		refTzOffMs = fixedOffMs
		if !isFixed {
			_, offSec := time.Unix(0, 0).In(loc).Zone()
			refTzOffMs = int64(offSec) * 1000
		}
	}
	userOffMs := dh.EffectiveOffsetMs()
	shift := refTzOffMs - userOffMs
	rem := ((shift % dsIntervalMs) + dsIntervalMs) % dsIntervalMs
	if rem == 0 {
		return dh, false
	}
	cp := *dh
	newOffMs := userOffMs + rem
	cp.Offset = fmt.Sprintf("%+dms", newOffMs)
	return &cp, true
}

func emptyBoxplotFillValueR66(idxSchema *schema.IndexSchema, docLookup func(string) *HitRow) any {
	if idxSchema != nil && idxSchema.ES8Mode {
		return "NaN"
	}
	if docLookup != nil {
		if scopeH := docLookup(r63DocLookupScopeSentinel); scopeH != nil && scopeH.SearchScope != nil && scopeH.SearchScope.srv != nil && scopeH.SearchScope.srv.isES8Mode(nil) {
			return "NaN"
		}
	}
	return nil
}

type histBucketBudgetR67 struct {
	remaining int
	max       int
	exceeded  bool
}

func newHistBucketBudgetR67(maxBuckets int) *histBucketBudgetR67 {
	return &histBucketBudgetR67{
		remaining: maxBuckets,
		max:       maxBuckets,
	}
}

func (b *histBucketBudgetR67) consume(n int) bool {
	if b == nil || b.max <= 0 {
		return true
	}
	if b.exceeded || b.remaining < n {
		b.exceeded = true
		return false
	}
	b.remaining -= n
	return true
}

func (b *histBucketBudgetR67) err() error {
	if b == nil || !b.exceeded {
		return nil
	}
	return fmt.Errorf(
		"all_shards_failed|too_many_buckets_exception|Trying to create too many buckets. Must be less than or equal to: [%d] but this number of buckets was exceeded. This limit can be set by changing the [search.max_buckets] cluster level setting",
		b.max,
	)
}

var activeHistBudgetsR67 sync.Map // map[*activeSearchScope]*histBucketBudgetR67

func histBudgetFromDocLookupR67(docLookup func(string) *HitRow) *histBucketBudgetR67 {
	sc := scopeFromDocLookupR63(docLookup)
	if sc == nil {
		return nil
	}
	if v, ok := activeHistBudgetsR67.Load(sc); ok {
		b, _ := v.(*histBucketBudgetR67)
		return b
	}
	return nil
}

func synthesizeDateHistogramBucketsWithBudgetR67(rows []AggRow, spec *esast.DateHistogramAggSpec, budget *histBucketBudgetR67) []AggRow {
	if spec != nil && spec.EffectiveCalendarUnit() == "" {
		tzRaw := strings.TrimSpace(spec.TimeZone)
		if tzRaw != "" && tzRaw != "Z" && !strings.EqualFold(tzRaw, "UTC") {
			if loc, _, isFixed, err := esast.ParseESTimeZone(tzRaw); err == nil && loc != nil && !isFixed {
				return synthesizeFixedTZDateHistogramBucketsWithBudgetR67(rows, spec, loc, budget)
			}
		}
	}
	return synthesizeDateHistogramBucketsBoundedR67(rows, spec, budget)
}

func synthesizeDateHistogramBucketsBoundedR67(rows []AggRow, spec *esast.DateHistogramAggSpec, budget *histBucketBudgetR67) []AggRow {
	if spec == nil {
		return rows
	}
	nowUTC := time.Now().UTC()
	var hardMin, hardMax int64
	hasHardMin, hasHardMax := false, false
	if spec.HardBounds != nil {
		if spec.HardBounds.Min != nil {
			if ms, ok := parseDateHistogramBoundMsRound59(spec.HardBounds.Min, spec, nowUTC, false); ok {
				hardMin = floorDateHistogramBucketMillisRound59(ms, spec)
				hasHardMin = true
			}
		}
		if spec.HardBounds.Max != nil {
			if ms, ok := parseDateHistogramBoundMsRound59(spec.HardBounds.Max, spec, nowUTC, true); ok {
				hardMax = floorDateHistogramBucketMillisRound59(ms, spec)
				hasHardMax = true
			}
		}
	}
	if hasHardMin || hasHardMax {
		filtered := make([]AggRow, 0, len(rows))
		for _, r := range rows {
			k, err := strconv.ParseInt(r.BucketKey, 10, 64)
			if err != nil {
				continue
			}
			if (hasHardMin && k < hardMin) || (hasHardMax && k > hardMax) {
				continue
			}
			filtered = append(filtered, r)
		}
		rows = filtered
	}
	if spec.MinDocCount != nil && *spec.MinDocCount > 0 {
		minCnt := int64(*spec.MinDocCount)
		filtered := make([]AggRow, 0, len(rows))
		for _, r := range rows {
			if r.effectiveCount() >= minCnt {
				filtered = append(filtered, r)
			}
		}
		return filtered
	}
	byKey := make(map[int64]AggRow, len(rows))
	var minKey, maxKey int64
	hasMinKey, hasMaxKey := false, false
	for _, r := range rows {
		if k, err := strconv.ParseInt(r.BucketKey, 10, 64); err == nil {
			byKey[k] = r
			if !hasMinKey || k < minKey {
				minKey = k
				hasMinKey = true
			}
			if !hasMaxKey || k > maxKey {
				maxKey = k
				hasMaxKey = true
			}
		}
	}
	if spec.ExtendedBounds != nil {
		if spec.ExtendedBounds.Min != nil {
			if ms, ok := parseDateHistogramBoundMsRound59(spec.ExtendedBounds.Min, spec, nowUTC, false); ok {
				extMin := floorDateHistogramExtendedBoundMillisRound66(ms, spec)
				if !hasMinKey || extMin < minKey {
					minKey = extMin
					hasMinKey = true
				}
			}
		}
		if spec.ExtendedBounds.Max != nil {
			if ms, ok := parseDateHistogramBoundMsRound59(spec.ExtendedBounds.Max, spec, nowUTC, true); ok {
				extMax := floorDateHistogramExtendedBoundMillisRound66(ms, spec)
				if !hasMaxKey || extMax > maxKey {
					maxKey = extMax
					hasMaxKey = true
				}
			}
		}
	}
	hasObserved := hasMinKey && hasMaxKey
	if !hasObserved && hasHardMin && hasHardMax {
		minKey = hardMin
		maxKey = hardMax
		hasObserved = true
	}
	if hasHardMin && (!hasObserved || minKey < hardMin) {
		minKey = hardMin
	}
	if hasHardMax && (!hasObserved || maxKey > hardMax) {
		maxKey = hardMax
	}
	if !hasObserved || maxKey < minKey {
		return rows
	}

	const maxSynthesizedBuckets = 100001
	var out []AggRow
	for k := minKey; k <= maxKey && len(out) < maxSynthesizedBuckets; {
		if !budget.consume(1) {
			return out
		}
		if existing, ok := byKey[k]; ok {
			out = append(out, existing)
		} else {
			out = append(out, AggRow{
				BucketKey: strconv.FormatInt(k, 10),
				DocCount:  0,
				Value:     0,
			})
		}
		nextK := stepDateHistogramBucketMillisRound59(k, spec)
		if nextK <= k {
			break
		}
		k = nextK
	}
	return out
}

const (
	maxUnmergedDocsPerIndexR67  = 1000
	maxUnmergedBytesPerIndexR67 = 16 * 1024 * 1024
	maxUnmergedTotalBytesR67    = 64 * 1024 * 1024
)

type unmergedOverwrittenItemR97 struct {
	indexName string
	rawSrc    []byte
}

func (s *Server) clearUnmergedOverwrittenSourcesLockedR97(indexName string) {
	if s == nil || indexName == "" {
		return
	}
	if b := s.unmergedDeletedBytes[indexName]; b > 0 {
		s.unmergedTotalBytes -= b
		if s.unmergedTotalBytes < 0 {
			s.unmergedTotalBytes = 0
		}
	}
	delete(s.unmergedDeletedSources, indexName)
	delete(s.unmergedDeletedBytes, indexName)
	if len(s.unmergedDeletedOrder) > 0 {
		dst := s.unmergedDeletedOrder[:0]
		for _, name := range s.unmergedDeletedOrder {
			if name != indexName {
				dst = append(dst, name)
			}
		}
		for i := len(dst); i < len(s.unmergedDeletedOrder); i++ {
			s.unmergedDeletedOrder[i] = ""
		}
		if cap(dst) > 2*len(dst) && len(dst) > 0 {
			compacted := make([]string, len(dst))
			copy(compacted, dst)
			s.unmergedDeletedOrder = compacted
		} else {
			s.unmergedDeletedOrder = dst
		}
	}
}

func (s *Server) recordUnmergedOverwrittenSourceLockedR97(indexName string, rawSrc []byte) {
	if indexName == "" || len(bytes.TrimSpace(rawSrc)) == 0 {
		return
	}
	cpLen := int64(len(rawSrc))
	if cpLen > maxUnmergedBytesPerIndexR67 {
		return
	}
	cp := append([]byte(nil), rawSrc...)
	if s.unmergedDeletedSources == nil {
		s.unmergedDeletedSources = make(map[string][][]byte)
	}
	if s.unmergedDeletedBytes == nil {
		s.unmergedDeletedBytes = make(map[string]int64)
	}
	// Enforce per-index doc count and byte caps with FIFO eviction (zero evicted slots).
	idxList := s.unmergedDeletedSources[indexName]
	idxEvicted := 0
	for len(idxList) > 0 && (len(idxList) >= maxUnmergedDocsPerIndexR67 || s.unmergedDeletedBytes[indexName]+cpLen > maxUnmergedBytesPerIndexR67) {
		evictedLen := int64(len(idxList[0]))
		idxList[0] = nil
		idxList = idxList[1:]
		idxEvicted++
		s.unmergedDeletedBytes[indexName] -= evictedLen
		s.unmergedTotalBytes -= evictedLen
	}
	if idxEvicted > 0 && cap(idxList) > 2*len(idxList) {
		compacted := make([][]byte, len(idxList))
		copy(compacted, idxList)
		idxList = compacted
	}
	s.unmergedDeletedSources[indexName] = idxList

	// Enforce global total cap across all indices with FIFO eviction (zero evicted slots).
	for s.unmergedTotalBytes+cpLen > maxUnmergedTotalBytesR67 && len(s.unmergedDeletedOrder) > 0 {
		oldestIdx := s.unmergedDeletedOrder[0]
		s.unmergedDeletedOrder[0] = ""
		s.unmergedDeletedOrder = s.unmergedDeletedOrder[1:]
		oList := s.unmergedDeletedSources[oldestIdx]
		if len(oList) == 0 {
			continue
		}
		evictedLen := int64(len(oList[0]))
		oList[0] = nil
		oList = oList[1:]
		if len(oList) == 0 {
			delete(s.unmergedDeletedSources, oldestIdx)
		} else {
			if cap(oList) > 2*len(oList) {
				compacted := make([][]byte, len(oList))
				copy(compacted, oList)
				oList = compacted
			}
			s.unmergedDeletedSources[oldestIdx] = oList
		}
		s.unmergedDeletedBytes[oldestIdx] -= evictedLen
		if s.unmergedDeletedBytes[oldestIdx] <= 0 {
			delete(s.unmergedDeletedBytes, oldestIdx)
		}
		s.unmergedTotalBytes -= evictedLen
	}

	s.unmergedDeletedSources[indexName] = append(s.unmergedDeletedSources[indexName], cp)
	s.unmergedDeletedBytes[indexName] += cpLen
	s.unmergedTotalBytes += cpLen
	s.unmergedDeletedOrder = append(s.unmergedDeletedOrder, indexName)

	// Keep order slice bounded and compacted so stale entries never leak unboundedly.
	totalLive := 0
	for _, l := range s.unmergedDeletedSources {
		totalLive += len(l)
	}
	if len(s.unmergedDeletedOrder) > totalLive*2+1024 {
		remaining := make(map[string]int, len(s.unmergedDeletedSources))
		for k, l := range s.unmergedDeletedSources {
			remaining[k] = len(l)
		}
		compacted := make([]string, 0, totalLive)
		for i := len(s.unmergedDeletedOrder) - 1; i >= 0; i-- {
			k := s.unmergedDeletedOrder[i]
			if remaining[k] > 0 {
				remaining[k]--
				compacted = append(compacted, k)
			}
		}
		for i, j := 0, len(compacted)-1; i < j; i, j = i+1, j-1 {
			compacted[i], compacted[j] = compacted[j], compacted[i]
		}
		s.unmergedDeletedOrder = compacted
	} else if cap(s.unmergedDeletedOrder) > 2*len(s.unmergedDeletedOrder) && len(s.unmergedDeletedOrder) > 1024 {
		compacted := make([]string, len(s.unmergedDeletedOrder))
		copy(compacted, s.unmergedDeletedOrder)
		s.unmergedDeletedOrder = compacted
	}
}

func (s *Server) recordUnmergedOverwrittenSourcesBatchR97(items []unmergedOverwrittenItemR97) {
	if s == nil || len(items) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range items {
		s.recordUnmergedOverwrittenSourceLockedR97(it.indexName, it.rawSrc)
	}
}

func (s *Server) recordUnmergedOverwrittenSourceR66(indexName string, rawSrc []byte) {
	if s == nil || indexName == "" || len(bytes.TrimSpace(rawSrc)) == 0 {
		return
	}
	if int64(len(rawSrc)) > maxUnmergedBytesPerIndexR67 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordUnmergedOverwrittenSourceLockedR97(indexName, rawSrc)
}

func (s *Server) getUnmergedOverwrittenSourcesR66(indexName string) [][]byte {
	if s == nil || indexName == "" {
		return nil
	}
	s.mu.RLock()
	list := s.unmergedDeletedSources[indexName]
	var out [][]byte
	if len(list) > 0 {
		out = make([][]byte, len(list))
		copy(out, list)
	}
	s.mu.RUnlock()
	return out
}

func floorDateHistogramBucketFixedTZAwareR66(ms int64, spec *esast.DateHistogramAggSpec) int64 {
	if spec != nil && spec.EffectiveCalendarUnit() == "" {
		tzRaw := strings.TrimSpace(spec.TimeZone)
		if tzRaw != "" && tzRaw != "Z" && !strings.EqualFold(tzRaw, "UTC") {
			if loc, _, isFixed, err := esast.ParseESTimeZone(tzRaw); err == nil && loc != nil && !isFixed {
				intervalMs := spec.EffectiveIntervalMs()
				if intervalMs <= 0 {
					intervalMs = 86400000
				}
				offsetMs := spec.EffectiveOffsetMs()
				_, offSec := time.UnixMilli(ms).In(loc).Zone()
				wallShifted := ms + int64(offSec)*1000 - offsetMs
				flooredWall := int64(math.Floor(float64(wallShifted)/float64(intervalMs)))*intervalMs + offsetMs
				wt := time.UnixMilli(flooredWall).UTC()
				resolved := adjustWallTimeInLocRound59(wt.Year(), wt.Month(), wt.Day(), wt.Hour(), wt.Minute(), wt.Second(), loc)
				return resolved.UnixMilli() + int64(wt.Nanosecond()/1e6)
			}
		}
	}
	return floorDateHistogramBucketMillisRound59(ms, spec)
}

func synthesizeFixedTZDateHistogramBucketsWithBudgetR67(rows []AggRow, spec *esast.DateHistogramAggSpec, loc *time.Location, budget *histBucketBudgetR67) []AggRow {
	nowUTC := time.Now().UTC()
	var hardMin, hardMax int64
	hasHardMin, hasHardMax := false, false
	if spec.HardBounds != nil {
		if spec.HardBounds.Min != nil {
			if ms, ok := parseDateHistogramBoundMsRound59(spec.HardBounds.Min, spec, nowUTC, false); ok {
				hardMin = floorDateHistogramBucketFixedTZAwareR66(ms, spec)
				hasHardMin = true
			}
		}
		if spec.HardBounds.Max != nil {
			if ms, ok := parseDateHistogramBoundMsRound59(spec.HardBounds.Max, spec, nowUTC, true); ok {
				hardMax = floorDateHistogramBucketFixedTZAwareR66(ms, spec)
				hasHardMax = true
			}
		}
	}
	if hasHardMin || hasHardMax {
		filtered := make([]AggRow, 0, len(rows))
		for _, r := range rows {
			k, err := strconv.ParseInt(r.BucketKey, 10, 64)
			if err != nil {
				continue
			}
			if (hasHardMin && k < hardMin) || (hasHardMax && k > hardMax) {
				continue
			}
			filtered = append(filtered, r)
		}
		rows = filtered
	}
	if spec.MinDocCount != nil && *spec.MinDocCount > 0 {
		minCnt := int64(*spec.MinDocCount)
		filtered := make([]AggRow, 0, len(rows))
		for _, r := range rows {
			if r.effectiveCount() >= minCnt {
				filtered = append(filtered, r)
			}
		}
		return filtered
	}
	byKey := make(map[int64]AggRow, len(rows))
	observedKeys := make([]int64, 0, len(rows))
	var minKey, maxKey int64
	hasMinKey, hasMaxKey := false, false
	for _, r := range rows {
		if k, err := strconv.ParseInt(r.BucketKey, 10, 64); err == nil {
			byKey[k] = r
			observedKeys = append(observedKeys, k)
			if !hasMinKey || k < minKey {
				minKey = k
				hasMinKey = true
			}
			if !hasMaxKey || k > maxKey {
				maxKey = k
				hasMaxKey = true
			}
		}
	}
	sort.Slice(observedKeys, func(i, j int) bool { return observedKeys[i] < observedKeys[j] })
	if spec.ExtendedBounds != nil {
		if spec.ExtendedBounds.Min != nil {
			if ms, ok := parseDateHistogramBoundMsRound59(spec.ExtendedBounds.Min, spec, nowUTC, false); ok {
				extMin := floorDateHistogramBucketFixedTZAwareR66(ms, spec)
				if !hasMinKey || extMin < minKey {
					minKey = extMin
					hasMinKey = true
				}
			}
		}
		if spec.ExtendedBounds.Max != nil {
			if ms, ok := parseDateHistogramBoundMsRound59(spec.ExtendedBounds.Max, spec, nowUTC, true); ok {
				extMax := floorDateHistogramBucketFixedTZAwareR66(ms, spec)
				if !hasMaxKey || extMax > maxKey {
					maxKey = extMax
					hasMaxKey = true
				}
			}
		}
	}
	hasObserved := hasMinKey && hasMaxKey
	if !hasObserved && hasHardMin && hasHardMax {
		minKey = hardMin
		maxKey = hardMax
		hasObserved = true
	}
	if hasHardMin && (!hasObserved || minKey < hardMin) {
		minKey = hardMin
	}
	if hasHardMax && (!hasObserved || maxKey > hardMax) {
		maxKey = hardMax
	}
	if !hasObserved || maxKey < minKey {
		return rows
	}
	intervalMs := spec.EffectiveIntervalMs()
	if intervalMs <= 0 {
		intervalMs = 86400000
	}
	stepFixedTZ := func(k int64) int64 {
		_, offSec := time.UnixMilli(k).In(loc).Zone()
		nextWallMs := k + int64(offSec)*1000 + intervalMs
		wt := time.UnixMilli(nextWallMs).UTC()
		cand := adjustWallTimeInLocRound59(wt.Year(), wt.Month(), wt.Day(), wt.Hour(), wt.Minute(), wt.Second(), loc).UnixMilli() + int64(wt.Nanosecond()/1e6)
		if cand <= k {
			cand = k + intervalMs
		}
		nextK := floorDateHistogramBucketFixedTZAwareR66(cand, spec)
		if nextK <= k {
			return k + intervalMs
		}
		return nextK
	}
	const maxSynthesizedBuckets = 100001
	var out []AggRow
	obsIdx := 0
	for k := minKey; k <= maxKey && len(out) < maxSynthesizedBuckets; {
		if !budget.consume(1) {
			return out
		}
		for obsIdx < len(observedKeys) && observedKeys[obsIdx] < k {
			if !budget.consume(1) {
				return out
			}
			okK := observedKeys[obsIdx]
			if okK >= minKey && okK <= maxKey {
				out = append(out, byKey[okK])
			}
			obsIdx++
		}
		if obsIdx < len(observedKeys) && observedKeys[obsIdx] == k {
			obsIdx++
		}
		if existing, ok := byKey[k]; ok {
			out = append(out, existing)
		} else {
			out = append(out, AggRow{
				BucketKey: strconv.FormatInt(k, 10),
				DocCount:  0,
				Value:     0,
			})
		}
		nextK := stepFixedTZ(k)
		if nextK <= k {
			break
		}
		k = nextK
	}
	return out
}

func clampFloatToInt64StepR67(v float64) int64 {
	if math.IsNaN(v) {
		return 0
	}
	if v >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	if v <= float64(math.MinInt64) {
		return math.MinInt64
	}
	return int64(v)
}

func synthesizeHistogramBucketsWithBudgetR67(rows []AggRow, spec *esast.HistogramAggSpec, budget *histBucketBudgetR67) []AggRow {
	if spec == nil {
		return rows
	}
	interval := spec.Interval
	if math.IsNaN(interval) || math.IsInf(interval, 0) || interval <= 0 {
		interval = 1.0
	}
	offset := spec.Offset
	if math.IsNaN(offset) || math.IsInf(offset, 0) {
		offset = 0
	}
	var hardMin, hardMax float64
	hasHardMin, hasHardMax := false, false
	if spec.HardBounds != nil {
		if spec.HardBounds.Min != nil {
			if f, ok := parseFiniteFloat(fmt.Sprintf("%v", spec.HardBounds.Min)); ok {
				hardMin = math.Round((math.Floor((f-offset)/interval+1e-9)*interval+offset)*1e12) / 1e12
				hasHardMin = true
			}
		}
		if spec.HardBounds.Max != nil {
			if f, ok := parseFiniteFloat(fmt.Sprintf("%v", spec.HardBounds.Max)); ok {
				hardMax = math.Round((math.Floor((f-offset)/interval+1e-9)*interval+offset)*1e12) / 1e12
				hasHardMax = true
			}
		}
	}
	for i := range rows {
		if isExactLargeHistIntR65(rows[i].BucketKey) {
			continue
		}
		if k, ok := parseFiniteFloat(rows[i].BucketKey); ok {
			k = roundHistFloatKeyR65(k)
			rows[i].BucketKey = strconv.FormatFloat(k, 'f', -1, 64)
		}
	}
	if hasHardMin || hasHardMax {
		filtered := rows[:0]
		for _, r := range rows {
			k, ok := parseFiniteFloat(r.BucketKey)
			if !ok {
				continue
			}
			if (hasHardMin && k < hardMin) || (hasHardMax && k > hardMax) {
				continue
			}
			filtered = append(filtered, r)
		}
		rows = filtered
	}
	// Elasticsearch `histogram` defaults `min_doc_count` to `0`, synthesizing empty buckets
	// between min and max keys unless `min_doc_count > 0` is explicitly requested.
	if spec.MinDocCount != nil && *spec.MinDocCount > 0 {
		minCnt := int64(*spec.MinDocCount)
		filtered := make([]AggRow, 0, len(rows))
		for _, r := range rows {
			if r.effectiveCount() >= minCnt {
				filtered = append(filtered, r)
			}
		}
		return filtered
	}

	byKey := make(map[string]AggRow, len(rows))
	byStep := make(map[int64]AggRow, len(rows))
	var minKey, maxKey float64
	hasMin, hasMax := false, false
	var exactMinStep, exactMaxStep int64
	hasExactSteps := false
	isIntStep := interval == math.Trunc(interval) && offset == math.Trunc(offset)
	var bigInterval, bigOffset *big.Int
	if isIntStep {
		if bi, okBI := new(big.Int).SetString(strconv.FormatFloat(interval, 'f', 0, 64), 10); okBI {
			bigInterval = bi
		}
		if bo, okBO := new(big.Int).SetString(strconv.FormatFloat(offset, 'f', 0, 64), 10); okBO {
			bigOffset = bo
		}
	}
	for _, r := range rows {
		if k, ok := parseFiniteFloat(r.BucketKey); ok {
			normKey := r.BucketKey
			if !isExactLargeHistIntR65(r.BucketKey) {
				k = roundHistFloatKeyR65(k)
				normKey = strconv.FormatFloat(k, 'f', -1, 64)
				r.BucketKey = normKey
			}
			byKey[normKey] = r
			step := clampFloatToInt64StepR67(math.Round((k - offset) / interval))
			if bigInterval != nil && bigOffset != nil && isExactLargeHistIntR65(r.BucketKey) && interval < 9007199254740992 {
				if bkBig, okBK := new(big.Int).SetString(strings.TrimSpace(r.BucketKey), 10); okBK {
					num := new(big.Int).Sub(bkBig, bigOffset)
					stepBig := new(big.Int).Div(num, bigInterval)
					if stepBig.IsInt64() {
						step = stepBig.Int64()
						if !hasExactSteps || step < exactMinStep {
							exactMinStep = step
						}
						if !hasExactSteps || step > exactMaxStep {
							exactMaxStep = step
						}
						hasExactSteps = true
					}
				}
			}
			byStep[step] = r
			if !hasMin || k < minKey {
				minKey = k
				hasMin = true
			}
			if !hasMax || k > maxKey {
				maxKey = k
				hasMax = true
			}
		}
	}
	if spec.ExtendedBounds != nil {
		if spec.ExtendedBounds.Min != nil {
			if f, ok := parseFiniteFloat(fmt.Sprintf("%v", spec.ExtendedBounds.Min)); ok {
				extMin := roundHistFloatKeyR65(math.Floor((f-offset)/interval+1e-9)*interval + offset)
				if !hasMin || extMin < minKey {
					minKey = extMin
					hasMin = true
				}
			}
		}
		if spec.ExtendedBounds.Max != nil {
			if f, ok := parseFiniteFloat(fmt.Sprintf("%v", spec.ExtendedBounds.Max)); ok {
				extMax := roundHistFloatKeyR65(math.Floor((f-offset)/interval+1e-9)*interval + offset)
				if !hasMax || extMax > maxKey {
					maxKey = extMax
					hasMax = true
				}
			}
		}
	}
	if !hasMin && !hasMax && hasHardMin && hasHardMax {
		minKey = hardMin
		maxKey = hardMax
		hasMin, hasMax = true, true
	}
	if hasHardMin && (!hasMin || minKey < hardMin) {
		minKey = hardMin
	}
	if hasHardMax && (!hasMax || maxKey > hardMax) {
		maxKey = hardMax
	}
	if !hasMin || !hasMax || maxKey < minKey {
		return rows
	}

	startStep := clampFloatToInt64StepR67(math.Round((minKey - offset) / interval))
	endStep := clampFloatToInt64StepR67(math.Round((maxKey - offset) / interval))
	if hasExactSteps {
		if exactMinStep < startStep {
			startStep = exactMinStep
		}
		if exactMaxStep > endStep {
			endStep = exactMaxStep
		}
	}
	const maxSynthesizedBuckets = 100001
	var out []AggRow
	for step := startStep; step <= endStep && len(out) < maxSynthesizedBuckets; step++ {
		if !budget.consume(1) {
			return out
		}
		if existing, ok := byStep[step]; ok {
			out = append(out, existing)
			if step == math.MaxInt64 {
				break
			}
			continue
		}
		k := roundHistFloatKeyR65(float64(step)*interval + offset)
		normKey := strconv.FormatFloat(k, 'f', -1, 64)
		if bigInterval != nil && bigOffset != nil && math.Abs(float64(step)*interval+offset) >= 9007199254740992 {
			val := new(big.Int).Mul(big.NewInt(step), bigInterval)
			val.Add(val, bigOffset)
			normKey = val.String()
		}
		if existing, ok := byKey[normKey]; ok {
			out = append(out, existing)
		} else {
			out = append(out, AggRow{
				BucketKey: normKey,
				DocCount:  0,
				Value:     0,
			})
		}
		if step == math.MaxInt64 {
			break
		}
	}
	return out
}

func splitCompositeBucketKey(s string) []string {
	if strings.Contains(s, "\x1f") {
		return strings.Split(s, "\x1f")
	}
	if strings.Contains(s, "\\x1f") {
		return strings.Split(s, "\\x1f")
	}
	return []string{s}
}

func trimSubAggBucketPrefix(bucketKey, parentBucketKey string) (string, bool) {
	for _, sep := range []string{"\x1f", "\\x1f"} {
		prefix := parentBucketKey + sep
		if strings.HasPrefix(bucketKey, prefix) {
			return strings.TrimPrefix(bucketKey, prefix), true
		}
	}
	return "", false
}

func buildTopHitsEnvelope(
	defaultIndex string,
	rows []AggRow,
	spec *esast.TopHitsAggSpec,
	bucketDocCount int64,
	docLookup func(string) *HitRow,
) map[string]any {
	topHitsList := buildTopHitsList(defaultIndex, rows, spec, docLookup)
	thTotal := bucketDocCount
	if int64(len(topHitsList)) > thTotal {
		thTotal = int64(len(topHitsList))
	}
	trackScores := spec.TrackScores != nil && *spec.TrackScores
	nullifyScore := len(spec.Sort) > 0 && !sortSpecsUseScore(spec.Sort) && !trackScores
	var maxScoreAny any
	if !nullifyScore && len(topHitsList) > 0 {
		var best float64
		hasScore := false
		for _, hm := range topHitsList {
			if sc, ok := toFloat64(hm["_score"]); ok {
				if !hasScore || sc > best {
					best = sc
					hasScore = true
				}
			}
		}
		if hasScore {
			maxScoreAny = best
		}
	}
	return map[string]any{
		"hits": map[string]any{
			"total":     map[string]any{"value": thTotal, "relation": "eq"},
			"max_score": maxScoreAny,
			"hits":      topHitsList,
		},
	}
}

func buildTopHitsList(
	defaultIndex string,
	rows []AggRow,
	spec *esast.TopHitsAggSpec,
	docLookup func(string) *HitRow,
) []map[string]any {
	from := spec.EffectiveFrom()
	limit := spec.EffectiveSize()
	type candidate struct {
		docID string
		hit   *HitRow
	}
	candidates := make([]candidate, 0, len(rows))
	seenDocID := make(map[string]bool, len(rows))
	var fallbackSchema *schema.IndexSchema
	var searchQuery *esast.Query
	for _, r := range rows {
		var h *HitRow
		if docLookup != nil {
			h = docLookup(r.BucketKey)
		}
		if h != nil {
			if fallbackSchema == nil && h.Schema != nil {
				fallbackSchema = h.Schema
			}
			if searchQuery == nil && h.Query != nil {
				searchQuery = h.Query
			}
		}
		docID := r.BucketKey
		var hitIdx string
		if sep := strings.LastIndex(docID, "\x1f"); sep >= 0 {
			docID = docID[sep+1:]
		}
		if nul := strings.IndexByte(docID, '\x00'); nul >= 0 {
			hitIdx = docID[:nul]
			docID = docID[nul+1:]
		}
		if h != nil && h.Index != "" {
			hitIdx = h.Index
		}
		dedupKey := hitIdx + "\x00" + docID
		if seenDocID[dedupKey] {
			continue
		}
		seenDocID[dedupKey] = true
		candidates = append(candidates, candidate{docID: docID, hit: h})
	}
	if len(candidates) > 1 && len(spec.Sort) > 0 {
		sort.SliceStable(candidates, func(i, j int) bool {
			var ha, hb HitRow
			ha.ID = candidates[i].docID
			hb.ID = candidates[j].docID
			sa, sb := fallbackSchema, fallbackSchema
			if candidates[i].hit != nil {
				ha = *candidates[i].hit
				if ha.Schema != nil {
					sa = ha.Schema
				}
			}
			if candidates[j].hit != nil {
				hb = *candidates[j].hit
				if hb.Schema != nil {
					sb = hb.Schema
				}
			}
			if cmp := compareHitRowsBySortWithSchemas(ha, hb, spec.Sort, sa, sb); cmp != 0 {
				return cmp < 0
			}
			return ha.ID < hb.ID
		})
	} else if len(candidates) > 1 {
		sort.SliceStable(candidates, func(i, j int) bool {
			var sa, sb float64
			if candidates[i].hit != nil {
				sa = candidates[i].hit.Score
			}
			if candidates[j].hit != nil {
				sb = candidates[j].hit.Score
			}
			if sa != sb {
				return sa > sb
			}
			return candidates[i].docID < candidates[j].docID
		})
	}
	if from > 0 {
		if from >= len(candidates) {
			candidates = nil
		} else {
			candidates = candidates[from:]
		}
	}
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	trackScores := spec.TrackScores != nil && *spec.TrackScores
	nullifyScore := len(spec.Sort) > 0 && !sortSpecsUseScore(spec.Sort) && !trackScores
	thScope := scopeFromDocLookupR63(docLookup)
	fieldSpecs := spec.EffectiveFieldSpecs()
	var inheritedRuntimeMappings map[string]esast.FieldProperty
	if thScope != nil && thScope.searchReq != nil {
		inheritedRuntimeMappings = thScope.searchReq.RuntimeMappings
		if len(fieldSpecs) == 0 && len(spec.DocvalueFields) == 0 && spec.StoredFields == nil && len(thScope.searchReq.Fields) > 0 {
			fieldSpecs = thScope.searchReq.Fields
		}
	}
	var syntheticReq *esast.SearchRequest
	if len(fieldSpecs) > 0 || len(spec.DocvalueFields) > 0 || spec.StoredFields != nil {
		syntheticReq = &esast.SearchRequest{
			Fields:          fieldSpecs,
			DocvalueFields:  spec.DocvalueFields,
			StoredFields:    spec.StoredFields,
			RuntimeMappings: inheritedRuntimeMappings,
		}
	}
	topHitsFlags := extractTopHitsFlagsFromScopeR63(thScope)
	topHitsList := make([]map[string]any, 0, len(candidates))
	for _, c := range candidates {
		hitIdx := defaultIndex
		if c.hit != nil && c.hit.Index != "" {
			hitIdx = c.hit.Index
		}
		var scoreAny any = 1.0
		if c.hit != nil && (c.hit.Score != 0 || c.hit.Query != nil) {
			scoreAny = c.hit.Score
		}
		if nullifyScore {
			scoreAny = nil
		}
		hitMap := map[string]any{
			"_index": hitIdx,
			"_type":  "_doc",
			"_id":    c.docID,
			"_score": scoreAny,
		}
		if c.hit != nil {
			if c.hit.Routing != "" {
				hitMap["_routing"] = c.hit.Routing
			}
			cSchema := c.hit.Schema
			if cSchema == nil {
				cSchema = fallbackSchema
			}
			if topHitsFlags.version {
				ver := c.hit.Version
				if ver <= 0 {
					ver = 1
				}
				hitMap["_version"] = ver
			}
			if topHitsFlags.seqNoPrimaryTerm {
				seqNo := c.hit.SeqNo
				if !c.hit.HasSeqNo {
					if c.hit.Version > 0 {
						seqNo = c.hit.Version - 1
					} else {
						seqNo = 0
					}
				}
				hitMap["_seq_no"] = seqNo
				hitMap["_primary_term"] = 1
			}
			if topHitsFlags.explain {
				hitMap["_explanation"] = buildSearchHitExplanationR62Search(hitIdx, *c.hit, cSchema, &esast.SearchRequest{Query: searchQuery})
			}
			if (spec.Source == nil || !spec.Source.Disabled) && (!spec.HasStoredFieldsNone() || spec.Source != nil) {
				srcBytesForTopHit := c.hit.Source
				if len(srcBytesForTopHit) == 0 {
					srcBytesForTopHit = c.hit.EffectiveSource()
				}
				if cSchema != nil && cSchema.SyntheticSource {
					srcBytesForTopHit = reconstructHitSyntheticSourceR61Search(srcBytesForTopHit, cSchema)
				}
				if filteredSrc, ok := filterDocumentSourceRound59(srcBytesForTopHit, cSchema, spec.Source); ok {
					hitMap["_source"] = filteredSrc
				}
			}
			if len(spec.Sort) > 0 {
				hitMap["sort"] = extractHitSortValues(*c.hit, spec.Sort, cSchema)
			}
			if syntheticReq != nil {
				hitCopy := *c.hit
				if hitCopy.SearchScope == nil {
					hitCopy.SearchScope = thScope
				}
				if fm, fSt, _, _ := extractUnifiedFieldsR61Search(hitCopy, hitIdx, syntheticReq, cSchema, nil); fSt == 0 && len(fm) > 0 {
					hitMap["fields"] = fm
				} else if fmLegacy := extractHitFieldsMap(hitCopy, hitIdx, syntheticReq, cSchema); len(fmLegacy) > 0 {
					hitMap["fields"] = fmLegacy
				}
			}
			if searchQuery != nil && queryHasNamedClauses(searchQuery) {
				docForMQ := decodeHitDocMapRound60(*c.hit)
				if docForMQ == nil {
					docForMQ = map[string]any{}
				}
				docForMQ["__meta_id"] = c.hit.ID
				if matchedNames := collectMatchedQueryNamesForSearch(cSchema, docForMQ, searchQuery, nil, nil); len(matchedNames) > 0 {
					hitMap["matched_queries"] = matchedNames
				}
			}
			if len(spec.ScriptFields) > 0 {
				if sfm := evalHitScriptFields(*c.hit, spec.ScriptFields, cSchema); len(sfm) > 0 {
					fm, _ := hitMap["fields"].(map[string][]any)
					if fm == nil {
						fm = make(map[string][]any, len(sfm))
					}
					for k, v := range sfm {
						fm[k] = v
					}
					hitMap["fields"] = fm
				}
			}
			if igFields := extractHitIgnoredFieldsR61Search(*c.hit, cSchema); len(igFields) > 0 {
				hitMap["_ignored"] = igFields
			}
			if spec.Highlight != nil && len(spec.Highlight.Fields) > 0 {
				if hl := buildHighlightMapWithSchema(c.hit.EffectiveSource(), &esast.SearchRequest{Query: searchQuery, Highlight: spec.Highlight}, cSchema); len(hl) > 0 {
					hitMap["highlight"] = hl
				}
			}
		}
		topHitsList = append(topHitsList, hitMap)
	}
	return topHitsList
}

func attachSubAggsToBucketWithSchema(
	indexName string,
	bucketMap map[string]any,
	parentFullKey string,
	parentBucketKey string,
	subAggs map[string]esast.AggSpec,
	bucketsByAgg map[string][]AggRow,
	docLookup func(string) *HitRow,
	idxSchema *schema.IndexSchema,
) {
	attachSubAggsToBucketIndexedWithSchemaR72(indexName, bucketMap, parentFullKey, parentBucketKey, subAggs, bucketsByAgg, nil, docLookup, idxSchema)
}

func attachSubAggsToBucketIndexedWithSchemaR72(
	indexName string,
	bucketMap map[string]any,
	parentFullKey string,
	parentBucketKey string,
	subAggs map[string]esast.AggSpec,
	bucketsByAgg map[string][]AggRow,
	subIdx *subAggBucketIndexR72,
	docLookup func(string) *HitRow,
	idxSchema *schema.IndexSchema,
) {
	bucketDocCount, _ := toInt64(bucketMap["doc_count"])
	if subIdx == nil && len(subAggs) > 0 {
		subIdx = newSubAggBucketIndexR72(bucketsByAgg)
	}
	for subName, subSpec := range subAggs {
		subFullKey := parentFullKey + "." + subName
		subRows := bucketsByAgg[subFullKey]
		switch {
		case subSpec.Cardinality != nil || subSpec.ValueCount != nil:
			var cnt int64
			if r, ok := findSubAggExactRowR72(subRows, subFullKey, parentBucketKey, subIdx); ok {
				cnt = r.effectiveCount()
			}
			bucketMap[subName] = map[string]any{"value": cnt}
		case subSpec.Avg != nil || subSpec.Sum != nil || subSpec.Min != nil || subSpec.Max != nil || subSpec.Rate != nil:
			var val float64
			found := false
			explicitNull := false
			if r, ok := findSubAggExactRowR72(subRows, subFullKey, parentBucketKey, subIdx); ok {
				if r.Weight >= 0 {
					val = r.effectiveValue()
					found = true
				} else {
					explicitNull = true
				}
			}
			if !found && (subSpec.Avg != nil || subSpec.Min != nil || subSpec.Max != nil || (subSpec.Rate != nil && explicitNull)) {
				bucketMap[subName] = map[string]any{"value": nil}
				continue
			}
			subObj := map[string]any{"value": val}
			var subMSpec *esast.MetricAggSpec
			switch {
			case subSpec.Avg != nil:
				subMSpec = subSpec.Avg
			case subSpec.Sum != nil:
				subMSpec = subSpec.Sum
			case subSpec.Min != nil:
				subMSpec = subSpec.Min
			case subSpec.Max != nil:
				subMSpec = subSpec.Max
			}
			if subMSpec != nil && subMSpec.Field != "" {
				b := resolveFieldAcrossDocLookupAndSchemaR65(subMSpec.Field, idxSchema, docLookup)
				if b.ESType == "date" || b.ESType == "date_nanos" {
					fmtS := subMSpec.Format
					if fmtS == "" {
						fmtS = strings.TrimSpace(strings.Split(b.Format, "||")[0])
					}
					subObj["value_as_string"] = formatDateHistogramKeyAsStringRound59(int64(math.Round(val)), &esast.DateHistogramAggSpec{Format: fmtS})
				} else if subMSpec.Format != "" {
					subObj["value_as_string"] = formatHistogramKeyWithPatternR62Search(val, subMSpec.Format)
				}
			}
			bucketMap[subName] = subObj
		case subSpec.ScriptedMetric != nil:
			var smVal any
			foundSM := false
			smCandidates := subIdx.scriptedRows(subFullKey, parentBucketKey)
			for _, r := range smCandidates {
				if lb, rv, _, ok := parseScriptedMetricBucketKey(r.BucketKey); ok && lb == parentBucketKey {
					smVal = rv
					foundSM = true
					break
				}
			}
			if !foundSM {
				smVal, _ = evalScriptedMetricCombineAndReduce(subSpec.ScriptedMetric, nil)
			}
			bucketMap[subName] = map[string]any{"value": smVal}
		case subSpec.EffectiveStats() != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			for _, statKey := range []string{"_stats_count", "_stats_min", "_stats_max", "_stats_avg", "_stats_sum", "_stats_sum_sq", "_stats_std"} {
				statAggKey := subFullKey + "." + statKey
				for _, r := range subIdx.exactRows(statAggKey, parentBucketKey) {
					cp := r
					cp.BucketKey = statKey
					matchingRows = append(matchingRows, cp)
				}
			}
			bucketMap[subName] = buildStatsAggObject(matchingRows, subSpec.ExtendedStats)
		case subSpec.Percentiles != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			seenPct := make(map[string]bool, len(matchingRows))
			for _, r := range matchingRows {
				seenPct[r.BucketKey] = true
			}
			for _, pct := range subSpec.Percentiles.EffectivePercents() {
				pctKey := strconv.FormatFloat(pct, 'f', -1, 64)
				if !strings.Contains(pctKey, ".") {
					pctKey += ".0"
				}
				foundPct := seenPct[pctKey]
				pctAggKey := subFullKey + "." + pctKey
				for _, r := range subIdx.exactRows(pctAggKey, parentBucketKey) {
					cp := r
					cp.BucketKey = pctKey
					matchingRows = append(matchingRows, cp)
					foundPct = true
				}
				if !foundPct {
					matchingRows = append(matchingRows, AggRow{BucketKey: pctKey, Value: 0, Weight: -1})
				}
			}
			if subSpec.Percentiles.Keyed != nil && !*subSpec.Percentiles.Keyed {
				valuesArr := make([]map[string]any, 0, len(matchingRows))
				for _, r := range matchingRows {
					kFloat, _ := parseFiniteFloat(r.BucketKey)
					var valAny any
					if r.Weight >= 0 && bucketDocCount > 0 {
						valAny = r.effectiveValue()
					}
					valuesArr = append(valuesArr, map[string]any{
						"key":   kFloat,
						"value": valAny,
					})
				}
				bucketMap[subName] = map[string]any{"values": valuesArr}
			} else {
				valuesMap := make(map[string]any, len(matchingRows))
				for _, r := range matchingRows {
					if r.Weight >= 0 && bucketDocCount > 0 {
						valuesMap[r.BucketKey] = r.effectiveValue()
					} else {
						valuesMap[r.BucketKey] = nil
					}
				}
				bucketMap[subName] = map[string]any{"values": valuesMap}
			}
		case subSpec.Boxplot != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			for _, pct := range []float64{0.0, 25.0, 50.0, 75.0, 100.0} {
				pctKey := fmt.Sprintf("%.1f", pct)
				pctAggKey := subFullKey + "." + pctKey
				if subIdx != nil {
					for _, r := range subIdx.exactRows(pctAggKey, parentBucketKey) {
						cp := r
						cp.BucketKey = pctKey
						matchingRows = append(matchingRows, cp)
					}
					continue
				}
				for _, r := range bucketsByAgg[pctAggKey] {
					if r.BucketKey == parentBucketKey {
						cp := r
						cp.BucketKey = pctKey
						matchingRows = append(matchingRows, cp)
					}
				}
			}
			hasValidBox := false
			vals := make(map[string]float64, 5)
			for _, r := range matchingRows {
				if r.Weight >= 0 {
					hasValidBox = true
				}
				vals[r.BucketKey] = r.effectiveValue()
			}
			if !hasValidBox || bucketDocCount == 0 {
				emptyVal := emptyBoxplotFillValueR66(idxSchema, docLookup)
				bucketMap[subName] = map[string]any{
					"min":   emptyVal,
					"max":   emptyVal,
					"q1":    emptyVal,
					"q2":    emptyVal,
					"q3":    emptyVal,
					"lower": emptyVal,
					"upper": emptyVal,
				}
			} else {
				q1, q3 := vals["25.0"], vals["75.0"]
				iqr := q3 - q1
				lower := math.Max(vals["0.0"], q1-1.5*iqr)
				upper := math.Min(vals["100.0"], q3+1.5*iqr)
				bucketMap[subName] = map[string]any{
					"min":   vals["0.0"],
					"max":   vals["100.0"],
					"q1":    q1,
					"q2":    vals["50.0"],
					"q3":    q3,
					"lower": lower,
					"upper": upper,
				}
			}
		case subSpec.PercentileRanks != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			seenVal := make(map[string]bool, len(matchingRows))
			for _, r := range matchingRows {
				seenVal[r.BucketKey] = true
			}
			for _, v := range subSpec.PercentileRanks.Values {
				valKey := strconv.FormatFloat(v, 'f', -1, 64)
				if !strings.Contains(valKey, ".") {
					valKey += ".0"
				}
				foundVal := seenVal[valKey]
				valAggKey := subFullKey + "." + valKey
				for _, r := range subIdx.exactRows(valAggKey, parentBucketKey) {
					cp := r
					cp.BucketKey = valKey
					matchingRows = append(matchingRows, cp)
					foundVal = true
				}
				if !foundVal {
					matchingRows = append(matchingRows, AggRow{BucketKey: valKey, Value: 0, Weight: -1})
				}
			}
			if subSpec.PercentileRanks.Keyed != nil && !*subSpec.PercentileRanks.Keyed {
				valuesArr := make([]map[string]any, 0, len(matchingRows))
				for _, r := range matchingRows {
					kFloat, _ := parseFiniteFloat(r.BucketKey)
					var valAny any
					if r.Weight >= 0 && bucketDocCount > 0 {
						valAny = r.effectiveValue()
					}
					valuesArr = append(valuesArr, map[string]any{
						"key":   kFloat,
						"value": valAny,
					})
				}
				bucketMap[subName] = map[string]any{"values": valuesArr}
			} else {
				valuesMap := make(map[string]any, len(matchingRows))
				for _, r := range matchingRows {
					if r.Weight >= 0 && bucketDocCount > 0 {
						valuesMap[r.BucketKey] = r.effectiveValue()
					} else {
						valuesMap[r.BucketKey] = nil
					}
				}
				bucketMap[subName] = map[string]any{"values": valuesMap}
			}
		case subSpec.StringStats != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			for _, statKey := range []string{"_stats_count", "_stats_min", "_stats_max", "_stats_avg", "_stats_entropy", "_sstats_count", "_sstats_min", "_sstats_max", "_sstats_avg", "_sstats_entropy", "_sstats_total_chars"} {
				statAggKey := subFullKey + "." + statKey
				for _, r := range subIdx.exactRows(statAggKey, parentBucketKey) {
					cp := r
					cp.BucketKey = statKey
					matchingRows = append(matchingRows, cp)
				}
			}
			charCounts := make(map[string]int64)
			for _, distEnt := range subIdx.sstatsDist[subFullKey] {
				for _, r := range distEnt.byParent[parentBucketKey] {
					charCounts[distEnt.char] = r.effectiveCount()
				}
			}
			var cntVal int64
			var minVal, maxVal, avgVal, entropyVal float64
			var totalChars int64
			for _, r := range matchingRows {
				switch {
				case r.BucketKey == "_stats_count" || r.BucketKey == "_sstats_count":
					cntVal = r.effectiveCount()
				case r.BucketKey == "_stats_min" || r.BucketKey == "_sstats_min":
					minVal = r.effectiveValue()
				case r.BucketKey == "_stats_max" || r.BucketKey == "_sstats_max":
					maxVal = r.effectiveValue()
				case r.BucketKey == "_stats_avg" || r.BucketKey == "_sstats_avg":
					avgVal = r.effectiveValue()
				case r.BucketKey == "_stats_entropy" || r.BucketKey == "_sstats_entropy":
					entropyVal = r.effectiveValue()
				case r.BucketKey == "_sstats_total_chars":
					totalChars = r.effectiveCount()
				case strings.HasPrefix(r.BucketKey, "_sstats_dist:"):
					ch := strings.TrimPrefix(r.BucketKey, "_sstats_dist:")
					charCounts[ch] = r.effectiveCount()
				}
			}
			showDist := aggHasShowDistributionFromRawR65(scopeRawBodyR63(scopeFromDocLookupR63(docLookup)), subFullKey)
			if cntVal == 0 {
				ssObj := map[string]any{
					"count":      int64(0),
					"min_length": nil,
					"max_length": nil,
					"avg_length": nil,
					"entropy":    0.0,
				}
				if showDist {
					ssObj["distribution"] = map[string]any{}
				}
				bucketMap[subName] = ssObj
			} else {
				ssObj := map[string]any{
					"count":      cntVal,
					"min_length": int64(minVal),
					"max_length": int64(maxVal),
					"avg_length": avgVal,
					"entropy":    entropyVal,
				}
				if showDist {
					distMap := make(map[string]any, len(charCounts))
					if totalChars > 0 {
						for ch, c := range charCounts {
							distMap[ch] = float64(c) / float64(totalChars)
						}
					}
					ssObj["distribution"] = distMap
				}
				bucketMap[subName] = ssObj
			}
		case subSpec.Filter != nil || subSpec.Missing != nil || subSpec.EffectiveSampler() != nil || subSpec.RandomSampler != nil || subSpec.Children != nil || subSpec.Parent != nil || subSpec.ReverseNested != nil || subSpec.Nested != nil:
			var cnt int64
			if r, ok := findSubAggExactRowR72(subRows, subFullKey, parentBucketKey, subIdx); ok {
				cnt = r.effectiveCount()
			}
			filterObj := map[string]any{"doc_count": cnt}
			if grandSubAggs := subSpec.SubAggs(); len(grandSubAggs) > 0 {
				attachSubAggsToBucketIndexedWithSchemaR72(indexName, filterObj, subFullKey, parentBucketKey, grandSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
				evaluateSiblingPipelineAggs(grandSubAggs, filterObj)
				_ = evaluateChildPipelineAggs([]map[string]any{filterObj}, grandSubAggs)
			}
			bucketMap[subName] = filterObj
		case subSpec.DateHistogram != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			subDHEff := resolveDateHistogramWithSchemaFormatR65(subSpec.DateHistogram, idxSchema, docLookup)
			var subDSOffset bool
			subDHEff, subDSOffset = resolveDownsampledDateHistogramSpecR66(subDHEff, idxSchema)
			histBudget := histBudgetFromDocLookupR67(docLookup)
			matchingRows = synthesizeDateHistogramBucketsWithBudgetR67(matchingRows, subDHEff, histBudget)
			if histBudget != nil && histBudget.exceeded {
				return
			}
			if len(matchingRows) > 1 {
				sort.SliceStable(matchingRows, func(i, j int) bool {
					ki, _ := strconv.ParseInt(matchingRows[i].BucketKey, 10, 64)
					kj, _ := strconv.ParseInt(matchingRows[j].BucketKey, 10, 64)
					return ki < kj
				})
			}
			childBuckets := make([]map[string]any, 0, len(matchingRows))
			grandSubAggs := subSpec.SubAggs()
			for _, r := range matchingRows {
				epochMs, _ := strconv.ParseInt(r.BucketKey, 10, 64)
				keyStr := formatDateHistogramKeyAsStringRound59(epochMs, subDHEff)
				cb := map[string]any{
					"key_as_string": keyStr,
					"key":           epochMs,
					"doc_count":     r.effectiveCount(),
				}
				if len(grandSubAggs) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, cb, subFullKey, parentBucketKey+"\x1f"+r.BucketKey, grandSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
					evaluateSiblingPipelineAggs(grandSubAggs, cb)
				}
				childBuckets = append(childBuckets, cb)
			}
			if len(grandSubAggs) > 0 {
				childBuckets = evaluateChildPipelineAggsWithoutBucketSort(childBuckets, grandSubAggs)
			}
			if subSpec.DateHistogram.Order != nil && len(childBuckets) > 1 {
				childBuckets = sortHistogramBucketsR62Search(childBuckets, subSpec.DateHistogram.Order)
			}
			if len(grandSubAggs) > 0 {
				childBuckets = evaluateBucketSortPipelineAggs(childBuckets, grandSubAggs)
			}
			dhOut := formatKeyedBuckets(childBuckets, subSpec.DateHistogram.Keyed, "key_as_string")
			if subDSOffset {
				dhOut["downsampled_results_offset"] = true
			}
			bucketMap[subName] = dhOut
		case subSpec.Histogram != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			histBudget := histBudgetFromDocLookupR67(docLookup)
			matchingRows = synthesizeHistogramBucketsWithBudgetR67(matchingRows, subSpec.Histogram, histBudget)
			if histBudget != nil && histBudget.exceeded {
				return
			}
			if len(matchingRows) > 1 {
				sort.SliceStable(matchingRows, func(i, j int) bool {
					ki, _ := parseFiniteFloat(matchingRows[i].BucketKey)
					kj, _ := parseFiniteFloat(matchingRows[j].BucketKey)
					return ki < kj
				})
			}
			childBuckets := make([]map[string]any, 0, len(matchingRows))
			grandSubAggs := subSpec.SubAggs()
			for _, r := range matchingRows {
				numKey, _ := parseFiniteFloat(r.BucketKey)
				cb := map[string]any{
					"key":       formatHistogramBucketKeyAnyR65(r.BucketKey, numKey, subSpec.Histogram, idxSchema),
					"doc_count": r.effectiveCount(),
				}
				if subSpec.Histogram.Format != "" {
					cb["key_as_string"] = formatHistogramKeyWithPatternR62Search(numKey, subSpec.Histogram.Format)
				}
				if len(grandSubAggs) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, cb, subFullKey, parentBucketKey+"\x1f"+r.BucketKey, grandSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
					evaluateSiblingPipelineAggs(grandSubAggs, cb)
				}
				childBuckets = append(childBuckets, cb)
			}
			if len(grandSubAggs) > 0 {
				childBuckets = evaluateChildPipelineAggsWithoutBucketSort(childBuckets, grandSubAggs)
			}
			if subSpec.Histogram.Order != nil && len(childBuckets) > 1 {
				childBuckets = sortHistogramBucketsR62Search(childBuckets, subSpec.Histogram.Order)
			}
			if len(grandSubAggs) > 0 {
				childBuckets = evaluateBucketSortPipelineAggs(childBuckets, grandSubAggs)
			}
			subHistKeyField := "key"
			if subSpec.Histogram.Format != "" {
				subHistKeyField = "key_as_string"
			}
			bucketMap[subName] = formatKeyedBuckets(childBuckets, subSpec.Histogram.Keyed, subHistKeyField)
		case subSpec.EffectiveRange() != nil:
			rngSpec := subSpec.EffectiveRange()
			isDateRange := subSpec.DateRange != nil
			if !isDateRange && subSpec.Range != nil {
				fieldClean := strings.TrimSpace(rngSpec.Field)
				fieldIsDate := fieldClean == "@timestamp"
				if !fieldIsDate && idxSchema != nil && fieldClean != "" {
					if b, ok := idxSchema.Fields[fieldClean]; ok && (b.ESType == "date" || b.ESType == "date_nanos") {
						fieldIsDate = true
					} else if strings.HasSuffix(fieldClean, ".keyword") {
						if b, ok := idxSchema.Fields[strings.TrimSuffix(fieldClean, ".keyword")]; ok && (b.ESType == "date" || b.ESType == "date_nanos") {
							fieldIsDate = true
						}
					}
				}
				if fieldIsDate {
					if rngSpec.Format != "" {
						isDateRange = true
					} else {
						for _, r := range rngSpec.Ranges {
							if _, ok := r.From.(string); ok {
								isDateRange = true
								break
							}
							if _, ok := r.To.(string); ok {
								isDateRange = true
								break
							}
						}
					}
				}
			}
			isIPRange := subSpec.IPRange != nil
			if isDateRange && rngSpec.Format == "" && idxSchema != nil && rngSpec.Field != "" {
				if b := idxSchema.ResolveField(rngSpec.Field); b.Format != "" {
					cpRng := *rngSpec
					cpRng.Format = strings.TrimSpace(strings.Split(b.Format, "||")[0])
					rngSpec = &cpRng
				}
			}
			nowUTC := time.Now().UTC()
			byKey := make(map[string]int64)
			for _, r := range collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx) {
				byKey[r.BucketKey] = r.effectiveCount()
			}
			childBuckets := make([]map[string]any, 0, len(rngSpec.Ranges))
			grandSubAggs := subSpec.SubAggs()
			for _, rIdx := range sortedRuntimeRangeAggIndicesAscR63(rngSpec, isDateRange, isIPRange, nowUTC) {
				rng := rngSpec.Ranges[rIdx]
				ek := rng.EffectiveKey()
				entry := map[string]any{
					"key":       ek,
					"doc_count": byKey[ek],
				}
				if rng.Mask != "" && isIPRange {
					entry["mask"] = rng.Mask
					sc := scopeFromDocLookupR63(docLookup)
					applyIPRangeCIDRMaskWithStrictR63(sc != nil && sc.strictConformance, rng.Mask, entry)
				}
				if rng.From != nil {
					entry["from"] = rng.From
					if isDateRange {
						if ms, ok := parseRuntimeDateRangeBoundMillis(rng.From, rngSpec, nowUTC); ok {
							entry["from"] = float64(ms)
							entry["from_as_string"] = formatDateHistogramKeyAsStringRound59(ms, &esast.DateHistogramAggSpec{
								Format:   rngSpec.Format,
								TimeZone: rngSpec.TimeZone,
							})
						}
					} else if !isIPRange {
						if f, ok := toFloat(rng.From); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
							entry["from"] = f
						}
					}
				}
				if rng.To != nil {
					entry["to"] = rng.To
					if isDateRange {
						if ms, ok := parseRuntimeDateRangeBoundMillis(rng.To, rngSpec, nowUTC); ok {
							entry["to"] = float64(ms)
							entry["to_as_string"] = formatDateHistogramKeyAsStringRound59(ms, &esast.DateHistogramAggSpec{
								Format:   rngSpec.Format,
								TimeZone: rngSpec.TimeZone,
							})
						}
					} else if !isIPRange {
						if f, ok := toFloat(rng.To); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
							entry["to"] = f
						}
					}
				}
				if isDateRange && rng.Key == "" {
					fromStr, _ := entry["from_as_string"].(string)
					if fromStr == "" {
						fromStr = "*"
					}
					toStr, _ := entry["to_as_string"].(string)
					if toStr == "" {
						toStr = "*"
					}
					entry["key"] = fromStr + "-" + toStr
				}
				if len(grandSubAggs) > 0 {
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, entry, subFullKey, parentBucketKey+"\x1f"+ek, grandSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
					evaluateSiblingPipelineAggs(grandSubAggs, entry)
				}
				childBuckets = append(childBuckets, entry)
			}
			if len(grandSubAggs) > 0 {
				childBuckets = evaluateChildPipelineAggs(childBuckets, grandSubAggs)
			}
			bucketMap[subName] = formatKeyedBuckets(childBuckets, rngSpec.Keyed, "key")
		case subSpec.Filters != nil:
			byKey := make(map[string]int64)
			for _, r := range collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx) {
				byKey[r.BucketKey] = r.effectiveCount()
			}
			grandSubAggs := subSpec.SubAggs()
			if subSpec.Filters.IsAnonymous {
				ordered := make([]map[string]any, 0, len(subSpec.Filters.AnonymousFilters)+1)
				for i := range subSpec.Filters.AnonymousFilters {
					fk := strconv.Itoa(i)
					bMap := map[string]any{"doc_count": byKey[fk]}
					if len(grandSubAggs) > 0 {
						attachSubAggsToBucketIndexedWithSchemaR72(indexName, bMap, subFullKey, parentBucketKey+"\x1f"+fk, grandSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
						evaluateSiblingPipelineAggs(grandSubAggs, bMap)
					}
					ordered = append(ordered, bMap)
				}
				if subSpec.Filters.OtherBucket {
					otherKey := subSpec.Filters.EffectiveOtherBucketKey()
					bMap := map[string]any{"doc_count": byKey[otherKey]}
					if len(grandSubAggs) > 0 {
						attachSubAggsToBucketIndexedWithSchemaR72(indexName, bMap, subFullKey, parentBucketKey+"\x1f"+otherKey, grandSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
						evaluateSiblingPipelineAggs(grandSubAggs, bMap)
					}
					ordered = append(ordered, bMap)
				}
				if len(grandSubAggs) > 0 {
					ordered = evaluateChildPipelineAggs(ordered, grandSubAggs)
				}
				bucketMap[subName] = map[string]any{"buckets": ordered}
			} else {
				bucketsMap := make(map[string]any, len(subSpec.Filters.Filters)+1)
				for fk := range subSpec.Filters.Filters {
					bMap := map[string]any{"doc_count": byKey[fk]}
					if len(grandSubAggs) > 0 {
						attachSubAggsToBucketIndexedWithSchemaR72(indexName, bMap, subFullKey, parentBucketKey+"\x1f"+fk, grandSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
						evaluateSiblingPipelineAggs(grandSubAggs, bMap)
					}
					bucketsMap[fk] = bMap
				}
				if subSpec.Filters.OtherBucket {
					otherKey := subSpec.Filters.EffectiveOtherBucketKey()
					bMap := map[string]any{"doc_count": byKey[otherKey]}
					if len(grandSubAggs) > 0 {
						attachSubAggsToBucketIndexedWithSchemaR72(indexName, bMap, subFullKey, parentBucketKey+"\x1f"+otherKey, grandSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
						evaluateSiblingPipelineAggs(grandSubAggs, bMap)
					}
					bucketsMap[otherKey] = bMap
				}
				if len(grandSubAggs) > 0 {
					keys := sortedFilterBucketKeys(subSpec.Filters, bucketsMap)
					ordered := make([]map[string]any, 0, len(keys))
					for _, fk := range keys {
						if bm, ok := bucketsMap[fk].(map[string]any); ok {
							bm["__filter_key"] = fk
							bm["key"] = fk
							ordered = append(ordered, bm)
						}
					}
					ordered = evaluateChildPipelineAggs(ordered, grandSubAggs)
					if subSpec.Filters.Keyed != nil && !*subSpec.Filters.Keyed {
						for _, bm := range ordered {
							delete(bm, "__filter_key")
						}
						bucketMap[subName] = map[string]any{"buckets": ordered}
					} else {
						newBucketsMap := make(map[string]any, len(ordered))
						for _, bm := range ordered {
							fk, _ := bm["__filter_key"].(string)
							delete(bm, "__filter_key")
							delete(bm, "key")
							newBucketsMap[fk] = bm
						}
						bucketMap[subName] = map[string]any{"buckets": newBucketsMap}
					}
				} else if subSpec.Filters.Keyed != nil && !*subSpec.Filters.Keyed {
					keys := sortedFilterBucketKeys(subSpec.Filters, bucketsMap)
					arr := make([]map[string]any, 0, len(keys))
					for _, fk := range keys {
						if bm, ok := bucketsMap[fk].(map[string]any); ok {
							bm["key"] = fk
							arr = append(arr, bm)
						}
					}
					bucketMap[subName] = map[string]any{"buckets": arr}
				} else {
					bucketMap[subName] = map[string]any{"buckets": bucketsMap}
				}
			}
		case subSpec.EffectiveTerms() != nil || subSpec.CountedTerms != nil:
			tSpec := subSpec.EffectiveTerms()
			if tSpec == nil {
				tSpec = subSpec.CountedTerms
			}
			isSig := subSpec.IsSignificantTerms()
			isSigText := subSpec.SignificantText != nil
			var matchingRows []AggRow
			if subIdx != nil && parentBucketKey != "" {
				matchingRows = append([]AggRow(nil), subIdx.childRows(subFullKey, parentBucketKey)...)
			} else {
				for _, r := range subRows {
					if childKey, ok := trimSubAggBucketPrefix(r.BucketKey, parentBucketKey); ok {
						cp := r
						cp.BucketKey = childKey
						matchingRows = append(matchingRows, cp)
					} else if parentBucketKey == "" {
						matchingRows = append(matchingRows, r)
					}
				}
			}
			grandSubAggs := subSpec.SubAggs()
			var sumOtherDocCount int64
			if !isSigText {
				matchingRows, sumOtherDocCount = filterAndSortTermsRowsWithSubAggsIndexedR72(matchingRows, tSpec, subFullKey, parentBucketKey, bucketsByAgg, subIdx, grandSubAggs, indexName, docLookup, idxSchema)
			}
			parentCount := bucketDocCount
			sigBGCount := parentCount
			sigBGKey := subFullKey + ".__sig_bg"
			bgRows := bucketsByAgg[sigBGKey]
			hasSigBG := len(bgRows) > 0
			if hasSigBG {
				if parentBucketKey != "" && subIdx != nil {
					if exactBG := subIdx.exactRows(sigBGKey, parentBucketKey); len(exactBG) > 0 {
						sigBGCount = exactBG[0].effectiveCount()
					}
				} else {
					for _, bgR := range bgRows {
						if parentBucketKey == "" || bgR.BucketKey == parentBucketKey {
							sigBGCount = bgR.effectiveCount()
							break
						}
					}
				}
			}
			for _, r := range matchingRows {
				if dc := r.effectiveCount(); dc > parentCount {
					parentCount = dc
				}
			}
			if !isSigText && !hasSigBG {
				sigBGCount = parentCount
			}
			bgDenom := float64(sigBGCount)
			if bgDenom < 1 {
				bgDenom = 1
			}
			childBuckets := make([]map[string]any, 0, len(matchingRows))
			for _, r := range matchingRows {
				docCnt := r.effectiveCount()
				keyVal, keyAsStr, hasKeyAsStr := formatTermsBucketKeyAndStringWithScopeR63(scopeFromDocLookupR63(docLookup), r.BucketKey, tSpec, idxSchema)
				cb := map[string]any{
					"key":       keyVal,
					"doc_count": docCnt,
				}
				if hasKeyAsStr {
					cb["key_as_string"] = keyAsStr
				}
				if isSigText || hasSigBG {
					bgCnt := int64(r.Weight)
					if !hasSigBG && bgCnt <= 0 {
						bgCnt = docCnt
					}
					cb["score"] = r.Value
					cb["bg_count"] = bgCnt
				} else if isSig {
					fgProb := float64(docCnt) / bgDenom
					score := math.Round(fgProb*float64(docCnt)*10000) / 10000
					if math.IsNaN(score) || math.IsInf(score, 0) {
						score = 0
					}
					cb["score"] = score
					cb["bg_count"] = docCnt
				}
				if len(grandSubAggs) > 0 {
					nextParentKey := r.BucketKey
					if parentBucketKey != "" {
						nextParentKey = parentBucketKey + "\x1f" + r.BucketKey
					}
					attachSubAggsToBucketIndexedWithSchemaR72(indexName, cb, subFullKey, nextParentKey, grandSubAggs, bucketsByAgg, subIdx, docLookup, idxSchema)
					evaluateSiblingPipelineAggs(grandSubAggs, cb)
				}
				childBuckets = append(childBuckets, cb)
			}
			if len(grandSubAggs) > 0 {
				childBuckets = evaluateChildPipelineAggs(childBuckets, grandSubAggs)
			}
			if isSig {
				bucketMap[subName] = map[string]any{
					"doc_count": parentCount,
					"bg_count":  sigBGCount,
					"buckets":   childBuckets,
				}
			} else {
				bucketMap[subName] = map[string]any{
					"doc_count_error_upper_bound": 0,
					"sum_other_doc_count":         sumOtherDocCount,
					"buckets":                     childBuckets,
				}
			}
		case subSpec.TopHits != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			bucketMap[subName] = buildTopHitsEnvelope(indexName, matchingRows, subSpec.TopHits, bucketDocCount, docLookup)
		case subSpec.TopMetrics != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			bucketMap[subName] = buildTopMetricsObject(matchingRows, subSpec.TopMetrics, docLookup)
		case subSpec.Composite != nil:
			matchingRows := collectSubAggChildRowsR72(subRows, subFullKey, parentBucketKey, subIdx)
			bucketMap[subName] = buildCompositeAggObjectIndexedWithSchemaR72(indexName, subFullKey, parentBucketKey, subSpec.Composite, subSpec.SubAggs(), matchingRows, bucketsByAgg, subIdx, docLookup, idxSchema)
		case subSpec.IPPrefix != nil:
			bucketMap[subName] = buildIPPrefixAggObjectR62Search(indexName, subFullKey, parentBucketKey, subSpec.IPPrefix, subSpec.SubAggs(), subRows, bucketsByAgg, docLookup, idxSchema)
		case subSpec.TimeSeries != nil:
			bucketMap[subName] = buildTimeSeriesAggObjectR62Search(indexName, subFullKey, parentBucketKey, subSpec.TimeSeries, subSpec.SubAggs(), subRows, bucketsByAgg, docLookup, idxSchema)
		case subSpec.RareTerms != nil || subSpec.MultiTerms != nil || subSpec.AutoDateHistogram != nil || subSpec.VariableWidthHistogram != nil ||
			subSpec.CategorizeText != nil || subSpec.FrequentItemSets != nil ||
			subSpec.GeoDistance != nil || subSpec.GeohashGrid != nil || subSpec.GeotileGrid != nil || subSpec.GeoHexGrid != nil || subSpec.AdjacencyMatrix != nil:
			bucketMap[subName] = formatRuntimeBucketAggObjectWithSchema(indexName, subFullKey, parentBucketKey, subSpec, subRows, bucketsByAgg, docLookup, idxSchema)
		case subSpec.WeightedAvg != nil || subSpec.MedianAbsoluteDeviation != nil || subSpec.GeoBounds != nil ||
			subSpec.GeoCentroid != nil || subSpec.CartesianBounds != nil || subSpec.CartesianCentroid != nil ||
			subSpec.GeoLine != nil || subSpec.MatrixStats != nil || subSpec.TTest != nil:
			bucketMap[subName] = formatRuntimeJSONMetricAggObject(parentBucketKey, subSpec, subRows)
		}
	}
}

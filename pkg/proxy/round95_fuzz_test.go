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
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound95_ESDateFormatGrokDorisCapacityAndCTEInline(f *testing.F) {
	f.Add("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", "12.5 GB", "42.5%", "foo\nbar", "a")
	f.Add("epoch_millis", "1,024 MB", "0%", "foo)\nbar", "FROM `base_matched`")
	f.Add("strict_date_optional_time", "999999999999999 TB", "100.0%", "ok", "x -> x > 0")

	f.Fuzz(func(t *testing.T, esFmt, capStr, pctStr, termVal, aggLabel string) {
		if len(esFmt) > 128 || len(capStr) > 64 || len(pctStr) > 64 || len(termVal) > 128 || len(aggLabel) > 128 {
			return
		}
		layouts := convertESDateFormatToGoLayouts(esFmt)
		if len(layouts) > 64 {
			t.Fatalf("unexpectedly large layouts slice: %d", len(layouts))
		}
		if capBytes := ParseDorisCapacityBytes(capStr); capBytes < 0 {
			t.Fatalf("ParseDorisCapacityBytes(%q) returned negative %d", capStr, capBytes)
		}
		pct := ParseDorisPercent(pctStr)
		if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 {
			t.Fatalf("ParseDorisPercent(%q) returned invalid %v", pctStr, pct)
		}

		qVals := url.Values{}
		qVals.Set("human", "true")
		qVals.Set("pretty", "true")
		req := httptest.NewRequest(http.MethodGet, "/_search?"+qVals.Encode(), nil)
		_, _ = parseESResponseFormatOptions(req)
		_, _, _, _, _, _ = parseAndValidateSliceParams(req, nil, nil)

		// Verify quote-aware CTE inlining is idempotent and preserves SQL safety.
		escTerm := strings.ReplaceAll(strings.ReplaceAll(termVal, `\`, `\\`), `'`, `''`)
		escLabel := strings.ReplaceAll(strings.ReplaceAll(aggLabel, `\`, `\\`), `'`, `''`)
		cteSQL := "WITH `base_matched` AS (SELECT * FROM `db`.`t` WHERE (`f__msg` = '" + escTerm + "'))\n" +
			"SELECT '" + escLabel + "' AS `_agg_name`, COUNT(*) AS `_doc_count` FROM `base_matched` WHERE array_exists(_x -> _x = 'a', `f__arr__tags`)\n" +
			"UNION ALL\n" +
			"SELECT '" + escLabel + "' AS `_agg_name`, COUNT(*) AS `_doc_count` FROM `base_matched`"
		inlined := inlineBaseMatchedCTEIfLambdaR94(cteSQL)
		if inlineBaseMatchedCTEIfLambdaR94(inlined) != inlined {
			t.Fatalf("inlineBaseMatchedCTEIfLambdaR94 not idempotent")
		}
		if err := CheckStrictNereidsNormalizedSQLR94(inlined); err != nil {
			t.Fatalf("inlined CTE failed strict Nereids check: %v\nsql=%s", err, inlined)
		}
	})
}

func FuzzRound95_MLConfigValidatorsSparseVectorAndKSTest(f *testing.F) {
	f.Add("mean", "latency", "epoch_ms", "1700000000000", 1.5, 0.5)
	f.Add("high_count", "events", "ISO8601", "2024-03-15T10:20:30Z", 0.0, 2.0)

	f.Fuzz(func(t *testing.T, fnName, fieldName, timeFmt, timeVal string, qWeight, dWeight float64) {
		if len(fnName) > 64 || len(fieldName) > 64 || len(timeFmt) > 32 || len(timeVal) > 64 {
			return
		}
		if math.IsNaN(qWeight) || math.IsInf(qWeight, 0) || math.IsNaN(dWeight) || math.IsInf(dWeight, 0) {
			return
		}
		_, _ = parseMLRecordTimeWithFormat(timeVal, timeFmt)
		det := map[string]any{"function": fnName, "field_name": fieldName}
		_, _, _ = validateAndNormalizeMLDetector(det)

		srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = srv.Close(context.Background()) }()
		req := httptest.NewRequest(http.MethodPut, "/_ml/anomaly_detectors/j1", nil)
		rec := httptest.NewRecorder()
		_, _, _, _ = validateAndNormalizeMLJobConfig(srv, rec, req, "j1", map[string]any{
			"analysis_config": map[string]any{
				"bucket_span": "5m",
				"detectors":   []any{det},
			},
		}, true)
		_, _, _, _ = validateAndBuildMLDFAConfig(srv, rec, req, "dfa1", map[string]any{
			"source": map[string]any{"index": []any{"idx"}},
			"dest":   map[string]any{"index": "dst"},
			"analysis": map[string]any{
				"outlier_detection": map[string]any{},
			},
		})

		idxSchema := schema.CompileIndexSchema("es_db", "idx", nil)
		sv := &esast.SparseVectorQuerySpec{
			Field:       "ml_tokens",
			QueryVector: map[string]float64{"tok": qWeight},
		}
		_ = evalSparseVectorQueryMatchesDocR71(idxSchema, map[string]any{"ml_tokens": map[string]any{"tok": dWeight}}, sv)

		res := evalBucketCountKSTestObjR71(&esast.BucketCountKSTestAggSpec{BucketsPath: "c"}, []float64{qWeight, dWeight, qWeight + 1})
		for _, k := range []string{"ks_statistic", "p_value"} {
			if v, ok := res[k].(float64); ok {
				if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
					t.Fatalf("KS test %s out of [0,1]: %v", k, v)
				}
			}
		}
	})
}

func FuzzRound95_NormalizeAggHoltWintersEnrichRangeAndSlicePartition(f *testing.F) {
	f.Add("doc-123", 4, 10.0, 20.0, 30.0, 0.3)
	f.Add("abc", 3, 1.0, 2.0, 3.0, 0.5)

	f.Fuzz(func(t *testing.T, docID string, sliceMaxRaw int, v1, v2, v3, alpha float64) {
		if len(docID) > 128 {
			return
		}
		if math.IsNaN(v1) || math.IsInf(v1, 0) || math.IsNaN(v2) || math.IsInf(v2, 0) || math.IsNaN(v3) || math.IsInf(v3, 0) {
			return
		}
		if math.IsNaN(alpha) || math.IsInf(alpha, 0) {
			return
		}
		// Normalize agg must never panic or emit NaN/Inf.
		buckets := []map[string]any{
			{"key": "a", "m": map[string]any{"value": v1}},
			{"key": "b", "m": map[string]any{"value": v2}},
			{"key": "c", "m": map[string]any{"value": v3}},
		}
		evalNormalizeOnBucketsWithMode(buckets, "m", &esast.NormalizeAggSpec{
			BucketsPath: "m",
			Method:      "percent_of_sum",
		}, true)
		reEvaluateES8NormalizeInAggsTreeR65(map[string]esast.AggSpec{}, map[string]any{"x": map[string]any{"buckets": buckets}})

		a := math.Max(0.0, math.Min(1.0, math.Abs(alpha)))
		_ = computeESHoltWintersR61Search([]float64{v1, v2, v3}, a, 0.1, 0.1, 2, false)

		src := map[string]any{"r": map[string]any{"gte": v1, "lte": v2}, "k": docID}
		_ = enrichDocMatchesRangeValue(src, "r", v3)
		_ = enrichDocMatchesExactValue(src, "k", docID)

		// Exact-partition invariant: every _id matches exactly 1 slice in 0..max-1.
		sliceMax := (int(uint(sliceMaxRaw)%16) + 2)
		matches := 0
		rawDoc, _ := json.Marshal(src)
		for sid := 0; sid < sliceMax; sid++ {
			if docMatchesSlice(docID, "", rawDoc, sid, sliceMax) {
				matches++
			}
		}
		if matches != 1 {
			t.Fatalf("docMatchesSlice(%q, max=%d) matched %d slices, want 1", docID, sliceMax, matches)
		}
	})
}

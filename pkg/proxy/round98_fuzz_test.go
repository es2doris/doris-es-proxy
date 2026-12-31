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
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound98_DownsampleStreamingAggAndBounds(f *testing.F) {
	f.Add(int64(1), int64(2), int64(10), 1.5, 2.5, "1h")
	f.Add(int64(0), int64(-1), int64(math.MaxInt64), 0.0, -5.0, "1M")
	f.Add(int64(100), int64(3), int64(7), 100.0, 200.0, "1d")

	f.Fuzz(func(t *testing.T, a, b, c int64, fa, fb float64, unit string) {
		if math.IsNaN(fa) || math.IsInf(fa, 0) || math.IsNaN(fb) || math.IsInf(fb, 0) || len(unit) > 16 {
			return
		}
		_ = evalESQLArith("/", a, b)
		_ = evalESQLArith("/", fa, fb)
		if b != 0 && (a != math.MinInt64 || b != -1) {
			if got := evalESQLArith("/", a, b); got != a/b {
				t.Fatalf("int div mismatch: %d / %d = %#v, want %d", a, b, got, a/b)
			}
		}
		_ = rateUnitToMs(unit)
		_, _ = calendarRateUnitRatioR98(unit, "year")
		_ = stepDateHistogramBucketMillisRound59(c, &esast.DateHistogramAggSpec{CalendarInterval: unit})
	})
}

func FuzzRound98_StatefulScrollConcurrentGateAndTTL(f *testing.F) {
	f.Add("1m", "idx_scroll", "tenant_a")
	f.Add("0s", "r98_s", "")
	f.Add("bad_ttl", "logs-*", "x")

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	f.Fuzz(func(t *testing.T, ttl, rawIdx, tenant string) {
		if len(ttl) > 24 || len(rawIdx) > 48 || len(tenant) > 32 {
			return
		}
		req := httptest.NewRequest(http.MethodPost, "/_search?scroll="+url.QueryEscape(ttl), nil)
		_ = withRequestedTargetCtxR71(req.Context(), rawIdx)
		_ = sValidateScrollTTLHelperR98(ttl)
		_ = hasUnboundNelLateralViewBeforeInnerJoinR96("SELECT * FROM t LATERAL VIEW EXPLODE(" + rawIdx + ") e AS `_nel` INNER JOIN t2 ON t.id = t2.id")
	})
}

func sValidateScrollTTLHelperR98(ttl string) bool {
	if ttl == "" {
		return false
	}
	_, err := parseESPositiveDuration(ttl)
	return err == nil
}

func FuzzRound98_GrokRegexCacheAndCustomPatternCompile(f *testing.F) {
	f.Add("%{WORD:w} %{NUMBER:n}", "hello 42", "MYPAT", "[a-z]+")
	f.Add("%{MYPAT:val}", "abc", "MYPAT", "[a-z]{1,5}")
	f.Add("%{INVALID", "text", "", "")

	f.Fuzz(func(t *testing.T, pat, sample, defName, defVal string) {
		if len(pat) > 80 || len(sample) > 80 || len(defName) > 24 || len(defVal) > 48 {
			return
		}
		defs := map[string]any{}
		if defName != "" && defVal != "" {
			defs[defName] = defVal
		}
		_ = canonicalGrokCustomDefsKeyR97(defs)
		if re, _, _, err := compileGrokRegex(pat, defs); err == nil && re != nil {
			_ = re.FindStringSubmatch(sample)
		}
	})
}

func FuzzRound98_RegexDSLPredicateAnchorAndSQLCastBounds(f *testing.F) {
	f.Add("msg", "prod|staging", false, "keyword")
	f.Add("host", "^web-[0-9]+$", true, "text")
	f.Add("a", "", false, "keyword")

	f.Fuzz(func(t *testing.T, col, pat string, neg bool, colType string) {
		if len(col) > 32 || len(pat) > 64 || len(colType) > 16 {
			return
		}
		colTypes := map[string]string{col: colType}
		_, _ = buildRegexDSLPredicateR77(col, pat, neg, colTypes)
		_, _ = evalESQLFuncRound57("DATE_DIFF", []any{"ns", pat, col})
		_, _ = evalESQLFuncRound57("DATE_EXTRACT", []any{colType, pat})
	})
}

func FuzzRound98_SpatialDatelinePolygonAndHoleContainment(f *testing.F) {
	f.Add(0.0, 179.5, true, true)
	f.Add(0.0, -179.5, true, true)
	f.Add(10.0, 10.0, true, false)

	outer := [][2]float64{{170, -10}, {-170, -10}, {-170, 10}, {170, 10}, {170, -10}}
	holes := [][][2]float64{{{175, -2}, {-175, -2}, {-175, 2}, {175, 2}, {175, -2}}}

	f.Fuzz(func(t *testing.T, lat, lon float64, isGeo, crossesDateline bool) {
		if math.IsNaN(lat) || math.IsInf(lat, 0) || math.IsNaN(lon) || math.IsInf(lon, 0) {
			return
		}
		if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
			return
		}
		_ = pointInPolygonGeoR97(lat, lon, outer, holes, isGeo, crossesDateline)
		_ = pointInPolygonR64(lat, lon, outer, holes)
	})
}

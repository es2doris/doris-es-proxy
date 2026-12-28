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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestFuzzRound94_SmokePlaceholders(t *testing.T) {
	t.Parallel()
	// Ensures non-fuzz runs exercise checked int64 helpers directly.
	_, _ = checkedAddInt64R94(1, 2)
	_, _ = checkedSubInt64R94(2, 1)
	_, _ = checkedMulInt64R94(2, 3)
}

func FuzzRound94_ESQLDateTruncBucketRoundAndStatsDedup(f *testing.F) {
	f.Add("FROM r94_f | EVAL a = +42, b = 9223372036854775807 + 1 | KEEP a, b", "SELECT MOD(1.0, 0.0), SUBSTRING('abcdef', -2, 3)", "source=r94_f | top 1 status by host")
	f.Add("FROM r94_f | EVAL a = -9223372036854775808 | KEEP a", "SELECT SUM(x) FROM r94_f", "source=r94_f | rare 0 status")

	f.Fuzz(func(t *testing.T, esqlQ, sqlQ, pplQ string) {
		if len(esqlQ) > 512 || len(sqlQ) > 512 || len(pplQ) > 512 {
			return
		}
		_, _, _ = translateOpenSearchPPLToESQLWithMetaR94(pplQ)
		srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = srv.Close(context.Background()) }()
		req1 := httptest.NewRequest(http.MethodPost, "/_query", strings.NewReader(`{"query":`+quoteJSONStrFuzzR81(esqlQ)+`}`))
		req1.Header.Set("Content-Type", "application/json")
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req1)
		req2 := httptest.NewRequest(http.MethodPost, "/_sql", strings.NewReader(`{"query":`+quoteJSONStrFuzzR81(sqlQ)+`}`))
		req2.Header.Set("Content-Type", "application/json")
		srv.Handler().ServeHTTP(httptest.NewRecorder(), req2)
	})
}

func FuzzRound94_SpatialEnvelopeLineStringDatelineAndGeoAggs(f *testing.F) {
	f.Add(float64(5), float64(5), float64(2), float64(8), true)
	f.Add(float64(2), float64(5), float64(0), float64(10), false)
	f.Add(float64(10), float64(170), float64(-10), float64(-170), true)

	f.Fuzz(func(t *testing.T, lat, lon, hMin, hMax float64, isGeo bool) {
		if lat < -90 || lat > 90 || lon < -180 || lon > 180 || hMin < -90 || hMin > 90 || hMax < -90 || hMax > 90 {
			return
		}
		poly := parsedGeomR64{
			kind:  geomPolygonR64,
			outer: [][2]float64{{-10, -10}, {-10, 10}, {10, 10}, {10, -10}},
			holes: [][][2]float64{{{hMin, hMin}, {hMin, hMax}, {hMax, hMax}, {hMax, hMin}}},
		}
		pt := parsedGeomR64{kind: geomPointR64, pt: [2]float64{lat, lon}}
		_ = geomIntersectsQueryShapeGeoR94(pt, poly, isGeo)
		_ = geomIntersectsQueryShapeGeoR94(poly, pt, isGeo)
		_ = geomBoxContainsGeomGeoR94(pt, 10, -10, -10, 10, isGeo)
		_ = pointStrictlyInRingR64(lat, lon, poly.outer)
	})
}

func FuzzRound94_Wildcard403NonLeakFLSAggZeroingAndCCRRBAC(f *testing.F) {
	f.Add("secret", "pub", "idx_*", "/_xpack/watcher/stats")
	f.Add("secret.sub", "pub*", "public_idx", "/public_idx/_terms_enum")

	f.Fuzz(func(t *testing.T, fieldName, grantPattern, target, path string) {
		if len(fieldName) > 64 || len(grantPattern) > 64 || len(target) > 64 || len(path) > 128 {
			return
		}
		spec := esast.AggSpec{
			Terms: &esast.TermsAggSpec{
				Field:   fieldName,
				Missing: "x",
				Script:  &esast.ScriptSpec{Source: "1"},
			},
		}
		if !fieldAllowedByFLSRulesR67(fieldName, []string{grantPattern}, nil) {
			out := neutralizeAggSpecForFLSR77(spec)
			if out.Terms.Script != nil || out.Terms.Missing != nil {
				t.Fatalf("un-neutralized script/missing for disallowed field %q grant %q", fieldName, grantPattern)
			}
		}
		if fieldName != "" && !isFLSVirtualMetadataFieldR96(fieldName) && strings.HasPrefix(fieldName, "_") {
			flsDeny := flsRuleR68{hasGrant: true, grants: []string{"public_*"}, excepts: []string{fieldName}}
			if flsRuleAllowsFieldR74(fieldName, flsDeny) {
				t.Fatalf("non-virtual underscore field %q bypassed FLS deny rule", fieldName)
			}
		}
		_ = target
		_ = sanitizeFuzzTargetPathR81(path)
	})
}

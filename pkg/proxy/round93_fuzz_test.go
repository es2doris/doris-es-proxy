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
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound93_MonitoringBulkAPIKeyGrantTransformAndMLRBACFLS(f *testing.F) {
	f.Add(".s*", "/.security-7", "secret_notes")
	f.Add("pub*", "/pub", "public_title")
	f.Add("*", "/_cat/aliases", "salary")
	f.Fuzz(func(t *testing.T, pattern, path, flsField string) {
		if len(pattern) > 48 {
			pattern = pattern[:48]
		}
		if len(flsField) > 32 || flsField == "" {
			flsField = "secret_notes"
		}
		if strings.TrimSpace(path) == "" || !strings.HasPrefix(path, "/") {
			path = "/" + strings.ReplaceAll(pattern, " ", "")
		}
		if strings.ContainsAny(path, "\r\n\t ") {
			return
		}
		srv := NewServer("es_r93_fuzz_rbac", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = srv.Close(context.Background()) }()
		srv.mu.Lock()
		srv.securityUsers["low"] = map[string]any{
			"username":          "low",
			"roles":             []string{"low_role"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("LowPass1!"),
		}
		srv.securityRoles["low_role"] = map[string]any{
			"cluster": []any{"monitor"},
			"indices": []any{
				map[string]any{
					"names":      []any{"pub"},
					"privileges": []any{"read"},
					"field_security": map[string]any{
						"except": []any{flsField},
					},
				},
			},
		}
		srv.mu.Unlock()
		_ = srv.ensureIndexSchema(context.Background(), ".security-7")
		_ = srv.ensureIndexSchema(context.Background(), "pub")

		cleanPat := strings.NewReplacer(" ", "", "\r", "", "\n", "", "\t", "", "?", "", "#", "").Replace(pattern)
		if cleanPat != "" {
			req := httptest.NewRequest(http.MethodGet, "/"+url.PathEscape(cleanPat)+"/_mapping", nil)
			req.SetBasicAuth("low", "LowPass1!")
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code == http.StatusForbidden && strings.ContainsAny(cleanPat, "*?") && strings.Contains(rec.Body.String(), "on index [.security-7]") {
				t.Fatalf("wildcard 403 leaked concrete restricted index [.security-7] for pattern %q: %s", cleanPat, rec.Body.String())
			}
		}

		// Anonymous api_key/_grant must never succeed with unprivileged payload.
		gReq := httptest.NewRequest(http.MethodPost, "/_security/api_key/_grant", strings.NewReader(`{"grant_type":"access_token","access_token":"invalid","api_key":{"name":"fuzz"}}`))
		gReq.Header.Set("Content-Type", "application/json")
		gRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(gRec, gReq)
		if gRec.Code == http.StatusOK {
			t.Fatalf("anonymous invalid api_key/_grant returned 200: %s", gRec.Body.String())
		}
	})
}

func FuzzRound93_SpatialEdgeMidpointCrossingsPolygonHoleDistanceAndStats(f *testing.F) {
	f.Add(0.0, 0.0, 10.0, 10.0, 0.0, 10.0, 10.0, 0.0)
	f.Add(175.0, -5.0, 179.0, 5.0, 170.0, -10.0, -170.0, 10.0)
	f.Add(math.NaN(), 1.0, math.Inf(1), -1.0, 5.0, 5.0, 2.0, 8.0)
	f.Fuzz(func(t *testing.T, ax, ay, bx, by, cx, cy, dx, dy float64) {
		for _, v := range []float64{ax, ay, bx, by, cx, cy, dx, dy} {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				if _, ok := floatToFiniteInt64R92(v); ok {
					t.Fatalf("floatToFiniteInt64R92 accepted non-finite %v", v)
				}
			}
		}
		if math.IsNaN(ax+ay+bx+by+cx+cy+dx+dy) || math.IsInf(ax+ay+bx+by+cx+cy+dx+dy, 0) {
			return
		}
		c1 := segmentsProperlyCross2DR92(ax, ay, bx, by, cx, cy, dx, dy)
		c2 := segmentsProperlyCross2DR92(cx, cy, dx, dy, ax, ay, bx, by)
		c3 := segmentsProperlyCross2DR92(bx, by, ax, ay, cx, cy, dx, dy)
		if c1 != c2 || c1 != c3 {
			t.Fatalf("segmentsProperlyCross2DR92 symmetry violated: %v %v %v", c1, c2, c3)
		}
		poly := parsedGeomR64{
			kind:  geomPolygonR64,
			outer: [][2]float64{{0, 0}, {0, 10}, {10, 10}, {10, 0}, {0, 0}},
			holes: [][][2]float64{{{2, 2}, {2, 8}, {8, 8}, {8, 2}, {2, 2}}},
		}
		if math.Abs(ax) <= 90 && math.Abs(ay) <= 180 {
			d := minDistanceMetersFromGeomR64(poly, ax, ay)
			if math.IsNaN(d) || math.IsInf(d, 0) || d < 0 {
				t.Fatalf("invalid minDistanceMetersFromGeomR64: %v for (%v,%v)", d, ax, ay)
			}
		}
	})
}

func FuzzRound93_ESQLDateTruncPPLFillnullMemBackendNereidsAndUTF8Fold(f *testing.F) {
	f.Add("2305843009213693952 seconds", "0%", "İ foo bar", "bar")
	f.Add("1000000000000000000 weeks", "1+2*3", "hello world", "world")
	f.Add("0 days", "ARRAY(TRY_CAST(42 AS LARGEINT))", "a\u0301b", "b")
	f.Fuzz(func(t *testing.T, unit, expr, text, tok string) {
		if len(unit) > 64 {
			unit = unit[:64]
		}
		if len(expr) > 128 {
			expr = expr[:128]
		}
		if len(text) > 128 {
			text = text[:128]
		}
		if len(tok) > 32 {
			tok = tok[:32]
		}
		_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{unit, "2024-01-01T00:00:00Z"})
		_, _ = evalESQLFuncRound57("DATE_FORMAT", []any{"2024-01-01T00:00:00Z"})
		_, _ = evalBucketOrHistogramR74([]any{int64(math.MinInt64), int64(10)})
		_ = hasNonConstantBracketArrayLiteralR93Mem(expr)
		_ = hasIfNullCaseArrayTypeMismatchR92Mem(expr)
		if ops, parts, ok := splitTopLevelMulDivModR86(expr); ok {
			if len(ops) == 0 || len(parts) != len(ops)+1 {
				t.Fatalf("splitTopLevelMulDivModR86 invariant violated for %q", expr)
			}
			for _, p := range parts {
				if p == "" {
					t.Fatalf("empty part from splitTopLevelMulDivModR86 for %q", expr)
				}
			}
		}
		if utf8.ValidString(text) && utf8.ValidString(tok) && tok != "" {
			off := indexLowerFoldByteOffsetR92(text, 0, strings.ToLower(tok))
			if off != -1 && (off < 0 || off > len(text) || !utf8.ValidString(text[:off])) {
				t.Fatalf("invalid UTF-8 offset %d from indexLowerFoldByteOffsetR92(%q, %q)", off, text, tok)
			}
		}
	})
}

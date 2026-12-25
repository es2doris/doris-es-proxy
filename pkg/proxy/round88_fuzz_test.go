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
	"net/url"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound88_WildcardSubsumesByteMatchAndPreRBACOracles(f *testing.F) {
	f.Add("logs-*", "logs-2026-*", "logs-2026-01")
	f.Add("?", "\xc3\xa9", "\xc3\xa9")
	f.Add("\x9b", "\xff", "\xff")
	f.Add("*secret*", "my-secret-idx", "my-secret-idx")
	f.Add("a?c", "abc", "abc")

	srv := NewServer("es_fuzz_r88", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.mu.Lock()
	srv.securityUsers["limited"] = map[string]any{
		"username":          "limited",
		"roles":             []string{"r_pub"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("FuzzR88Pass1!"),
	}
	srv.securityRoles["r_pub"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"pub"}, "privileges": []any{"read"}},
		},
	}
	srv.mu.Unlock()
	h := srv.Handler()

	oracleRoutes := []string{
		"/_flush/synced",
		"/_explain/1",
		"/_mvt/f/0/0/0",
		"/_graph/explore",
		"/_rollup_search",
		"/_ilm/remove",
	}

	f.Fuzz(func(t *testing.T, patA, patB, sample string) {
		if len(patA) > 48 || len(patB) > 48 || len(sample) > 48 {
			return
		}
		if wildcardPatternSubsumesR69(patA, patB) && matchWildcardPattern(patB, sample) && !matchWildcardPattern(patA, sample) {
			t.Fatalf("wildcard soundness violated: subsumes(%q,%q)=true, match(%q,%q)=true, match(%q,%q)=false",
				patA, patB, patB, sample, patA, sample)
		}
		idx := strings.TrimSpace(sample)
		if idx == "" || strings.ContainsAny(idx, "/?#\\ \t\r\n") {
			idx = "secret-idx"
		}
		route := oracleRoutes[int(len(patA))%len(oracleRoutes)]
		req, reqErr := http.NewRequest(http.MethodPost, "/"+url.PathEscape(idx)+route, strings.NewReader(`{}`))
		if reqErr != nil {
			return
		}
		req.SetBasicAuth("limited", "FuzzR88Pass1!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusNotFound {
			t.Fatalf("unexpected 404 pre-RBAC oracle on %s %s for unauthorized user", req.Method, req.URL.Path)
		}
	})
}

func FuzzRound88_CompositeSubAggSortHybridPaginationAndCaseSlice(f *testing.F) {
	f.Add("`_doc_count` DESC, `_bucket_key` ASC", "CASE WHEN END", int64(10), int64(2))
	f.Add("bucket_key ASC", "10 % -3", int64(9007199254740995), int64(2))
	f.Add("bucket_key DESC", "CASE WHEN x = 'a\\\\' THEN 2 ELSE 3 END * 4", int64(0), int64(0))
	f.Add("", "a + b * -c", int64(-100), int64(7))

	f.Fuzz(func(t *testing.T, orderClause, expr string, start, end int64) {
		if len(orderClause) > 64 || len(expr) > 128 {
			return
		}
		rows := []AggRow{
			{BucketKey: "a\x001", DocCount: 3},
			{BucketKey: "b\x002", DocCount: 1},
			{BucketKey: "a\x0010", DocCount: 3},
		}
		sortMemCompositeBucketsWithPrefixR87(rows, orderClause, true)
		if len(rows) != 3 {
			t.Fatalf("sortMemCompositeBucketsWithPrefixR87 changed slice len to %d", len(rows))
		}
		seen := map[string]int{}
		for _, r := range rows {
			seen[r.BucketKey]++
		}
		if seen["a\x001"] != 1 || seen["b\x002"] != 1 || seen["a\x0010"] != 1 {
			t.Fatalf("sortMemCompositeBucketsWithPrefixR87 altered bucket multiset: %+v", rows)
		}
		_ = splitTopLevelBinaryMath(expr, '-')
		_ = splitTopLevelBinaryMath(expr, '+')
		if ops, parts, ok := splitTopLevelMulDivModR86(expr); ok {
			if len(ops) == 0 || len(parts) != len(ops)+1 {
				t.Fatalf("splitTopLevelMulDivModR86 invariant failed: ops=%v parts=%v", ops, parts)
			}
			for _, op := range ops {
				if op != '*' && op != '/' && op != '%' {
					t.Fatalf("unexpected operator %q in splitTopLevelMulDivModR86", op)
				}
			}
			totalPartLen := 0
			for _, p := range parts {
				if p == "" {
					t.Fatalf("empty part from splitTopLevelMulDivModR86 for %q", expr)
				}
				totalPartLen += len(p)
			}
			if totalPartLen >= len(expr) {
				t.Fatalf("splitTopLevelMulDivModR86 parts len %d >= expr len %d", totalPartLen, len(expr))
			}
		}
		_, _ = evalESQLFuncRound57("SUBSTRING", []any{"hello world", start, end})
		_, _ = evalESQLFuncRound57("MV_SLICE", []any{[]any{"a", "b", "c"}, start, end})
		_, _ = evalBucketOrHistogramR74([]any{start, end})
	})
}

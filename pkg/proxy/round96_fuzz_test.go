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
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound96_FLSFieldParityAndPrincipalCacheIsolation(f *testing.F) {
	f.Add("_source.secret", "public_*", "secret", "alice", "key-1", "alias_a")
	f.Add("_custom_meta", "*", "_custom_meta", "alice", "key-2", "alias_b")
	f.Add("_id", "public_*", "_id", "svc", "", "idx_1")
	f.Add("_all.body", "*", "secret", "bob", "", "alias_c")

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	f.Fuzz(func(t *testing.T, field, grantPat, exceptPat, user, apiKeyID, rawTarget string) {
		if len(field) > 64 || len(grantPat) > 64 || len(exceptPat) > 64 || len(user) > 32 || len(apiKeyID) > 32 || len(rawTarget) > 64 {
			return
		}
		rule := flsRuleR68{hasGrant: true, grants: []string{grantPat}, excepts: []string{exceptPat}}
		if strings.HasPrefix(field, "_source.") || strings.HasPrefix(field, "_all.") || strings.HasPrefix(field, "_all_text.") ||
			strings.HasPrefix(field, "_ignored.") || strings.HasPrefix(field, "_field_names.") {
			if exceptPat != "" && flsRuleAllowsFieldR74(field, rule) {
				t.Fatalf("dotted meta field %q bypassed non-empty FLS except %q", field, exceptPat)
			}
		}
		if field != "" && !isFLSVirtualMetadataFieldR96(field) && strings.HasPrefix(field, "_") && grantPat == "public_*" {
			if field != "_source" && field != "_all" && field != "_all_text" && field != "_ignored" && field != "_field_names" &&
				!strings.HasPrefix(field, "_source.") && !strings.HasPrefix(field, "_all.") &&
				!strings.HasPrefix(field, "_all_text.") && !strings.HasPrefix(field, "_ignored.") && !strings.HasPrefix(field, "_field_names.") &&
				!strings.ContainsAny(field, "*?") {
				// Non-virtual underscore field must obey grantPat.
				if !strings.HasPrefix(field, "public_") && flsRuleAllowsFieldR74(field, rule) {
					t.Fatalf("underscore field %q bypassed grant %q", field, grantPat)
				}
			}
		}
		pUser := &securityPrincipalR67{username: user}
		pKey := &securityPrincipalR67{username: user, authType: "api_key", apiKeyID: apiKeyID}
		pSvc := &securityPrincipalR67{username: user, isServiceToken: true}
		if apiKeyID != "" && principalIdentityKeyR96(pUser) == principalIdentityKeyR96(pKey) {
			t.Fatalf("user and api_key identity collided for user=%q key=%q", user, apiKeyID)
		}
		if principalIdentityKeyR96(pUser) == principalIdentityKeyR96(pSvc) {
			t.Fatalf("user and svc identity collided for user=%q", user)
		}
		tClean := strings.TrimSpace(rawTarget)
		if tClean != "" && tClean != "other_target" {
			r1 := httptest.NewRequest(http.MethodPost, "/_search", nil)
			r1 = r1.WithContext(withRequestedTargetCtxR71(r1.Context(), tClean))
			r2 := httptest.NewRequest(http.MethodPost, "/_search", nil)
			r2 = r2.WithContext(withRequestedTargetCtxR71(r2.Context(), "other_target"))
			if srv.computeAuthPrincipalDigestHexR80(r1) == srv.computeAuthPrincipalDigestHexR80(r2) {
				t.Fatalf("auth cache digest collided for targets %q vs other_target", tClean)
			}
		}
	})
}

func FuzzRound96_HighlightAmplificationAndSnapshotRenameBounds(f *testing.F) {
	f.Add("aaaaaa", "a", "<em>", "</em>", true, "$1$1")
	f.Add("<script>x</script>", "x", "<b>", "</b>", false, "prefix_$0")
	f.Add(strings.Repeat("a", 5000), "a", "<mark>", "</mark>", false, "$99")

	f.Fuzz(func(t *testing.T, text, term, preTag, postTag string, htmlEsc bool, repl string) {
		if len(text) > 16384 || len(term) > 64 || len(preTag) > 128 || len(postTag) > 128 || len(repl) > 64 {
			return
		}
		if term == "" {
			return
		}
		re, err := regexp.Compile(regexp.QuoteMeta(term))
		if err != nil {
			return
		}
		out, _ := highlightWithCombinedRegexAndEncoder(text, re, preTag, postTag, htmlEsc)
		if len(out) > maxHighlightOutputBytesR96+len(preTag)+len(postTag) {
			t.Fatalf("highlight output exceeded bound: got %d", len(out))
		}
		_ = applyJavaRegexSimpleReplacement(re, text, repl)
	})
}

func FuzzRound96_TimeoutHintCTEInlineAndBM25UnicodeSQL(f *testing.F) {
	f.Add("SELECT 'SET_VAR(x=1)' FROM t", "WHERE `f` = 'İıß'")
	f.Add("WITH `base_matched` AS (SELECT * FROM `db`.`t` WHERE \"a)b\" = 'c') -- SET_VAR(\nSELECT * FROM `base_matched` WHERE array_exists(_x -> _x = 'a', `tags`)", "(`__DORIS_DELETE_SIGN__` = 0)")
	f.Add("SELECT /*+ SET_VAR(query_timeout=5) */ * FROM t", "MATCH_ALL CHAR(31)")

	f.Fuzz(func(t *testing.T, sqlStr, pred string) {
		if len(sqlStr) > 4096 || len(pred) > 1024 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = injectDorisQueryTimeoutHintR80(ctx, sqlStr)
		inlined := inlineBaseMatchedCTEIfLambdaR94(sqlStr)
		if len(inlined) > (4<<20)+len(sqlStr) {
			t.Fatalf("CTE inline exceeded expansion bound: %d", len(inlined))
		}
		if utf8.ValidString(pred) {
			_ = extractOuterWherePredicateR67("SELECT * FROM t WHERE " + pred + " LIMIT 1")
			_ = stripRedundantBM25WhereTermsR73(pred)
		}
		_ = CheckStrictNereidsNormalizedSQLR94(sqlStr)
	})
}

func FuzzRound96_MustacheBudgetAppendDedupAndESQLPPLOverflow(f *testing.F) {
	f.Add(int64(42), float64(42), "1e308", "source=idx | top 2 a by `b` | head 3 | head 1")
	f.Add(int64(0), math.Copysign(0, -1), "9999999999999", "source=idx | rare 1 x by y | head 2 from 1")

	f.Fuzz(func(t *testing.T, iv int64, fv float64, numStr, ppl string) {
		if len(numStr) > 64 || len(ppl) > 256 {
			return
		}
		if math.IsNaN(fv) || math.IsInf(fv, 0) {
			return
		}
		_, _ = evalESQLFuncRound57("MV_MEDIAN", []any{[]any{fv, fv}})
		_, _ = evalESQLFuncRound57("MV_MEDIAN_ABSOLUTE_DEVIATION", []any{[]any{fv, -fv}})
		_, _ = evalESQLFuncRound57("MV_AVG", []any{[]any{1e308, 1e308}})
		resInt := evalESQLFunc("TO_INTEGER", []any{iv})
		if outIV, ok := resInt.(int64); ok && (outIV < math.MinInt32 || outIV > math.MaxInt32) {
			t.Fatalf("TO_INTEGER returned out-of-int32 value %d for %d", outIV, iv)
		}
		_ = evalESQLFunc("TO_INT", []any{json.Number(numStr)})
		_, _, _ = translateOpenSearchPPLToESQLWithMetaR94(ppl)
	})
}

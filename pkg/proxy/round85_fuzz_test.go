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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/painless"
)

func FuzzRound85_MemBackendSQLCaseSearchAndAggs(f *testing.F) {
	f.Add("CASE WHEN `a` > 1 THEN POW(`a`, 2) ELSE 0 END", "hello AND (world OR foo)", "CAST(`a` AS BIGINT)")
	f.Add("ATAN2(1, 2) + TRUNCATE(3.7, 1)", "((((a))))", "TRY_CAST(`s` AS DOUBLE)")
	f.Add("COALESCE(`missing`, `a`, 5)", "NOT (a OR b)", "SELECT 1")
	f.Fuzz(func(t *testing.T, expr, dsl, sqlFrag string) {
		if len(expr) > 256 {
			expr = expr[:256]
		}
		if len(dsl) > 256 {
			dsl = dsl[:256]
		}
		if len(sqlFrag) > 512 {
			sqlFrag = sqlFrag[:512]
		}
		row := map[string]any{"_id": "1", "a": int64(3), "s": "42.5", "body": "hello world"}
		_ = isArithmeticSQLExpr(expr)
		_ = evalNumericExpr(row, expr)
		_ = evalWhereExpr(row, expr)
		_ = hasUnwrappedNullColumnRef(row, expr)
		_ = evalDoris4SearchDSLR80Mem(row, dsl, "body", "OR")
		_ = extractStrictNumericCastSitesR65Mem(sqlFrag)
	})
}

func FuzzRound85_ESQLDateTruncMultivalueEnrichAndOpenSearchSQL(f *testing.F) {
	f.Add("2 weeks", "2026-05-15T12:00:00Z", `tags LIKE "a*" AND tags IS NOT NULL`, "alpha")
	f.Add("3 days", "1500-03-15T00:00:00Z", `tags NOT RLIKE "z.*"`, "beta")
	f.Add("1 quarter", "2024-02-29T23:59:59Z", `tags IS NULL OR tags == "x"`, "")
	f.Fuzz(func(t *testing.T, unit, tsStr, cond, elem string) {
		if len(unit) > 32 {
			unit = unit[:32]
		}
		if len(tsStr) > 64 {
			tsStr = tsStr[:64]
		}
		if len(cond) > 256 {
			cond = cond[:256]
		}
		if len(elem) > 64 {
			elem = elem[:64]
		}
		_ = evalESQLFunc("DATE_TRUNC", []any{unit, tsStr})
		rowMV := map[string]any{"tags": []string{elem, "other"}}
		_ = evalESQLExpr(cond, rowMV)
		rowEmpty := map[string]any{"tags": []string{}}
		_ = evalESQLExpr(cond, rowEmpty)
		_ = rewritePPLWhereR73(cond)
	})
}

func FuzzRound85_MustacheDelimitersAndIngestProcessors(f *testing.F) {
	f.Add("{{=<% %>=}}<%x%>", "^|$", "abc", "|")
	f.Add("{{#items}}{{x}}{{/items}}", "([a-z]+)", "foo bar baz", "$1_$1")
	f.Add("{{!comment}}{{^empty}}ok{{/empty}}", "a*", "aaaa", "x")
	f.Fuzz(func(t *testing.T, tpl, pat, src, repl string) {
		if len(tpl) > 256 {
			tpl = tpl[:256]
		}
		if len(pat) > 64 {
			pat = pat[:64]
		}
		if len(src) > 128 {
			src = src[:128]
		}
		if len(repl) > 64 {
			repl = repl[:64]
		}
		budget := 2048
		out, errM := evalMustacheBlockBounded(tpl, map[string]any{"x": src, "items": []any{1, 2}}, nil, 0, &budget)
		if budget < 0 {
			t.Fatalf("mustache budget went negative: %d", budget)
		}
		if errM == nil && len(out) > maxMustacheOutputBytes {
			t.Fatalf("mustache output %d exceeded maxMustacheOutputBytes %d", len(out), maxMustacheOutputBytes)
		}
		re, err := painless.CompileBoundedRawRegex(pat)
		if err == nil && re != nil {
			if gsubOut, errG := applyIngestGsubReplacement(re, src, repl); errG == nil && len(gsubOut) > 10*1024*1024 {
				t.Fatalf("ingest gsub output unexpectedly large: %d", len(gsubOut))
			}
		}
	})
}

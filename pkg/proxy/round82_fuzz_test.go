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

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound82_MustacheStepBudget(f *testing.F) {
	f.Add("{{#a}}{{#a}}{{x}}{{/a}}{{/a}}", "hello")
	f.Add("{{#url}}{{x}}{{/url}}", "a b&c=1")
	f.Add("{{!comment}}{{^empty}}ok{{/empty}}", "")
	f.Add("{{=<% %>=}}<%x%>", "delim")
	f.Add("{{^a}}fallback{{/a}}{{#missing}}no{{/missing}}", "inv")
	f.Fuzz(func(t *testing.T, tpl, val string) {
		if len(tpl) > 512 {
			tpl = tpl[:512]
		}
		if len(val) > 256 {
			val = val[:256]
		}
		b := 4096
		out, err := evalMustacheBlockBounded(tpl, map[string]any{
			"a": []any{1, 2, 3},
			"x": val,
		}, nil, 0, &b)
		if b < 0 {
			t.Fatalf("mustache step budget went negative: %d for tpl=%q", b, tpl)
		}
		if err == nil && len(out) > maxMustacheOutputBytes {
			t.Fatalf("mustache output %d exceeded maxMustacheOutputBytes %d", len(out), maxMustacheOutputBytes)
		}
	})
}

func FuzzRound82_RBACAllAndDataStreamRoutes(f *testing.F) {
	f.Add("/_all/_mapping", "PUT")
	f.Add("/_data_stream/_modify", "POST")
	f.Add("/_data_stream/_promote/ds1", "POST")
	f.Add("/idx-a/_ilm/retry", "POST")
	f.Add("/_all/_downgrade", "POST")
	s := NewServer("es_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = s.Close(context.Background()) }()
	s.mu.Lock()
	s.securityUsers["limited"] = map[string]any{
		"username":          "limited",
		"roles":             []string{"r_limited"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("FuzzPass1!"),
	}
	s.securityRoles["r_limited"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"idx-a"}, "privileges": []any{"read"}},
		},
	}
	s.mu.Unlock()
	h := s.Handler()
	f.Fuzz(func(t *testing.T, path, method string) {
		if len(path) > 256 || len(path) == 0 || path[0] != '/' {
			return
		}
		switch method {
		case "GET", "POST", "PUT", "DELETE", "HEAD":
		default:
			method = "GET"
		}
		req, err := http.NewRequest(method, "http://127.0.0.1:9200"+path, nil)
		if err != nil || req == nil {
			return
		}
		_ = hasWildcardOrAllTargetR82(path)
		req.SetBasicAuth("limited", "FuzzPass1!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("unexpected HTTP %d on %s %s", rec.Code, method, path)
		}
		if (method == "PUT" || method == "DELETE") && (rec.Code == http.StatusOK || rec.Code == http.StatusCreated) {
			t.Fatalf("limited read-only user unexpectedly succeeded (%d) on %s %s", rec.Code, method, path)
		}
	})
}

func FuzzRound82_ESQLAndSQL3VL(f *testing.F) {
	f.Add("NOT (n == 1)", "a", int64(1), true)
	f.Add("1 NOT IN (2, n) OR msg == 'a'", "a", int64(0), false)
	f.Add("msg LIKE 'a%' AND NOT (msg RLIKE 'z+')", "abc", int64(5), true)
	f.Add("tags LIKE 'a*' AND tags IS NOT NULL", "alpha", int64(2), false)
	f.Fuzz(func(t *testing.T, expr, msg string, n int64, isNull bool) {
		if len(expr) > 256 {
			expr = expr[:256]
		}
		if len(msg) > 128 {
			msg = msg[:128]
		}
		row := map[string]any{"msg": msg, "tags": []string{msg}}
		if isNull {
			row["n"] = nil
			row["tags"] = []string{}
		} else {
			row["n"] = n
		}
		r1 := evalESQLCond(expr, row)
		r2 := evalESQLCond(expr, row)
		if r1 != r2 {
			t.Fatalf("non-deterministic evalESQLCond for %q: %v vs %v", expr, r1, r2)
		}
		if row["msg"] != msg {
			t.Fatalf("evalESQLCond mutated row[msg] for %q", expr)
		}
		if !isNull && row["n"] != n {
			t.Fatalf("evalESQLCond mutated row[n] for %q", expr)
		}
	})
}

func FuzzRound82_Doris4SearchDSLMemNotPrecedence(f *testing.F) {
	f.Add("NOT foo AND bar", "bar baz", "body", "OR")
	f.Add("(a OR NOT b) AND c", "a c", "body", "AND")
	f.Add("NOT NOT x", "x", "body", "OR")
	f.Add("((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((((a))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))))", "a", "body", "AND")
	f.Fuzz(func(t *testing.T, dsl, text, col, op string) {
		if len(dsl) > 256 {
			dsl = dsl[:256]
		}
		if len(text) > 256 {
			text = text[:256]
		}
		if col == "" || len(col) > 32 {
			col = "body"
		}
		if op != "AND" {
			op = "OR"
		}
		_ = evalDoris4SearchDSLR80Mem(map[string]any{col: text}, dsl, col, op)
	})
}

func FuzzRound82_PPLWhereAndInjectHitsWindow(f *testing.F) {
	f.Add("a <> 'x' AND b =~ 'foo.*'", "SELECT `_id`, `_version`, '' AS `_source`, `_score` FROM (SELECT `_id`, `_version` FROM t) s")
	f.Add("c == 'y' OR d != 'z'", "SELECT `_id`, `_version`, `_source`, `_score` FROM t")
	f.Fuzz(func(t *testing.T, ppl, sql string) {
		if len(ppl) > 256 {
			ppl = ppl[:256]
		}
		if len(sql) > 512 {
			sql = sql[:512]
		}
		p1 := rewritePPLWhereR73(ppl)
		p2 := rewritePPLWhereR73(ppl)
		if p1 != p2 {
			t.Fatalf("non-deterministic rewritePPLWhereR73 for %q: %q vs %q", ppl, p1, p2)
		}
		if strings.Count(ppl, "'")%2 == 0 && strings.Count(p1, "'")%2 != 0 {
			t.Fatalf("rewritePPLWhereR73 broke single-quote parity for %q -> %q", ppl, p1)
		}
		if out, ok := injectHitsSelectColumns(sql, true, true); ok {
			if out == "" ||
				(strings.Contains(sql, "`_id`") && !strings.Contains(out, "`_id`")) ||
				(strings.Contains(sql, "`_score`") && !strings.Contains(out, "`_score`")) {
				t.Fatalf("injectHitsSelectColumns dropped required columns for %q -> %q", sql, out)
			}
			if strings.Count(sql, "(") == strings.Count(sql, ")") && strings.Count(out, "(") != strings.Count(out, ")") {
				t.Fatalf("injectHitsSelectColumns broke paren balance for %q -> %q", sql, out)
			}
		}
	})
}

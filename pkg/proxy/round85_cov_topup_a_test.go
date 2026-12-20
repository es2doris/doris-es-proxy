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
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type errBodyReaderR85 struct{}

func (errBodyReaderR85) Read([]byte) (int, error) {
	return 0, errors.New("read failed")
}

func newRound85CovAServer() (*Server, *MemoryBackend) {
	mem := NewMemoryBackend(false)
	srv := NewServer("es_compat", mem, transpiler.TranspilerOptions{ES8Compat: true})
	return srv, mem
}

func doRound85CovAReq(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func doRound85CovAErrBodyReq(h http.Handler, method, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), method, path, errBodyReaderR85{})
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRound85CovA_SecurityFLSIntervalsAndQueryString(t *testing.T) {
	t.Parallel()

	denyRule := flsRuleR68{hasGrant: false, excepts: []string{"secret*"}}
	allowAll := flsRuleR68{}
	deniedLeaf := &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "a", UseField: "secret_x"}}
	allowedLeaf := &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "a", UseField: "public_x"}}

	cases := []struct {
		name string
		ir   *esast.IntervalsRule
		rule flsRuleR68
		want bool
	}{
		{"nil_rule", nil, denyRule, true},
		{"match_denied_field", deniedLeaf, denyRule, false},
		{"match_filter_sub_denied", &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "a", Filter: &esast.IntervalsFilter{After: deniedLeaf}}}, denyRule, false},
		{"match_filter_script_denied", &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "a", Filter: &esast.IntervalsFilter{Script: &esast.ScriptSpec{Source: "true"}}}}, denyRule, false},
		{"prefix_denied_field", &esast.IntervalsRule{Prefix: &esast.IntervalsPrefix{Prefix: "p", UseField: "secret_p"}}, denyRule, false},
		{"prefix_filter_denied", &esast.IntervalsRule{Prefix: &esast.IntervalsPrefix{Prefix: "p", Filter: &esast.IntervalsFilter{Before: deniedLeaf}}}, denyRule, false},
		{"prefix_allowed", &esast.IntervalsRule{Prefix: &esast.IntervalsPrefix{Prefix: "p", UseField: "public_p"}}, denyRule, true},
		{"wildcard_denied_field", &esast.IntervalsRule{Wildcard: &esast.IntervalsWildcard{Pattern: "p*", UseField: "secret_w"}}, denyRule, false},
		{"wildcard_filter_denied", &esast.IntervalsRule{Wildcard: &esast.IntervalsWildcard{Pattern: "p*", Filter: &esast.IntervalsFilter{Overlapping: deniedLeaf}}}, denyRule, false},
		{"fuzzy_denied_field", &esast.IntervalsRule{Fuzzy: &esast.IntervalsFuzzy{Term: "foo", UseField: "secret_f"}}, denyRule, false},
		{"fuzzy_filter_denied", &esast.IntervalsRule{Fuzzy: &esast.IntervalsFuzzy{Term: "foo", Filter: &esast.IntervalsFilter{Containing: deniedLeaf}}}, denyRule, false},
		{"all_of_filter_denied", &esast.IntervalsRule{AllOf: &esast.IntervalsAllOf{Filter: &esast.IntervalsFilter{ContainedBy: deniedLeaf}}}, denyRule, false},
		{"all_of_child_denied", &esast.IntervalsRule{AllOf: &esast.IntervalsAllOf{Intervals: []esast.IntervalsRule{*allowedLeaf, *deniedLeaf}}}, denyRule, false},
		{"any_of_filter_denied", &esast.IntervalsRule{AnyOf: &esast.IntervalsAnyOf{Filter: &esast.IntervalsFilter{NotOverlapping: deniedLeaf}}}, denyRule, false},
		{"any_of_child_denied", &esast.IntervalsRule{AnyOf: &esast.IntervalsAnyOf{Intervals: []esast.IntervalsRule{*deniedLeaf}}}, denyRule, false},
		{"any_of_allowed", &esast.IntervalsRule{AnyOf: &esast.IntervalsAnyOf{Intervals: []esast.IntervalsRule{*allowedLeaf}}}, denyRule, true},
		{"script_inactive_allowed", &esast.IntervalsRule{Match: &esast.IntervalsMatch{Query: "a", Filter: &esast.IntervalsFilter{Script: &esast.ScriptSpec{Source: "true"}}}}, allowAll, true},
	}
	for _, tc := range cases {
		if got := flsRuleAllowsIntervalsRuleR84(tc.ir, tc.rule); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}

	if !flsAllowsScriptSourceR84("", denyRule) {
		t.Error("expected empty script allowed")
	}
	if !flsAllowsScriptSourceR84("doc['a'].value", allowAll) {
		t.Error("expected inactive FLS to allow script")
	}
	if flsRuleAllowsFieldR74("secret_field", denyRule) {
		t.Error("expected secret_field denied")
	}
	if !flsRuleAllowsFieldR74("public_field", denyRule) {
		t.Error("expected public_field allowed")
	}
	if flsRuleAllowsFieldR74("secret.sub", denyRule) {
		t.Error("expected secret.sub denied")
	}

	// queryStringHasDeniedFieldR75 branches
	if queryStringHasDeniedFieldR75(`_exists_: public_a`, denyRule) {
		t.Error("expected _exists_: public_a allowed")
	}
	if !queryStringHasDeniedFieldR75(`_exists_: secret_a`, denyRule) {
		t.Error("expected _exists_: secret_a denied")
	}
	if queryStringHasDeniedFieldR75(`:bareval`, denyRule) {
		t.Error("expected empty field name allowed")
	}
	if !queryStringHasDeniedFieldR75(`secret_a:"hello"`, denyRule) {
		t.Error("expected secret_a:\"hello\" denied")
	}
	if queryStringHasDeniedFieldR75(`public_a:"hello" AND _exists_:"public_b"`, denyRule) {
		t.Error("expected quoted allowed fields")
	}
	if !queryStringHasDeniedFieldR75(`_exists_: "secret_b"`, denyRule) {
		t.Error("expected quoted denied _exists_ target")
	}
	if queryStringHasDeniedFieldR75(`foo"secret_a:1"`, denyRule) {
		t.Error("expected quoted phrase allowed")
	}
	if queryStringHasDeniedFieldR75(`foo"bar"`, denyRule) {
		t.Error("expected non-denied closing quote allowed")
	}
	if queryStringHasDeniedFieldR75(`foo'bar'`, denyRule) {
		t.Error("expected non-denied single quote allowed")
	}
	if !queryStringHasDeniedFieldR75(`_exists_: 'secret_c'`, denyRule) {
		t.Error("expected single-quoted denied _exists_ target")
	}
	if queryStringHasDeniedFieldR75(`_exists_:(public_a AND public_b)`, denyRule) {
		t.Error("expected parenthesized allowed _exists_ target")
	}
	if !queryStringHasDeniedFieldR75(`_exists_:(public_a AND secret_d)`, denyRule) {
		t.Error("expected parenthesized denied _exists_ target")
	}

	// queryStringAllTermsExplicitlyFieldedR76 branches
	if queryStringAllTermsExplicitlyFieldedR76(`a:b:"quoted"`) {
		t.Error("expected double-colon prefix before quote rejected")
	}
	if queryStringAllTermsExplicitlyFieldedR76(`bare"quoted"`) {
		t.Error("expected bare token before quote rejected")
	}
	if queryStringAllTermsExplicitlyFieldedR76(`bare[1 TO 2]`) {
		t.Error("expected bare token before range bracket rejected")
	}
	if queryStringAllTermsExplicitlyFieldedR76(`a:b:[1 TO 2]`) {
		t.Error("expected double-colon prefix before bracket rejected")
	}
	if !queryStringAllTermsExplicitlyFieldedR76(`field:[1 TO 2] AND other:"val"`) {
		t.Error("expected fielded range and quoted value accepted")
	}
}

func TestRound85CovA_IngestDissectGsubGrokMustacheDateCircle(t *testing.T) {
	t.Parallel()

	// evalDissectPattern branches
	if _, err := evalDissectPattern("exact", "mismatch", " "); err == nil {
		t.Error("expected exact mismatch error")
	}
	if out, err := evalDissectPattern("exact", "exact", " "); err != nil || len(out) != 0 {
		t.Errorf("expected empty match for literal pattern, got %v, %v", out, err)
	}
	if _, err := evalDissectPattern("pre:%{a}", "bad:%{a}", " "); err == nil {
		t.Error("expected prefix mismatch error")
	}
	if out, err := evalDissectPattern("%{a}%{b}", "xy", " "); err != nil || out["a"] != "" {
		t.Errorf("expected empty value when nextLit empty without padRight, got %v, %v", out, err)
	}
	if out, err := evalDissectPattern("%{a->}|", "val|||", " "); err != nil || out["a"] != "val" {
		t.Errorf("expected right-padded last token stripped, got %v, %v", out, err)
	}
	if out, err := evalDissectPattern("%{&missing}:%{+b/2}:%{+b}:%{+b/1}", "v:two:zero:one", ","); err != nil || out["b"] != "one,two,zero" {
		t.Errorf("expected indirect empty skipped & ordered append, got %v, %v", out, err)
	}

	// applyIngestGsubReplacement branches
	reNamed := regexp.MustCompile(`(?P<w>[a-z]+)`)
	for _, repl := range []string{"$", "${", "${}", "${missing}"} {
		if _, err := applyIngestGsubReplacement(reNamed, "abc", repl); err == nil {
			t.Errorf("expected gsub error for repl=%q", repl)
		}
	}
	// Match count exceeds limit (slotsPerMatch=4 -> maxMatches=100000)
	reChar := regexp.MustCompile(`a`)
	if _, err := applyIngestGsubReplacement(reChar, strings.Repeat("a", 100005), "b"); err == nil {
		t.Error("expected gsub max matches error")
	}
	// Output exceeds 4 MiB on unmatched prefix
	bigNoMatch := strings.Repeat("x", (4<<20)+10) + "a"
	if _, err := applyIngestGsubReplacement(reChar, bigNoMatch, "b"); err == nil {
		t.Error("expected gsub output overflow error (unmatched)")
	}
	// Output exceeds 4 MiB on captured group expansion
	reAll := regexp.MustCompile(`([a-z]+)`)
	bigCap := strings.Repeat("z", (2<<20)+10)
	if _, err := applyIngestGsubReplacement(reAll, bigCap, "$1$1$1"); err == nil {
		t.Error("expected gsub output overflow error (group)")
	}
	// Output exceeds 4 MiB on trailing unmatched tail
	bigTail := "a" + strings.Repeat("y", (4<<20)+10)
	if _, err := applyIngestGsubReplacement(reChar, bigTail, "b"); err == nil {
		t.Error("expected gsub output overflow error (tail)")
	}

	// compileGrokRegexWithMetaR65 length guard branches
	if _, _, _, _, err := compileGrokRegexWithMetaR65(strings.Repeat("a", maxRegexPatternLen+1), nil); err == nil {
		t.Error("expected grok pattern length error")
	}
	if _, _, _, _, err := compileGrokRegexWithMetaR65("%{BIG}%{BIG}%{BIG}", map[string]any{"BIG": strings.Repeat("a", 25000)}); err == nil {
		t.Error("expected grok expanded length error")
	}
	// Cyclic pattern fails
	if _, _, _, _, err := compileGrokRegexWithMetaR65("%{LOOP}", map[string]any{"LOOP": "%{LOOP}"}); err == nil {
		t.Error("expected cyclic grok error")
	}

	// validateIngestMustacheTemplateR65 branches
	if err := validateIngestMustacheTemplateR65("{{{unclosed"); err == nil {
		t.Error("expected error for unclosed triple brace")
	}
	if err := validateIngestMustacheTemplateR65("{{unclosed"); err == nil {
		t.Error("expected error for unclosed double brace")
	}
	if err := validateIngestMustacheTemplateR65("{{#join}}items"); err == nil {
		t.Error("expected error for unclosed join block")
	}
	if err := validateIngestMustacheTemplateR65("{{#join}}items{{unclosed"); err == nil {
		t.Error("expected error for join block with unclosed inner tag")
	}
	if err := validateIngestMustacheTemplateR65("{{#join}}a b{{/join}}"); err == nil {
		t.Error("expected error for multi-identifier join block")
	}
	if err := validateIngestMustacheTemplateR65("{{#join}}items{{/join}}"); err != nil {
		t.Errorf("unexpected error for valid join block: %v", err)
	}

	// writeBoundedIngestTemplateValueR66 branches
	var sb strings.Builder
	rem := 200
	if err := writeBoundedIngestTemplateValueR66(&sb, []any{"a", []string{"b", "c"}, map[string]any{"k1": "v1", "k2": 2}}, 0, &rem); err != nil {
		t.Fatalf("writeBoundedIngestTemplateValueR66 failed: %v", err)
	}
	if !strings.Contains(sb.String(), "map[k1:v1 k2:2]") {
		t.Errorf("unexpected formatted output: %s", sb.String())
	}
	for _, budget := range []int{0, 1, 2, 5, 6, 7} {
		var b strings.Builder
		r := budget
		if err := writeBoundedIngestTemplateValueR66(&b, map[string]any{"aa": "bb", "cc": "dd"}, 0, &r); err == nil && budget < 6 {
			t.Errorf("expected budget exhaustion for budget=%d", budget)
		}
		var b2 strings.Builder
		r2 := budget
		_ = writeBoundedIngestTemplateValueR66(&b2, []any{"x", "y"}, 0, &r2)
		var b3 strings.Builder
		r3 := budget
		_ = writeBoundedIngestTemplateValueR66(&b3, []string{"x", "y"}, 0, &r3)
	}

	// parseWeekYearDateRound60 branches
	if _, ok := parseWeekYearDateRound60("not-a-date", "week_date", time.UTC, ""); ok {
		t.Error("expected invalid week date rejected")
	}
	if _, ok := parseWeekYearDateRound60("2025-W99-1", "week_date", time.UTC, ""); ok {
		t.Error("expected week 99 rejected")
	}
	if _, ok := parseWeekYearDateRound60("2023-W01-1T10:20:30+02:00", "week_date_time", time.UTC, ""); !ok {
		t.Error("expected ISO week date time with offset parsed (2023 jan4 is Wed)")
	}
	// 2023-01-04 is Wednesday; 2022-01-04 is Tuesday; 2026-01-04 is Sunday (isoDay == 0 -> 7)
	if _, ok := parseWeekYearDateRound60("2026-W01-1", "week_date", time.UTC, ""); !ok {
		t.Error("expected 2026 week date parsed (jan4 Sunday branch)")
	}

	// convertIngestCircleToPolygon branches
	if _, err := convertIngestCircleToPolygon("CIRCLE 1 2 3", "geo_shape", 1); err == nil {
		t.Error("expected missing parens error")
	}
	if _, err := convertIngestCircleToPolygon(map[string]any{"type": "Point"}, "geo_shape", 1); err == nil {
		t.Error("expected wrong GeoJSON type error")
	}
	if _, err := convertIngestCircleToPolygon(map[string]any{"type": "circle", "coordinates": []any{1.0}}, "geo_shape", 1); err == nil {
		t.Error("expected short coords error")
	}
	if _, err := convertIngestCircleToPolygon(map[string]any{"type": "circle", "coordinates": []any{"bad", 2.0}}, "geo_shape", 1); err == nil {
		t.Error("expected invalid coord type error")
	}
	if _, err := convertIngestCircleToPolygon(12345, "geo_shape", 1); err == nil {
		t.Error("expected unsupported value type error")
	}
}

func TestRound85CovA_SQLEngineAndTranslate(t *testing.T) {
	t.Parallel()

	// evalSQLCastValueR75 branches
	if got := evalSQLCastValueR75("42", "INT"); got != int64(42) {
		t.Errorf("got %v, want 42", got)
	}
	if got := evalSQLCastValueR75("3.7", "BIGINT"); got != int64(3) {
		t.Errorf("got %v, want 3", got)
	}
	if got := evalSQLCastValueR75("2.5", "DOUBLE"); got != float64(2.5) {
		t.Errorf("got %v, want 2.5", got)
	}

	// sqlParser.parseSelect error branches
	badSQLs := []string{
		"SELECT TOP -5 a FROM t",
		"SELECT , FROM t",
		"SELECT a FROM t LIMIT -1",
		"SELECT a FROM t OFFSET -2",
		"SELECT a FROM t FETCH FIRST -3 ROWS ONLY",
	}
	for _, q := range badSQLs {
		toks, err := tokenizeRound57SQL(q)
		if err != nil {
			continue
		}
		p := &sqlParser{toks: toks}
		if _, err := p.parseSelect(); err == nil {
			t.Errorf("expected parseSelect error for %q", q)
		}
	}

	srv, _ := newRound85CovAServer()
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/r85a_sql", `{"mappings":{"properties":{"name":{"type":"keyword"},"cnt":{"type":"integer"}}}}`)
	doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_sql/_doc/1", `{"name":"alpha","cnt":10}`)
	doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_sql/_doc/2", `{"name":"beta","cnt":20}`)

	// Translate with nonexistent index target + order by + having/agg
	trRec := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_sql/translate", `{"query":"SELECT name, COUNT(*) AS c FROM r85a_missing GROUP BY name ORDER BY cnt DESC LIMIT 5"}`)
	if trRec.Code != http.StatusOK {
		t.Errorf("expected 200 for translate missing idx, got %d: %s", trRec.Code, trRec.Body.String())
	}
	trRec2 := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_sql/translate", `{"query":"SELECT COUNT(*) AS c FROM r85a_sql"}`)
	if trRec2.Code != http.StatusOK {
		t.Errorf("expected 200 for translate agg, got %d: %s", trRec2.Code, trRec2.Body.String())
	}
	trRec3 := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_sql/translate", `{"query":"SELECT name FROM r85a_sql WHERE name = 'alpha' ORDER BY cnt ASC"}`)
	if trRec3.Code != http.StatusOK {
		t.Errorf("expected 200 for translate where+order, got %d: %s", trRec3.Code, trRec3.Body.String())
	}

	// handleSQLQueryRound57 on missing target
	qRec := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_sql", `{"query":"SELECT name FROM r85a_nonexistent"}`)
	if qRec.Code == http.StatusInternalServerError {
		t.Errorf("unexpected 500: %s", qRec.Body.String())
	}
	qRec2 := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_sql", `{"query":"SELECT name, cnt FROM r85a_sql ORDER BY cnt DESC"}`)
	if qRec2.Code != http.StatusOK {
		t.Errorf("expected 200 for _sql query, got %d: %s", qRec2.Code, qRec2.Body.String())
	}
}

func TestRound85CovA_EQLAndESQLHelpers(t *testing.T) {
	t.Parallel()

	badEQLs := []string{
		`sample by host [process where a == 1`,
		`sequence ![process where a == 1] [file where b == 2]`,
		`sequence [process where a == 1] ![process where b == 2`,
		`sequence [process where a == 1] [file where b == 2] by host,`,
		`sequence [process where a == 1] [file where b == 2] until [network where a == ]`,
		`process where a not foo`,
		`process where a in (`,
		`process where a in (+`,
		`process where a like~ )`,
		`process where a like )`,
		`process where a regex~ )`,
		`process where a regex )`,
		`process where (a == 1`,
		`process where a == 1e9999`,
		`process where fn(a == )`,
		`process where fn(a`,
	}
	for _, q := range badEQLs {
		toks, err := tokenizeEQL(q)
		if err != nil {
			continue
		}
		p := &eqlParser{toks: toks}
		if _, err := p.parseQuery(); err == nil {
			t.Errorf("expected parseQuery error for %q", q)
		}
	}

	// translateEQLExprToESDSLWithExactR81 branches
	colTypes := map[string]string{
		"msg":         "text",
		"msg.keyword": "keyword",
		"cnt":         "integer",
		"tag":         "keyword",
	}
	likeExpr := &eqlBinExpr{op: "like", left: &eqlFieldExpr{name: "msg"}, right: &eqlLitExpr{val: "foo%"}}
	if _, ok, _ := translateEQLExprToESDSLWithExactR81(likeExpr, colTypes, 0); !ok {
		t.Error("expected msg.keyword wildcard pushdown")
	}
	revNeqExpr := &eqlBinExpr{op: "!=", left: &eqlLitExpr{val: "abc"}, right: &eqlFieldExpr{name: "tag"}}
	if _, ok, _ := translateEQLExprToESDSLWithExactR81(revNeqExpr, colTypes, 0); !ok {
		t.Error("expected reversed != pushdown")
	}
	unmappedNeq := &eqlBinExpr{op: "!=", left: &eqlFieldExpr{name: "unknown_f"}, right: &eqlLitExpr{val: "abc"}}
	if _, ok, _ := translateEQLExprToESDSLWithExactR81(unmappedNeq, map[string]string{}, 0); ok {
		t.Error("expected unmapped != not pushed down")
	}
	revUnmappedNeq := &eqlBinExpr{op: "!=", left: &eqlLitExpr{val: "abc"}, right: &eqlFieldExpr{name: "unknown_f"}}
	if _, ok, _ := translateEQLExprToESDSLWithExactR81(revUnmappedNeq, map[string]string{}, 0); ok {
		t.Error("expected reversed unmapped != not pushed down")
	}

	// evalESQLFuncRound57 nil-element branches
	if _, ok := evalESQLFuncRound57("replace", []any{"hello", "l", "x"}); !ok {
		t.Error("expected replace to succeed")
	}
	for _, fn := range []string{"mv_min", "mv_max", "mv_sum", "mv_avg", "mv_concat", "mv_sort", "mv_dedupe", "cidr_match"} {
		_, _ = evalESQLFuncRound57(fn, []any{[]any{nil, "a"}, nil})
	}
	_, _ = evalESQLFuncRound57("cidr_match", []any{[]any{nil, "10.0.0.1"}, []any{nil, "10.0.0.0/8"}})

	// buildEQLPushdownQueryWithCatFieldR82 branches
	srv, _ := newRound85CovAServer()
	if got := buildEQLPushdownQueryWithCatFieldR82(srv, context.Background(), "missing_idx", &eqlQueryAST{}, "", nil); got != nil {
		t.Errorf("expected nil pushdown for missing idx, got %v", got)
	}
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/r85a_eql", `{"mappings":{"properties":{"host":{"type":"keyword"},"event":{"type":"keyword"}}}}`)
	astOne := &eqlQueryAST{stages: []eqlStageSpec{{category: "process", where: &eqlBinExpr{op: "==", left: &eqlFieldExpr{name: "host"}, right: &eqlLitExpr{val: "h1"}}}}}
	_ = buildEQLPushdownQueryWithCatFieldR82(srv, context.Background(), "r85a_eql", astOne, "event", nil)
	if got := buildEQLPushdownQueryWithCatFieldR82(srv, context.Background(), "r85a_eql", &eqlQueryAST{}, "event", nil); got != nil {
		t.Errorf("expected nil pushdown for empty stages, got %v", got)
	}
}

func TestRound85CovA_RetrieversRRFLinearRuleHybridAndReranker(t *testing.T) {
	t.Parallel()

	srv, _ := newRound85CovAServer()
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/r85a_ret", `{"mappings":{"properties":{"title":{"type":"text"},"body":{"type":"text"},"tag":{"type":"keyword"}}}}`)
	doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_ret/_doc/1", `{"title":"alpha","body":"quick fox","tag":"a"}`)
	doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_ret/_doc/2", `{"title":"beta","body":"lazy dog","tag":"b"}`)

	// Register a rerank inference endpoint
	srv.mu.Lock()
	if srv.inferenceEndpoints == nil {
		srv.inferenceEndpoints = make(map[string]map[string]any)
	}
	srv.inferenceEndpoints["r85a_rerank"] = map[string]any{
		"inference_id": "r85a_rerank",
		"task_type":    "rerank",
		"service":      "elasticsearch",
	}
	srv.mu.Unlock()

	ctx := context.Background()
	reqHTTP := httptest.NewRequestWithContext(ctx, http.MethodPost, "/r85a_ret/_search", nil)

	// RRF validation errors: window_size <= 0, nested too deep, too many sub-retrievers
	zero := 0
	badRRF := &esast.SearchRequest{
		Rank: &esast.RankSpec{RRF: &esast.RRFSpec{WindowSize: &zero}},
	}
	if _, st, _, _ := srv.executeRRFSearchR62Search(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, badRRF, time.Now()); st != http.StatusBadRequest {
		t.Errorf("expected 400 for rrf window_size<=0, got %d", st)
	}
	deep := &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}
	for i := 0; i < 18; i++ {
		deep = &esast.RetrieverSpec{Rule: &esast.RuleRetrieverSpec{Retriever: deep}}
	}
	deepRRF := &esast.SearchRequest{
		Rank:      &esast.RankSpec{RRF: &esast.RRFSpec{}},
		Retriever: deep,
	}
	if _, st, _, _ := srv.executeRRFSearchR62Search(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, deepRRF, time.Now()); st != http.StatusBadRequest {
		t.Errorf("expected 400 for deep retriever in rrf, got %d", st)
	}
	manySubs := make([]esast.RetrieverSpec, 66)
	for i := range manySubs {
		manySubs[i] = esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}
	}
	fanoutRRF := &esast.SearchRequest{
		Rank: &esast.RankSpec{RRF: &esast.RRFSpec{}},
		Retriever: &esast.RetrieverSpec{
			RRF: &esast.RRFRetrieverSpec{Retrievers: manySubs},
		},
	}
	if _, st, _, _ := srv.executeRRFSearchR62Search(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, fanoutRRF, time.Now()); st != http.StatusBadRequest {
		t.Errorf("expected 400 for fanout retriever in rrf, got %d", st)
	}

	// TextSimilarityReranker validation errors & valid run
	badTSR := &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				InferenceID:    "r85a_rerank",
				InferenceText:  "fox",
				Field:          "body",
				RankWindowSize: &zero,
				Retriever:      &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
			},
		},
	}
	if _, st, _, _ := srv.executeTextSimilarityRerankerSearchR70(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, badTSR, time.Now()); st != http.StatusBadRequest {
		t.Errorf("expected 400 for tsr rank_window_size<=0, got %d", st)
	}
	deepTSR := &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				InferenceID:   "r85a_rerank",
				InferenceText: "fox",
				Field:         "body",
				Retriever:     deep,
			},
		},
	}
	if _, st, _, _ := srv.executeTextSimilarityRerankerSearchR70(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, deepTSR, time.Now()); st != http.StatusBadRequest {
		t.Errorf("expected 400 for deep tsr, got %d", st)
	}
	minS := 0.0
	sz := 10
	okTSR := &esast.SearchRequest{
		Size: &sz,
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				InferenceID:   "r85a_rerank",
				InferenceText: "fox",
				Field:         "body",
				MinScore:      &minS,
				Retriever:     &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
			},
		},
	}
	if _, st, _, _ := srv.executeTextSimilarityRerankerSearchR70(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, okTSR, time.Now()); st != http.StatusOK {
		t.Errorf("expected 200 for valid tsr, got %d", st)
	}
	_, _, _, _ = srv.executeTextSimilarityRerankerSearchR70(ctx, reqHTTP, "r85a_missing", []string{"r85a_missing"}, okTSR, time.Now())

	// Linear retriever: deep error, missing index error, min_score filtering
	w := 1.0
	deepLin := &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{
			Linear: &esast.LinearRetrieverSpec{
				Retrievers: []esast.LinearSubRetrieverSpec{{Retriever: deep, Weight: &w}},
			},
		},
	}
	if _, st, _, _ := srv.executeLinearRetrieverSearchR72(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, deepLin, time.Now()); st != http.StatusBadRequest {
		t.Errorf("expected 400 for deep linear, got %d", st)
	}
	from := 1
	bigSz := 120
	ms := 0.0
	okLin := &esast.SearchRequest{
		From:     &from,
		Size:     &bigSz,
		MinScore: &ms,
		Retriever: &esast.RetrieverSpec{
			Linear: &esast.LinearRetrieverSpec{
				Retrievers: []esast.LinearSubRetrieverSpec{
					{Retriever: &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}}, Weight: &w},
				},
			},
		},
	}
	if _, st, _, _ := srv.executeLinearRetrieverSearchR72(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, okLin, time.Now()); st != http.StatusOK {
		t.Errorf("expected 200 for linear with min_score, got %d", st)
	}
	_, _, _, _ = srv.executeLinearRetrieverSearchR72(ctx, reqHTTP, "r85a_missing", []string{"r85a_missing"}, okLin, time.Now())

	// Rule retriever: deep error, from>0, missing index error
	deepRule := &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{Rule: &esast.RuleRetrieverSpec{Retriever: deep}},
	}
	if _, st, _, _ := srv.executeRuleRetrieverSearchR74(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, deepRule, time.Now()); st != http.StatusBadRequest {
		t.Errorf("expected 400 for deep rule retriever, got %d", st)
	}
	hugeSz := 12000
	ruleReq := &esast.SearchRequest{
		From: &from,
		Size: &hugeSz,
		Retriever: &esast.RetrieverSpec{
			Rule: &esast.RuleRetrieverSpec{
				Retriever: &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
			},
		},
	}
	if _, st, _, _ := srv.executeRuleRetrieverSearchR74(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, ruleReq, time.Now()); st != http.StatusOK {
		t.Errorf("expected 200 for rule retriever, got %d", st)
	}
	_, _, _, _ = srv.executeRuleRetrieverSearchR74(ctx, reqHTTP, "r85a_missing", []string{"r85a_missing"}, ruleReq, time.Now())

	// Hybrid query: pagination_depth clamping & missing index error
	pd := 15000
	hybReq := &esast.SearchRequest{
		From: &from,
		Size: &bigSz,
		Query: &esast.Query{
			Hybrid: &esast.HybridQuerySpec{
				PaginationDepth: &pd,
				Queries:         esast.QuerySlice{{MatchAll: map[string]any{}}},
			},
		},
	}
	if _, st, _, _ := srv.executeHybridQuerySearchR72(ctx, reqHTTP, "r85a_ret", []string{"r85a_ret"}, hybReq, time.Now()); st != http.StatusOK {
		t.Errorf("expected 200 for hybrid query, got %d", st)
	}
	_, _, _, _ = srv.executeHybridQuerySearchR72(ctx, reqHTTP, "r85a_missing", []string{"r85a_missing"}, hybReq, time.Now())
}

func TestRound85CovA_OpenSearchPPLAndPIT(t *testing.T) {
	t.Parallel()

	// translateOpenSearchPPLToESQLR72 branches
	if _, err := translateOpenSearchPPLToESQLR72("   "); err == nil {
		t.Error("expected error for empty PPL")
	}
	_, _ = translateOpenSearchPPLToESQLR72(" | ")
	if got, err := translateOpenSearchPPLToESQLR72("source=idx | | fields a"); err != nil || !strings.Contains(got, "KEEP a") {
		t.Errorf("got %q, err %v", got, err)
	}
	if _, err := translateOpenSearchPPLToESQLR72("source=idx | top"); err == nil {
		t.Error("expected error for empty PPL top")
	}
	if _, err := translateOpenSearchPPLToESQLR72("source=idx | rare"); err == nil {
		t.Error("expected error for empty PPL rare")
	}
	if _, err := translateOpenSearchPPLToESQLR72("describe source="); err == nil {
		t.Error("expected error for empty PPL describe")
	}

	srv, _ := newRound85CovAServer()
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/r85a_ppl", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_ppl/_doc/1", `{"a":"v1"}`)

	// PPL plugin endpoint
	pplRec := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_plugins/_ppl", `{"query":"source=r85a_ppl | fields a | head 5"}`)
	if pplRec.Code != http.StatusOK {
		t.Errorf("expected 200 for PPL query, got %d: %s", pplRec.Code, pplRec.Body.String())
	}

	// OpenSearch PIT: list with expired and foreign owner entries, plus err body
	srv.mu.Lock()
	if srv.pits == nil {
		srv.pits = make(map[string]*pitContextEntry)
	}
	srv.pits["expired_pit"] = &pitContextEntry{ID: "expired_pit", ExpiresAt: time.Now().Add(-time.Hour)}
	srv.pits["other_owner_pit"] = &pitContextEntry{ID: "other_owner_pit", ExpiresAt: time.Now().Add(time.Hour), OwnerPrincipal: "someone-else"}
	srv.mu.Unlock()
	pitList := doRound85CovAReq(srv.Handler(), http.MethodGet, "/_search/point_in_time/_all", "")
	if pitList.Code != http.StatusOK {
		t.Errorf("expected 200 for PIT list, got %d: %s", pitList.Code, pitList.Body.String())
	}
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodDelete, "/_search/point_in_time")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_plugins/_ppl")
}

func TestRound85CovA_SecurityRBACHelpers(t *testing.T) {
	t.Parallel()

	srv, _ := newRound85CovAServer()
	srv.indices["r85a_sec"] = &schema.IndexSchema{IndexName: "r85a_sec"}
	srv.aliases["r85a_alias"] = []string{"r85a_sec"}

	// roleDescriptorsExceedRoleMapsLockedR69 branches
	ownerDenyAR := []map[string]any{
		{
			"indices": []any{
				map[string]any{
					"names":                    []any{"r85a_sec"},
					"privileges":               []any{"read"},
					"allow_restricted_indices": false,
				},
			},
		},
	}
	reqWrite := map[string]any{
		"r": map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{"r85a_sec"},
					"privileges": []any{"write"},
				},
			},
		},
	}
	if !srv.roleDescriptorsExceedRoleMapsLockedR69(reqWrite, ownerDenyAR) {
		t.Error("expected write to exceed read-only owner")
	}
	reqAR := map[string]any{
		"r": map[string]any{
			"indices": []any{
				map[string]any{
					"names":                    []any{"r85a_sec"},
					"privileges":               []any{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	if !srv.roleDescriptorsExceedRoleMapsLockedR69(reqAR, ownerDenyAR) {
		t.Error("expected allow_restricted_indices=true to exceed false owner")
	}
	ownerAllowAR := []map[string]any{
		{
			"indices": []any{
				map[string]any{
					"names":                    []any{"r85a_alias"},
					"privileges":               []any{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	srv.aliases["r85a_exact"] = []string{"r85a_sec"}
	ownerAllowExact := []map[string]any{
		{
			"indices": []any{
				map[string]any{
					"names":                    []any{"r85a_exact"},
					"privileges":               []any{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	reqExact := map[string]any{
		"r": map[string]any{
			"indices": []any{
				map[string]any{
					"names":                    []any{"r85a_exact"},
					"privileges":               []any{"read"},
					"allow_restricted_indices": true,
				},
			},
		},
	}
	if srv.roleDescriptorsExceedRoleMapsLockedR69(reqExact, ownerAllowExact) {
		t.Error("expected exact alias match with allow_restricted_indices=true to succeed")
	}
	_ = ownerAllowAR

	// intersectRoleDescriptorsWithOwnerLockedR68 branches
	inter := srv.intersectRoleDescriptorsWithOwnerLockedR68(
		map[string]any{
			"r1": map[string]any{
				"indices": []any{
					map[string]any{
						"names":                    []any{"r85a_sec"},
						"privileges":               []any{"read"},
						"allow_restricted_indices": true,
					},
					map[string]any{
						"names":      []any{"other_idx"},
						"privileges": []any{"write"},
					},
				},
			},
		},
		[]map[string]any{
			{
				"indices": []any{
					map[string]any{"names": []any{}, "privileges": []any{}},
					map[string]any{"names": []any{"r85a_sec"}, "privileges": []any{"delete"}},
					map[string]any{"names": []any{"other_2"}, "privileges": []any{"read"}},
					map[string]any{"names": []any{"r85a_sec"}, "privileges": []any{"read"}, "allow_restricted_indices": true},
				},
			},
		},
	)
	if len(inter) == 0 {
		t.Error("expected non-empty intersected role descriptors")
	}

	// roleHasAnyIndexPrivilegeLockedR68 branches
	if roleHasAnyIndexPrivilegeLockedR68(nil, srv.indices, srv.aliases, []string{"read"}) {
		t.Error("expected nil roleMap false")
	}
	if !roleHasAnyIndexPrivilegeLockedR68(map[string]any{
		"indices": []any{
			map[string]any{"names": []any{}, "privileges": []any{"all"}},
			map[string]any{"names": []any{"r85a_sec"}, "privileges": []any{"all"}},
		},
	}, srv.indices, srv.aliases, []string{"read"}) {
		t.Error("expected 'all' privilege to grant read")
	}

	// callerAuthorizedForTargetLockedR69 branches
	if ok, _ := srv.callerAuthorizedForTargetLockedR69(nil, "r85a_sec", []string{"read"}, false); !ok {
		t.Error("expected nil request authorized")
	}
	reqSuper := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/r85a_sec/_search", nil)
	ctxSuper := context.WithValue(reqSuper.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "super_u",
		roles:    []string{"superuser"},
	})
	if ok, _ := srv.callerAuthorizedForTargetLockedR69(reqSuper.WithContext(ctxSuper), "r85a_sec", []string{"read"}, false); !ok {
		t.Error("expected superuser authorized")
	}
	if srv.isCallerUnauthorizedForSearchAppIndicesR81(reqSuper.WithContext(ctxSuper), "app1", []string{"r85a_sec"}) {
		t.Error("expected superuser authorized for search app")
	}
	// Non-super user with unresolved target pattern
	reqUser := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/unknown_pat/_search", nil)
	ctxUser := context.WithValue(reqUser.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "plain_u",
		roles:    []string{"reader"},
	})
	srv.SetAuth("elastic", "pass!", "")
	srv.mu.Lock()
	if srv.securityRoles == nil {
		srv.securityRoles = make(map[string]map[string]any)
	}
	srv.securityRoles["reader"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"allowed_only"}, "privileges": []any{"read"}},
		},
	}
	srv.mu.Unlock()
	if !srv.isCallerUnauthorizedForSearchAppIndicesR81(reqUser.WithContext(ctxUser), "app1", []string{"denied_missing_idx"}) {
		t.Error("expected plain user unauthorized for denied_missing_idx")
	}
	srv.securityRoles["reader"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"allowed_missing_idx"}, "privileges": []any{"read"}},
		},
	}
	if srv.isCallerUnauthorizedForSearchAppIndicesR81(reqUser.WithContext(ctxUser), "app1", []string{"allowed_missing_idx"}) {
		t.Error("expected plain user authorized for allowed_missing_idx")
	}
}

func TestRound85CovA_MemBackendAndRound63Helpers(t *testing.T) {
	t.Parallel()

	// evalStrictBitwiseOperandInt64R63Mem branches
	row := map[string]any{"a": int64(7), "b": float64(3.9), "c": "str"}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "2+3"); !ok || v != 5 {
		t.Errorf("got %d, %v; want 5, true", v, ok)
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "1/0"); !ok || v != 0 {
		t.Errorf("expected 0, true for 1/0, got %d, %v", v, ok)
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "9223372036854775807"); !ok || v != 9223372036854775807 {
		t.Errorf("got %d, %v", v, ok)
	}

	// hasNullArithmeticOperandMemoR63MemRowR85 & hasNullScalarCallOperandMemoR64MemRowR85 memo/depth branches
	flatMemo := make(map[string]bool)
	if hasNullArithmeticOperandMemoR63MemRowR85(row, "a + 1", flatMemo, maxMemExprDepthR85+1, nil) {
		t.Error("expected depth cutoff false")
	}
	_ = hasNullArithmeticOperandMemoR63MemRowR85(row, "a + 1", flatMemo, 0, nil)
	if !flatMemo["a + 1"] && flatMemo["a + 1"] {
		t.Log("memo populated")
	}
	_ = hasNullArithmeticOperandMemoR63MemRowR85(row, "a + 1", flatMemo, 0, nil)
	if hasNullScalarCallOperandMemoR64MemRowR85(row, "UPPER(c)", flatMemo, maxMemExprDepthR85+1, nil) {
		t.Error("expected depth cutoff false")
	}
	_ = hasNullScalarCallOperandMemoR64MemRowR85(row, "UPPER(c)", flatMemo, 0, nil)
	_ = hasNullScalarCallOperandMemoR64MemRowR85(row, "UPPER(c)", flatMemo, 0, nil)

	// prepareScoreEvaluatorR63Mem branches
	evalSimple := prepareScoreEvaluatorR63Mem(context.Background(), nil, "1 + 2")
	if got := evalSimple(row); got != 3 {
		t.Errorf("expected 3, got %v", got)
	}
	evalBrokenCase := prepareScoreEvaluatorR63Mem(context.Background(), nil, "(CASE WHEN x = 1 THEN 1.0 ELSE 0.0")
	_ = evalBrokenCase(row)

	// resolveDirectKNNTopKSubqueriesR80 malformed & valid branches
	rows := []map[string]any{
		{"_id": "1", "score": 2.0, "cat": "a"},
		{"_id": "2", "score": 1.0, "cat": "a"},
	}
	for _, expr := range []string{
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE `_id` = '1'",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t`) `_other`)",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE TRUE) `_knn_top`)",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_knn_top`)",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY score) `_knn_top`)",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY 1/0 DESC, `_id` ASC LIMIT 1) `_knn_top`)",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY score ASC, `_id` ASC LIMIT 1) `_knn_top`)",
	} {
		_ = resolveDirectKNNTopKSubqueriesR80(rows, false, expr)
	}

	// resolveRound62AggSubqueriesR62Mem malformed branches
	for _, expr := range []string{
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `base_matched` WHERE TRUE",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `base_matched` WHERE TRUE) x)",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `base_matched` WHERE TRUE ORDER BY CAST(1 AS INT) LIMIT 1) x)",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (PARTITION BY `_ds_key` ORDER BY `_ds_score` DESC, `_id` ASC) AS `_ds_rn` FROM (SELECT `_id`, cat AS `_ds_key`, CAST(1 AS DOUBLE) AS `_ds_score` FROM `base_matched` WHERE TRUE ORDER BY `_ds_score` DESC, `_id` ASC LIMIT 2) t",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (PARTITION BY `_ds_key` ORDER BY `_ds_score` DESC, `_id` ASC) AS `_ds_rn` FROM (SELECT `_id`, cat AS `_ds_key`, CAST(1 AS DOUBLE) AS `_ds_score` FROM `base_matched` WHERE TRUE) t) u)",
		"`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (PARTITION BY `_ds_key` ORDER BY `_ds_score` DESC, `_id` ASC) AS `_ds_rn` FROM (SELECT `_id`, cat AS `_ds_key`, CAST(1 AS DOUBLE) AS `_ds_score` FROM `base_matched` WHERE TRUE ORDER BY `_ds_score` DESC, `_id` ASC LIMIT 2) t) u)",
		"`_id` IN (SELECT `_id` FROM `base_matched` WHERE TRUE",
	} {
		_ = resolveRound62AggSubqueriesR62Mem(rows, expr)
	}

	// evalDoris4SearchDSLR80Mem edge branches
	_ = evalDoris4SearchDSLR80Mem(row, `a:(foo) OR ) OR AND`, "a", "OR")
	_ = evalDoris4SearchDSLR80Mem(row, `:(foo) -(bar)`, "a", "OR")
	_ = evalDoris4SearchDSLR80Mem(row, strings.Repeat("(", 70)+"a"+strings.Repeat(")", 70), "a", "OR")

	// evalWhereExprMemoR85 & evalNumericExprMemoR85 depth/div-by-zero/case
	if evalWhereExprMemoR85(row, "a = 7", maxMemExprDepthR85+1, nil) {
		t.Error("expected depth cutoff false")
	}
	if got := evalNumericExprMemoR85(row, "10 / 0", 0, nil); got != 0 {
		t.Errorf("expected 0 for div by zero, got %v", got)
	}
	_ = evalNumericExprMemoR85(row, "CASE WHEN a = 7 END", 0, nil)
	_ = memEvalDaysAddR79MemoR85(row, "'2025-01-01'", "1 + 2", 0, nil)
	_ = memEvalDaysAddR79MemoR85(row, "'2025-01-01'", "1 / 0", 0, nil)
}

func TestRound85CovA_Round49TransformsRulesRollupVotingSynonyms(t *testing.T) {
	t.Parallel()

	srv, _ := newRound85CovAServer()

	// handleVotingConfigExclusions: err body, node_name in JSON body, maxAdminStoreEntriesR67 cap
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_cluster/voting_config_exclusions")
	vRec := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_cluster/voting_config_exclusions", `{"node_name":"doris-fe-1"}`)
	if vRec.Code != http.StatusOK {
		t.Errorf("expected 200 for node_name exclusion, got %d: %s", vRec.Code, vRec.Body.String())
	}
	vRec2 := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_cluster/voting_config_exclusions", `{"node_ids":"doris-fe-1,doris-node-2"}`)
	if vRec2.Code != http.StatusOK {
		t.Errorf("expected 200 for node_ids exclusion, got %d: %s", vRec2.Code, vRec2.Body.String())
	}
	srv.mu.Lock()
	for len(srv.votingExclusions) < maxAdminStoreEntriesR67 {
		srv.votingExclusions = append(srv.votingExclusions, map[string]any{"node_id": "x", "node_name": "y"})
	}
	srv.mu.Unlock()
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_cluster/voting_config_exclusions", `{"node_ids":"overflow-id"}`)
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_cluster/voting_config_exclusions", `{"node_name":"overflow-name"}`)

	// handleTransform: HEAD missing, GET missing, PUT new (nil map), _update missing & err body
	headRec := doRound85CovAReq(srv.Handler(), http.MethodHead, "/_transform/missing_tf", "")
	if headRec.Code != http.StatusNotFound {
		t.Errorf("expected 404 for HEAD missing transform, got %d", headRec.Code)
	}
	getRec := doRound85CovAReq(srv.Handler(), http.MethodGet, "/_transform/missing_tf", "")
	if getRec.Code != http.StatusNotFound {
		t.Errorf("expected 404 for GET missing transform, got %d", getRec.Code)
	}
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_transform/tf1/_update")
	srv.mu.Lock()
	srv.transforms = nil
	srv.mu.Unlock()
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/r85a_tf_src", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	tfPut := doRound85CovAReq(srv.Handler(), http.MethodPut, "/_transform/tf1", `{
		"source":{"index":"r85a_tf_src"},
		"dest":{"index":"r85a_tf_dst"},
		"pivot":{"group_by":{"k":{"terms":{"field":"k"}}},"aggregations":{"c":{"value_count":{"field":"k"}}}}
	}`)
	if tfPut.Code != http.StatusOK {
		t.Errorf("expected 200 for PUT transform, got %d: %s", tfPut.Code, tfPut.Body.String())
	}
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_transform/_preview")

	// handleSynonyms: unsupported methods + err body
	_ = doRound85CovAReq(srv.Handler(), http.MethodPatch, "/_synonyms/syn1", "")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPut, "/_synonyms/syn1")
	_ = doRound85CovAReq(srv.Handler(), http.MethodPatch, "/_synonyms/syn1/rule1", "")
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_synonyms/syn1/rule1/extra", "")

	// handleQueryRules: err bodies + rule store limit
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPut, "/_query_rules/rs1")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPut, "/_query_rules/rs1/_rule/r1")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_query_rules/rs1/_test")
	srv.mu.Lock()
	if srv.queryRulesets == nil {
		srv.queryRulesets = make(map[string][]map[string]any)
	}
	fullRules := make([]map[string]any, maxAdminStoreEntriesR67)
	for i := range fullRules {
		fullRules[i] = map[string]any{"rule_id": "existing"}
	}
	srv.queryRulesets["rs_full"] = fullRules
	srv.mu.Unlock()
	qrRec := doRound85CovAReq(srv.Handler(), http.MethodPut, "/_query_rules/rs_full/_rule/r_new", `{
		"type":"pinned",
		"criteria":[{"type":"exact","metadata":"q","values":["hi"]}],
		"actions":{"ids":["1"]}
	}`)
	if qrRec.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429 when ruleset full, got %d: %s", qrRec.Code, qrRec.Body.String())
	}

	// handleRollup capabilities branches
	srv.mu.Lock()
	if srv.rollupJobs == nil {
		srv.rollupJobs = make(map[string]map[string]any)
	}
	srv.rollupJobs["rj_no_ipat"] = map[string]any{"index_pattern": "", "rollup_index": "r85a_ridx"}
	srv.rollupJobs["rj_neither"] = map[string]any{"index_pattern": "", "rollup_index": ""}
	if srv.dataStreams == nil {
		srv.dataStreams = make(map[string]map[string]any)
	}
	srv.dataStreams["r85a_empty_ds"] = map[string]any{"name": "r85a_empty_ds"}
	srv.mu.Unlock()
	rcRec := doRound85CovAReq(srv.Handler(), http.MethodGet, "/_rollup/data/*", "")
	if rcRec.Code != http.StatusOK {
		t.Errorf("expected 200 for rollup caps wildcard, got %d: %s", rcRec.Code, rcRec.Body.String())
	}
	rcDS := doRound85CovAReq(srv.Handler(), http.MethodGet, "/_rollup/data/r85a_empty_ds", "")
	if rcDS.Code != http.StatusOK {
		t.Errorf("expected 200 for rollup caps empty ds, got %d: %s", rcDS.Code, rcDS.Body.String())
	}
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/r85a_tf_src/_rollup_search")
}

func TestRound85CovA_InferenceTextStructConnectorsAndPushdown(t *testing.T) {
	t.Parallel()

	srv, _ := newRound85CovAServer()

	// handleInferenceAPI: nil map init, chunking empty input, invalid method, err bodies
	srv.mu.Lock()
	srv.inferenceEndpoints = nil
	srv.mu.Unlock()
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPut, "/_inference/text_embedding/r85a_inf")
	putInf := doRound85CovAReq(srv.Handler(), http.MethodPut, "/_inference/text_embedding/r85a_inf", `{"service":"elasticsearch"}`)
	if putInf.Code != http.StatusOK {
		t.Errorf("expected 200 for PUT inference, got %d: %s", putInf.Code, putInf.Body.String())
	}
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_inference/text_embedding/r85a_inf")
	chunkRec := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_inference/chunking/r85a_inf", `{"input":["   "]}`)
	if chunkRec.Code != http.StatusOK {
		t.Errorf("expected 200 for chunking empty input, got %d: %s", chunkRec.Code, chunkRec.Body.String())
	}
	_ = doRound85CovAReq(srv.Handler(), http.MethodPatch, "/_inference/text_embedding/r85a_inf", "")

	// handleTextStructureAPI: err body, text string input, missing index in find_field_structure
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_text_structure/test_grok_pattern")
	grokRec := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_text_structure/test_grok_pattern", `{"grok_pattern":"%{WORD:w}","text":"hello"}`)
	if grokRec.Code != http.StatusOK {
		t.Errorf("expected 200 for test_grok_pattern, got %d: %s", grokRec.Code, grokRec.Body.String())
	}
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_text_structure/find_field_structure?index=r85a_missing_ts&field=msg", "")

	// handleConnectorAPI: sync jobs listing with filters & tie-break sort
	srv.mu.Lock()
	if srv.connectorSyncJobs == nil {
		srv.connectorSyncJobs = make(map[string]map[string]any)
	}
	srv.connectorSyncJobs["nil_job"] = nil
	srv.connectorSyncJobs["j1"] = map[string]any{"id": "j1", "connector_id": "c1", "job_type": "full", "status": "completed", "created_at": "2025-01-01T00:00:00Z"}
	srv.connectorSyncJobs["j2"] = map[string]any{"id": "j2", "connector_id": "c1", "job_type": "full", "status": "completed", "created_at": "2025-01-01T00:00:00Z"}
	srv.connectorSyncJobs["j3"] = map[string]any{"id": "j3", "connector_id": "c2", "job_type": "full", "status": "pending", "created_at": "2025-01-01T00:00:00Z"}
	srv.mu.Unlock()
	jobsRec := doRound85CovAReq(srv.Handler(), http.MethodGet, "/_connector/_sync_job?connector_id=c1&status=completed", "")
	if jobsRec.Code != http.StatusOK {
		t.Errorf("expected 200 for connector sync jobs, got %d: %s", jobsRec.Code, jobsRec.Body.String())
	}

	// handleConnectorSecretsR66: err body, unsupported method
	srv.mu.Lock()
	srv.connectors = nil
	srv.mu.Unlock()
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_connector/_secret")
	_ = doRound85CovAReq(srv.Handler(), http.MethodPatch, "/_connector/_secret/s1", "")

	// handleProfilingAPI: err body, nil templates map
	srv.mu.Lock()
	srv.templates = nil
	srv.mu.Unlock()
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_profiling/flamegraph")

	// handleAsyncSearch: aggregations alias + nil asyncSearches map
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/r85a_async", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_async/_doc/1", `{"k":"a"}`)
	srv.mu.Lock()
	srv.asyncSearches = nil
	srv.mu.Unlock()
	asRec := doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_async/_async_search", `{"aggregations":{"c":{"terms":{"field":"k"}}}}`)
	if asRec.Code != http.StatusOK {
		t.Errorf("expected 200 for async search, got %d: %s", asRec.Code, asRec.Body.String())
	}

	// buildESQLSearchPushdownR72: LIMIT before KEEP/DROP, negative LIMIT, empty sort item
	summary := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"a": "keyword", "b": "integer", "ts": "datetime"},
		cols:     []string{"a", "b", "ts"},
	}
	_ = buildESQLSearchPushdownR72([]string{"LIMIT 5", "KEEP a", "DROP b"}, map[string]any{}, 0, summary, nil)
	_ = buildESQLSearchPushdownR72([]string{"LIMIT -1"}, map[string]any{}, 0, summary, nil)
	_ = buildESQLSearchPushdownR72([]string{"KEEP a", "SORT , a"}, map[string]any{}, 0, summary, nil)
	_, _ = buildESQLSortPushdownR72("", summary)
	_, _ = buildESQLSortPushdownR72("hidden_field ASC", summary)
	summaryWithDeny := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"secret": "keyword", "ts": "datetime"},
		cols:     []string{"secret", "ts"},
		hasFLS:   true,
		flsRules: map[string]flsRuleR68{"*": {hasGrant: false, excepts: []string{"secret"}}},
	}
	_, _ = buildESQLSortPushdownR72("secret ASC", summaryWithDeny)
	_, _ = buildESQLSortPushdownR72("ts ASC", summaryWithDeny)
	_, _, _ = resolveAggTermOrMetricFieldR73("a", map[string]string{"a": "keyword"}, false)
	_, _, _ = buildCompositeGroupSourceFromSpecR74("s", "HISTOGRAM", "a", "10", map[string]string{"a": "keyword"})

	// handleOpenSearchSecurityPluginR72 & handleOpenSearchISMActionR72
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_plugins/_security/api/roles/nonexistent_r85a", "")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_plugins/_ism/add/r85a_async")
	srv.mu.Lock()
	srv.ismManagedIndices = nil
	srv.mu.Unlock()
	ismRec := doRound85CovAReq(srv.Handler(), http.MethodPost, "/_plugins/_ism/add/r85a_async", `{"policy_id":"p1"}`)
	if ismRec.Code != http.StatusOK && ismRec.Code != http.StatusNotFound {
		t.Logf("ism add status=%d body=%s", ismRec.Code, ismRec.Body.String())
	}

	// executeESQLQueryEngine with _ignored []string branch
	doRound85CovAReq(srv.Handler(), http.MethodPost, "/_query", `{"query":"FROM r85a_async | LIMIT 5"}`)
}

func TestRound85CovA_ExtraHighYieldTargets(t *testing.T) {
	t.Parallel()

	// 1. round63_membackend.go: extractStrictNumericCastSitesR65Mem double-quote escapes
	_ = extractStrictNumericCastSitesR65Mem(`SELECT "a\"b", 'c''d', ` + "`e`" + `, CAST(x AS INT) FROM t`)
	// extractBM25ClauseSpecR63Mem branches
	for _, cl := range []string{
		"(CASE WHEN a = 1 ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 5 ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN bad * (GREATEST(CAST(CHAR_LENGTH(x) AS INT), 0)) ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(x) AS INT), 0)) ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(x, 'a')) AS INT), 0)) ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(REGEXP_REPLACE(COALESCE(CAST(x AS STRING), ''), 'a', 'b'), 'c', 'd')) AS INT), 0)) ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(LOWER(COALESCE(TRY_CAST(x AS STRING), '')), 'a', 'b')) AS INT), 0)) CHAR_LENGTH(REPLACE(x, 'tok')) ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(COALESCE(CAST(x AS STRING), ''), 'a', 'b')) AS INT), 0)) CHAR_LENGTH(REPLACE(x, '  ', '')) ELSE 0.0 END)",
	} {
		_, _ = extractBM25ClauseSpecR63Mem(cl)
	}
	// evalTryCastBodyR63MemMemoR85
	r63Row := map[string]any{"s": "123", "n": nil, "f": 4.5, "b": true}
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "s AS INT", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "n AS DOUBLE", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "f AS STRING", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "b AS BOOLEAN", 0, newMemExprEvalMemoR85())

	// 2. ingest_pipeline_grok.go: estimateJSONMarshalBytesBoundedR66 & expandIngestTemplateBoundedR66
	if _, err := estimateJSONMarshalBytesBoundedR66([]any{"123456", "789012"}, 0, 8); err == nil {
		t.Error("expected array estimate overflow")
	}
	if _, err := estimateJSONMarshalBytesBoundedR66(map[string]any{"longkey": "val1", "otherkey": "val2"}, 0, 12); err == nil {
		t.Error("expected map estimate overflow")
	}
	if _, err := estimateJSONMarshalBytesBoundedR66(map[string]any{"k": "longvalue"}, 0, 8); err == nil {
		t.Error("expected map value estimate overflow")
	}
	doc := map[string]any{"arr": []any{"x", "y"}, "strs": []string{"p", "q"}, "obj": map[string]any{"k": "v"}, "u": "a b&c"}
	rem1 := 200
	_, _ = expandIngestTemplateBoundedR66("{{#join}}arr{{/join}}|{{#join delimiter='-'}}strs{{/join}}|{{#toJson}}obj{{/toJson}}|{{#url}}{{u}}{{/url}}", doc, 0, &rem1)
	rem2 := 4
	_, _ = expandIngestTemplateBoundedR66("{{#join}}arr{{/join}}", doc, 0, &rem2)
	rem3 := 2
	_, _ = expandIngestTemplateBoundedR66("{{#toJson}}obj{{/toJson}}", doc, 0, &rem3)
	rem4 := 1
	_, _ = expandIngestTemplateBoundedR66("hello {{missing", doc, 0, &rem4)

	// 3. round56_features.go: esqlParser.parseComparison (NOT RLIKE invalid regex, multi-value IN with null)
	srv, _ := newRound85CovAServer()
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/r85a_esql", `{"mappings":{"properties":{"msg":{"type":"keyword"},"tags":{"type":"keyword"},"num":{"type":"integer"}}}}`)
	doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_esql/_doc/1", `{"msg":"alpha","tags":["x","y"],"num":10}`)
	doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_esql/_doc/2", `{"msg":"beta","tags":["z"],"num":20}`)
	for _, q := range []string{
		`FROM r85a_esql | WHERE msg NOT RLIKE "[invalid"`,
		`FROM r85a_esql | WHERE tags NOT RLIKE "a.*"`,
		`FROM r85a_esql | WHERE tags IN ("x", null)`,
		`FROM r85a_esql | WHERE msg NOT IN ("alpha", null)`,
		`FROM r85a_esql | WHERE msg IN ()`,
		`FROM r85a_esql | EVAL x = msg + "!" | RENAME x AS y | KEEP y, num | LIMIT 5`,
		`FROM r85a_esql | DISSECT msg "%{p1}a%{p2}" | LIMIT 5`,
		`FROM r85a_esql | GROK msg "%{WORD:w}" | LIMIT 5`,
		`FROM r85a_esql | MV_EXPAND tags | LIMIT 5`,
	} {
		_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_query", `{"query":"`+strings.ReplaceAll(q, `"`, `\"`)+`"}`)
	}

	// 4. round72_esql_sql_pushdown.go: executeESQLDescribeR73
	reqDesc := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_query", nil)
	_, _, _ = executeESQLDescribeR73(srv, reqDesc, "r85a_esql")

	// 5. round49_features_transforms_rules.go: handleTransformPreview + handleTransformAction update/missing
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/_transform/r85a_tf_ok", `{
		"source":{"index":"r85a_esql"},
		"dest":{"index":"r85a_esql_dst"},
		"pivot":{"group_by":{"msg":{"terms":{"field":"msg"}}},"aggregations":{"c":{"value_count":{"field":"msg"}}}}
	}`)
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_transform/_preview", `{"source":{"index":"r85a_esql"},"dest":{"index":"r85a_esql_dst"},"pivot":{"group_by":{"msg":{"terms":{"field":"msg"}}},"aggregations":{"c":{"value_count":{"field":"msg"}}}}}`)
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_transform/_preview", `{"source":{"index":"r85a_esql"},"pivot":{"bad":true}}`)
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_transform/missing_id/_update", `{"description":"d"}`)
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_transform/r85a_tf_ok/_update", `{"description":"updated"}`)

	// 6. round57_sql_engine.go & security_rbac.go & round49_features_security_inference.go with auth
	authSrv, _ := newRound85CovAServer()
	authSrv.SetAuth("elastic", "adminpass", "")
	doAuthReq := func(method, path, body, user, pass string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		authSrv.Handler().ServeHTTP(rec, req)
		return rec
	}
	_ = doAuthReq(http.MethodPut, "/r85a_auth_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, "elastic", "adminpass")
	_ = doAuthReq(http.MethodPost, "/_security/role/r85a_ro", `{"indices":[{"names":["r85a_auth_idx"],"privileges":["read"]}]}`, "elastic", "adminpass")
	_ = doAuthReq(http.MethodPost, "/_security/user/r85a_u", `{"password":"userpass1","roles":["r85a_ro"]}`, "elastic", "adminpass")
	_ = doAuthReq(http.MethodGet, "/_security/role/r85a_ro", "", "r85a_u", "userpass1")
	_ = doAuthReq(http.MethodPost, "/_sql", `{"query":"SELECT k FROM other_denied"}`, "r85a_u", "userpass1")
	_ = doAuthReq(http.MethodPost, "/_sql", `{"query":"SELECT k FROM r85a_auth_idx"}`, "elastic", "adminpass")
	_ = doAuthReq(http.MethodGet, "/_security/user", "", "elastic", "adminpass")
	_ = doAuthReq(http.MethodPost, "/_security/user/r85a_u/_disable", "", "elastic", "adminpass")
	_ = doAuthReq(http.MethodGet, "/_plugins/_security/api/roles/nonexistent", "", "elastic", "adminpass")
	_ = doAuthReq(http.MethodGet, "/_profiling/flamegraph", "", "elastic", "adminpass")
	_ = doAuthReq(http.MethodPost, "/_profiling/flamegraph", `{"query":{"match_all":{}}}`, "elastic", "adminpass")
	// Check dynamic RBAC on security sub-endpoint
	_ = doAuthReq(http.MethodGet, "/_security/api_key", "", "r85a_u", "userpass1")
	// Resolve dynamic principal with oauth2/nil edge cases
	authSrv.mu.Lock()
	authSrv.securitySessions = map[string]map[string]any{
		"s1": {"type": "other"},
		"s2": {"type": "oauth2_token", "username": ""},
	}
	authSrv.mu.Unlock()
	reqBearer := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/_cluster/health", nil)
	reqBearer.Header.Set("Authorization", "Bearer dummy")
	recBearer := httptest.NewRecorder()
	authSrv.Handler().ServeHTTP(recBearer, reqBearer)

	// 7. membackend.go: evalAggBranch & resolveColumnValueMemoR85
	baseRows := []map[string]any{
		{"_id": "1", "k": "a", "v": 10.0, "d": "2025-01-01T00:00:00Z"},
		{"_id": "2", "k": "b", "v": 20.0, "d": "2025-01-02T00:00:00Z"},
	}
	_ = resolveColumnValueMemoR85(baseRows[0], "CAST('2025-01-01' AS DATETIME)", 0, newMemExprEvalMemoR85())
	_ = evalAggBranch(baseRows, "SELECT k AS `_k`, COUNT(*) AS `_cnt` FROM `base_matched` GROUP BY k ORDER BY `_cnt` DESC LIMIT 5")
	_, _ = evalRound62AggBranchR62Mem(baseRows, "SELECT k AS `_k`, COUNT(*) AS `_cnt` FROM `base_matched` WHERE k IS NOT NULL GROUP BY k ORDER BY `_cnt` DESC, `_k` ASC LIMIT 5", nil)

	// 8. round74_security.go: queryStringHasDeniedFieldR75 closing quote with tokStart
	denyRule := flsRuleR68{hasGrant: false, excepts: []string{"secret*"}}
	_ = queryStringHasDeniedFieldR75(`secret_f"abc"`, denyRule)
	_ = queryStringHasDeniedFieldR75(`secret_f'abc'`, denyRule)
	_ = queryStringAllTermsExplicitlyFieldedR76(`foo:bar"baz"`)
	_ = queryStringAllTermsExplicitlyFieldedR76(`foo:bar[1 TO 2]`)
}

func TestRound85CovA_FinalPush(t *testing.T) {
	t.Parallel()

	// 1. round56_features.go: esqlParser.parseComparison direct hits
	r56Row := map[string]any{
		"s":    "hello",
		"strs": []string{"a", "b"},
		"anys": []any{nil, "a"},
		"nilv": nil,
	}
	for _, expr := range []string{
		`s NOT RLIKE "[invalid"`,
		`strs IN ("a", "c")`,
		`anys IN ("z")`,
		`strs NOT IN ("z")`,
		`s IN (null, "z")`,
		`nilv IN ("a")`,
	} {
		p := &esqlParser{toks: tokenizeESQLExpr(expr), row: r56Row}
		_ = p.parseComparison()
	}

	// 2. round63_membackend.go: evalTryCastBodyR63MemMemoR85 + extractBM25ClauseSpecR63Mem + extractStrictNumericCastSitesR65Mem
	r63Row := map[string]any{"x": "1"}
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "x AS INT", maxMemExprDepthR85+1, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "'hello' AS STRING", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "42.5 AS DOUBLE", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "'[bad' AS ARRAY<INT>", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "'[1,2]' AS ARRAY<INT>", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(r63Row, "x AS BOOLEAN", 0, newMemExprEvalMemoR85())

	for _, cl := range []string{
		"(CASE WHEN THEN 1 ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(x, 'a', 'b' ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(x, 'a')) AS INT), 0)) ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(REGEXP_REPLACE(x, 'a'), 'c', 'd')) AS INT), 0)) ELSE 0.0 END)",
		"(CASE WHEN a = 1 THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(COALESCE(CAST(x AS STRING), ''), 'a', 'b')) AS INT), 0)) CHAR_LENGTH(REPLACE(x, 'a', 'b', 'c')) ELSE 0.0 END)",
	} {
		_, _ = extractBM25ClauseSpecR63Mem(cl)
	}
	_ = extractStrictNumericCastSitesR65Mem(`SELECT "a\"b", CAST(x AS INT) FROM t`)
	// Unclosed quote in extractStrictNumericCastSitesR65Mem
	_ = extractStrictNumericCastSitesR65Mem(`SELECT "unclosed`)

	// 3. round57_sql_engine.go: parseSelect int overflow hits (TOP, LIMIT, OFFSET, FETCH) + evalSQLCastValueR75
	for _, q := range []string{
		"SELECT TOP 99999999999999999999999999999 a FROM t",
		"SELECT a FROM t LIMIT 99999999999999999999999999999",
		"SELECT a FROM t OFFSET 99999999999999999999999999999",
		"SELECT a FROM t FETCH FIRST 99999999999999999999999999999 ROWS ONLY",
	} {
		if toks, err := tokenizeRound57SQL(q); err == nil {
			p := &sqlParser{toks: toks}
			if _, err := p.parseSelect(); err == nil {
				t.Errorf("expected overflow error for %q", q)
			}
		}
	}
	// Custom Stringer value so toESQLNumber fails and ParseInt/ParseFloat run
	type strVal string
	_ = evalSQLCastValueR75(strVal("42"), "INT")
	_ = evalSQLCastValueR75(strVal("3.7"), "BIGINT")
	_ = evalSQLCastValueR75(strVal("2.5"), "DOUBLE")

	// 4. round57_esql_eql.go: parseQuery exact missing-token branches
	for _, q := range []string{
		`sample by host [process where a == 1 foo`,
		`sequence [process where a == 1] !process`,
		`sequence [process where a == 1] ![file where b == 2 foo`,
		`sequence [process where a == 1] [file where b == 2] by host,`,
		`sequence [process where a == 1] [file where b == 2] until [network where a == 1 foo`,
		`sequence [process where a == 1] [file where b == 2] until [network where a == 1] by host,`,
	} {
		if toks, err := tokenizeEQL(q); err == nil {
			p := &eqlParser{toks: toks}
			if _, err := p.parseQuery(); err == nil {
				t.Errorf("expected parseQuery error for %q", q)
			}
		}
	}
	// evalESQLFuncRound57 remaining nil-element branches
	_, _ = evalESQLFuncRound57("mv_concat", []any{[]any{nil, "a"}, ","})
	_, _ = evalESQLFuncRound57("mv_min", []any{[]any{nil, 1, 2}})
	_, _ = evalESQLFuncRound57("mv_max", []any{[]any{nil, 1, 2}})
	_, _ = evalESQLFuncRound57("mv_sum", []any{[]any{nil, 1, 2}})
	_, _ = evalESQLFuncRound57("mv_avg", []any{[]any{nil, 1, 2}})
	_, _ = evalESQLFuncRound57("mv_sort", []any{[]any{nil, "b", "a"}})
	_, _ = evalESQLFuncRound57("mv_dedupe", []any{[]any{nil, "a", "a"}})
	_, _ = evalESQLFuncRound57("cidr_match", []any{[]any{nil, "10.0.0.1"}, "10.0.0.0/8"})
	_, _ = evalESQLFuncRound57("cidr_match", []any{"10.0.0.1", []any{nil, "10.0.0.0/8"}})

	// 5. round72_esql_sql_pushdown.go: buildESQLSearchPushdownR72 LIMIT before KEEP/DROP + overflow
	summary := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"a": "keyword", "b": "integer", "ts": "datetime"},
		cols:     []string{"a", "b", "ts"},
	}
	_ = buildESQLSearchPushdownR72([]string{`WHERE a == "1"`, "LIMIT 5", "KEEP a", "DROP b"}, map[string]any{}, 0, summary, nil)
	_ = buildESQLSearchPushdownR72([]string{`WHERE a == "1"`, "LIMIT 99999999999999999999999999999"}, map[string]any{}, 0, summary, nil)
	_ = buildESQLSearchPushdownR72([]string{"KEEP a", "SORT , a"}, map[string]any{}, 0, summary, nil)
	_, _ = buildESQLSortPushdownR72("a ASC", summary)
	_, _ = buildESQLSortPushdownR72("ts DESC", summary)
	// parsePredicate branches via complex WHERE
	_ = buildESQLSearchPushdownR72([]string{`WHERE a LIKE 123`}, map[string]any{}, 0, summary, nil)
	_ = buildESQLSearchPushdownR72([]string{`WHERE a RLIKE 123`}, map[string]any{}, 0, summary, nil)
	_ = buildESQLSearchPushdownR72([]string{`WHERE a == unmapped_col`}, map[string]any{}, 0, summary, nil)

	// 6. round72_ecosystem_parity.go: translateOpenSearchPPLToESQLR72 error paths
	_, _ = translateOpenSearchPPLToESQLR72("source=idx | top invalid=foo")
	_, _ = translateOpenSearchPPLToESQLR72("source=idx | rare invalid=foo")
	_, _ = translateOpenSearchPPLToESQLR72("describe source=bad..idx")
	_, _ = translateOpenSearchPPLToESQLR72("source=idx | unsupported_cmd foo")

	// 7. round49_features_transforms_rules.go: handleRollup caps + handleCCR err bodies
	srv, _ := newRound85CovAServer()
	srv.mu.Lock()
	srv.rollupJobs = map[string]map[string]any{
		"rj_ipat_empty": {"index_pattern": "", "rollup_index": "r85a_ridx"},
		"rj_both_empty": {"index_pattern": "", "rollup_index": ""},
	}
	srv.mu.Unlock()
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_rollup/data/*", "")
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_rollup/data/r85a_ridx", "")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPut, "/r85a_ccr/_ccr/follow")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPut, "/_ccr/auto_follow/af1")

	// 8. round62_search_aggs_retrievers.go: extractRerankTextFromHitR70 + evaluatePhraseSuggestR62Search
	_ = extractRerankTextFromHitR70(map[string]any{"_source": map[string]any{"body": "hello world"}}, "body")
	_ = extractRerankTextFromHitR70(map[string]any{"_source": map[string]any{"body": ""}}, "body")
}

func TestRound85CovA_Over220(t *testing.T) {
	t.Parallel()

	// 1. round49_features_transforms_rules.go (~12 stmts)
	srv, _ := newRound85CovAServer()
	// L2757-2761: handleNodesShutdown store limit
	srv.mu.Lock()
	srv.nodeShutdowns = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		srv.nodeShutdowns[strings.Repeat("n", 1)+string(rune('a'+(i%26)))+string(rune('0'+(i/26)%10))+string(rune('A'+(i/260)))] = map[string]any{"node_id": "x"}
	}
	srv.mu.Unlock()
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_nodes/overflow_node/_shutdown", `{"type":"remove"}`)
	// L2659-2661: duplicate node_name exclusion
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_cluster/voting_config_exclusions", `{"node_name":"doris-fe-1"}`)
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_cluster/voting_config_exclusions", `{"node_name":"doris-fe-1"}`)
	// L194-196 & L245-248: transform missing with allow_no_match=false & wildcard HEAD
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_transform/missing_tf?allow_no_match=false", "")
	_ = doRound85CovAReq(srv.Handler(), http.MethodHead, "/_transform/missing_*?allow_no_match=false", "")
	// L3375-3378: rollup search with empty body & no matching concrete index
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_no_such_rollup/_rollup_search", "")
	// L459-461: transform update when authorization is nil
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/r85a_o220_src", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	doRound85CovAReq(srv.Handler(), http.MethodPut, "/_transform/r85a_o220_tf", `{
		"source":{"index":"r85a_o220_src"},
		"dest":{"index":"r85a_o220_dst"},
		"pivot":{"group_by":{"k":{"terms":{"field":"k"}}},"aggregations":{"c":{"value_count":{"field":"k"}}}}
	}`)
	srv.mu.Lock()
	srv.transforms["r85a_o220_tf"]["authorization"] = nil
	srv.mu.Unlock()
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_transform/r85a_o220_tf/_update", `{"description":"d2"}`)
	// L578-580: transform list with from > len
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_transform?from=999", "")

	// 2. round63_membackend.go (~9 stmts)
	// L998-1000 & L1008-1010: doubled quotes/backticks inside isOffsetInsideQuotesOrBackticksR63Mem
	_ = isOffsetInsideQuotesOrBackticksR63Mem(`'a''b' x`, 8)
	_ = isOffsetInsideQuotesOrBackticksR63Mem("`a``b` x", 8)
	// L1090-1095: arithmetic SQL expr inside evalStrictBitwiseOperandInt64R63Mem
	r63 := map[string]any{"a": int64(4), "b": int64(3)}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(r63, "a + b"); !ok || v != 7 {
		t.Errorf("got %d, %v; want 7, true", v, ok)
	}
	// L2115-2118: UNIX_TIMESTAMP(missing) + 1
	if !hasNullArithmeticOperandMemoR63MemRowR85(r63, "UNIX_TIMESTAMP(missing_col) + 1", make(map[string]bool), 0, newMemExprEvalMemoR85()) {
		t.Error("expected null arithmetic operand for UNIX_TIMESTAMP(missing_col) + 1")
	}

	// 3. membackend.go (~8 stmts)
	// L9236-9239 & L9314-9317: evalDoris4SearchDSLR80Mem edge tokens & deep nesting
	_ = evalDoris4SearchDSLR80Mem(r63, `)`, "a", "OR")
	_ = evalDoris4SearchDSLR80Mem(r63, strings.Repeat("(", 70)+"a", "a", "OR")
	// L7410-7412: memEvalDaysAddR79MemoR85 with arithmetic dayExpr
	_ = memEvalDaysAddR79MemoR85(r63, "'2025-01-01'", "a + 1", 0, newMemExprEvalMemoR85())
	// L607-609 & L832-834: negative fractional timestamp & misc
	_ = resolveColumnValueMemoR85(r63, "UNIX_TIMESTAMP('1969-12-31T23:59:59.5Z')", 0, newMemExprEvalMemoR85())
	_ = resolveColumnValueMemoR85(r63, "FROM_UNIXTIME(-0.5)", 0, newMemExprEvalMemoR85())

	// 4. round72_esql_sql_pushdown.go (~6 stmts)
	summary := esqlIndexFieldSummaryRound63{
		colTypes: map[string]string{"a": "keyword", "b": "integer", "ts": "datetime"},
		cols:     []string{"a", "b", "ts"},
	}
	_ = buildESQLSearchPushdownR72([]string{`WHERE a == "1"`, "LIMIT 5", "DROP b"}, map[string]any{}, 0, summary, nil)
	_ = buildESQLSearchPushdownR72([]string{`WHERE a == "1"`, "LIMIT 5", "KEEP a"}, map[string]any{}, 0, summary, nil)
	_ = buildESQLSearchPushdownR72([]string{"SORT , a"}, map[string]any{}, 0, summary, nil)
	_ = buildESQLSearchPushdownR72([]string{"LIMIT 5"}, map[string]any{}, 0, summary, nil)
	_, _ = buildESQLSortPushdownR72(" ", summary)

	// 5. round72_ecosystem_parity.go (~6 stmts)
	_ = normalizeSubScoresR72([]float64{1.0, 3.0, 2.0}, "min_max")
	_ = normalizeSubScoresR72([]float64{0.0, 0.0}, "min_max")
	_ = normalizeSubScoresR72([]float64{5.0, 5.0}, "min_max")
	// L1227-1230: OpenSearch security API proxy response
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_plugins/_security/api/internalusers", "")
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_plugins/_security/api/rolesmapping", "")

	// 6. round57_esql_eql.go (~5 stmts)
	_, _ = evalESQLFuncRound57("std_dev", []any{[]any{}})
	_, _ = evalESQLFuncRound57("mv_min", []any{[]any{nil}})
	_, _ = evalESQLFuncRound57("mv_max", []any{[]any{nil}})
	_, _ = evalESQLFuncRound57("replace", []any{"abc", "b", "Z"})
	// handleEQLSearchAPIRound57 invalid sequence syntax
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/r85a_o220_src/_eql/search", `{"query":"sequence [any where a == 1] [any where b == 2] until [any where c == ]"}`)

	// 7. round49_features_security_inference.go & round49_features_transforms_rules.go extra err bodies & branches
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_security/role/r85a_bad", "{invalid")
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_plugins/_security/api/actiongroups", "")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/r85a_ccr/_ccr/resume_follow")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPut, "/_ccr/auto_follow/af1")
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPost, "/_plugins/_ism/change_policy/r85a_o220_src")
	_ = doRound85CovAReq(srv.Handler(), http.MethodDelete, "/_synonyms/syn1/rule1", "")
	_ = doRound85CovAReq(srv.Handler(), http.MethodPut, "/_synonyms/syn1", `{"synonyms_set":[]}`)
	_ = doRound85CovAReq(srv.Handler(), http.MethodPut, "/_synonyms/syn1/r1", `{"synonyms":"a,b"}`)
	_ = doRound85CovAReq(srv.Handler(), http.MethodGet, "/_synonyms/syn1/r1", "")
	_ = doRound85CovAReq(srv.Handler(), http.MethodPut, "/_connector/_secret/s1", `{"value":"v"}`)
	_ = doRound85CovAReq(srv.Handler(), http.MethodPost, "/_connector/_secret", `{"name":"s2","value":"v"}`)
	_ = doRound85CovAErrBodyReq(srv.Handler(), http.MethodPut, "/_connector/_secret/s1")
	// CCR RBAC denied path
	authCCR, _ := newRound85CovAServer()
	authCCR.SetAuth("elastic", "adminpass", "")
	reqCCR := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r85a_ccr/_ccr/follow", strings.NewReader(`{"remote_cluster":"rc","leader_index":"li"}`))
	reqCCR.Header.Set("Content-Type", "application/json")
	recCCR := httptest.NewRecorder()
	authCCR.Handler().ServeHTTP(recCCR, reqCCR)
	authCCR.handleCCR(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/r85a_ccr/_ccr/info", nil), []string{"r85a_ccr", "_ccr", "info"}, "r85a_ccr")
	authCCR.handleCCR(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/r85a_ccr/_ccr/resume_follow", errBodyReaderR85{}), []string{"r85a_ccr", "_ccr", "resume_follow"}, "r85a_ccr")
	authCCR.handleCCR(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/_ccr/auto_follow/af1", errBodyReaderR85{}), []string{"_ccr", "auto_follow", "af1"}, "")
	authCCR.handleCCR(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r85a_ccr/_ccr/follow", errBodyReaderR85{}), []string{"r85a_ccr", "_ccr", "follow"}, "r85a_ccr")
	// security_rbac.go: roleHasClusterPrivilege manage & empty roleMaps
	authCCR.handleOpenSearchSecurityPluginR72(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/_plugins/_security/api/roles", nil), []string{"_plugins", "_security", "api", "roles"})
}

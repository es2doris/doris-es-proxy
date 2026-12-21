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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type failingReaderR75 struct{}

func (failingReaderR75) Read([]byte) (int, error) {
	return 0, errors.New("injected read failure")
}

func TestRound75CovTopup_SecurityFLSAndHelpers(t *testing.T) {
	t.Parallel()

	// esast.IsAllASCIIDigits
	if esast.IsAllASCIIDigits("") {
		t.Fatalf("empty string should not be all digits")
	}
	if !esast.IsAllASCIIDigits("0123456789") {
		t.Fatalf("digits string should be true")
	}
	if esast.IsAllASCIIDigits("12a4") {
		t.Fatalf("mixed string should be false")
	}

	// queryStringHasDeniedFieldR75
	rule := flsRuleR68{grants: []string{"public", "title"}}
	casesQS := []struct {
		q    string
		want bool
	}{
		{"", false},
		{"/secret:regex/", false},
		{"https://example.com:8443/path", false},
		{"1234:5678", false},
		{`secret\:escaped:val`, true},
		{`+public:ok -secret:bad`, true},
		{`"secret:quoted" 'secret:single'`, false},
		{`[secret:bracket] {secret:brace}`, false},
		{`secret:"quoted" public:"ok"`, true},
		{`secret:'single'`, true},
		{`secret:[1 TO 10]`, true},
		{`secret:{1 TO 10}`, true},
		{`public:"ok" public:'ok' public:[1 TO 2] public:{1 TO 2}`, false},
		{`+(public:ok OR (secret:bad))`, true},
		{`public:ok`, false},
		{`secret:bad`, true},
	}
	for _, tc := range casesQS {
		if got := queryStringHasDeniedFieldR75(tc.q, rule); got != tc.want {
			t.Fatalf("queryStringHasDeniedFieldR75(%q) = %v, want %v", tc.q, got, tc.want)
		}
	}

	// rewriteQueryForFLSR74 edge paths
	if got := rewriteQueryForFLSR74(nil, rule, 0); got != nil {
		t.Fatalf("expected nil for nil query")
	}
	// FunctionScore with ScriptScore -> match_none
	fsOut := rewriteQueryForFLSR74(&esast.Query{
		Name: "fs_script",
		FunctionScore: &esast.FunctionScoreQuery{
			Query:     &esast.Query{MatchAll: map[string]any{}},
			Functions: []esast.ScoreFunctionSpec{{ScriptScore: &esast.ScriptScoreFunctionSpec{}}},
		},
	}, rule, 0)
	if fsOut.MatchNone == nil {
		t.Fatalf("expected MatchNone for FunctionScore with ScriptScore")
	}
	// Wrapper with invalid base64 and invalid JSON
	if out := rewriteQueryForFLSR74(&esast.Query{Wrapper: &esast.WrapperQuery{Query: "!!!bad-base64!!!"}}, rule, 0); out.MatchNone == nil {
		t.Fatalf("expected MatchNone for invalid wrapper base64")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{Wrapper: &esast.WrapperQuery{Query: base64.StdEncoding.EncodeToString([]byte("{bad-json"))}}, rule, 0); out.MatchNone == nil {
		t.Fatalf("expected MatchNone for invalid wrapper json")
	}
	// ScriptScore without Script (rewrites inner Query)
	ssOut := rewriteQueryForFLSR74(&esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Query: &esast.Query{Term: map[string]esast.TermEntry{"secret": {Value: "v"}}},
		},
	}, rule, 0)
	if ssOut.ScriptScore == nil || ssOut.ScriptScore.Query.MatchNone == nil {
		t.Fatalf("expected inner query rewritten to MatchNone in ScriptScore")
	}
	// Span queries & FieldMaskingSpan & Match
	deniedTerm := esast.Query{Term: map[string]esast.TermEntry{"secret": {Value: "x"}}}
	allowedTerm := esast.Query{Term: map[string]esast.TermEntry{"public": {Value: "x"}}}
	spanOut := rewriteQueryForFLSR74(&esast.Query{
		SpanNear: &esast.SpanNearQuery{Clauses: []esast.Query{deniedTerm}},
		SpanOr:   &esast.SpanOrQuery{Clauses: []esast.Query{allowedTerm}},
		SpanNot:  &esast.SpanNotQuery{Include: &allowedTerm, Exclude: &deniedTerm},
		SpanFirst: &esast.SpanFirstQuery{
			Match: &deniedTerm,
		},
		SpanMulti: &esast.SpanMultiQuery{
			Match: &deniedTerm,
		},
		SpanContaining: &esast.SpanPairQuery{
			Little: &deniedTerm,
			Big:    &allowedTerm,
		},
		SpanWithin: &esast.SpanPairQuery{
			Little: &allowedTerm,
			Big:    &deniedTerm,
		},
		FieldMaskingSpan: &esast.FieldMaskingSpanQuery{
			Field: "public",
			Query: &deniedTerm,
		},
	}, rule, 0)
	if spanOut.FieldMaskingSpan == nil || spanOut.FieldMaskingSpan.Query.MatchNone == nil {
		t.Fatalf("expected FieldMaskingSpan inner query rewritten")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{
		FieldMaskingSpan: &esast.FieldMaskingSpanQuery{Field: "secret", Query: &allowedTerm},
	}, rule, 0); out.MatchNone == nil {
		t.Fatalf("expected MatchNone for denied FieldMaskingSpan field")
	}
	if out := rewriteQueryForFLSR74(&esast.Query{
		MatchPhrasePrefix: map[string]esast.PhraseEntry{"secret": {Query: "hi"}},
	}, rule, 0); out.MatchNone == nil {
		t.Fatalf("expected MatchNone for denied MatchPhrasePrefix field")
	}

	// Sort Nested path denied & allowed with Filter in redactSearchRequestForFLSR74
	req := &esast.SearchRequest{
		Sort: esast.SortSlice{
			{Entry: esast.SortEntry{
				Field: "nested_denied.k",
				Nested: &esast.NestedSortSpec{
					Path:   "secret",
					Filter: &deniedTerm,
				},
			}},
			{Entry: esast.SortEntry{
				Field: "public",
				Nested: &esast.NestedSortSpec{
					Path:   "public",
					Filter: &deniedTerm,
				},
			}},
		},
	}
	redacted := redactSearchRequestForFLSR74(req, "idx1", map[string]flsRuleR68{"idx1": rule}, nil)
	if len(redacted.Sort) != 1 || redacted.Sort[0].Entry.Nested.Filter.MatchNone == nil {
		t.Fatalf("expected nested sort filter redacted, got %+v", redacted.Sort)
	}

	resetAndPutGzipReaderR74(nil)
	if randomCryptoUint64R74() == 0 {
		t.Fatalf("expected non-zero randomCryptoUint64R74")
	}
}

func TestRound75CovTopup_SQLEngineCastTextParserLabels(t *testing.T) {
	t.Parallel()

	// 1. sqlExprLabel() uncovered methods
	col := &sqlColExpr{name: "a"}
	pat := &sqlLitExpr{val: "%x%", raw: "'%x%'"}
	unary := &sqlUnaryExpr{op: "-", sub: col}
	if unary.sqlExprLabel() != "-a" {
		t.Fatalf("unexpected unary label: %s", unary.sqlExprLabel())
	}
	for _, tc := range []struct {
		expr *sqlLikeExpr
		want string
	}{
		{&sqlLikeExpr{left: col, pattern: pat}, "a LIKE ..."},
		{&sqlLikeExpr{left: col, pattern: pat, caseInsensitive: true}, "a ILIKE ..."},
		{&sqlLikeExpr{left: col, pattern: pat, negate: true}, "a NOT LIKE ..."},
		{&sqlLikeExpr{left: col, pattern: pat, negate: true, caseInsensitive: true}, "a NOT ILIKE ..."},
	} {
		if got := tc.expr.sqlExprLabel(); got != tc.want {
			t.Fatalf("like label = %q, want %q", got, tc.want)
		}
	}
	caseExpr := &sqlCaseExpr{whens: []sqlCaseWhen{{cond: col, result: pat}}}
	if caseExpr.sqlExprLabel() != "CASE" {
		t.Fatalf("unexpected case label: %s", caseExpr.sqlExprLabel())
	}
	castExpr := &sqlCastExpr{expr: col, targetType: "varchar"}
	if castExpr.sqlExprLabel() != "CAST(a AS VARCHAR)" {
		t.Fatalf("unexpected cast label: %s", castExpr.sqlExprLabel())
	}

	// 2. parsePrimary error and CASE/CAST/func branches
	badExprs := []string{
		"SELECT (a FROM t",
		"SELECT (1 + ) FROM t",
		"SELECT 1.2.3 FROM t",
		"SELECT CASE WHEN a = 1 2 END FROM t",
		"SELECT CASE WHEN a = 1 THEN FROM t",
		"SELECT CASE WHEN FROM t",
		"SELECT CASE a END FROM t",
		"SELECT CASE WHEN a = 1 THEN 2 ELSE FROM t",
		"SELECT CASE WHEN a = 1 THEN 2 FROM t",
		"SELECT CASE (1 + ) WHEN 1 THEN 2 END FROM t",
		"SELECT CAST a AS INT FROM t",
		"SELECT CAST( FROM t",
		"SELECT CAST(a INT) FROM t",
		"SELECT CAST(a AS 123) FROM t",
		"SELECT CAST(a AS VARCHAR(10 FROM t",
		"SELECT foo(1, ) FROM t",
		"SELECT foo(1 FROM t",
		"SELECT ) FROM t",
	}
	parseSQLTest := func(q string) (*sqlSelectStmt, error) {
		toks, err := tokenizeRound57SQL(q)
		if err != nil {
			return nil, err
		}
		p := &sqlParser{toks: toks}
		return p.parseSelect()
	}
	for _, q := range badExprs {
		if _, err := parseSQLTest(q); err == nil {
			t.Fatalf("expected parse error for %q", q)
		}
	}
	// Extra error cases in parsePrimary & sqlParser
	for _, q := range []string{
		"FROM t",
		"SELECT TOP x a FROM t",
		"SELECT a FROM 123",
		"SELECT a FROM t ORDER BY a NULLS BOGUS",
		"SELECT a FROM t LIMIT abc",
		"SELECT a FROM t LIMIT -1",
		"SELECT a FROM t OFFSET -1",
		"SELECT a FROM t FETCH FIRST abc ROWS ONLY",
		"SELECT a FROM t FETCH FIRST -1 ROWS ONLY",
		"SELECT a FROM t WHERE a NOT = 1",
		"SELECT a FROM t WHERE a IN 1",
		"SELECT a FROM t WHERE a IN (1, - )",
		"SELECT a FROM t WHERE a BETWEEN ) AND 2",
		"SELECT a FROM t WHERE a BETWEEN 1 AND )",
		"SELECT a FROM t WHERE a LIKE )",
		"SELECT a FROM t WHERE a = )",
		"SELECT 1 * ) FROM t",
		"SELECT - ) FROM t",
		"SELECT 1e999 FROM t",
		"SELECT CASE WHEN ) THEN 1 END FROM t",
		"SELECT CASE WHEN a = 1 THEN ) END FROM t",
		"SELECT CASE WHEN a = 1 THEN 1 ELSE ) END FROM t",
		"SELECT CAST( ) AS INT) FROM t",
	} {
		if _, err := parseSQLTest(q); err == nil {
			t.Fatalf("expected sqlParser error for %q", q)
		}
	}
	// Depth overflow in parseUnary
	unaryDeep := &sqlParser{toks: []sqlToken{{kind: sqlTokOp, val: "-"}}, depth: maxExprDepthR74}
	if _, err := unaryDeep.parseUnary(); err == nil {
		t.Fatalf("expected depth error in parseUnary")
	}
	// Depth overflow in parseSelect cur() EOF
	emptyP := &sqlParser{}
	if emptyP.cur().kind != sqlTokEOF {
		t.Fatalf("expected EOF on empty parser")
	}
	// Depth exceeded in parsePrimary
	deepP := &sqlParser{toks: []sqlToken{{kind: sqlTokIdent, val: "a"}}, depth: maxExprDepthR74}
	if _, err := deepP.parsePrimary(); err == nil {
		t.Fatalf("expected depth error in parsePrimary")
	}
	// Valid CASE + CAST with precision & nested parens + COUNT(DISTINCT)
	validQ := `SELECT CASE a WHEN 1 THEN CAST(b AS DECIMAL(10, 2)) ELSE CAST(c AS VARCHAR(32)) END, COUNT(DISTINCT a), COUNT(*) FROM t`
	parsed, err := parseSQLTest(validQ)
	if err != nil || len(parsed.items) != 3 {
		t.Fatalf("validQ parse failed: %v", err)
	}
	// Extra CAST with nested parens in type args
	if _, err := parseSQLTest(`SELECT CAST(a AS STRUCT(x INT, y DECIMAL(5,2))) FROM t`); err != nil {
		t.Fatalf("nested paren CAST failed: %v", err)
	}

	// 3. evalSQLCastValueR75
	if evalSQLCastValueR75(nil, "INT") != nil {
		t.Fatalf("expected nil for nil input")
	}
	if evalSQLCastValueR75(int64(42), "INT") != int64(42) {
		t.Fatalf("expected exact int64(42)")
	}
	if evalSQLCastValueR75("42", "INT") != int64(42) || evalSQLCastValueR75("42.7", "INT") != int64(42) {
		t.Fatalf("expected string int cast")
	}
	if evalSQLCastValueR75(3.9, "INT") != int64(3) {
		t.Fatalf("expected int64(3)")
	}
	if evalSQLCastValueR75(true, "BIGINT") != int64(1) || evalSQLCastValueR75(false, "SMALLINT") != int64(0) {
		t.Fatalf("expected bool to int64")
	}
	if evalSQLCastValueR75("42", "LONG") != int64(42) || evalSQLCastValueR75("42.7", "BYTE") != int64(42) {
		t.Fatalf("expected string number to int64")
	}
	if evalSQLCastValueR75("not_int", "INTEGER") != nil {
		t.Fatalf("expected nil for non-int string")
	}
	if evalSQLCastValueR75("3.5", "DOUBLE") != 3.5 || evalSQLCastValueR75("bad", "FLOAT") != nil {
		t.Fatalf("unexpected float cast")
	}
	if evalSQLCastValueR75(99, "VARCHAR") != "99" {
		t.Fatalf("expected string 99")
	}
	if evalSQLCastValueR75(true, "BOOL") != true || evalSQLCastValueR75(2, "BOOLEAN") != true || evalSQLCastValueR75(0, "BOOLEAN") != false {
		t.Fatalf("unexpected bool cast")
	}
	if evalSQLCastValueR75("yes", "BOOLEAN") != true || evalSQLCastValueR75("no", "BOOL") != false || evalSQLCastValueR75("maybe", "BOOL") != nil {
		t.Fatalf("unexpected string bool cast")
	}
	if got := evalSQLCastValueR75("2025-01-02T03:04:05Z", "DATE"); got != "2025-01-02" {
		t.Fatalf("expected 2025-01-02, got %v", got)
	}
	if got := evalSQLCastValueR75("2025-01-02T03:04:05Z", "TIMESTAMP"); got != "2025-01-02T03:04:05.000Z" {
		t.Fatalf("expected timestamp, got %v", got)
	}
	if evalSQLCastValueR75("not-a-date", "DATE") != nil {
		t.Fatalf("expected nil for invalid date")
	}
	if got := evalSQLCastValueR75("raw", "CUSTOM_TYPE"); got != "raw" {
		t.Fatalf("expected passthrough for unknown type, got %v", got)
	}

	// 4. sqlCollectRowTextValuesR75, sqlTextMatchesTokensR75, evalSQLMatchFieldQueryR75
	if got := sqlCollectRowTextValuesR75(nil); got != nil {
		t.Fatalf("expected nil for nil")
	}
	if got := sqlCollectRowTextValuesR75([]any{"Foo", []string{"Bar", "Baz"}, 42}); len(got) != 4 || got[0] != "foo" || got[3] != "42" {
		t.Fatalf("unexpected collected texts: %v", got)
	}
	if sqlTextMatchesTokensR75(nil, "foo") || sqlTextMatchesTokensR75([]string{"a"}, "") || sqlTextMatchesTokensR75([]string{"a"}, "   ") {
		t.Fatalf("expected false on empty texts/query")
	}
	if !sqlTextMatchesTokensR75([]string{"hello world"}, `"hello world"`) {
		t.Fatalf("expected quoted phrase match")
	}
	if sqlTextMatchesTokensR75([]string{"hello there"}, `'hello world'`) {
		t.Fatalf("expected quoted phrase miss")
	}
	if evalSQLMatchFieldQueryR75(nil, "x") || evalSQLMatchFieldQueryR75("x", nil) {
		t.Fatalf("expected false for nil match args")
	}
	if !evalSQLMatchFieldQueryR75("Quick Brown Fox", "brown") {
		t.Fatalf("expected match")
	}

	// 5. evalSQLQueryStringOnRowR75 & splitSQLKeywordTopLevelR75
	if evalSQLQueryStringOnRowR75("*", nil) || evalSQLQueryStringOnRowR75("  ", map[string]any{"a": 1}) {
		t.Fatalf("expected false for empty row or empty query")
	}
	if !evalSQLQueryStringOnRowR75("*", map[string]any{"a": 1}) {
		t.Fatalf("expected true for * on non-empty row")
	}
	row := map[string]any{"title": "Apache Doris Proxy", "env": "prod", "tags": []string{"search", "olap"}}
	if !evalSQLQueryStringOnRowR75(`title:*dor* AND NOT env:dev OR tags:"unknown"`, row) {
		t.Fatalf("expected query string match")
	}
	if evalSQLQueryStringOnRowR75(`title:missing AND doris`, row) {
		t.Fatalf("expected false when AND fails")
	}
	if !evalSQLQueryStringOnRowR75(`olap`, row) {
		t.Fatalf("expected bare term match across row values")
	}
	parts := splitSQLKeywordTopLevelR75(`"a OR \"b\"" OR (c OR d) OR e`, "OR")
	if len(parts) != 3 {
		t.Fatalf("expected 3 top-level OR parts, got %v", parts)
	}

	// 6. inferSQLSelectExprTypeR75
	mf := map[string]string{"id": "long", "ts": "date", "score": "double"}
	for _, tc := range []struct {
		ex   sqlExpr
		want string
	}{
		{&sqlCastExpr{expr: col, targetType: "INT"}, "integer"},
		{&sqlCastExpr{expr: col, targetType: "BIGINT"}, "long"},
		{&sqlCastExpr{expr: col, targetType: "SHORT"}, "short"},
		{&sqlCastExpr{expr: col, targetType: "BYTE"}, "byte"},
		{&sqlCastExpr{expr: col, targetType: "FLOAT"}, "float"},
		{&sqlCastExpr{expr: col, targetType: "BOOLEAN"}, "boolean"},
		{&sqlCastExpr{expr: col, targetType: "TIMESTAMP"}, "datetime"},
		{&sqlCastExpr{expr: col, targetType: "VARCHAR"}, "keyword"},
		{&sqlCastExpr{expr: col, targetType: "DOUBLE"}, "double"},
		{&sqlFuncExpr{name: "COUNT", starArg: true}, "long"},
		{&sqlFuncExpr{name: "AVG", args: []sqlExpr{&sqlColExpr{name: "score"}}}, "double"},
		{&sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "id"}}}, "long"},
		{&sqlFuncExpr{name: "HISTOGRAM", args: []sqlExpr{&sqlColExpr{name: "ts"}}}, "datetime"},
		{&sqlStarExpr{}, ""},
	} {
		if got := inferSQLSelectExprTypeR75(tc.ex, mf); got != tc.want {
			t.Fatalf("inferSQLSelectExprTypeR75(%v) = %q, want %q", tc.ex, got, tc.want)
		}
	}
}

func TestRound75CovTopup_ESQLPushdownAndFeatures(t *testing.T) {
	t.Parallel()

	// 1. splitESQLStatsAggWhereR75 quote/escape/paren paths BEFORE WHERE
	agg, wh := splitESQLStatsAggWhereR75(`COUNT('it\'s WHERE ok', "say \"WHERE\"", ` + "`col WHERE 1`" + `, (1 WHERE 2)) WHERE msg == 'ok'`)
	if !strings.HasPrefix(agg, "COUNT(") || wh != `msg == 'ok'` {
		t.Fatalf("unexpected splitESQLStatsAggWhereR75: agg=%q wh=%q", agg, wh)
	}
	agg2, wh2 := splitESQLStatsAggWhereR75(`SUM(bytes)`)
	if agg2 != "SUM(bytes)" || wh2 != "" {
		t.Fatalf("unexpected no-where split: agg=%q wh=%q", agg2, wh2)
	}
	agg3, wh3 := splitESQLStatsAggWhereR75(`SUM([a, b]) WHERE x == 1`)
	if agg3 != "SUM([a, b])" || wh3 != "x == 1" {
		t.Fatalf("unexpected bracket split: agg=%q wh=%q", agg3, wh3)
	}

	// 2. esqlParser.parsePrimary & evalESQLArith/Func edge cases
	pDeep := &esqlParser{toks: tokenizeESQLExpr("1"), depth: maxExprDepthR74 + 1}
	if pDeep.parsePrimary() != nil {
		t.Fatalf("expected nil on depth overflow")
	}
	if v := evalESQLExpr(`DATE_FORMAT(ts, "yyyy")`, map[string]any{"ts": "2025-01-01T00:00:00Z", "__esql_locale": "en_US"}); v == nil {
		t.Fatalf("expected DATE_FORMAT with locale to return string")
	}
	if v := evalESQLFunc("CONCAT", []any{"a", nil}); v != nil {
		t.Fatalf("expected nil from CONCAT with nil")
	}
	if v := evalESQLArith("%", 5.5, 0.0); v != nil {
		t.Fatalf("expected nil on float mod by zero")
	}
	if v := evalESQLArith("-", 5.5, 1.5); v != 4.0 {
		t.Fatalf("expected 4.0, got %v", v)
	}

	// 3. buildESQLStatsPushdownR73 rejection & edge branches
	sumFull := esqlIndexFieldSummaryRound63{
		hasMappings:    true,
		colTypes:       map[string]string{"k": "keyword", "num": "long", "txt": "text", "ts": "date", "const_f": "keyword"},
		constVals:      map[string]any{"const_f": "v"},
		ambiguousError: map[string]string{"amb": "ambiguous"},
	}
	sumFLS := sumFull
	sumFLS.hasFLS = true
	badStagesList := [][]string{
		{"FROM idx", "STATS"},
		{"FROM idx", "STATS c = PERCENTILE(num)"},
		{"FROM idx", "STATS c = PERCENTILE(amb, 50)"},
		{"FROM idx", "STATS c = PERCENTILE(const_f, 50)"},
		{"FROM idx", "STATS c = PERCENTILE(num + 1, 50)"},
		{"FROM idx", "STATS c = PERCENTILE(num, 150)"},
		{"FROM idx", "STATS c = PERCENTILE(txt, 50)"},
		{"FROM idx", "STATS c = COUNT(const_f)"},
		{"FROM idx", "STATS c = COUNT_DISTINCT(amb)"},
		{"FROM idx", "STATS c = COUNT_DISTINCT(const_f)"},
		{"FROM idx", "STATS c = SUM(amb)"},
		{"FROM idx", "STATS c = SUM(const_f)"},
		{"FROM idx", "STATS c = SUM(num + 1)"},
		{"FROM idx", "STATS c = COUNT(*) BY BUCKET(amb, 1 hour)"},
		{"FROM idx", "STATS c = COUNT(*) BY BUCKET(const_f, 1 hour)"},
		{"FROM idx", "STATS c = COUNT(*) BY BUCKET(txt, 1 hour)"},
		{"FROM idx", "STATS c = COUNT(*) BY num + 1"},
		{"FROM idx", "STATS c = COUNT(*) BY const_f"},
	}
	for _, stages := range badStagesList {
		if plan := buildESQLStatsPushdownR73(stages, map[string]any{}, 0, sumFull, nil); plan.ok {
			t.Fatalf("expected pushdown rejection for %v", stages)
		}
	}
	if plan := buildESQLStatsPushdownR73([]string{"FROM idx", "STATS , c = COUNT(*)"}, map[string]any{}, 0, sumFull, nil); !plan.ok {
		t.Fatalf("expected pushdown success with empty comma item")
	}
	// FLS + agg WHERE filter rejection & invalid agg WHERE
	if plan := buildESQLStatsPushdownR73([]string{"FROM idx", `STATS c = COUNT(*) WHERE num > 1`}, map[string]any{}, 0, sumFLS, nil); plan.ok {
		t.Fatalf("expected FLS rejection for agg WHERE")
	}
	for _, wStages := range [][]string{
		{"FROM idx", `STATS c = COUNT(*) WHERE amb == "x"`},
		{"FROM idx", `STATS c = COUNT(*) WHERE num == (`},
	} {
		if plan := buildESQLStatsPushdownR73(wStages, map[string]any{}, 0, sumFull, nil); plan.ok {
			t.Fatalf("expected WHERE agg rejection for %v", wStages)
		}
	}

	// 4. extractMetricValueFromESAggsR73
	filtSpecCount := pushdownAggMetricSpecR73{fn: "COUNT", filterDSL: map[string]any{"term": map[string]any{"k": "v"}}}
	filtSpecSum := pushdownAggMetricSpecR73{fn: "SUM", filterDSL: map[string]any{"term": map[string]any{"k": "v"}}}
	if got := extractMetricValueFromESAggsR73(map[string]any{}, 5, 0, filtSpecCount); got != int64(0) {
		t.Fatalf("expected 0 for missing filter count, got %v", got)
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{}, 5, 0, filtSpecSum); got != nil {
		t.Fatalf("expected nil for missing filter sum, got %v", got)
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0_filt": map[string]any{"doc_count": int64(3)}}, 5, 0, pushdownAggMetricSpecR73{fn: "COUNT_STAR", filterDSL: map[string]any{"x": 1}}); got != int64(3) {
		t.Fatalf("expected 3 for filtered COUNT_STAR, got %v", got)
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"count": int64(0)}}, 5, 0, pushdownAggMetricSpecR73{fn: "STD_DEV"}); got != nil {
		t.Fatalf("expected nil for zero-count STD_DEV")
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"count": int64(2)}}, 5, 0, pushdownAggMetricSpecR73{fn: "VARIANCE"}); got != nil {
		t.Fatalf("expected nil for missing variance")
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"count": int64(2), "variance": 4.25}}, 5, 0, pushdownAggMetricSpecR73{fn: "VARIANCE"}); got != 4.25 {
		t.Fatalf("expected 4.25 variance, got %v", got)
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"values": map[string]any{}}}, 5, 0, pushdownAggMetricSpecR73{fn: "MEDIAN"}); got != nil {
		t.Fatalf("expected nil for empty percentile values")
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"values": map[string]any{"50.0": nil}}}, 5, 0, pushdownAggMetricSpecR73{fn: "MEDIAN"}); got != nil {
		t.Fatalf("expected nil for nil median value")
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"values": map[string]any{"95.0": 12.5}}}, 5, 0, pushdownAggMetricSpecR73{fn: "PERCENTILE", percentilePct: 90}); got != 12.5 {
		t.Fatalf("expected fallback percentile 12.5, got %v", got)
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{"a0": map[string]any{"value": nil}}, 5, 0, pushdownAggMetricSpecR73{fn: "COUNT_DISTINCT"}); got != int64(0) {
		t.Fatalf("expected 0 for nil COUNT_DISTINCT, got %v", got)
	}
	if got := extractMetricValueFromESAggsR73(map[string]any{
		"a0":    map[string]any{"value": 0.0},
		"a0_vc": map[string]any{"value": int64(0)},
	}, 5, 0, pushdownAggMetricSpecR73{fn: "SUM"}); got != nil {
		t.Fatalf("expected nil for zero value_count SUM, got %v", got)
	}

	// 5. sqlExprReferencesOnlyPushedR73
	colG := &sqlColExpr{name: "g"}
	colBad := &sqlColExpr{name: "other"}
	lit1 := &sqlLitExpr{val: int64(1), raw: "1"}
	gSet := map[string]bool{"g": true, "HISTOGRAM(ts, 1)": true}
	mf := map[string]string{"num": "long"}
	ct := map[string]string{"num": "long"}
	var metOut []pushdownAggMetricSpecR73
	seenMet := map[string]bool{}
	if !sqlExprReferencesOnlyPushedR73(nil, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("nil should be true")
	}
	if sqlExprReferencesOnlyPushedR73(&sqlStarExpr{}, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("star should be false")
	}
	if !sqlExprReferencesOnlyPushedR73(&sqlUnaryExpr{op: "-", sub: colG}, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("unary on group col should be true")
	}
	if !sqlExprReferencesOnlyPushedR73(&sqlIsNullExpr{sub: colG}, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("is null on group col should be true")
	}
	if !sqlExprReferencesOnlyPushedR73(&sqlInExpr{left: colG, list: []sqlExpr{lit1}}, gSet, mf, ct, &metOut, seenMet) ||
		sqlExprReferencesOnlyPushedR73(&sqlInExpr{left: colBad, list: []sqlExpr{lit1}}, gSet, mf, ct, &metOut, seenMet) ||
		sqlExprReferencesOnlyPushedR73(&sqlInExpr{left: colG, list: []sqlExpr{colBad}}, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("IN check mismatch")
	}
	if !sqlExprReferencesOnlyPushedR73(&sqlBetweenExpr{val: colG, low: lit1, high: lit1}, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("BETWEEN on group col should be true")
	}
	if !sqlExprReferencesOnlyPushedR73(&sqlLikeExpr{left: colG, pattern: lit1}, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("LIKE on group col should be true")
	}
	if !sqlExprReferencesOnlyPushedR73(&sqlCaseExpr{
		subject:  colG,
		whens:    []sqlCaseWhen{{cond: lit1, result: lit1}},
		elseExpr: &sqlCastExpr{expr: colG, targetType: "VARCHAR"},
	}, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("CASE/CAST on group col should be true")
	}
	if sqlExprReferencesOnlyPushedR73(&sqlCaseExpr{subject: colBad, whens: []sqlCaseWhen{{cond: lit1, result: lit1}}}, gSet, mf, ct, &metOut, seenMet) ||
		sqlExprReferencesOnlyPushedR73(&sqlCaseExpr{subject: colG, whens: []sqlCaseWhen{{cond: colBad, result: lit1}}}, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("CASE on non-group col should be false")
	}
	if !sqlExprReferencesOnlyPushedR73(&sqlFuncExpr{name: "HISTOGRAM", args: []sqlExpr{&sqlColExpr{name: "ts"}, lit1}}, gSet, mf, ct, &metOut, seenMet) {
		t.Fatalf("HISTOGRAM in groupSet should be true")
	}
	if !sqlExprReferencesOnlyPushedR73(&sqlFuncExpr{name: "SUM", args: []sqlExpr{&sqlColExpr{name: "num"}}}, gSet, mf, ct, &metOut, seenMet) || len(metOut) != 1 {
		t.Fatalf("SUM agg metric should be extracted")
	}
}

func TestRound75CovTopup_OpenSearchWireAndEcosystemParity(t *testing.T) {
	t.Parallel()

	// 1. extractSearchQueryTextR75
	if got := extractSearchQueryTextR75(nil, 0); got != "" {
		t.Fatalf("expected empty for nil")
	}
	if got := extractSearchQueryTextR75(map[string]any{"query": "too deep"}, maxExprDepthR74+1); got != "" {
		t.Fatalf("expected empty on max depth")
	}
	nestedQ := map[string]any{
		"bool": map[string]any{
			"must": []any{
				map[string]any{"term": map[string]any{"tag": "x"}},
				map[string]any{"neural": map[string]any{"vec": map[string]any{"query_text": "semantic hello"}}},
			},
		},
	}
	if got := extractSearchQueryTextR75(nestedQ, 0); got != "semantic hello" {
		t.Fatalf("expected semantic hello, got %q", got)
	}
	if got := extractSearchQueryTextR75(map[string]any{"inference_text": "infer"}, 0); got != "infer" {
		t.Fatalf("expected infer, got %q", got)
	}
	if got := extractSearchQueryTextR75(map[string]any{"other": 123}, 0); got != "" {
		t.Fatalf("expected empty when no text key")
	}

	// 2. truncateSearchHitsR75
	hw := map[string]any{}
	hits := []any{
		map[string]any{"_id": "1", "_score": 1.5},
		map[string]any{"_id": "2", "_score": 3.0},
		map[string]any{"_id": "3", "_score": 0.5},
	}
	out := truncateSearchHitsR75(map[string]any{"size": 2}, hw, hits)
	if len(out) != 2 || hw["max_score"] != 3.0 {
		t.Fatalf("unexpected truncate with size=2: len=%d max=%v", len(out), hw["max_score"])
	}
	hwNeg := map[string]any{}
	outNeg := truncateSearchHitsR75(map[string]any{"target_size": -5}, hwNeg, hits)
	if len(outNeg) != 0 || hwNeg["max_score"] != nil {
		t.Fatalf("expected 0 hits and nil max_score for negative target_size")
	}
	hwDef := map[string]any{}
	if outDef := truncateSearchHitsR75(map[string]any{}, hwDef, hits); len(outDef) != 3 {
		t.Fatalf("expected default target_size 10 to keep 3 hits")
	}

	// 3. rerankSearchHitScoresR75
	if got := rerankSearchHitScoresR75(map[string]any{}, nil, map[string]any{}, nil); len(got) != 0 {
		t.Fatalf("expected empty for empty hits")
	}
	hwBF := map[string]any{}
	bfHits := []any{
		nil,
		map[string]any{"_id": "1", "_source": map[string]any{"rank": 1.0}},
		map[string]any{"_id": "2", "_source": map[string]any{"rank": 5.0}},
		map[string]any{"_id": "3", "_source": map[string]any{"rank": 5.0}},
	}
	bfOut := rerankSearchHitScoresR75(map[string]any{"by_field": map[string]any{"target_field": "rank"}}, nil, hwBF, bfHits)
	if len(bfOut) != 3 || bfOut[0].(map[string]any)["_id"] != "2" || hwBF["max_score"] != 5.0 {
		t.Fatalf("unexpected by_field rerank: %v", bfOut)
	}
	hwRR := map[string]any{}
	rrHits := []any{
		nil,
		map[string]any{"_id": "a", "_score": 1.0, "_source": map[string]any{"title": "unrelated", "body": "doris"}},
		map[string]any{"_id": "b", "_score": 0.5, "_source": map[string]any{"title": "apache doris", "body": "fast"}},
	}
	reqRR := map[string]any{
		"ext": map[string]any{"rerank": map[string]any{"query_context": map[string]any{"query_text": ""}}},
		"query": map[string]any{
			"match": map[string]any{"title": map[string]any{"query": "apache doris"}},
		},
	}
	rrOut := rerankSearchHitScoresR75(map[string]any{}, reqRR, hwRR, rrHits)
	if len(rrOut) != 2 || rrOut[0].(map[string]any)["_id"] != "b" {
		t.Fatalf("unexpected text rerank: %v", rrOut)
	}
	rrExt := map[string]any{
		"ext": map[string]any{"rerank": map[string]any{"query_context": map[string]any{"query_text": "apache doris"}}},
	}
	_ = rerankSearchHitScoresR75(map[string]any{"context": map[string]any{"document_fields": []any{"title"}}}, rrExt, map[string]any{}, rrHits)

	// 4. applySearchPipelineResponseProcessorsWithBodyR75 & enrichNeuralQueriesWithDefaultModelsR75
	respMap := map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{
				{"_id": "1", "_score": 2.0, "_source": map[string]any{"old": "v"}, "fields": map[string]any{"old": []any{"v"}}},
			},
		},
	}
	procs := []any{
		map[string]any{"rename_field": map[string]any{"field": "old", "target_field": "new"}},
		map[string]any{"normalization-processor": map[string]any{}},
		map[string]any{"rerank": map[string]any{"by_field": map[string]any{"target_field": "missing"}}},
		map[string]any{"truncate_hits": map[string]any{"target_size": 1}},
	}
	applySearchPipelineResponseProcessorsWithBodyR75(procs, []byte(`{"query":{"match_all":{}}}`), respMap)
	bodyNeural := map[string]any{
		"query": map[string]any{
			"bool": map[string]any{
				"should": []any{
					map[string]any{"neural": map[string]any{"vec1": map[string]any{"query_text": "hi"}}},
					map[string]any{"neural_sparse": map[string]any{"sp1": map[string]any{"model_id": "already"}}},
				},
			},
		},
	}
	enrichNeuralQueriesWithDefaultModelsR75(bodyNeural, map[string]any{
		"default_model_id":        "def-model",
		"neural_field_default_id": map[string]any{"vec1": "field-model"},
	})

	// 5. collectHighlightQueriesFromRetrieverR75
	collectHighlightQueriesFromRetrieverR75(nil, nil)
	var collected []esast.Query
	q1 := esast.Query{MatchAll: map[string]any{}}
	q2 := esast.Query{Term: map[string]esast.TermEntry{"a": {Value: "b"}}}
	std1 := &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &q1}}
	std2 := &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &q2}}
	rootRet := &esast.RetrieverSpec{
		Rule: &esast.RuleRetrieverSpec{
			Retriever: &esast.RetrieverSpec{
				TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
					Retriever: &esast.RetrieverSpec{
						RRF: &esast.RRFRetrieverSpec{
							Retrievers: []esast.RetrieverSpec{
								*std1,
								{Linear: &esast.LinearRetrieverSpec{Retrievers: []esast.LinearSubRetrieverSpec{{Retriever: std2}}}},
							},
						},
					},
				},
			},
		},
	}
	collectHighlightQueriesFromRetrieverR75(rootRet, &collected)
	if len(collected) != 2 {
		t.Fatalf("expected 2 collected queries, got %d", len(collected))
	}

	// 6. rewritePPLNullChecksR75
	pplCond := `my_isnull(a) AND isnull ( trim("isnull(\"b\")") ) AND isnotnull('isnotnull(c)') AND isnull(unclosed`
	rewritten := rewritePPLNullChecksR75(pplCond)
	if !strings.Contains(rewritten, "my_isnull(a)") || !strings.Contains(rewritten, "IS NULL)") || !strings.Contains(rewritten, "IS NOT NULL)") {
		t.Fatalf("unexpected rewritePPLNullChecksR75: %q", rewritten)
	}

	// 7. translatePPLFillNullStageR75 & translateOpenSearchPPLToESQLR72
	badFill := []string{
		"",
		"using bad_no_eq",
		"using ,",
		"with onlytwo",
		"with 0 no_in a",
		"with 0 in ,",
		"value=0",
		"value=-5 ,",
		"bogus_mode",
	}
	for _, rest := range badFill {
		if _, err := translatePPLFillNullStageR75(rest); err == nil {
			t.Fatalf("expected error for fillnull %q", rest)
		}
	}
	for _, tc := range []struct {
		rest string
		want string
	}{
		{`using a = 1, b = foo`, `EVAL a = COALESCE(a, 1), b = COALESCE(b, "foo")`},
		{`using a = `, `EVAL a = COALESCE(a, "")`},
		{`with "na" in f1, f2`, `EVAL f1 = COALESCE(f1, "na"), f2 = COALESCE(f2, "na")`},
		{`value=-5 a, b`, `EVAL a = COALESCE(a, -5), b = COALESCE(b, -5)`},
		{`value=- 5 a`, `EVAL a = COALESCE(a, -5)`},
		{`value=true flag`, `EVAL flag = COALESCE(flag, true)`},
		{`value=0 f1`, `EVAL f1 = COALESCE(f1, 0)`},
	} {
		got, err := translatePPLFillNullStageR75(tc.rest)
		if err != nil || !strings.Contains(got, "COALESCE") {
			t.Fatalf("fillnull %q failed: got=%q err=%v", tc.rest, got, err)
		}
	}
	// translateOpenSearchPPLToESQLR72 edge paths
	if _, err := translateOpenSearchPPLToESQLR72("   "); err == nil {
		t.Fatalf("expected empty PPL error")
	}
	manyStages := "source=idx" + strings.Repeat(" | head 1", maxPPLStagesR74+1)
	if _, err := translateOpenSearchPPLToESQLR72(manyStages); err == nil {
		t.Fatalf("expected max stages PPL error")
	}
	if _, err := translateOpenSearchPPLToESQLR72("search bad_no_source"); err == nil {
		t.Fatalf("expected missing source= error")
	}
	if _, err := translateOpenSearchPPLToESQLR72("source=idx | head -1"); err == nil {
		t.Fatalf("expected negative head error")
	}
	pplFull := `search source=idx status=200 | where isnotnull(msg) | fields -secret | sort -ts, +id | fillnull value=-1 cnt | top 5 env | head`
	if esqlOut, err := translateOpenSearchPPLToESQLR72(pplFull); err != nil || !strings.Contains(esqlOut, "DROP secret") {
		t.Fatalf("unexpected translateOpenSearchPPLToESQLR72: %q err=%v", esqlOut, err)
	}
}

func TestRound75CovTopup_CoalescerEnabledAndFlushAll(t *testing.T) {
	t.Parallel()

	// 1. Enabled() on nil, disabled, enabled, and closed coalescer
	var nilC *StreamLoadCoalescer
	if nilC.Enabled() {
		t.Fatalf("nil coalescer should not be enabled")
	}
	cEn := newStreamLoadCoalescer(func(context.Context, string, []byte, bool) error { return nil })
	if cEn.Enabled() {
		t.Fatalf("zero-window coalescer should not be enabled")
	}
	cEn.Configure(10*time.Millisecond, 1024)
	if !cEn.Enabled() {
		t.Fatalf("configured coalescer should be enabled")
	}
	_ = cEn.Close(context.Background())
	if cEn.Enabled() {
		t.Fatalf("closed coalescer should not be enabled")
	}

	// 2. FlushAll: legacy inflight wait matching + sem <-ctx.Done() with work.wait + startBgTask fallback
	blockSemCh := make(chan struct{})
	var unblockSemOnce sync.Once
	var semActive atomic.Int32
	var semInFlight atomic.Int32
	var semMaxSeen atomic.Int32
	var semFlushed atomic.Int32
	ctxSem, cancelSem := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelSem()

	cSem := newStreamLoadCoalescer(func(_ context.Context, table string, _ []byte, _ bool) error {
		cur := semInFlight.Add(1)
		for {
			prev := semMaxSeen.Load()
			if cur <= prev || semMaxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer semInFlight.Add(-1)
		semFlushed.Add(1)
		if semActive.Add(1) == int32(maxConcurrentCoalescerFlushes) {
			cancelSem()
		}
		<-blockSemCh
		return nil
	})
	cSem.Configure(time.Hour, 1<<20)
	infWaitDone := make(chan struct{})
	close(infWaitDone)
	for i := 0; i < maxConcurrentCoalescerFlushes+2; i++ {
		tbl := fmt.Sprintf("tbl_sem_r75_%d", i)
		sh := cSem.getOrCreateShard(tbl)
		sh.mu.Lock()
		sh.inflight[&coalesceBatch{done: infWaitDone}] = struct{}{}
		sh.batch = &coalesceBatch{
			submissions: []*coalesceSubmission{{data: []byte("{}\n")}},
			done:        make(chan struct{}),
			timer:       time.NewTimer(time.Hour),
		}
		sh.mu.Unlock()
	}
	cSem.mu.Lock()
	legDone := make(chan struct{})
	close(legDone)
	cSem.inflight[&coalesceBatch{done: legDone}] = "tbl_leg_r75"
	cSem.batches["tbl_leg_r75"] = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte("{}\n")}},
		done:        make(chan struct{}),
		timer:       time.NewTimer(time.Hour),
	}
	cSem.mu.Unlock()

	stopSemWatch := context.AfterFunc(ctxSem, func() {
		unblockSemOnce.Do(func() { close(blockSemCh) })
	})
	defer stopSemWatch()
	errSem := cSem.FlushAll(ctxSem)
	if !errors.Is(errSem, context.Canceled) {
		t.Fatalf("expected context.Canceled from sem FlushAll, got %v", errSem)
	}
	unblockSemOnce.Do(func() { close(blockSemCh) })
	_ = cSem.Close(context.Background())
	if semMaxSeen.Load() > int32(maxConcurrentCoalescerFlushes) {
		t.Fatalf("FlushAll exceeded maxConcurrentCoalescerFlushes=%d: got %d", maxConcurrentCoalescerFlushes, semMaxSeen.Load())
	}
	if semFlushed.Load() != int32(maxConcurrentCoalescerFlushes+3) {
		t.Fatalf("expected all %d batches flushed, got %d", maxConcurrentCoalescerFlushes+3, semFlushed.Load())
	}

	// 3. FlushAll: worker blocked on <-ib.done hitting <-ctx.Done() (remWait detached background task) + bgClosing inline fallback
	ctxWait, cancelWait := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelWait()
	cWait := newStreamLoadCoalescer(func(_ context.Context, table string, _ []byte, _ bool) error {
		if table == "tbl_trigger_cancel" {
			cancelWait()
		}
		return nil
	})
	cWait.Configure(time.Hour, 1<<20)
	ibShard := &coalesceBatch{done: make(chan struct{})}
	shBlocked := cWait.getOrCreateShard("tbl_wait_shard")
	shBlocked.mu.Lock()
	shBlocked.inflight[ibShard] = struct{}{}
	shBlocked.batch = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte("{}\n")}},
		done:        make(chan struct{}),
		timer:       time.NewTimer(time.Hour),
	}
	shBlocked.mu.Unlock()

	shTrig := cWait.getOrCreateShard("tbl_trigger_cancel")
	shTrig.mu.Lock()
	shTrig.batch = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte("{}\n")}},
		done:        make(chan struct{}),
		timer:       time.NewTimer(time.Hour),
	}
	shTrig.mu.Unlock()

	ibLegacy := &coalesceBatch{done: make(chan struct{})}
	cWait.mu.Lock()
	cWait.inflight[ibLegacy] = "tbl_wait_leg"
	cWait.batches["tbl_wait_leg"] = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte("{}\n")}},
		done:        make(chan struct{}),
		timer:       time.NewTimer(time.Hour),
	}
	cWait.mu.Unlock()

	errWait := cWait.FlushAll(ctxWait)
	if !errors.Is(errWait, context.Canceled) {
		t.Fatalf("expected context.Canceled from ib.done wait FlushAll, got %v", errWait)
	}
	close(ibShard.done)
	close(ibLegacy.done)
	_ = cWait.Close(context.Background())

	// Inline detached fallback when bgClosing is true during FlushAll
	cClosedBg := newStreamLoadCoalescer(func(context.Context, string, []byte, bool) error { return nil })
	cClosedBg.Configure(time.Hour, 1<<20)
	cClosedBg.bgMu.Lock()
	cClosedBg.bgClosing = true
	cClosedBg.bgMu.Unlock()
	blockSem2 := make(chan struct{})
	var unblock2Once sync.Once
	ctxBg, cancelBg := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelBg()
	var active2 atomic.Int32
	var inFlight2 atomic.Int32
	var maxSeen2 atomic.Int32
	var flushed2 atomic.Int32
	cClosedBg.loadFn = func(context.Context, string, []byte, bool) error {
		cur := inFlight2.Add(1)
		for {
			prev := maxSeen2.Load()
			if cur <= prev || maxSeen2.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight2.Add(-1)
		flushed2.Add(1)
		if active2.Add(1) == int32(maxConcurrentCoalescerFlushes) {
			cancelBg()
		}
		<-blockSem2
		return nil
	}
	for i := 0; i < maxConcurrentCoalescerFlushes+2; i++ {
		sh := cClosedBg.getOrCreateShard(fmt.Sprintf("tbl_bg_%d", i))
		sh.mu.Lock()
		sh.batch = &coalesceBatch{submissions: []*coalesceSubmission{{data: []byte("{}\n")}}, done: make(chan struct{})}
		sh.mu.Unlock()
	}
	stopBgWatch := context.AfterFunc(ctxBg, func() {
		unblock2Once.Do(func() { close(blockSem2) })
	})
	defer stopBgWatch()
	errBg := cClosedBg.FlushAll(ctxBg)
	if !errors.Is(errBg, context.Canceled) {
		t.Fatalf("expected context.Canceled from bgClosing FlushAll, got %v", errBg)
	}
	unblock2Once.Do(func() { close(blockSem2) })
	_ = cClosedBg.Close(context.Background())
	if maxSeen2.Load() > int32(maxConcurrentCoalescerFlushes) {
		t.Fatalf("bgClosing FlushAll exceeded maxConcurrentCoalescerFlushes=%d: got %d", maxConcurrentCoalescerFlushes, maxSeen2.Load())
	}
	if flushed2.Load() != int32(maxConcurrentCoalescerFlushes+2) {
		t.Fatalf("expected all %d batches flushed in bgClosing fallback, got %d", maxConcurrentCoalescerFlushes+2, flushed2.Load())
	}
}

func TestRound75CovTopup_CatalogSyncerSyncOnce(t *testing.T) {
	t.Parallel()

	mockB := &r70FullMockBackend{
		r70CatalogOnlyBackend: &r70CatalogOnlyBackend{MemoryBackend: NewMemoryBackend(false)},
		aliveBEs:              1,
		feHTTPOK:              true,
	}
	s := NewServer("db_r75_sync", mockB, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	cs := s.catalogSyncer

	nowMs := time.Now().UnixMilli()
	oldMs := time.Now().Add(-48 * time.Hour).UnixMilli()

	// Pre-populate nil maps & shared DorisTable indices & localWriteByKey
	s.mu.Lock()
	s.legacyTemplates = map[string]esast.IndexTemplateRequest{"lt_del": {}}
	s.componentTemplates = map[string]map[string]any{"ct_del": {}}
	s.enrichPolicies = map[string]map[string]any{"ep_del": {}}
	s.indices["idx_shared_a"] = schema.CompileIndexSchema(s.dorisDB, "idx_shared_a", nil)
	s.indices["idx_shared_a"].DorisTable = "shared_tbl"
	s.indices["idx_shared_b"] = schema.CompileIndexSchema(s.dorisDB, "idx_shared_b", nil)
	s.indices["idx_shared_b"].DorisTable = "shared_tbl"
	s.indices["idx_prev"] = schema.CompileIndexSchema(s.dorisDB, "idx_prev", nil)
	s.indices["idx_prev"].AnalysisConfig = &analysis.IndexAnalysisConfig{}
	s.indices["idx_prev"].VectorANNColumns = map[string]bool{"v": true}
	s.indices["idx_prev"].VectorANNNList = 16
	s.tableKeyModels = nil
	s.indexCustomSettings = nil
	s.closedIndices = nil
	s.pipelines = nil
	s.dataStreams = nil
	s.ilmPolicies = nil
	s.scripts = nil
	s.indexNextSeqNo = nil
	s.securityUsers = nil
	s.securityRoles = nil
	s.securityAPIKeys = nil
	s.mu.Unlock()

	cs.stateMu.Lock()
	cs.lastPurgeAt = time.Now().Add(-2 * minCatalogTombstonePurgeIntervalR67)
	cs.seenDigests["invalid_no_sep"] = catalogEntryDigestR67{payloadHash: "abc"}
	cs.seenDigests["index\x00local_write_keep"] = catalogEntryDigestR67{payloadHash: "abc"}
	cs.stateMu.Unlock()

	cs.localWriteMu.Lock()
	cs.localWriteByKey = map[string]int64{
		"index\x00local_write_keep": cs.localWriteSeq.Load() + 100,
	}
	cs.localWriteMu.Unlock()

	mockB.purgeErr = errors.New("purge fail R75")
	mockB.loadEntries = []CatalogEntry{
		{EntityType: "legacy_template", EntityKey: "lt_del", PayloadJSON: "__DELETED__", UpdatedEpochMs: nowMs},
		{EntityType: "legacy_template", EntityKey: "lt_new", PayloadJSON: `{"index_patterns":["lt*"]}`, UpdatedEpochMs: nowMs},
		{EntityType: "component_template", EntityKey: "ct_del", PayloadJSON: "__DELETED__", UpdatedEpochMs: nowMs},
		{EntityType: "component_template", EntityKey: "ct_new", PayloadJSON: `{"template":{}}`, UpdatedEpochMs: nowMs},
		{EntityType: "enrich_policy", EntityKey: "ep_del", PayloadJSON: "__DELETED__", UpdatedEpochMs: nowMs},
		{EntityType: "enrich_policy", EntityKey: "ep_new", PayloadJSON: `{"match":{}}`, UpdatedEpochMs: nowMs},
		{EntityType: "index", EntityKey: "idx_shared_a", PayloadJSON: "__DELETED__", UpdatedEpochMs: oldMs},
		{EntityType: "index", EntityKey: "idx_bad_nil", PayloadJSON: `{bad-json`, UpdatedEpochMs: nowMs},
		{EntityType: "index", EntityKey: "idx_prev", PayloadJSON: `{"properties":{"a":{"type":"keyword"}},"_custom_settings":{"index.number_of_shards":"2"},"_closed":true,"_doris_vector_ann_nlist":64}`, UpdatedEpochMs: nowMs},
		{EntityType: "pipeline", EntityKey: "p_new", PayloadJSON: `{"processors":[]}`, UpdatedEpochMs: nowMs},
		{EntityType: "data_stream", EntityKey: "ds_new", PayloadJSON: `{"name":"ds_new"}`, UpdatedEpochMs: nowMs},
		{EntityType: "ilm_policy", EntityKey: "ilm_new", PayloadJSON: `{"phases":{}}`, UpdatedEpochMs: nowMs},
		{EntityType: "script", EntityKey: "sc_new", PayloadJSON: `{"script":{"source":"1"}}`, UpdatedEpochMs: nowMs},
		{EntityType: "index_seq_state", EntityKey: "idx_prev", PayloadJSON: `{"next_seq_no":42}`, UpdatedEpochMs: nowMs},
		{EntityType: "synonym_set", EntityKey: "syn_empty", PayloadJSON: `{}`, UpdatedEpochMs: nowMs},
		{EntityType: "synonym_set", EntityKey: "syn_bad", PayloadJSON: `{bad`, UpdatedEpochMs: nowMs},
		{EntityType: "search_pipeline", EntityKey: "sp_bad", PayloadJSON: `{bad`, UpdatedEpochMs: nowMs},
		{EntityType: "cluster_settings", EntityKey: "cluster", PayloadJSON: `{bad`, UpdatedEpochMs: nowMs},
		{EntityType: "security_privilege", EntityKey: "app_bad", PayloadJSON: `{bad`, UpdatedEpochMs: nowMs},
		{EntityType: "security_user", EntityKey: "u_bad", PayloadJSON: `{bad`, UpdatedEpochMs: nowMs},
		{EntityType: "security_user", EntityKey: "u1", PayloadJSON: `{"username":"u1","password":"secret"}`, UpdatedEpochMs: nowMs},
		{EntityType: "security_role", EntityKey: "r_bad", PayloadJSON: `{bad`, UpdatedEpochMs: nowMs},
		{EntityType: "security_role", EntityKey: "r1", PayloadJSON: `{"indices":[]}`, UpdatedEpochMs: nowMs},
		{EntityType: "security_api_key", EntityKey: "k_bad", PayloadJSON: `{bad`, UpdatedEpochMs: nowMs},
		{EntityType: "security_api_key", EntityKey: "k1", PayloadJSON: `{"id":"k1","api_key":"x","secret":"y","encoded":"z"}`, UpdatedEpochMs: nowMs},
	}
	if err := cs.syncOnce(context.Background(), mockB); err != nil {
		t.Fatalf("syncOnce first pass failed: %v", err)
	}

	// Second pass: clear legacy/component templates (re-init nil maps) & delete security entities
	s.mu.Lock()
	s.legacyTemplates = nil
	s.componentTemplates = nil
	s.enrichPolicies = nil
	s.mu.Unlock()
	mockB.purgeErr = nil
	mockB.loadEntries = []CatalogEntry{
		{EntityType: "legacy_template", EntityKey: "lt_new2", PayloadJSON: `{"index_patterns":["lt2*"]}`, UpdatedEpochMs: nowMs + 1},
		{EntityType: "component_template", EntityKey: "ct_new2", PayloadJSON: `{"template":{}}`, UpdatedEpochMs: nowMs + 1},
		{EntityType: "enrich_policy", EntityKey: "ep_new2", PayloadJSON: `{"match":{}}`, UpdatedEpochMs: nowMs + 1},
		{EntityType: "security_user", EntityKey: "u1", PayloadJSON: "__DELETED__", UpdatedEpochMs: nowMs + 1},
		{EntityType: "security_role", EntityKey: "r1", PayloadJSON: "__DELETED__", UpdatedEpochMs: nowMs + 1},
		{EntityType: "security_api_key", EntityKey: "k1", PayloadJSON: "__DELETED__", UpdatedEpochMs: nowMs + 1},
	}
	cs.lastEpochMs.Store(0) // force full reconcile
	if err := cs.syncOnce(context.Background(), mockB); err != nil {
		t.Fatalf("syncOnce second pass failed: %v", err)
	}
}

func TestRound75CovTopup_DorisExplainAndMSearch(t *testing.T) {
	t.Parallel()

	s, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	st, _ := doWireRawReqR74(t, h, http.MethodPut, "/r75_exp_idx", `{"mappings":{"properties":{"msg":{"type":"text"},"num":{"type":"long"}}}}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("create index failed: %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPut, "/r75_exp_idx/_doc/1?refresh=wait_for", `{"msg":"hello world","num":10}`, admHdr)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("index doc failed: %d", st)
	}

	// 1. handleDorisExplain error branches
	// Read body failure
	reqFail := httptest.NewRequest(http.MethodPost, "/r75_exp_idx/_doris/explain", failingReaderR75{})
	reqFail.Header.Set("Authorization", admHdr["Authorization"])
	recFail := httptest.NewRecorder()
	h.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on body read error, got %d", recFail.Code)
	}

	// preNormalizeSearchBodyR63 error (random_sampler probability > 1 in ES8)
	s.SetTargetESVersion("8.15.5")
	for _, body := range []string{
		`{"aggs":{"s":{"random_sampler":{"probability":2.0}}}}`,
		`{"aggs":{"s":{"significant_terms":{"field":"msg","mutal_information":{}}}}}`,
		`{"aggs":{"t":{"extended_stats":{"field":"num","sigma":"bad"}}}}`,
		`{"collapse":{"field":"msg","collapse":{"field":"msg"}}}`,
		`{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":2}},"size":10}`,
	} {
		st, _ := doWireRawReqR74(t, h, http.MethodPost, "/r75_exp_idx/_doris/explain", body, admHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for explain body %s, got %d", body, st)
		}
	}
	// Unknown field -> parsing_exception / x_content_parse_exception
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/r75_exp_idx/_doris/explain", `{bad`, admHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad json, got %d", st)
	}
	// RBAC forbidden in buildDorisExplainObject (explainObj["error"])
	st, _ = doWireRawReqR74(t, h, http.MethodPut, "/other_only", `{}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("create other_only failed: %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_security/role/r75_deny_all", `{"indices":[{"names":["other_only"],"privileges":["read"]}]}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("put role failed: %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_security/user/r75_limited", `{"password":"user-pass","roles":["r75_deny_all"]}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("put user failed: %d", st)
	}
	limHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("r75_limited:user-pass")),
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/r75_exp_idx/_doris/explain", `{"query":{"match_all":{}}}`, limHdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized explain, got %d", st)
	}
	// Direct handleDorisExplain call bypassing route RBAC to hit buildDorisExplainObject error envelope (L720-726)
	reqExpRBAC := httptest.NewRequest(http.MethodPost, "/r75_exp_idx/_doris/explain", strings.NewReader(`{"query":{"match_all":{}}}`))
	reqExpRBAC.SetPathValue("index", "r75_exp_idx")
	reqExpRBAC.Header.Set("Authorization", limHdr["Authorization"])
	recExpRBAC := httptest.NewRecorder()
	s.handleDorisExplain(recExpRBAC, reqExpRBAC)
	if recExpRBAC.Code != http.StatusUnauthorized && recExpRBAC.Code != http.StatusForbidden {
		t.Fatalf("expected 401/403 from direct handleDorisExplain RBAC, got %d", recExpRBAC.Code)
	}

	// 2. handleMSearch uncovered paths
	// Create a search pipeline with response_processors
	st, _ = doWireRawReqR74(t, h, http.MethodPut, "/_search/pipeline/r75_sp", `{
		"response_processors":[
			{"normalization-processor":{"normalization":{"technique":"min_max"}}},
			{"score-ranker-processor":{"combination":{"technique":"rrf"}}},
			{"rename_field":{"field":"msg","target_field":"message"}}
		]
	}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("create search pipeline failed: %d", st)
	}

	ndjson := strings.Join([]string{
		`{"index":"r75_exp_idx"}`,
		`{"query":{"hybrid":{"queries":[{"match":{"msg":"hello"}},{"term":{"num":10}}]}}}`,
		`{"index":"r75_exp_idx"}`,
		`{"query":{"semantic":{"field":"msg","query":"hi"}}}`,
		`{"index":"r75_exp_idx"}`,
		`{"aggs":{"rs":{"random_sampler":{"probability":2.0}}}}`,
		`{"index":"r75_exp_idx","search_type":"dfs_query_then_fetch"}`,
		`{"knn":{"field":"vec","query_vector":[1.0],"k":1,"num_candidates":1}}`,
		`{"index":"r75_exp_idx"}`,
		`{"aggs":{"s":{"significant_terms":{"field":"msg","mutal_information":{}}}}}`,
		`{"index":"r75_exp_idx"}`,
		`{"aggs":{"h":{"histogram":{"field":"num","interval":1,"min_doc_count":0}}}}`,
		"",
	}, "\n")
	st, resp := doWireRawReqR74(t, h, http.MethodPost, "/_msearch?search_pipeline=r75_sp&force_synthetic_source=invalid_val", ndjson, admHdr)
	if st != http.StatusOK || !strings.Contains(resp, `"responses"`) {
		t.Fatalf("expected 200 msearch with item errors, got %d: %s", st, resp)
	}
	// URI param error in msearch (?from=-1) & valid pipeline response
	st, resp = doWireRawReqR74(t, h, http.MethodPost, "/_msearch?from=-1", "{\"index\":\"r75_exp_idx\"}\n{\"query\":{\"match_all\":{}}}\n", admHdr)
	if st != http.StatusOK || !strings.Contains(resp, "illegal_argument_exception") {
		t.Fatalf("expected item 400 on from=-1, got %d: %s", st, resp)
	}
	// RBAC failure in msearch (earlyTargets & PIT)
	st, resp = doWireRawReqR74(t, h, http.MethodPost, "/_msearch", "{\"index\":\"r75_exp_idx\"}\n{\"query\":{\"match_all\":{}}}\n", limHdr)
	if st != http.StatusOK || !strings.Contains(resp, "security_exception") {
		t.Fatalf("expected security_exception item in msearch, got %d: %s", st, resp)
	}
	// scanner.Err() generic reader error
	reqScanErr := httptest.NewRequest(http.MethodPost, "/_msearch", failingReaderR75{})
	reqScanErr.Header.Set("Authorization", admHdr["Authorization"])
	recScanErr := httptest.NewRecorder()
	h.ServeHTTP(recScanErr, reqScanErr)
	if recScanErr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on msearch reader error, got %d", recScanErr.Code)
	}
	// MaxBytesError in scanner.Err()
	recMax := httptest.NewRecorder()
	pair := "{\"index\":\"r75_exp_idx\"}\n{\"query\":{\"match_all\":{}}}\n"
	reqMax := httptest.NewRequest(http.MethodPost, "/_msearch", strings.NewReader(pair+"{\"index\":\"r75_exp_idx\"}\n"))
	reqMax.Header.Set("Authorization", admHdr["Authorization"])
	reqMax.Body = http.MaxBytesReader(recMax, reqMax.Body, int64(len(pair)))
	h.ServeHTTP(recMax, reqMax)
	if recMax.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on msearch MaxBytesError, got %d: %s", recMax.Code, recMax.Body.String())
	}
}

func TestRound75CovTopup_AsyncSearchAndAggsAndML(t *testing.T) {
	t.Parallel()

	// 1. handleAsyncSearch uncovered branches
	s, h := setupRound73DynamicRBACServer(t)
	admHdr := map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:admin-pass")),
	}
	st, _ := doWireRawReqR74(t, h, http.MethodPut, "/r75_async_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("create idx failed: %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_security/role/r75_async_role", `{"indices":[{"names":["r75_async_idx"],"privileges":["read"]}]}`, admHdr)
	if st != http.StatusOK {
		t.Fatalf("put role failed: %d", st)
	}
	for _, u := range []string{"u_async1", "u_async2"} {
		st, _ = doWireRawReqR74(t, h, http.MethodPost, "/_security/user/"+u, `{"password":"pw","roles":["r75_async_role"]}`, admHdr)
		if st != http.StatusOK {
			t.Fatalf("put user failed: %d", st)
		}
	}
	u1Hdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("u_async1:pw"))}
	u2Hdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("u_async2:pw"))}

	// Submit async search as u_async1 with keep_on_completion, wait_for_completion_timeout=0s, keep_alive, and deprecated query
	st, body := doWireRawReqR74(t, h, http.MethodPost, "/r75_async_idx/_async_search?keep_on_completion=true&wait_for_completion_timeout=0s&keep_alive=1m",
		`{"keep_on_completion":true,"wait_for_completion_timeout":"0s","keep_alive":"1m","query":{"deprecated":{}}}`, u1Hdr)
	if st != http.StatusOK {
		t.Fatalf("async submit failed: %d %s", st, body)
	}
	var asyncResp map[string]any
	_ = json.Unmarshal([]byte(body), &asyncResp)
	asyncID, _ := asyncResp["id"].(string)
	if asyncID == "" {
		t.Fatalf("expected async ID")
	}
	// Seed []any warnings on stored entry to exercise []any warning header restoration
	s.mu.Lock()
	if ent := s.asyncSearches[asyncID]; ent != nil {
		ent["__warnings"] = []any{`299 Elasticsearch-8.15.5 "test warning"`}
	}
	s.mu.Unlock()

	// Invalid keep_alive on GET & POST
	st, _ = doWireRawReqR74(t, h, http.MethodGet, "/_async_search/"+asyncID+"?keep_alive=bad_dur", "", u1Hdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid GET keep_alive, got %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodGet, "/_async_search/"+asyncID+"?keep_alive=99999d", "", u1Hdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on excessive GET keep_alive, got %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/r75_async_idx/_async_search", `{"keep_alive":"bad_dur"}`, u1Hdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid POST keep_alive, got %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/r75_async_idx/_async_search", `{"keep_alive":"99999d"}`, u1Hdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on excessive POST keep_alive, got %d", st)
	}

	// GET with []any warnings, HEAD, and typed_keys
	st, _ = doWireRawReqR74(t, h, http.MethodGet, "/_async_search/"+asyncID+"?typed_keys=true", "", u1Hdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 GET async search, got %d", st)
	}
	st, _ = doWireRawReqR74(t, h, http.MethodHead, "/_async_search/"+asyncID, "", u1Hdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 HEAD async search, got %d", st)
	}
	// Unauthorized DELETE by u_async2
	st, _ = doWireRawReqR74(t, h, http.MethodDelete, "/_async_search/"+asyncID, "", u2Hdr)
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 DELETE by non-owner, got %d", st)
	}
	// Quota exceeded for non-admin u_async1
	s.mu.Lock()
	for i := 0; i < maxActiveSessionsPerPrincipalR73; i++ {
		s.asyncSearches[fmt.Sprintf("quota_%d", i)] = map[string]any{
			"__owner_username":          "u_async1",
			"expiration_time_in_millis": time.Now().Add(time.Hour).UnixMilli(),
		}
	}
	s.mu.Unlock()
	st, _ = doWireRawReqR74(t, h, http.MethodPost, "/r75_async_idx/_async_search", `{"query":{"match_all":{}}}`, u1Hdr)
	if st != http.StatusTooManyRequests && st != http.StatusForbidden {
		t.Fatalf("expected quota rejection (429/403), got %d", st)
	}
	// POST body read error
	reqBad := httptest.NewRequest(http.MethodPost, "/_async_search", failingReaderR75{})
	reqBad.Header.Set("Authorization", admHdr["Authorization"])
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on async read body err, got %d", recBad.Code)
	}

	// 2. trimMLStateMapLocked
	trimMLStateMapLocked(nil, 5)
	mSmall := map[string]any{"a": 1}
	trimMLStateMapLocked(mSmall, 0)
	trimMLStateMapLocked(mSmall, 5)
	if len(mSmall) != 1 {
		t.Fatalf("small map should not be trimmed")
	}
	mBig := map[string]any{"d": 4, "b": 2, "a": 1, "c": 3}
	trimMLStateMapLocked(mBig, 2)
	if len(mBig) != 2 || mBig["c"] == nil || mBig["d"] == nil {
		t.Fatalf("expected lexicographically smallest keys trimmed, got %v", mBig)
	}

	// 3. collectSubAggChildRowsR72 & findSubAggExactRowR72 linear scan paths (subIdx == nil)
	subRows := []AggRow{
		{AggName: "sub", BucketKey: "parent1\x1fchildA", DocCount: 2},
		{AggName: "sub", BucketKey: "parent2\x1fchildB", DocCount: 3},
		{AggName: "sub", BucketKey: "exactParent", DocCount: 7},
	}
	children := collectSubAggChildRowsR72(subRows, "sub", "parent1", nil)
	if len(children) != 1 || children[0].BucketKey != "childA" {
		t.Fatalf("unexpected children: %+v", children)
	}
	exact, ok := findSubAggExactRowR72(subRows, "sub", "exactParent", nil)
	if !ok || exact.DocCount != 7 {
		t.Fatalf("expected exact row match, got %+v ok=%v", exact, ok)
	}
	if _, ok := findSubAggExactRowR72(subRows, "sub", "missing", nil); ok {
		t.Fatalf("expected false for missing exact row")
	}
}

func TestRound75CovTopup_SLMActionAndDateNanosAndDorisSQL(t *testing.T) {
	t.Parallel()

	// 1. handleSLMAction (round49_features.go)
	_, h := newRound61AdminTestServer(t, "8.15.5")
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/_slm/_execute_retention", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/_execute_retention", http.StatusOK},
		{http.MethodPost, "/_slm/status", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_slm/status", http.StatusOK},
		{http.MethodGet, "/_slm/start", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/start", http.StatusOK},
		{http.MethodGet, "/_slm/stop", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/stop", http.StatusOK},
		{http.MethodPost, "/_slm/stats", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_slm/stats", http.StatusOK},
	} {
		st, _ := doWireRawReqR74(t, h, tc.method, tc.path, "", nil)
		if st != tc.want {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, st, tc.want)
		}
	}

	// 2. parseDateNanosValueRound58 (round58_transpiler_hooks.go)
	if _, ok := parseDateNanosValueRound58(nil, ""); ok {
		t.Fatalf("expected false for nil date_nanos")
	}
	if ns, ok := parseDateNanosValueRound58(int64(1700000000), "epoch_second"); !ok || ns != 1700000000*1_000_000_000 {
		t.Fatalf("unexpected epoch_second int64: %d %v", ns, ok)
	}
	if ns, ok := parseDateNanosValueRound58(int(1700000000), "epoch_millis"); !ok || ns != 1700000000*1_000_000 {
		t.Fatalf("unexpected epoch_millis int: %d %v", ns, ok)
	}
	if ns, ok := parseDateNanosValueRound58(json.Number("1700000000000000000"), "epoch_nanos"); !ok || ns != 1700000000000000000 {
		t.Fatalf("unexpected epoch_nanos json.Number: %d %v", ns, ok)
	}
	if ns, ok := parseDateNanosValueRound58(float64(1700000000.5), "epoch_second"); !ok || ns == 0 {
		t.Fatalf("unexpected epoch_second float64: %d %v", ns, ok)
	}
	if ns, ok := parseDateNanosValueRound58(float64(1700000000), ""); !ok || ns != 1700000000*1_000_000 {
		t.Fatalf("unexpected default float64: %d %v", ns, ok)
	}
	if _, ok := parseDateNanosValueRound58(json.Number("bad"), "strict_date_optional_time_nanos"); ok {
		t.Fatalf("expected false for invalid json.Number")
	}
	if ns, ok := parseDateNanosValueRound58("2025-01-02T03:04:05.123456789Z", ""); !ok || ns == 0 {
		t.Fatalf("unexpected string date_nanos: %d %v", ns, ok)
	}
	if _, ok := parseDateNanosValueRound58(struct{}{}, ""); ok {
		t.Fatalf("expected false for struct")
	}

	// 3. stripDorisDeleteSignOutsideLiteralsR69 (sqlbackend.go)
	sqlIn := "SELECT * FROM t WHERE `__DORIS_DELETE_SIGN__` = 0 AND s = 'it\\'s ''ok'' `__DORIS_DELETE_SIGN__` = 0' AND d = \"\\\"`__DORIS_DELETE_SIGN__` = 0\" AND ``col`` = 1 AND `__DORIS_DELETE_SIGN__` = 0"
	sqlOut := stripDorisDeleteSignOutsideLiteralsR69(sqlIn)
	if !strings.Contains(sqlOut, "1=1") || !strings.Contains(sqlOut, "'it\\'s ''ok'' `__DORIS_DELETE_SIGN__` = 0'") {
		t.Fatalf("unexpected stripDorisDeleteSignOutsideLiteralsR69: %s", sqlOut)
	}

	// 4. filterMapByPaths (server.go)
	srcMap := map[string]any{
		"keep": "v",
		"drop": "x",
		"nested": map[string]any{
			"a": "1",
			"b": "2",
		},
		"arr": []any{
			map[string]any{"x": 1, "y": 2},
			"scalar",
		},
	}
	filtered := filterMapByPaths(srcMap, "", []string{"keep", "nested.a", "arr.x"}, []string{"drop", "nested.b"})
	if filtered["keep"] != "v" || filtered["drop"] != nil {
		t.Fatalf("unexpected filterMapByPaths: %v", filtered)
	}
	_ = filterMapByPaths(srcMap, "", nil, []string{"nested.b", "arr.y"})

	// 5. findPhraseMatchSpansR66 (round63_wave3_polish.go)
	phraseText := "alpha beta gamma alpha delta beta"
	u16 := make([]int, len(phraseText)+1)
	for i := range u16 {
		u16[i] = i
	}
	vToks := []analysis.TokenOut{
		{Token: "alpha", Position: 0, StartOffset: 0, EndOffset: 5},
		{Token: "beta", Position: 1, StartOffset: 6, EndOffset: 10},
		{Token: "gamma", Position: 2, StartOffset: 11, EndOffset: 16},
		{Token: "alpha", Position: 3, StartOffset: 17, EndOffset: 22},
		{Token: "delta", Position: 4, StartOffset: 23, EndOffset: 28},
		{Token: "beta", Position: 5, StartOffset: 29, EndOffset: 33},
	}
	if spans := findPhraseMatchSpansR66(nil, nil, 0, u16); spans != nil {
		t.Fatalf("expected nil for empty tokens")
	}
	if spans := findPhraseMatchSpansR66(vToks, []analysis.TokenOut{{Token: "alpha", Position: 0}}, 0, u16); len(spans) != 2 {
		t.Fatalf("expected 2 single-token spans, got %v", spans)
	}
	if spans := findPhraseMatchSpansR66(vToks, []analysis.TokenOut{
		{Token: "alpha", Position: 0},
		{Token: "beta", Position: 1},
	}, 1, u16); len(spans) != 2 {
		t.Fatalf("expected 2 multi-token spans with slop=1, got %v", spans)
	}
}

func TestRound75CovTopup_PainlessErrorsIngestAndAggsHelpers(t *testing.T) {
	t.Parallel()

	// 1. ClassifyPainlessRuntimeErrorRound61 (round61_painless_proxy.go)
	if ot, _, _, _, _ := ClassifyPainlessRuntimeErrorRound61(nil); ot != "script_exception" {
		t.Fatalf("unexpected nil classify: %s", ot)
	}
	if ot, _, _, _, _ := ClassifyPainlessRuntimeErrorRound61(painless.ErrSelfReferencingIterable); ot != "illegal_argument_exception" {
		t.Fatalf("unexpected self-ref classify: %s", ot)
	}
	compErr := &painless.ScriptCompileError{
		Message:  "IllegalArgumentException: bad script arg",
		Position: &painless.ScriptErrorPosition{Offset: 3, Start: 1, End: 4},
	}
	if ot, or, ct, _, pos := ClassifyPainlessRuntimeErrorRound61(compErr); ot != "script_exception" || or != "compile error" || ct != "illegal_argument_exception" || pos == nil {
		t.Fatalf("unexpected compile error classify: %s %s %s %v", ot, or, ct, pos)
	}
	compErr2 := &painless.ScriptCompileError{Message: "custom_error: boom"}
	if _, _, ct, _, _ := ClassifyPainlessRuntimeErrorRound61(compErr2); ct != "custom_error" {
		t.Fatalf("expected custom_error, got %s", ct)
	}
	if ot, _, _, _, _ := ClassifyPainlessRuntimeErrorRound61(errors.New("all_shards_failed|illegal_argument_exception|bad")); ot != "illegal_argument_exception" {
		t.Fatalf("expected illegal_argument_exception, got %s", ot)
	}
	if _, _, ct, cr, _ := ClassifyPainlessRuntimeErrorRound61(errors.New("all_shards_failed|script_exception|custom_exception: maximum step budget (java.lang.RuntimeException)")); ct != "custom_exception" || strings.Contains(cr, "(java.") {
		t.Fatalf("unexpected all_shards_failed classify: ct=%s cr=%s", ct, cr)
	}
	if _, _, ct, _, _ := ClassifyPainlessRuntimeErrorRound61(errors.New("maximum step budget exceeded")); ct != "painless_error" {
		t.Fatalf("expected painless_error, got %s", ct)
	}

	// 2. hasTopLevelSemicolonOrReturn & writeBoundedIngestTemplateValueR66 (ingest_pipeline_grok.go)
	if !hasTopLevelSemicolonOrReturn("return 1") || !hasTopLevelSemicolonOrReturn("if (x) {}") {
		t.Fatalf("expected true for keyword prefix")
	}
	if !hasTopLevelSemicolonOrReturn("/* c */ \"a\\\"b\"; return 1") {
		t.Fatalf("expected true for semicolon/return")
	}
	if hasTopLevelSemicolonOrReturn("// comment\n(ctx.a + ctx.b)") {
		t.Fatalf("expected false for single expression")
	}
	var tplOut strings.Builder
	rem := 1024
	if err := writeBoundedIngestTemplateValueR66(&tplOut, map[string]any{
		"a": []any{"x", "y"},
		"b": []string{"p", "q"},
		"c": 42,
	}, 0, &rem); err != nil || !strings.Contains(tplOut.String(), "map[a:[x y] b:[p q] c:42]") {
		t.Fatalf("unexpected template render: %q err=%v", tplOut.String(), err)
	}
	if err := writeBoundedIngestTemplateValueR66(&tplOut, "x", maxIngestTemplateDepthR66+1, &rem); err == nil {
		t.Fatalf("expected depth error")
	}
	smallRem := 1
	if err := writeBoundedIngestTemplateValueR66(&tplOut, []string{"toolong"}, 0, &smallRem); err == nil {
		t.Fatalf("expected budget error")
	}

	// 3. compareBucketKeyExact64 & validateChildBucketMetricDep (aggs_response.go)
	for _, tc := range []struct {
		a, b string
		want int
		ok   bool
	}{
		{"-5", "18446744073709551615", -1, true},
		{"18446744073709551615", "-5", 1, true},
		{"18446744073709551614", "18446744073709551615", -1, true},
		{"18446744073709551615", "18446744073709551614", 1, true},
		{"10", "bad", 0, false},
		{"bad", "10", 0, false},
	} {
		got, ok := compareBucketKeyExact64(tc.a, tc.b)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("compareBucketKeyExact64(%q,%q) = (%d,%v), want (%d,%v)", tc.a, tc.b, got, ok, tc.want, tc.ok)
		}
	}
	subAggs := map[string]esast.AggSpec{
		"tm":  {TopMetrics: &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "v"}}}},
		"th":  {TopHits: &esast.TopHitsAggSpec{}},
		"trm": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{"m": {Sum: &esast.MetricAggSpec{Field: "v"}}}},
	}
	if msg := validateChildBucketMetricDep("p", "c", "", subAggs); msg == "" {
		t.Fatalf("expected empty buckets_path error")
	}
	if msg := validateChildBucketMetricDep("p", "c", "tm.bad", subAggs); msg == "" {
		t.Fatalf("expected top_metrics bad path error")
	}
	if msg := validateChildBucketMetricDep("p", "c", "th._score", subAggs); msg == "" {
		t.Fatalf("expected top_hits size!=1 error")
	}
	if msg := validateChildBucketMetricDep("p", "c", "trm._count", subAggs); msg == "" {
		t.Fatalf("expected multi-bucket Object[] error")
	}
	if msg := validateChildBucketMetricDep("p", "c", "trm", subAggs); msg == "" {
		t.Fatalf("expected multi-bucket missing key error")
	}

	// 4. eqlParser.parsePrimary (round57_esql_eql.go)
	for _, bad := range []string{"(1 + 2", "1.2.3", "foo(1 + )", "foo(1", "$"} {
		toks, err := tokenizeEQL(bad)
		if err == nil {
			p := &eqlParser{toks: toks}
			if _, pErr := p.parsePrimary(); pErr == nil {
				t.Fatalf("expected EQL parsePrimary error for %q", bad)
			}
		}
	}
}

func TestRound75CovTopup_IngestWireUpdateAndMemHelpers(t *testing.T) {
	t.Parallel()

	// 1. executeNetworkDirectionProcessor (features.go)
	docNet := map[string]any{
		"src": map[string]any{"ip": "10.1.2.3"},
		"dst": map[string]any{"ip": "8.8.8.8"},
		"cfg": map[string]any{"nets": []any{"10.0.0.0/8"}},
	}
	okNet, errNet := executeNetworkDirectionProcessor(docNet, map[string]any{
		"source_ip":               "src.ip",
		"destination_ip":          "dst.ip",
		"target_field":            "dir",
		"internal_networks_field": "cfg.nets",
	})
	if errNet != nil || !okNet || docNet["dir"] != "outbound" {
		t.Fatalf("unexpected network_direction outbound: ok=%v err=%v doc=%v", okNet, errNet, docNet)
	}
	docNetIn := map[string]any{
		"source":      map[string]any{"ip": "8.8.8.8"},
		"destination": map[string]any{"ip": "10.1.2.3"},
		"netstr":      "10.0.0.0/8",
	}
	okIn, errIn := executeNetworkDirectionProcessor(docNetIn, map[string]any{
		"internal_networks_field": "netstr",
	})
	if errIn != nil || !okIn || docNetIn["network"].(map[string]any)["direction"] != "inbound" {
		t.Fatalf("unexpected network_direction inbound: ok=%v err=%v doc=%v", okIn, errIn, docNetIn)
	}
	docNetExt := map[string]any{
		"source":      map[string]any{"ip": "1.1.1.1"},
		"destination": map[string]any{"ip": "8.8.8.8"},
	}
	okExt, errExt := executeNetworkDirectionProcessor(docNetExt, map[string]any{
		"internal_networks": []any{"10.0.0.0/8"},
	})
	if errExt != nil || !okExt || docNetExt["network"].(map[string]any)["direction"] != "external" {
		t.Fatalf("unexpected network_direction external: ok=%v err=%v", okExt, errExt)
	}
	if _, err := executeNetworkDirectionProcessor(map[string]any{}, map[string]any{"ignore_missing": false}); err == nil {
		t.Fatalf("expected missing source error")
	}
	if _, err := executeNetworkDirectionProcessor(map[string]any{"source": map[string]any{"ip": "1.1.1.1"}}, map[string]any{"ignore_missing": false}); err == nil {
		t.Fatalf("expected missing destination error")
	}
	if _, err := executeNetworkDirectionProcessor(map[string]any{"source": map[string]any{"ip": "bad"}, "destination": map[string]any{"ip": "1.1.1.1"}}, map[string]any{}); err == nil {
		t.Fatalf("expected invalid IP error")
	}

	// 2. executeRerouteProcessorRound58 (round58_features.go)
	docRR1 := map[string]any{"_index": "logs-generic-default", "env": "prod", "data_stream": map[string]any{"type": "logs-app", "dataset": "nginx"}}
	if ok, err := executeRerouteProcessorRound58(docRR1, map[string]any{
		"destination":    "logs-{{env}}-default",
		"ignore_missing": false,
	}); !ok || err != nil || docRR1["_index"] != "logs-prod-default" {
		t.Fatalf("unexpected reroute template: ok=%v err=%v idx=%v", ok, err, docRR1["_index"])
	}
	if _, err := executeRerouteProcessorRound58(map[string]any{}, map[string]any{"destination": "{{missing}}", "ignore_missing": false}); err == nil {
		t.Fatalf("expected missing destination template error")
	}
	docRR2 := map[string]any{"_index": "metrics-cpu-prod", "svc": "api-gw", "data_stream": map[string]any{"dataset": "cpu"}}
	if ok, err := executeRerouteProcessorRound58(docRR2, map[string]any{
		"dataset":       []any{"", "{{missing}}", "svc"},
		"namespace":     "prod-us",
		"remove_fields": true,
	}); !ok || err != nil || docRR2["_index"] != "metrics-api_gw-prod_us" {
		t.Fatalf("unexpected reroute array dataset: ok=%v err=%v idx=%v", ok, err, docRR2["_index"])
	}
	if _, err := executeRerouteProcessorRound58(map[string]any{}, map[string]any{"dataset": "{{missing}}", "ignore_missing": false}); err == nil {
		t.Fatalf("expected dataset template error")
	}
	if _, err := executeRerouteProcessorRound58(map[string]any{}, map[string]any{"dataset": []any{"missing_f"}, "ignore_missing": false}); err == nil {
		t.Fatalf("expected dataset array missing error")
	}

	// 3. writeByQuerySearchPhaseFailureRound61 (round61_tasks_ingest.go)
	s, _ := newRound61AdminTestServer(t, "8.15.5")
	for _, errIn := range []error{
		errors.New("all_shards_failed|script_exception|compile error"),
		errors.New("all_shards_failed|script_exception|IllegalArgumentException: bad (java.lang.Exception)"),
		errors.New("all_shards_failed|parsing_exception|bad query"),
		errors.New("divide by zero (java.lang.ArithmeticException)"),
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/idx/_delete_by_query", nil)
		s.writeByQuerySearchPhaseFailureRound61(rec, req, "idx", errIn)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 from writeByQuerySearchPhaseFailureRound61, got %d", rec.Code)
		}
	}

	// 4. validateAndParseUpdateDocRound59 (round59_features.go)
	for _, tc := range []struct {
		url  string
		body string
		want int
	}{
		{"/idx/_update/1", `{bad`, http.StatusBadRequest},
		{"/idx/_update/1", `{"doc_as_upsert":"notbool"}`, http.StatusBadRequest},
		{"/idx/_update/1?doc_as_upsert=bad", `{"doc":{"a":1}}`, http.StatusBadRequest},
		{"/idx/_update/1?detect_noop=bad", `{"doc":{"a":1}}`, http.StatusBadRequest},
		{"/idx/_update/1?scripted_upsert=bad", `{"doc":{"a":1}}`, http.StatusBadRequest},
		{"/idx/_update/1", `{"doc":{"a":1},"fields":123}`, http.StatusBadRequest},
		{"/idx/_update/1", `{"doc":{"a":1},"fields":[123]}`, http.StatusBadRequest},
		{"/idx/_update/1?fields=b", `{"doc":{"a":1},"doc_as_upsert":"true","fields":"a, c"}`, http.StatusOK},
		{"/idx/_update/1", `{"doc":{"a":1},"fields":[{"field":"x"}]}`, http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.url, nil)
		var upd painless.UpdateRequest
		_, ok := validateAndParseUpdateDocRound59(rec, req, []byte(tc.body), &upd)
		if tc.want == http.StatusOK && !ok {
			t.Fatalf("expected ok for %s %s, got %d %s", tc.url, tc.body, rec.Code, rec.Body.String())
		}
		if tc.want != http.StatusOK && (ok || rec.Code != tc.want) {
			t.Fatalf("expected %d for %s %s, got ok=%v code=%d", tc.want, tc.url, tc.body, ok, rec.Code)
		}
	}

	// 5. rewriteReindexRemoteUnknownFieldsOrderR63 (round63_admin_wire.go)
	if got := rewriteReindexRemoteUnknownFieldsOrderR63([]byte(`{"dest":{"index":"d"},"source":{"index":"s","remote":{"host":"h","weird":1,"badkey":2}}}`), "fallback"); !strings.Contains(got, "weird,badkey") {
		t.Fatalf("unexpected remote unknown fields order: %q", got)
	}
	if got := rewriteReindexRemoteUnknownFieldsOrderR63([]byte(`[]`), "fallback"); got != "fallback" {
		t.Fatalf("expected fallback for non-object JSON, got %q", got)
	}
	if got := rewriteReindexRemoteUnknownFieldsOrderR63([]byte(`{"source":{"remote":{"host":"h"}}}`), "fallback"); got != "fallback" {
		t.Fatalf("expected fallback when no unknown keys, got %q", got)
	}

	// 6. formatIngestDateWithWeekYearRound61 (round61_tasks_ingest.go)
	tm := time.Date(2025, 1, 5, 10, 20, 30, 0, time.UTC)
	if _, ok := formatIngestDateWithWeekYearRound61(tm, "epoch_millis"); ok {
		t.Fatalf("expected false for builtin format")
	}
	if _, ok := formatIngestDateWithWeekYearRound61(tm, "epoch_millis||yyyy-MM-dd"); ok {
		t.Fatalf("expected false when first alt is builtin")
	}
	if _, ok := formatIngestDateWithWeekYearRound61(tm, "yyyy-MM-dd"); ok {
		t.Fatalf("expected false without week-year token")
	}
	if out, ok := formatIngestDateWithWeekYearRound61(tm, "YYYY-'W'ww-e''"); !ok || !strings.Contains(out, "-W") {
		t.Fatalf("unexpected week-year format: %q %v", out, ok)
	}

	// 7. hasNullScalarCallOperandR64Mem (round63_membackend.go)
	row := map[string]any{"x": 10, "n": nil}
	if hasNullScalarCallOperandMemoR64Mem(row, "CAST(COALESCE(n, FALSE) AS INT)", make(map[string]bool)) {
		t.Fatalf("expected false for CAST(COALESCE(..., FALSE) AS INT)")
	}
	if hasNullScalarCallOperandMemoR64Mem(row, "CAST(42 AS INT)", make(map[string]bool)) {
		t.Fatalf("expected false for literal CAST")
	}
	if !hasNullScalarCallOperandMemoR64Mem(row, "TRY_CAST(missing AS INT)", make(map[string]bool)) {
		t.Fatalf("expected true for null TRY_CAST")
	}
	if !hasNullScalarCallOperandMemoR64Mem(row, "UNIX_TIMESTAMP(missing)", make(map[string]bool)) {
		t.Fatalf("expected true for null UNIX_TIMESTAMP")
	}
	if hasNullScalarCallOperandMemoR64Mem(row, "COALESCE(NULL, 'ok')", make(map[string]bool)) {
		t.Fatalf("expected false for COALESCE with string literal")
	}
	if hasNullScalarCallOperandMemoR64Mem(row, "COALESCE(NULL, 123)", make(map[string]bool)) {
		t.Fatalf("expected false for COALESCE with numeric literal")
	}
	if !hasNullScalarCallOperandMemoR64Mem(row, "COALESCE(NULL, missing)", make(map[string]bool)) {
		t.Fatalf("expected true for COALESCE with only null cols")
	}
}

func TestRound75CovTopup_ExtraR75AndPureHelpers(t *testing.T) {
	t.Parallel()

	// 1. security_rbac.go R75 helpers
	if segs := parseRequestRouteSegsR75(nil); segs != nil {
		t.Fatalf("expected nil segs for nil req")
	}
	reqEsc := httptest.NewRequest(http.MethodGet, "/idx%201/a", nil)
	if segs := parseRequestRouteSegsR75(reqEsc); len(segs) != 2 || segs[0] != "idx 1" || segs[1] != "a" {
		t.Fatalf("unexpected escaped segs: %v", segs)
	}
	if segs := splitEscapedPathSegsR75("idx%201/a%zz"); len(segs) != 2 || segs[1] != "a%zz" {
		t.Fatalf("unexpected invalid escaped segs: %v", segs)
	}
	reqRoot := httptest.NewRequest(http.MethodGet, "/", nil)
	if segs := parseRequestRouteSegsR75(reqRoot); segs != nil {
		t.Fatalf("expected nil for root path")
	}
	if splitEscapedPathSegsR75("/") != nil {
		t.Fatalf("expected nil for /")
	}
	if isPublicHealthProbeRequestR75(nil) || isPublicHealthProbeRequestR75(reqEsc) || !isPublicHealthProbeRequestR75(httptest.NewRequest(http.MethodGet, "/readyz", nil)) {
		t.Fatalf("unexpected health probe check")
	}

	// 2. validateSecurityEntityNameR75 & callerHasSecurityManagePrivR75
	if _, msg := validateSecurityEntityNameR75("role", ""); msg == "" {
		t.Fatalf("expected empty name error")
	}
	if _, msg := validateSecurityEntityNameR75("role", "_reserved"); msg == "" {
		t.Fatalf("expected underscore prefix error")
	}
	if got, msg := validateSecurityEntityNameR75("role", "good_role"); got != "good_role" || msg != "" {
		t.Fatalf("unexpected valid role: %q %q", got, msg)
	}
	sUnauth, _ := newRound61AdminTestServer(t, "8.15.5")
	if ok, _, _ := sUnauth.callerHasSecurityManagePrivR75(httptest.NewRequest(http.MethodGet, "/", nil)); !ok {
		t.Fatalf("expected ok when security not configured")
	}
	sSec, _ := setupRound73DynamicRBACServer(t)
	if ok, st, _ := sSec.callerHasSecurityManagePrivR75(httptest.NewRequest(http.MethodGet, "/", nil)); ok || st != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing creds, got ok=%v st=%d", ok, st)
	}

	// 3. extractDissectOutputKeysR75
	keys := extractDissectOutputKeysR75("%{?skip} %{*pad} %{&ref} %{+multi/1} %{ts->} %{+multi/2} %{unclosed")
	if len(keys) != 2 || keys[0] != "multi" || keys[1] != "ts" {
		t.Fatalf("unexpected dissect keys: %v", keys)
	}

	// 4. sortHitRowsSchwartzianR75 & comparePreparedSortKeysR75
	sortHitRowsSchwartzianR75(nil, nil, nil, nil, false)
	noSortHits := []HitRow{
		{Index: "b", ID: "2", Score: 1.0},
		{Index: "a", ID: "1", Score: 1.0},
	}
	sortHitRowsSchwartzianR75(noSortHits, nil, nil, nil, true)
	if noSortHits[0].Index != "a" {
		t.Fatalf("expected index tie-break")
	}
	sorts := []esast.SortSpec{
		{Entry: esast.SortEntry{Field: "v", Type: "version", Missing: "_first", Order: "desc"}},
		{Entry: esast.SortEntry{Field: "ip"}},
	}
	hitRows := []HitRow{
		{Index: "i1", ID: "1", Source: []byte(`{"ip":"10.0.0.2"}`)},
		{Index: "i1", ID: "2", Source: []byte(`{"v":"1.2.3","ip":"10.0.0.1"}`)},
		{Index: "i1", ID: "3", Source: []byte(`{"v":"2.0.0","ip":"bad"}`)},
	}
	sc := schema.CompileIndexSchema("db", "i1", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{
		"v":  {Type: "version"},
		"ip": {Type: "ip"},
	}})
	sortHitRowsSchwartzianR75(hitRows, sorts, map[string]*schema.IndexSchema{"i1": sc}, sc, true)
	if cmp := comparePreparedSortKeysR75([]any{"0001"}, []any{"0002"}, []esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid"}}}); cmp >= 0 {
		t.Fatalf("expected _tsid compare < 0, got %d", cmp)
	}
	if cmp := comparePreparedSortKeysR75([]any{nil}, []any{"a"}, []esast.SortSpec{{Entry: esast.SortEntry{Field: "f", Missing: "_first"}}}); cmp != -1 {
		t.Fatalf("expected -1 for missing _first")
	}
	if cmp := comparePreparedSortKeysR75([]any{"a"}, []any{nil}, []esast.SortSpec{{Entry: esast.SortEntry{Field: "f", Missing: "_first"}}}); cmp != 1 {
		t.Fatalf("expected 1 for non-nil vs nil missing _first")
	}

	// 5. extractTemplateDataStreamFlagsR62Search & isDataStreamFailureStoreEnabledR62Search
	if h, acr, fs := extractTemplateDataStreamFlagsR62Search(nil); h || acr || fs {
		t.Fatalf("expected all false for nil dsBlock")
	}
	if h, acr, fs := extractTemplateDataStreamFlagsR62Search(map[string]any{"hidden": true, "allow_custom_routing": true, "failure_store": true}); !h || !acr || !fs {
		t.Fatalf("expected all true for bool failure_store")
	}
	if _, _, fs := extractTemplateDataStreamFlagsR62Search(map[string]any{"failure_store": map[string]any{"enabled": true}}); !fs {
		t.Fatalf("expected true for map failure_store")
	}
	sUnauth.mu.Lock()
	sUnauth.dataStreams["ds_fs"] = map[string]any{"failure_store": map[string]any{"enabled": true}}
	sUnauth.dataStreams["ds_plain"] = map[string]any{}
	sUnauth.indices["idx_plain"] = sc
	sUnauth.mu.Unlock()
	if en, ex := sUnauth.isDataStreamFailureStoreEnabledR62Search("ds_fs"); !en || !ex {
		t.Fatalf("expected enabled+existed for ds_fs")
	}
	if en, ex := sUnauth.isDataStreamFailureStoreEnabledR62Search("ds_plain"); en || !ex {
		t.Fatalf("expected disabled+existed for ds_plain")
	}
	if en, ex := sUnauth.isDataStreamFailureStoreEnabledR62Search("idx_plain"); en || !ex {
		t.Fatalf("expected disabled+existed for idx_plain")
	}

	// 6. EvalUpdateScriptWithFieldsAPIRound61
	if _, err := EvalUpdateScriptWithFieldsAPIRound61(map[string]any{}, "1", "idx", 0, "", false, false, painless.ScriptSpec{Lang: "mustache", Source: "x"}, false, true); err == nil {
		t.Fatalf("expected unsupported script_lang error")
	}
	if _, err := EvalUpdateScriptWithFieldsAPIRound61(map[string]any{}, "1", "idx", 0, "", false, false, painless.ScriptSpec{Source: "return 1 + ;"}, false, true); err == nil {
		t.Fatalf("expected compile error")
	}

	// 7. evalBucketSelectorExprDepth
	if _, ok := evalBucketSelectorExprDepth("true", nil, 65); ok {
		t.Fatalf("expected false ok on depth > 64")
	}
	if v, ok := evalBucketSelectorExprDepth("return (false);", nil, 0); !ok || v {
		t.Fatalf("expected false, true for return (false);")
	}
	if v, ok := evalBucketSelectorExprDepth("true ? false : true", nil, 0); !ok || v {
		t.Fatalf("expected false, true for ternary")
	}
	if v, ok := evalBucketSelectorExprDepth("false || true", nil, 0); !ok || !v {
		t.Fatalf("expected true, true for ||")
	}
	if v, ok := evalBucketSelectorExprDepth("true && false", nil, 0); !ok || v {
		t.Fatalf("expected false, true for &&")
	}

	// 8. validateAndRewriteStandardRetrieverRound61
	for _, tc := range []struct {
		body   string
		wantSt int
	}{
		{`{"retriever":1}`, http.StatusBadRequest},
		{`{"retriever":{}}`, http.StatusBadRequest},
		{`{"retriever":{"standard":{},"rrf":{}}}`, http.StatusBadRequest},
		{`{"retriever":{"standard":{}},"query":{}}`, http.StatusBadRequest},
		{`{"retriever":{"standard":"bad"}}`, http.StatusBadRequest},
		{`{"retriever":{"standard":{"unknown_key":1}}}`, http.StatusBadRequest},
		{`{"retriever":{"standard":{"filter":"bad"}}}`, http.StatusBadRequest},
		{`{"retriever":{"standard":{"filter":{"match_all":{}}}}}`, 0},
		{`{"retriever":null}`, 0},
		{`{bad "retriever"`, 0},
	} {
		_, st, _, _ := sUnauth.validateAndRewriteStandardRetrieverRound61([]byte(tc.body))
		if st != tc.wantSt {
			t.Fatalf("validateAndRewriteStandardRetrieverRound61(%s) st=%d, want %d", tc.body, st, tc.wantSt)
		}
	}

	// 9. handleSQLCursorFetchR75 & isAnonymousTokenExchangeSegsR75
	sSec.mu.Lock()
	if sSec.sqlAsyncSearches == nil {
		sSec.sqlAsyncSearches = make(map[string]map[string]any)
	}
	sSec.sqlAsyncSearches["cur1_cursor"] = map[string]any{
		"__owner_principal": "owner_u",
		"__os_columns":      []any{map[string]any{"name": "c"}},
		"rows":              []any{[]any{1}},
	}
	sSec.mu.Unlock()
	recCur1 := httptest.NewRecorder()
	sSec.handleSQLCursorFetchR75(recCur1, httptest.NewRequest(http.MethodPost, "/_sql?cursor=cur1", nil), "cur1", true)
	if recCur1.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unauthorized cursor fetch, got %d", recCur1.Code)
	}
	recCur2 := httptest.NewRecorder()
	sUnauth.handleSQLCursorFetchR75(recCur2, httptest.NewRequest(http.MethodPost, "/_sql?cursor=missing", nil), "missing", false)
	if recCur2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing cursor, got %d", recCur2.Code)
	}
	if isAnonymousTokenExchangeSegsR75(http.MethodGet, []string{"_security", "oauth2", "token"}) {
		t.Fatalf("GET should not be anonymous token exchange")
	}
	if !isAnonymousTokenExchangeSegsR75(http.MethodPost, []string{"_xpack", "security", "api_key", "grant"}) {
		t.Fatalf("expected true for _xpack security api_key grant")
	}
	if isAnonymousTokenExchangeSegsR75(http.MethodPost, []string{"_security", "user"}) {
		t.Fatalf("expected false for 2-seg path")
	}
}

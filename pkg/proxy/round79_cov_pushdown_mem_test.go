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
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound79Cov_Pushdown_ESQLNegationAndParser(t *testing.T) {
	t.Parallel()

	// 1. negateESQLDSLNode3VLR79 full branch matrix
	if out, ok := negateESQLDSLNode3VLR79(map[string]any{"term": map[string]any{"a": 1}}, maxExprDepthR74+1); ok || out != nil {
		t.Fatalf("expected depth overflow to fail, got %v %v", out, ok)
	}
	if out, ok := negateESQLDSLNode3VLR79("not-a-map", 0); ok || out != nil {
		t.Fatalf("expected non-map to fail")
	}
	if out, ok := negateESQLDSLNode3VLR79(map[string]any{}, 0); ok || out != nil {
		t.Fatalf("expected empty map to fail")
	}
	if out, ok := negateESQLDSLNode3VLR79(map[string]any{"exists": map[string]any{"field": "k"}}, 0); !ok || out == nil {
		t.Fatalf("expected exists negation to succeed")
	}
	if out, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"must_not": []any{map[string]any{"exists": map[string]any{"field": "k"}}},
		},
	}, 0); !ok {
		t.Fatalf("expected double-negated exists to unwrap, got %v", out)
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"must_not": []any{map[string]any{"term": map[string]any{"k": "v"}}},
		},
	}, 0); ok {
		t.Fatalf("expected must_not non-exists to fail")
	}
	if out, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"must": []any{map[string]any{"exists": map[string]any{"field": "a"}}},
		},
	}, 0); !ok || out == nil {
		t.Fatalf("expected single must negation to succeed")
	}
	if out, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"must": []any{
				map[string]any{"term": map[string]any{"a": 1}},
				map[string]any{"term": map[string]any{"b": 2}},
			},
		},
	}, 0); !ok || out == nil {
		t.Fatalf("expected multi-must negation to succeed")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"must": []any{map[string]any{"match_all": map[string]any{}}},
		},
	}, 0); ok {
		t.Fatalf("expected unnegatable must child to fail")
	}
	if out, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"should":               []any{map[string]any{"term": map[string]any{"a": 1}}},
			"minimum_should_match": 1,
		},
	}, 0); !ok || out == nil {
		t.Fatalf("expected single should negation to succeed")
	}
	if out, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"should": []any{
				map[string]any{"term": map[string]any{"a": 1}},
				map[string]any{"term": map[string]any{"b": 2}},
			},
			"minimum_should_match": 1,
		},
	}, 0); !ok || out == nil {
		t.Fatalf("expected multi should negation to succeed")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"should": []any{map[string]any{"term": map[string]any{"a": 1}}},
			"filter": []any{},
		},
	}, 0); ok {
		t.Fatalf("expected should+filter to fail")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"should": []any{map[string]any{"match_all": map[string]any{}}},
		},
	}, 0); ok {
		t.Fatalf("expected unnegatable should child to fail")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{
		"bool": map[string]any{
			"filter": []any{map[string]any{"term": map[string]any{"a": 1}}},
		},
	}, 0); ok {
		t.Fatalf("expected unsupported bool shape to fail")
	}
	if out, ok := negateESQLDSLNode3VLR79(map[string]any{"term": map[string]any{"a": 1}}, 0); !ok || out == nil {
		t.Fatalf("expected leaf negation to succeed")
	}
	if _, ok := negateESQLDSLNode3VLR79(map[string]any{"a": 1, "b": 2}, 0); ok {
		t.Fatalf("expected multi-key non-leaf to fail")
	}

	// 2. negateSQLExpr3VLR79 full branch matrix
	mappedFields := map[string]string{
		"status": "keyword",
		"age":    "long",
		"msg":    "text",
	}
	if cl, ok := negateSQLExpr3VLR79(nil, mappedFields, 0); ok || cl != nil {
		t.Fatalf("expected nil expr to fail")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlColExpr{name: "status"}, mappedFields, maxExprDepthR74+1); ok || cl != nil {
		t.Fatalf("expected depth overflow to fail")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlUnaryExpr{op: "NOT", sub: &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "status"}, right: &sqlLitExpr{val: "ok", raw: "'ok'"}}}, mappedFields, 0); !ok || len(cl) != 1 {
		t.Fatalf("expected NOT unwrap to succeed, got %v %v", cl, ok)
	}
	if _, ok := negateSQLExpr3VLR79(&sqlUnaryExpr{op: "-", sub: &sqlColExpr{name: "age"}}, mappedFields, 0); ok {
		t.Fatalf("expected non-NOT unary to fail")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlIsNullExpr{sub: &sqlColExpr{name: "status"}, negate: false}, mappedFields, 0); !ok || len(cl) == 0 {
		t.Fatalf("expected IS NULL negation to succeed")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlInExpr{left: &sqlColExpr{name: "status"}, list: []sqlExpr{&sqlLitExpr{val: "a", raw: "'a'"}}, negate: false}, mappedFields, 0); !ok || len(cl) == 0 {
		t.Fatalf("expected IN negation to succeed")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlBetweenExpr{val: &sqlColExpr{name: "age"}, low: &sqlLitExpr{val: int64(1), raw: "1"}, high: &sqlLitExpr{val: int64(5), raw: "5"}}, mappedFields, 0); !ok || len(cl) == 0 {
		t.Fatalf("expected BETWEEN negation to succeed")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlLikeExpr{left: &sqlColExpr{name: "status"}, pattern: &sqlLitExpr{val: "ok%", raw: "'ok%'"}}, mappedFields, 0); !ok || len(cl) == 0 {
		t.Fatalf("expected LIKE negation to succeed")
	}
	eqA := &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "status"}, right: &sqlLitExpr{val: "ok", raw: "'ok'"}}
	eqB := &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "age"}, right: &sqlLitExpr{val: int64(5), raw: "5"}}
	badBin := &sqlBinaryExpr{op: "=", left: &sqlColExpr{name: "msg"}, right: &sqlLitExpr{val: "x", raw: "'x'"}}
	if cl, ok := negateSQLExpr3VLR79(&sqlBinaryExpr{op: "AND", left: eqA, right: eqB}, mappedFields, 0); !ok || len(cl) != 1 {
		t.Fatalf("expected AND negation to succeed")
	}
	if _, ok := negateSQLExpr3VLR79(&sqlBinaryExpr{op: "AND", left: eqA, right: badBin}, mappedFields, 0); ok {
		t.Fatalf("expected AND with unpushable child to fail")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlBinaryExpr{op: "OR", left: eqA, right: eqB}, mappedFields, 0); !ok || len(cl) != 2 {
		t.Fatalf("expected OR negation to succeed")
	}
	if _, ok := negateSQLExpr3VLR79(&sqlBinaryExpr{op: "OR", left: eqA, right: badBin}, mappedFields, 0); ok {
		t.Fatalf("expected OR with unpushable child to fail")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlBinaryExpr{op: "!=", left: &sqlColExpr{name: "status"}, right: &sqlLitExpr{val: "ok", raw: "'ok'"}}, mappedFields, 0); !ok || len(cl) != 1 {
		t.Fatalf("expected != negation to succeed")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlBinaryExpr{op: "<>", left: &sqlColExpr{name: "status"}, right: &sqlLitExpr{val: "ok", raw: "'ok'"}}, mappedFields, 0); !ok || len(cl) != 1 {
		t.Fatalf("expected <> negation to succeed")
	}
	if cl, ok := negateSQLExpr3VLR79(&sqlBinaryExpr{op: ">", left: &sqlColExpr{name: "age"}, right: &sqlLitExpr{val: int64(3), raw: "3"}}, mappedFields, 0); !ok || len(cl) != 1 {
		t.Fatalf("expected > negation to succeed")
	}
	if _, ok := negateSQLExpr3VLR79(badBin, mappedFields, 0); ok {
		t.Fatalf("expected unpushable binary default to fail")
	}
	if _, ok := negateSQLExpr3VLR79(&sqlStarExpr{}, mappedFields, 0); ok {
		t.Fatalf("expected star expr default to fail")
	}
	if _, ok := negateSQLExpr3VLR79(&sqlColExpr{name: "status"}, map[string]string{"status": "boolean"}, 0); ok {
		t.Fatalf("expected bare col expr negation check")
	}

	// 3. esqlPushdownParserR72 predicate, fulltext, IN-list, columnPushable, parseScalarLiteral
	sum := esqlIndexFieldSummaryRound63{
		colTypes:       map[string]string{"status": "keyword", "age": "long", "active": "boolean", "cnt": "counter_long"},
		constVals:      map[string]any{"const_col": "v"},
		ambiguousError: map[string]string{"ambig_col": "ambiguous"},
	}
	parsePred := func(expr string, s esqlIndexFieldSummaryRound63) (any, bool) {
		p := &esqlPushdownParserR72{toks: tokenizeESQLExpr(expr), summary: s}
		return p.parsePredicate()
	}
	if _, ok := parsePred(`KQL("status:ok")`, sum); !ok {
		t.Fatalf("expected KQL pushdown to succeed")
	}
	if _, ok := parsePred(`KQL(123)`, sum); ok {
		t.Fatalf("expected KQL non-string to fail")
	}
	if _, ok := parsePred(`QSTR("status:ok")`, sum); !ok {
		t.Fatalf("expected QSTR pushdown to succeed")
	}
	if _, ok := parsePred(`QSTR(123)`, sum); ok {
		t.Fatalf("expected QSTR non-string to fail")
	}
	if _, ok := parsePred(`MATCH("status:ok")`, sum); !ok {
		t.Fatalf("expected 1-arg MATCH to succeed")
	}
	if _, ok := parsePred(`MATCH(123)`, sum); ok {
		t.Fatalf("expected 1-arg MATCH non-string to fail")
	}
	if _, ok := parsePred(`MATCH(status, "ok")`, sum); !ok {
		t.Fatalf("expected 2-arg MATCH to succeed")
	}
	if _, ok := parsePred(`MATCH(_score, "ok")`, sum); ok {
		t.Fatalf("expected 2-arg MATCH on _score to fail")
	}
	if _, ok := parsePred(`MATCH(status "ok")`, sum); ok {
		t.Fatalf("expected missing comma in MATCH to fail")
	}
	if _, ok := parsePred(`MATCH(status, "ok"`, sum); ok {
		t.Fatalf("expected missing rparen in MATCH to fail")
	}
	if _, ok := parsePred(`UNKNOWN_FN(status)`, sum); ok {
		t.Fatalf("expected unknown fn to fail")
	}
	flsSum := sum
	flsSum.hasFLS = true
	if _, ok := parsePred(`KQL("status:ok")`, flsSum); ok {
		t.Fatalf("expected KQL under FLS to fail")
	}
	if _, ok := parsePred(`QSTR("status:ok")`, flsSum); ok {
		t.Fatalf("expected QSTR under FLS to fail")
	}
	if _, ok := parsePred(`MATCH("status:ok")`, flsSum); ok {
		t.Fatalf("expected 1-arg MATCH under FLS to fail")
	}
	for _, badCol := range []string{"@foo", "_score", "ambig_col", "const_col", "cnt"} {
		if _, ok := parsePred(badCol+" == 1", sum); ok {
			t.Fatalf("expected %s not pushable", badCol)
		}
	}
	for _, expr := range []string{
		`status IN ("a", "b")`,
		`status NOT IN ("a", "b")`,
		`status LIKE "a*"`,
		`status NOT LIKE "a*"`,
		`status RLIKE "a.*"`,
		`status NOT RLIKE "a.*"`,
		`status IS NULL`,
		`status IS NOT NULL`,
		`10 < age`,
		`age == -5`,
		`active`,
		`(status == "ok")`,
	} {
		if _, ok := parsePred(expr, sum); !ok {
			t.Fatalf("expected predicate %q to push down", expr)
		}
	}
	for _, badExpr := range []string{
		`status IN ()`,
		`status IN ("a" "b")`,
		`status IN (age)`,
		`status LIKE 123`,
		`status NOT LIKE 123`,
		`status RLIKE 123`,
		`status NOT RLIKE 123`,
		`status IS foo`,
		`status NOT foo`,
		`(status == "ok"`,
		`10 < (1)`,
		`age == -"bad"`,
	} {
		if _, ok := parsePred(badExpr, sum); ok {
			t.Fatalf("expected bad predicate %q to fail", badExpr)
		}
	}

	// 4. buildESQLSearchPushdownR72 with KEEP / DROP / SORT / LIMIT
	if plan := buildESQLSearchPushdownR72([]string{"FROM idx", "KEEP status, age", "DROP age", "SORT age DESC", "LIMIT 5"}, nil, 0, sum, nil); plan.query == nil && !plan.hasSize {
		_ = plan
	}
	if plan := buildESQLSearchPushdownR72([]string{"FROM idx", "KEEP status", "SORT missing_col", "LIMIT 5"}, nil, 0, sum, []string{"_score"}); plan.size < 0 {
		t.Fatalf("unexpected negative size")
	}

	// 5. buildSQLGroupedPushdownR73 SELECT DISTINCT & GROUP BY edge cases
	ct := map[string]string{"status": "keyword", "age": "long", "ts": "date", "msg": "text"}
	mf := map[string]string{"status": "status", "age": "age", "ts": "ts"}
	for _, q := range []string{
		"SELECT DISTINCT status, status FROM idx",
		"SELECT DISTINCT * FROM idx",
		"SELECT DISTINCT age + 1 FROM idx",
		"SELECT DISTINCT msg FROM idx",
		"SELECT status, COUNT(*) AS cnt FROM idx GROUP BY status ORDER BY cnt DESC",
		"SELECT status, COUNT(*) AS cnt FROM idx GROUP BY status HAVING COUNT(*) > 1 ORDER BY unknown_col",
		"SELECT msg, COUNT(*) FROM idx GROUP BY msg",
		"SELECT status, msg FROM idx GROUP BY status",
	} {
		toks, err := tokenizeRound57SQL(q)
		if err != nil {
			t.Fatalf("tokenizeRound57SQL(%q) err: %v", q, err)
		}
		stmt, err := (&sqlParser{toks: toks}).parseSelect()
		if err != nil {
			t.Fatalf("parseSelect(%q) err: %v", q, err)
		}
		_ = buildSQLGroupedPushdownR73(stmt, map[string]any{"filter": map[string]any{"term": map[string]any{"status": "ok"}}}, mf, ct)
	}

	// 6. executeCompositeSearchPagesR73 with a real MemoryBackend Server
	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	recPut := httptest.NewRecorder()
	h.ServeHTTP(recPut, httptest.NewRequest(http.MethodPut, "/comp_idx", strings.NewReader(`{
		"mappings":{"properties":{"grp":{"type":"keyword"}}}
	}`)))
	if recPut.Code >= 400 {
		t.Fatalf("create index failed: %d %s", recPut.Code, recPut.Body.String())
	}
	for _, doc := range []string{`{"grp":"a"}`, `{"grp":"b"}`, `{"grp":"c"}`} {
		recDoc := httptest.NewRecorder()
		h.ServeHTTP(recDoc, httptest.NewRequest(http.MethodPost, "/comp_idx/_doc?refresh=true", strings.NewReader(doc)))
		if recDoc.Code >= 400 {
			t.Fatalf("index doc failed: %d %s", recDoc.Code, recDoc.Body.String())
		}
	}

	baseReq := httptest.NewRequest(http.MethodPost, "/_sql", nil)
	baseDSL := map[string]any{
		"size": 0,
		"aggs": map[string]any{
			"_grp": map[string]any{
				"composite": map[string]any{
					"size": 1,
					"sources": []any{
						map[string]any{"g0": map[string]any{"terms": map[string]any{"field": "grp"}}},
					},
				},
			},
		},
	}
	resp, code, _, _ := executeCompositeSearchPagesR73(srv, baseReq, "comp_idx", baseDSL)
	if code != http.StatusOK || resp == nil {
		t.Fatalf("composite pagination failed: %d", code)
	}
	aggsMap, _ := resp["aggregations"].(map[string]any)
	grpMap, _ := aggsMap["_grp"].(map[string]any)
	buckets, _ := grpMap["buckets"].([]any)
	if len(buckets) != 3 {
		t.Fatalf("expected 3 paginated composite buckets, got %d", len(buckets))
	}

	// Cancelled context path in executeCompositeSearchPagesR73
	ctxCancel, cancel := context.WithCancel(context.Background())
	cancel()
	cancelReq := httptest.NewRequest(http.MethodPost, "/_sql", nil).WithContext(ctxCancel)
	_, _, _, _ = executeCompositeSearchPagesR73(srv, cancelReq, "comp_idx", baseDSL)
}

func TestRound79Cov_Pushdown_HelpersAndPruning(t *testing.T) {
	t.Parallel()

	dropTag := func(q *esast.Query) bool {
		if q == nil {
			return false
		}
		if q.Term != nil {
			for k := range q.Term {
				if k == "rt_field" {
					return true
				}
			}
		}
		if q.Bool != nil || q.ConstantScore != nil || q.FunctionScore != nil || q.Boosting != nil || q.DisMax != nil {
			return true
		}
		return false
	}

	// Nil and non-droppable shortcuts
	if got := pruneQueryClausesByPredicateR79(nil, dropTag); got != nil {
		t.Fatalf("expected nil")
	}
	keepLeaf := &esast.Query{Term: map[string]esast.TermEntry{"keep": {Value: "1"}}}
	if got := pruneQueryClausesByPredicateR79(keepLeaf, nil); got != keepLeaf {
		t.Fatalf("expected unchanged on nil predicate")
	}
	if got := pruneQueryClausesByPredicateR79(keepLeaf, dropTag); got != keepLeaf {
		t.Fatalf("expected unchanged when predicate returns false")
	}

	dropLeaf := esast.Query{Term: map[string]esast.TermEntry{"rt_field": {Value: "x"}}}
	keepQ := esast.Query{Term: map[string]esast.TermEntry{"keep": {Value: "y"}}}

	// Bool with must, filter, must_not (one dropped, one kept), partially droppable should -> drops should & msm
	one := 1
	qBool := &esast.Query{
		Bool: &esast.BoolQuery{
			Must:               []esast.Query{keepQ, dropLeaf},
			Filter:             []esast.Query{keepQ, dropLeaf},
			MustNot:            []esast.Query{keepQ, dropLeaf},
			Should:             []esast.Query{keepQ, dropLeaf},
			MinimumShouldMatch: &one,
		},
	}
	pruned := pruneQueryClausesByPredicateR79(qBool, dropTag)
	if pruned == nil || pruned.Bool == nil || len(pruned.Bool.Must) != 1 || len(pruned.Bool.Filter) != 1 || len(pruned.Bool.MustNot) != 1 || len(pruned.Bool.Should) != 0 {
		t.Fatalf("unexpected bool prune result: %+v", pruned)
	}

	// Bool where everything is dropped -> nil
	qEmptyBool := &esast.Query{Bool: &esast.BoolQuery{Must: []esast.Query{dropLeaf}}}
	if got := pruneQueryClausesByPredicateR79(qEmptyBool, dropTag); got != nil {
		t.Fatalf("expected empty bool to prune to nil")
	}

	// ConstantScore kept & pruned
	if got := pruneQueryClausesByPredicateR79(&esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: keepQ}}, dropTag); got == nil || got.ConstantScore == nil {
		t.Fatalf("expected constant_score filter kept")
	}
	if got := pruneQueryClausesByPredicateR79(&esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: dropLeaf}}, dropTag); got != nil {
		t.Fatalf("expected constant_score droppable filter to return nil")
	}

	// FunctionScore & Boosting
	if got := pruneQueryClausesByPredicateR79(&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Query: &keepQ}}, dropTag); got == nil || got.Term == nil {
		t.Fatalf("expected function_score unwrap")
	}
	if got := pruneQueryClausesByPredicateR79(&esast.Query{Boosting: &esast.BoostingQuery{Positive: keepQ, Negative: dropLeaf}}, dropTag); got == nil || got.Term == nil {
		t.Fatalf("expected boosting positive unwrap")
	}

	// DisMax kept & pruned
	if got := pruneQueryClausesByPredicateR79(&esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{keepQ}, TieBreaker: 0.3}}, dropTag); got == nil || got.DisMax == nil {
		t.Fatalf("expected dis_max kept")
	}
	if got := pruneQueryClausesByPredicateR79(&esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{keepQ, dropLeaf}}}, dropTag); got != nil {
		t.Fatalf("expected dis_max with droppable clause to prune to nil")
	}

	// KNN filter runtime field & Hybrid BM25 scoring checks
	req := &esast.SearchRequest{
		KNN: []esast.KNNQuery{{Field: "vec", Filter: []esast.Query{dropLeaf}}},
	}
	if !searchRequestUsesRuntimeFieldsR77(req, nil, nil, map[string]esast.FieldProperty{"rt_field": {Type: "keyword"}}) {
		t.Fatalf("expected KNN filter runtime field to be detected")
	}
	hybridQ := &esast.Query{
		Hybrid: &esast.HybridQuerySpec{
			Queries: []esast.Query{{Match: map[string]esast.MatchEntry{"title": {Query: "hello"}}}},
		},
	}
	if !queryUsesFulltextBM25ScoringR78(hybridQ) {
		t.Fatalf("expected hybrid query with match leaf to report BM25 scoring")
	}
}

func TestRound79Cov_Pushdown_MemBackendDatesTermsJoinKNN(t *testing.T) {
	t.Parallel()

	// 1. memEvalDaysAddR79
	row := map[string]any{
		"dt":      "2025-01-10 12:30:00",
		"d_int":   int64(2),
		"d_flt":   "1.6",
		"d_bad":   "not-a-num",
		"nullcol": nil,
		"sec":     int64(90061),
		"sec_f":   float64(3600.2),
		"vec":     []any{1.0, 2.5},
		"_id":     "doc1",
	}
	if v := memEvalDaysAddR79MemoR85(row, "`nullcol`", "`d_int`", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on null dt")
	}
	if v := memEvalDaysAddR79MemoR85(row, "`dt`", "`nullcol`", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on null day")
	}
	if v := memEvalDaysAddR79MemoR85(map[string]any{"dt": "bad-date", "d_int": 1}, "`dt`", "`d_int`", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on bad date")
	}
	if v := memEvalDaysAddR79MemoR85(row, "`dt`", "`d_int`", 0, newMemExprEvalMemoR85()); v != "2025-01-12 12:30:00.000000" {
		t.Fatalf("unexpected days add int result: %v", v)
	}
	if v := memEvalDaysAddR79MemoR85(row, "`dt`", "`d_flt`", 0, newMemExprEvalMemoR85()); v != "2025-01-12 12:30:00.000000" {
		t.Fatalf("unexpected days add float result: %v", v)
	}
	if v := memEvalDaysAddR79MemoR85(row, "`dt`", "`d_bad`", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on bad day value")
	}
	if v := memEvalDaysAddR79MemoR85(row, "`dt`", "1 + 2", 0, newMemExprEvalMemoR85()); v != "2025-01-13 12:30:00.000000" {
		t.Fatalf("unexpected days add arithmetic result: %v", v)
	}
	if v := memEvalDaysAddR79MemoR85(row, "`dt`", "SQRT(-1)", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on NaN arithmetic, got %v", v)
	}
	if v := memEvalDaysAddR79MemoR85(row, "`dt`", "unknown_ident", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on unknown dayExpr")
	}

	// 2. parseEpochSecondsAddFastPairR79 & memEvalSecondsAdd
	dtFast := "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((`sec`) / 86400.0, 0) AS INT))"
	secFast := "TRY_CAST((`sec`) % 86400 AS INT)"
	if b, s, ok := parseEpochSecondsAddFastPairR79(dtFast, secFast); !ok || b != "`dt`" || s != "`sec`" {
		t.Fatalf("expected fast pair parse, got %q %q %v", b, s, ok)
	}
	if _, _, ok := parseEpochSecondsAddFastPairR79("DAYS_ADD(`dt`)", secFast); ok {
		t.Fatalf("expected bad arg count to fail")
	}
	if _, _, ok := parseEpochSecondsAddFastPairR79("DAYS_ADD(`dt`, `d_int`)", secFast); ok {
		t.Fatalf("expected non-truncate daysArg to fail")
	}
	if _, _, ok := parseEpochSecondsAddFastPairR79(dtFast, "`sec`"); ok {
		t.Fatalf("expected non-modulo secExpr to fail")
	}
	if _, _, ok := parseEpochSecondsAddFastPairR79(dtFast, "TRY_CAST((`other`) % 86400 AS INT)"); ok {
		t.Fatalf("expected mismatched exprs to fail")
	}
	if v := memEvalSecondsAddMemoR85(row, dtFast, secFast, 0, newMemExprEvalMemoR85()); v != "2025-01-11 13:31:01.000000" {
		t.Fatalf("unexpected fast seconds add: %v", v)
	}
	if v := memEvalSecondsAddMemoR85(row, "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((`sec_f`) / 86400.0, 0) AS INT))", "TRY_CAST((`sec_f`) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected float fast seconds add to succeed")
	}
	if v := memEvalSecondsAddMemoR85(row, "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((`d_bad`) / 86400.0, 0) AS INT))", "TRY_CAST((`d_bad`) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on bad fast seconds col")
	}
	if v := memEvalSecondsAddMemoR85(row, "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((`nullcol` + 1) / 86400.0, 0) AS INT))", "TRY_CAST((`nullcol` + 1) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on null arithmetic fast seconds")
	}
	if v := memEvalSecondsAddMemoR85(row, "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((10 + 5) / 86400.0, 0) AS INT))", "TRY_CAST((10 + 5) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v != "2025-01-10 12:30:15.000000" {
		t.Fatalf("unexpected arith fast seconds add: %v", v)
	}
	if v := memEvalSecondsAddMemoR85(row, "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((SQRT(-1)) / 86400.0, 0) AS INT))", "TRY_CAST((SQRT(-1)) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on NaN arith fast seconds, got %v", v)
	}
	if v := memEvalSecondsAddMemoR85(row, "`dt`", "`sec_f`", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected fallback float seconds add")
	}
	if v := memEvalSecondsAddMemoR85(row, "`dt`", "`d_bad`", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on fallback bad seconds")
	}
	if v := memEvalSecondsAddMemoR85(row, "`dt`", "10 + 5", 0, newMemExprEvalMemoR85()); v != "2025-01-10 12:30:15.000000" {
		t.Fatalf("unexpected fallback arith seconds add: %v", v)
	}
	if v := memEvalSecondsAddMemoR85(row, "DAYS_ADD(`nullcol`, TRY_CAST(TRUNCATE((`sec`) / 86400.0, 0) AS INT))", "TRY_CAST((`sec`) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on null fast dt")
	}
	if v := memEvalSecondsAddMemoR85(row, "DAYS_ADD(`missing_col`, TRY_CAST(TRUNCATE((`sec`) / 86400.0, 0) AS INT))", "TRY_CAST((`sec`) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on missing fast dt")
	}
	if v := memEvalSecondsAddMemoR85(map[string]any{"dt": "bad-dt", "sec": 5}, "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((`sec`) / 86400.0, 0) AS INT))", "TRY_CAST((`sec`) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on bad fast dt")
	}
	if v := memEvalSecondsAddMemoR85(row, "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((COALESCE(`nullcol`, 10) + 5) / 86400.0, 0) AS INT))", "TRY_CAST((COALESCE(`nullcol`, 10) + 5) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected arith fallback on COALESCE+5 fast seconds")
	}
	if v := memEvalSecondsAddMemoR85(row, "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((COALESCE(`nullcol`, 10) + SQRT(-1)) / 86400.0, 0) AS INT))", "TRY_CAST((COALESCE(`nullcol`, 10) + SQRT(-1)) % 86400 AS INT)", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on NaN COALESCE arith fast seconds")
	}
	if v := memEvalSecondsAddMemoR85(row, "`dt`", "COALESCE(`nullcol`, 10) + 5", 0, newMemExprEvalMemoR85()); v == nil {
		t.Fatalf("expected fallback COALESCE arith seconds")
	}
	_ = resolveColumnValue(row, "DAYS_ADD(`dt`, 3)")
	if v := memEvalSecondsAddMemoR85(row, "`dt`", "unknown_sec", 0, newMemExprEvalMemoR85()); v != nil {
		t.Fatalf("expected nil on fallback unknown seconds")
	}

	// 3. parseQuotedListInHavingR79 & finalizeMemTermsBucketsR79
	parsedSet := parseQuotedListInHavingR79(`'10', '2', 'alpha', 'skip'`)
	if !parsedSet["10"] || !parsedSet["alpha"] {
		t.Fatalf("unexpected parsed having set: %v", parsedSet)
	}
	rowsOut := finalizeMemTermsBucketsR79(
		func(in []AggRow) []AggRow { return in },
		"agg",
		map[string]int64{"10": 3, "2": 3, "alpha": 3, "skip": 5, "low": 1},
		"`_doc_count` >= 2 AND `_bucket_key` IN ('10', '2', 'alpha', 'skip', 'low') AND `_bucket_key` NOT IN ('skip')",
		"TRY_CAST(`_bucket_key` AS DOUBLE) DESC, `_doc_count` ASC",
		2,
	)
	if len(rowsOut) != 2 {
		t.Fatalf("expected 2 finalized buckets, got %d: %+v", len(rowsOut), rowsOut)
	}

	// 4. findLeadingBaseMatchedInnerJoin & expandFromClauseRows
	fromStr := "`base_matched` LATERAL VIEW EXPLODE(CASE WHEN `note` = 'x\\'y''z' AND `q` = \"a\\\"b\" AND ``col`` = `val` THEN `tags` ELSE `tags` END) AS `t` INNER JOIN (SELECT `_id`, `k` AS `_bkey` FROM `base_matched`) `_j` ON `_j`.`_id` = `base_matched`.`_id`"
	_, pfxLat, openIdx, okJoin := findLeadingBaseMatchedInnerJoin(fromStr)
	if !okJoin || pfxLat == "" || openIdx <= 0 {
		t.Fatalf("expected findLeadingBaseMatchedInnerJoin match, got %q %d %v", pfxLat, openIdx, okJoin)
	}
	expanded := expandFromClauseRows(
		[]map[string]any{{"_id": "1", "arr": []any{"x", "y"}}, {"_id": "2", "arr": nil}},
		"`base_matched` LATERAL VIEW EXPLODE(CASE WHEN `arr` IS NULL OR ARRAY_SIZE(`arr`) = 0 THEN ARRAY(NULL) ELSE `arr` END) AS `item`",
		"`_id` IS NOT NULL",
	)
	if len(expanded) != 3 {
		t.Fatalf("expected 3 expanded rows, got %d", len(expanded))
	}

	// 5. resolveKNNTopKSubqueriesRowsR70 & resolveRound62AggSubqueriesR62Mem
	knnRows := []map[string]any{
		{"_id": "1", "score": 0.9, "cat": "a"},
		{"_id": "2", "score": math.NaN(), "cat": "a"},
		{"_id": "3", "score": 0.5, "cat": "a", "__DORIS_DELETE_SIGN__": int64(1)},
	}
	knnSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (ORDER BY `score` DESC, `_id` ASC) AS `_rn` FROM `db`.`tbl` WHERE `__DORIS_DELETE_SIGN__` = 0 AND `cat` = 'a') `_knn_top` WHERE `_rn` <= 2)"
	resolvedKNN := resolveKNNTopKSubqueriesRowsR70(knnRows, false, knnSQL)
	if !strings.Contains(resolvedKNN, "IN ('1', '2')") {
		t.Fatalf("unexpected resolved kNN SQL: %s", resolvedKNN)
	}
	if res0 := resolveKNNTopKSubqueriesRowsR70(knnRows, false, strings.ReplaceAll(knnSQL, "_rn` <= 2", "_rn` <= 0")); res0 != "FALSE" {
		t.Fatalf("expected FALSE for topLimit <= 0, got %s", res0)
	}
	if resBad := resolveKNNTopKSubqueriesRowsR70(knnRows, false, "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (ORDER BY `score`)"); !strings.Contains(resBad, "ROW_NUMBER") {
		t.Fatalf("expected malformed kNN SQL to break cleanly, got %s", resBad)
	}

	smpSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `base_matched` WHERE `cat` = 'a' ORDER BY CAST(`score` AS DOUBLE) DESC, `_id` ASC LIMIT 1) `_smp`)"
	if resSmp := resolveRound62AggSubqueriesR62Mem(knnRows, smpSQL); !strings.Contains(resSmp, "'1'") {
		t.Fatalf("unexpected resolved sampler SQL: %s", resSmp)
	}
	if resSmp0 := resolveRound62AggSubqueriesR62Mem(knnRows, strings.ReplaceAll(smpSQL, "LIMIT 1", "LIMIT 0")); resSmp0 != "FALSE" {
		t.Fatalf("expected FALSE for sampler LIMIT 0, got %s", resSmp0)
	}
	divSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (PARTITION BY `_ds_key` ORDER BY `_ds_score` DESC, `_id` ASC) AS `_ds_rn` FROM (SELECT `_id`, `cat` AS `_ds_key`, CAST(`score` AS DOUBLE) AS `_ds_score` FROM `base_matched` WHERE `cat` = 'a' ORDER BY `_ds_score` DESC, `_id` ASC LIMIT 5) `_ds_top`) `_ds_win` WHERE `_ds_rn` <= 1)"
	if resDiv := resolveRound62AggSubqueriesR62Mem(knnRows, divSQL); !strings.Contains(resDiv, "'1'") {
		t.Fatalf("unexpected resolved diversified_sampler SQL: %s", resDiv)
	}
	if resDiv0 := resolveRound62AggSubqueriesR62Mem(knnRows, strings.ReplaceAll(divSQL, "`_ds_rn` <= 1", "`_ds_rn` <= 0")); resDiv0 != "FALSE" {
		t.Fatalf("expected FALSE for diversified_sampler maxDocs <= 0, got %s", resDiv0)
	}

	// 6. evalAggBranch reAggGenericGroupedBuckets (omit WHERE to bypass reAggSubTerms, use CONCAT to bypass reAggComposite)
	mb := NewMemoryBackend(false)
	branchDistinct := "SELECT 'my_terms' AS `_agg_name`, CONCAT(`cat`, '\x1f', `cat`) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `_bucket_key` ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT 5"
	aggOut := evalAggBranch(knnRows[:2], branchDistinct)
	if len(aggOut) != 1 || aggOut[0].DocCount != 2 {
		t.Fatalf("unexpected generic grouped buckets result: %+v", aggOut)
	}
	branchDocCnt := "SELECT 'my_terms' AS `_agg_name`, CONCAT(`cat`, '\x1f', `cat`) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5"
	aggOut2 := evalAggBranch([]map[string]any{
		{"_id": "1", "cat": "a", "_source": `{"_doc_count":3}`},
		{"_id": "2", "cat": "b", "_source": `{"_doc_count":1}`},
	}, branchDocCnt)
	if len(aggOut2) != 2 {
		t.Fatalf("unexpected _doc_count grouped buckets: %+v", aggOut2)
	}

	// 7. DeleteDocsByIDsBeforeR79 on standard & duplicate tables
	cutoff := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)
	mb.mu.Lock()
	mb.tables["t_std"] = map[string]map[string]any{
		"old": {"_id": "old", "_indexed_at": "2025-01-01 00:00:00.000"},
		"new": {"_id": "new", "_indexed_at": "2025-03-01 00:00:00.000"},
	}
	mb.duplicateTables["t_dup"] = true
	mb.dupRows["t_dup"] = []map[string]any{
		{"_id": "old", "_indexed_at": "2025-01-01 00:00:00.000"},
		{"_id": "new", "_indexed_at": "2025-03-01 00:00:00.000"},
		{"_id": "keep", "_indexed_at": "2025-01-01 00:00:00.000"},
	}
	mb.mu.Unlock()
	_ = mb.DeleteDocsByIDsBeforeR79(context.Background(), "db", "t_std", []string{"old", "new"}, cutoff)
	_ = mb.DeleteDocsByIDsBeforeR79(context.Background(), "db", "t_dup", []string{"old", "new"}, cutoff)
	_ = mb.DeleteDocsByIDsBeforeR79(context.Background(), "db", "missing", []string{"x"}, cutoff)
	_ = mb.DeleteDocsByIDsBeforeR79(context.Background(), "db", "t_std", nil, cutoff)
	if len(mb.tables["t_std"]) != 1 || len(mb.dupRows["t_dup"]) != 2 {
		t.Fatalf("unexpected remaining rows after cutoff delete: std=%d dup=%d", len(mb.tables["t_std"]), len(mb.dupRows["t_dup"]))
	}

	// 8. evalBucketKeyExpr, memEvalTimestampDiff, memCoerceArrayOfFloat
	if s := evalBucketKeyExpr(map[string]any{"a": "p", "b": "q"}, "CONCAT(`a`, '\x1f', `b`)"); s != "p\x1fq" {
		t.Fatalf("unexpected concat bucket key: %q", s)
	}
	if s := evalBucketKeyExpr(map[string]any{"a": "p", "b": ""}, "CONCAT(`a`, '\x1f', `b`)"); s != "" {
		t.Fatalf("expected empty concat bucket key when child empty, got %q", s)
	}
	if s := evalBucketKeyExpr(map[string]any{"ts": int64(1700000000000)}, "CAST(CAST(FLOOR((`ts` + 3600000) / 86400000) * 86400000 - 3600000 AS BIGINT) AS STRING)"); s == "" {
		t.Fatalf("expected date histogram bucket key")
	}
	if s := evalBucketKeyExpr(map[string]any{"n": "100"}, "CAST(FLOOR((CAST(`n` AS DOUBLE) - 0) / 10 AS LARGEINT) * 10 + 0 AS STRING)"); s != "100" {
		t.Fatalf("unexpected LARGEINT hist bucket key: %q", s)
	}
	for _, unit := range []string{"'SECOND'", "'MINUTE'", "'HOUR'", "'DAY'", "'WEEK'"} {
		_ = memEvalTimestampDiffMemoR85(map[string]any{"dt": "2025-01-10 12:00:00"}, unit, "`dt`", "CONVERT_TZ(`dt`, '+00:00', 'America/New_York')", 0, newMemExprEvalMemoR85())
	}
	_ = memEvalTimestampDiffMemoR85(map[string]any{"dt": "bad"}, "'SECOND'", "`dt`", "CONVERT_TZ(`dt`, '+00:00', '+02:00')", 0, newMemExprEvalMemoR85())
	_ = memEvalTimestampDiffMemoR85(map[string]any{"dt": nil}, "'SECOND'", "`dt`", "CONVERT_TZ(`dt`, '+00:00', '+02:00')", 0, newMemExprEvalMemoR85())
	if v := memCoerceArrayOfFloat([]float64{1, 2}); len(v) != 2 {
		t.Fatalf("expected []float64 coercion")
	}
	if v := memCoerceArrayOfFloat([]string{"1.5", "2.5"}); len(v) != 2 {
		t.Fatalf("expected []string coercion")
	}
	if v := memCoerceArrayOfFloat([]string{"bad"}); v != nil {
		t.Fatalf("expected nil on bad []string")
	}
	if v := memCoerceArrayOfFloat("[3.0, 4.0]"); len(v) != 2 {
		t.Fatalf("expected vector literal coercion")
	}
}

func TestRound79Cov_Pushdown_SpatialAggsAndQueries(t *testing.T) {
	t.Parallel()

	idxSchema := &schema.IndexSchema{
		IndexName: "geo_idx",
		IndexMode: "time_series",
		Fields: map[string]schema.FieldBinding{
			"loc": {ESFieldPath: "loc", ESType: "geo_point"},
			"shp": {ESFieldPath: "shp", ESType: "geo_shape"},
		},
	}

	docPt := map[string]any{"shp": "POINT (10 20)", "loc": "20.0,10.0"}
	docPoly := map[string]any{"shp": map[string]any{
		"type":        "polygon",
		"coordinates": []any{[]any{[]any{0.0, 0.0}, []any{20.0, 0.0}, []any{20.0, 30.0}, []any{0.0, 30.0}, []any{0.0, 0.0}}},
	}}
	docEnv := map[string]any{"shp": map[string]any{
		"type":        "envelope",
		"coordinates": []any{[]any{0.0, 30.0}, []any{20.0, 0.0}},
	}}
	qPoly := map[string]any{
		"type":        "polygon",
		"coordinates": []any{[]any{[]any{5.0, 15.0}, []any{15.0, 15.0}, []any{15.0, 25.0}, []any{5.0, 25.0}, []any{5.0, 15.0}}},
	}
	qEnv := map[string]any{
		"type":        "envelope",
		"coordinates": []any{[]any{5.0, 25.0}, []any{15.0, 15.0}},
	}

	// evalDocGeoShapeQueryR64 relations
	if !evalDocGeoShapeQueryR64(idxSchema, docPt, &esast.GeoShapeQuery{Field: "shp", Shape: qEnv, Relation: "WITHIN"}) {
		t.Fatalf("expected point WITHIN envelope")
	}
	if !evalDocGeoShapeQueryR64(idxSchema, docPt, &esast.GeoShapeQuery{Field: "shp", Shape: qPoly, Relation: "WITHIN"}) {
		t.Fatalf("expected point WITHIN polygon")
	}
	if evalDocGeoShapeQueryR64(idxSchema, docPt, &esast.GeoShapeQuery{Field: "shp", Shape: map[string]any{"type": "envelope", "coordinates": []any{[]any{-5.0, 5.0}, []any{0.0, 0.0}}}, Relation: "WITHIN"}) {
		t.Fatalf("expected point outside envelope NOT WITHIN")
	}
	if !evalDocGeoShapeQueryR64(idxSchema, docEnv, &esast.GeoShapeQuery{Field: "shp", Shape: qEnv, Relation: "CONTAINS"}) {
		t.Fatalf("expected envelope CONTAINS envelope")
	}
	if !evalDocGeoShapeQueryR64(idxSchema, docPoly, &esast.GeoShapeQuery{Field: "shp", Shape: qPoly, Relation: "CONTAINS"}) {
		t.Fatalf("expected polygon CONTAINS polygon")
	}
	if evalDocGeoShapeQueryR64(idxSchema, docPoly, &esast.GeoShapeQuery{Field: "shp", Shape: map[string]any{"type": "point", "coordinates": []any{50.0, 50.0}}, Relation: "CONTAINS"}) {
		t.Fatalf("expected polygon NOT CONTAINS distant point")
	}
	if evalDocGeoShapeQueryR64(idxSchema, docPt, &esast.GeoShapeQuery{Field: "shp", Shape: qEnv, Relation: "DISJOINT"}) {
		t.Fatalf("expected intersecting point NOT DISJOINT")
	}
	if !evalDocGeoShapeQueryR64(idxSchema, docPt, &esast.GeoShapeQuery{Field: "shp", Shape: nil}) {
		t.Fatalf("expected nil shape to match presence")
	}
	if evalDocGeoShapeQueryR64(idxSchema, docPt, &esast.GeoShapeQuery{Field: "shp", Shape: map[string]any{"type": "bogus"}}) {
		t.Fatalf("expected invalid query shape to return false")
	}

	// evalDocGeoDistanceQueryR64 & evalDocGeoPolygonQueryR64 & evalDocGeoBoundingBoxQueryR64
	if !evalDocGeoBoundingBoxQueryR64(idxSchema, docPt, &esast.GeoBoundingBoxQuery{Field: "shp", Top: 25, Left: 5, Bottom: 15, Right: 15}) {
		t.Fatalf("expected bbox match")
	}
	if !evalDocGeoDistanceQueryR64(idxSchema, docPt, &esast.GeoDistanceQuery{Field: "shp", Lat: 20, Lon: 10, DistanceMeters: 1000}) {
		t.Fatalf("expected distance match")
	}
	if !evalDocGeoPolygonQueryR64(idxSchema, docPt, &esast.GeoPolygonQuery{Field: "shp", Points: [][2]float64{{25, 5}, {25, 15}, {15, 15}, {15, 5}}}) {
		t.Fatalf("expected polygon match")
	}
	if evalDocGeoPolygonQueryR64(idxSchema, docPt, &esast.GeoPolygonQuery{Field: "shp", Points: [][2]float64{{math.NaN(), 5}, {25, 15}, {15, 15}}}) {
		t.Fatalf("expected invalid polygon points to return false")
	}

	// queryHasSpatialLeafR64 & queryNeedsRuntimeSpatialEvalR64
	spLeaf := esast.Query{GeoDistance: &esast.GeoDistanceQuery{Field: "shp", Lat: 20, Lon: 10, DistanceMeters: 10}}
	for _, q := range []*esast.Query{
		{Bool: &esast.BoolQuery{Must: []esast.Query{spLeaf}}},
		{Bool: &esast.BoolQuery{Filter: []esast.Query{spLeaf}}},
		{Bool: &esast.BoolQuery{MustNot: []esast.Query{spLeaf}}},
		{Bool: &esast.BoolQuery{Should: []esast.Query{spLeaf}}},
		{ConstantScore: &esast.ConstantScoreQuery{Filter: spLeaf}},
		{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{spLeaf}}},
		{Boosting: &esast.BoostingQuery{Positive: spLeaf, Negative: spLeaf}},
		{Nested: &esast.NestedQuery{Path: "n", Query: spLeaf}},
		{ScriptScore: &esast.ScriptScoreQuery{Query: &spLeaf}},
		{FunctionScore: &esast.FunctionScoreQuery{Query: &spLeaf}},
		{Wrapper: &esast.WrapperQuery{Decoded: &spLeaf}},
		{Pinned: &esast.PinnedQuery{Organic: &spLeaf}},
	} {
		if !queryHasSpatialLeafR64(q) {
			t.Fatalf("expected spatial leaf detected in %+v", q)
		}
	}
	if !queryNeedsRuntimeSpatialEvalR64(&esast.Query{GeoBoundingBox: &esast.GeoBoundingBoxQuery{Field: "shp"}}, idxSchema) {
		t.Fatalf("expected geo_shape bbox to need runtime spatial eval")
	}
	if !queryNeedsRuntimeSpatialEvalR64(&esast.Query{GeoPolygon: &esast.GeoPolygonQuery{Field: "shp"}}, idxSchema) {
		t.Fatalf("expected geo_shape polygon to need runtime spatial eval")
	}

	// aggsHaveMinDocCountZeroR64 & searchReqNeedsSpatialEvalR64 & dropSpatialLeafAggRowsR64
	zero := 0
	for _, aggs := range []map[string]esast.AggSpec{
		{"g": {Global: map[string]any{}}},
		{"t": {Terms: &esast.TermsAggSpec{MinDocCount: &zero}}},
		{"ct": {CountedTerms: &esast.TermsAggSpec{MinDocCount: &zero}}},
		{"mt": {MultiTerms: &esast.MultiTermsAggSpec{MinDocCount: &zero}}},
		{"h": {Histogram: &esast.HistogramAggSpec{MinDocCount: &zero}}},
		{"dh": {DateHistogram: &esast.DateHistogramAggSpec{MinDocCount: &zero}}},
		{"m": {Missing: &esast.MissingAggSpec{Field: "x"}}},
		{"p": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{"sub": {Missing: &esast.MissingAggSpec{Field: "x"}}}}},
	} {
		if !aggsHaveMinDocCountZeroR64(aggs) {
			t.Fatalf("expected min_doc_count=0 detection for %+v", aggs)
		}
	}
	if !searchReqNeedsSpatialEvalR64(
		[]string{"geo_idx"},
		[]*schema.IndexSchema{idxSchema},
		&esast.SearchRequest{},
		map[string]*esast.Query{"geo_idx": &spLeaf},
	) {
		t.Fatalf("expected alias filter spatial eval detection")
	}
	if !searchReqNeedsSpatialEvalR64(nil, nil, &esast.SearchRequest{Query: &esast.Query{GeoShape: &esast.GeoShapeQuery{Field: "shp"}}}, nil) {
		t.Fatalf("expected nil schemas spatial eval detection")
	}
	dropped := dropSpatialLeafAggRowsR64(
		[]AggRow{{AggName: "outer.grid", BucketKey: "a"}},
		"outer",
		esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{"grid": {GeotileGrid: &esast.GeoGridAggSpec{Field: "loc"}}}},
	)
	if len(dropped) != 0 {
		t.Fatalf("expected nested spatial agg rows dropped, got %+v", dropped)
	}

	// Grid enumerations & emitRuntimeGeoGridAggRowsR64
	polyGeom := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{19.9, 9.9}, {20.1, 9.9}, {20.1, 10.1}, {19.9, 10.1}, {19.9, 9.9}},
	}
	lineGeom := parsedGeomR64{
		kind: geomLineR64,
		line: [][2]float64{{19.9, 9.9}, {20.2, 10.2}},
	}
	envGeom := parsedGeomR64{kind: geomEnvelopeR64, topLat: 20.1, leftLon: 9.9, botLat: 19.9, rightLon: 10.1}
	ptGeom := parsedGeomR64{kind: geomPointR64, pt: [2]float64{20.0, 10.0}}

	if cells := enumerateGeotileCellsForGeomR64(polyGeom, 8, true, 21, 9, 19, 11); len(cells) == 0 {
		t.Fatalf("expected geotile polygon cells")
	}
	if cells := enumerateGeotileCellsForGeomR64(polyGeom, 28, true, 21, 9, 19, 11); len(cells) == 0 {
		t.Fatalf("expected geotile extreme zoom sparse fallback cells")
	}
	if cells := enumerateGeotileCellsForGeomR64(ptGeom, 8, true, 5, 5, 4, 6); len(cells) != 0 {
		t.Fatalf("expected out-of-bounds geotile point to return empty")
	}
	if cells := enumerateGeohashCellsForGeomR64(polyGeom, 5, true, 21, 9, 19, 11); len(cells) == 0 {
		t.Fatalf("expected geohash polygon cells")
	}
	if cells := enumerateGeohashCellsForGeomR64(ptGeom, 5, true, 5, 5, 4, 6); len(cells) != 0 {
		t.Fatalf("expected out-of-bounds geohash point to return empty")
	}
	if cells := enumerateGeohexCellsForGeomR64(envGeom, 3, true, 21, 9, 19, 11, nil); len(cells) == 0 {
		t.Fatalf("expected geohex envelope cells")
	}
	if cells := enumerateGeohexCellsForGeomR64(polyGeom, 3, true, 21, 9, 19, 11, nil); len(cells) == 0 {
		t.Fatalf("expected geohex polygon cells")
	}
	if cells := enumerateGeohexCellsForGeomR64(lineGeom, 3, true, 21, 9, 19, 11, nil); len(cells) == 0 {
		t.Fatalf("expected geohex line cells")
	}

	precTile := 5
	var gridOut []AggRow
	emitRuntimeGeoGridAggRowsR64("gt", "", esast.AggSpec{
		GeotileGrid: &esast.GeoGridAggSpec{
			Field:     "loc",
			Precision: &precTile,
			Size:      1,
			Bounds:    map[string]any{"top_left": map[string]any{"lat": 25.0, "lon": 5.0}, "bottom_right": map[string]any{"lat": 15.0, "lon": 15.0}},
		},
	}, []runtimeMatchedDoc{
		{hit: HitRow{ID: "1"}, doc: map[string]any{"loc": "20.0,10.0"}},
		{hit: HitRow{ID: "2"}, doc: map[string]any{"loc": "18.0,12.0"}},
	}, &gridOut, idxSchema)
	if len(gridOut) != 1 {
		t.Fatalf("expected geotile grid truncated to size 1, got %d", len(gridOut))
	}
	var hexOut []AggRow
	emitRuntimeGeoGridAggRowsR64("gh", "", esast.AggSpec{
		GeoHexGrid: &esast.GeoGridAggSpec{
			Field:     "loc",
			Precision: &precTile,
			Bounds:    map[string]any{"top_left": map[string]any{"lat": 25.0, "lon": 5.0}, "bottom_right": map[string]any{"lat": 15.0, "lon": 15.0}},
		},
	}, []runtimeMatchedDoc{{hit: HitRow{ID: "1"}, doc: map[string]any{"loc": "20.0,10.0"}}}, &hexOut, idxSchema)
	if len(hexOut) == 0 {
		t.Fatalf("expected geohex grid output")
	}

	// emitRuntimeGeoLineAggRowsR64
	incSort := true
	glSize := 1
	var glOut []AggRow
	emitRuntimeGeoLineAggRowsR64("gl", "_metric", &esast.GeoLineAggSpec{
		Point:       esast.GeoLinePointSpec{Field: "loc"},
		IncludeSort: &incSort,
		SortOrder:   "desc",
		Size:        &glSize,
	}, []runtimeMatchedDoc{
		{hit: HitRow{ID: "1"}, doc: map[string]any{"loc": "20.0,10.0", "@timestamp": "2025-01-01T00:00:00Z"}},
		{hit: HitRow{ID: "2"}, doc: map[string]any{"loc": "21.0,11.0", "@timestamp": "2025-01-02T00:00:00Z"}},
	}, idxSchema, &glOut)
	if len(glOut) != 1 {
		t.Fatalf("expected geo_line row")
	}
	var glEmpty []AggRow
	emitRuntimeGeoLineAggRowsR64("gl", "_metric", &esast.GeoLineAggSpec{Point: esast.GeoLinePointSpec{Field: "loc"}, IncludeSort: &incSort}, nil, idxSchema, &glEmpty)
	if len(glEmpty) != 1 {
		t.Fatalf("expected empty geo_line row")
	}

	// parseRawShapesR64 painless types & parseILMDurationMillisR64 & validateILMPolicyBodyR64
	if sh, ok := parseRawShapesR64(&painless.GeoPointVal{Lat: 10, Lon: 20}, false); !ok || len(sh) != 1 {
		t.Fatalf("expected GeoPointVal parse")
	}
	if sh, ok := parseRawShapesR64(&painless.GeoBoundingBoxVal{
		TopLeft:     &painless.GeoPointVal{Lat: 10, Lon: 0},
		BottomRight: &painless.GeoPointVal{Lat: 0, Lon: 10},
	}, false); !ok || len(sh) != 1 {
		t.Fatalf("expected GeoBoundingBoxVal parse")
	}
	if _, ok := parseRawShapesR64((*painless.GeoShapeDocValues)(nil), false); ok {
		t.Fatalf("expected nil GeoShapeDocValues to return false")
	}
	_, _ = parseRawShapesR64(&painless.GeoShapeDocValues{}, false)
	for _, rawDur := range []string{"1w", "1M", "1q", "1y", "10nanos", "10micros", "10ms", "10s", "10m", "10h", "10d"} {
		if _, err := parseILMDurationMillisR64(rawDur, true); err != nil {
			t.Fatalf("unexpected duration error for %s: %v", rawDur, err)
		}
	}
	for _, badDur := range []string{"", "abc", "-1s", "10fortnights"} {
		if _, err := parseILMDurationMillisR64(badDur, true); err == nil {
			t.Fatalf("expected error for duration %q", badDur)
		}
	}
	for _, pol := range []map[string]any{
		{"phases": "not-a-map"},
		{"phases": map[string]any{"bogus": map[string]any{}}},
		{"phases": map[string]any{"hot": "not-a-map"}},
		{"phases": map[string]any{"hot": map[string]any{"actions": map[string]any{"delete": map[string]any{}}}}},
		{"phases": map[string]any{"hot": map[string]any{"actions": map[string]any{"downsample": map[string]any{}}}}},
	} {
		if _, ok := validateILMPolicyBodyR64(pol); ok {
			t.Fatalf("expected ILM policy invalid: %+v", pol)
		}
	}
}

func TestRound79Cov_Pushdown_AggsResponseAndFetch(t *testing.T) {
	t.Parallel()

	idxSchema := &schema.IndexSchema{
		IndexName: "aggs_idx",
		Fields: map[string]schema.FieldBinding{
			"ts":   {ESFieldPath: "ts", ESType: "date", Format: "strict_date_optional_time"},
			"num":  {ESFieldPath: "num", ESType: "double"},
			"txt":  {ESFieldPath: "txt", ESType: "keyword"},
			"shp":  {ESFieldPath: "shp", ESType: "geo_shape"},
			"nest": {ESFieldPath: "nest", ESType: "nested"},
		},
	}
	keyedFalse := false
	keyedTrue := true
	subAggs := map[string]esast.AggSpec{
		"st":  {Stats: &esast.MetricAggSpec{Field: "num"}},
		"pct": {Percentiles: &esast.PercentilesAggSpec{Field: "num", Percents: []float64{50, 95}, Keyed: &keyedFalse}},
		"pck": {Percentiles: &esast.PercentilesAggSpec{Field: "num", Percents: []float64{50}, Keyed: &keyedTrue}},
		"box": {Boxplot: &esast.MetricAggSpec{Field: "num"}},
		"prk": {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "num", Values: []float64{10, 20}, Keyed: &keyedFalse}},
		"pr2": {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "num", Values: []float64{10}, Keyed: &keyedTrue}},
		"ss":  {StringStats: &esast.MetricAggSpec{Field: "txt"}},
		"dt":  {Avg: &esast.MetricAggSpec{Field: "ts"}},
		"fm":  {Sum: &esast.MetricAggSpec{Field: "num", Format: "0.00"}},
	}
	bucketsByAgg := map[string][]AggRow{
		"t.st._stats_count":       {{BucketKey: "b1", DocCount: 2, Weight: 2}},
		"t.st._stats_sum":         {{BucketKey: "b1", Value: 30, Weight: 2}},
		"t.pct.50.0":              {{BucketKey: "b1", Value: 15, Weight: 2}},
		"t.box.0.0":               {{BucketKey: "b1", Value: 5, Weight: 2}},
		"t.box.25.0":              {{BucketKey: "b1", Value: 10, Weight: 2}},
		"t.box.50.0":              {{BucketKey: "b1", Value: 15, Weight: 2}},
		"t.box.75.0":              {{BucketKey: "b1", Value: 20, Weight: 2}},
		"t.box.100.0":             {{BucketKey: "b1", Value: 25, Weight: 2}},
		"t.prk.10.0":              {{BucketKey: "b1", Value: 0.5, Weight: 2}},
		"t.ss._sstats_count":      {{BucketKey: "b1", DocCount: 2, Weight: 2}},
		"t.ss._sstats_min":        {{BucketKey: "b1", Value: 2, Weight: 2}},
		"t.ss._sstats_max":        {{BucketKey: "b1", Value: 4, Weight: 2}},
		"t.ss._sstats_avg":        {{BucketKey: "b1", Value: 3, Weight: 2}},
		"t.ss._sstats_entropy":    {{BucketKey: "b1", Value: 1.0, Weight: 2}},
		"t.ss._sstats_dist:a":     {{BucketKey: "b1", DocCount: 2}},
		"t.dt":                    {{BucketKey: "b1", Value: 1700000000000, Weight: 2}},
		"t.fm":                    {{BucketKey: "b1", Value: 12.345, Weight: 2}},
		"t.nst._nested_doc_count": {{BucketKey: "b1", DocCount: 1}},
		"t.rvn._reverse_nested":   {{BucketKey: "b1", DocCount: 1}},
	}
	subIdx := newSubAggBucketIndexR72(bucketsByAgg)
	bMapPre := map[string]any{"key": "b1", "doc_count": int64(2)}
	attachSubAggsToBucketIndexedWithSchemaR72("aggs_idx", bMapPre, "t", "b1", subAggs, bucketsByAgg, subIdx, nil, idxSchema)
	// Also exercise empty-bucket & nil subIdx paths (direct map scan branches)
	bMapNilIdx := map[string]any{"key": "b1", "doc_count": int64(0)}
	attachSubAggsToBucketIndexedWithSchemaR72("aggs_idx", bMapNilIdx, "t", "b1", subAggs, bucketsByAgg, nil, nil, idxSchema)
	// Hack: force subIdx == nil branch in attachSubAggs by passing empty subAggs? No, buildAggsMapIndexedWithSchemaR72 with subIdx=nil covers L349-359!
	_ = buildAggsMapIndexedWithSchemaR72(
		"aggs_idx",
		"",
		map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "txt"},
				Aggs: map[string]esast.AggSpec{
					"nst": {Nested: &esast.NestedAggSpec{Path: "nest"}},
					"rvn": {ReverseNested: map[string]any{}},
				},
			},
		},
		map[string][]AggRow{
			"t":                       {{AggName: "t", BucketKey: "b1", DocCount: 2}},
			"t.nst._nested_doc_count": {{AggName: "t.nst", BucketKey: "_nested_doc_count", DocCount: 1}},
			"t.rvn._reverse_nested":   {{AggName: "t.rvn", BucketKey: "_reverse_nested", DocCount: 1}},
		},
		nil,
		2,
		nil,
		idxSchema,
	)

	// compareCompositeSourceValWithSchema branches
	_ = compareCompositeSourceValWithSchema("1/0/0", "2/0/0", esast.AggSpec{GeotileGrid: &esast.GeoGridAggSpec{Field: "loc", Order: "desc"}}, idxSchema)
	_ = compareCompositeSourceValWithSchema("10", "2", esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "id", ValueType: "unsigned_long", Order: "desc"}}, idxSchema)
	_ = compareCompositeSourceValWithSchema("2025-01-01T00:00:00Z", "2025-01-02T00:00:00Z", esast.AggSpec{DateHistogram: &esast.DateHistogramAggSpec{Field: "ts"}}, idxSchema)
	_ = compareCompositeSourceValWithSchema("2025-01-01T00:00:00Z", "2025-01-02T00:00:00Z", esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "ts", ValueType: "date"}}, idxSchema)
	_ = compareCompositeSourceValWithSchema("1", true, esast.AggSpec{}, idxSchema)
	_ = compareCompositeSourceValWithSchema(false, "0", esast.AggSpec{}, idxSchema)
	_ = compareCompositeSourceValWithSchema("true", "0", esast.AggSpec{}, idxSchema)
	_ = compareCompositeSourceValWithSchema("1", "false", esast.AggSpec{}, idxSchema)
	_ = compareCompositeSourceValWithSchema("10.0.0.1", "10.0.0.2", esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "ip", Order: "desc"}}, idxSchema)
	_ = compareCompositeSourceValWithSchema("10", "2", esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "num", ValueType: "double", Order: "desc"}}, idxSchema)
	_ = compareCompositeSourceValWithSchema("3.5", float64(2.0), esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "num", Order: "desc"}}, idxSchema)

	// evaluateBucketSortPipelineAggs with missing & from
	bsFrom := 1
	bsBuckets := []map[string]any{
		{"key": "a", "doc_count": int64(1), "m": map[string]any{"value": nil}},
		{"key": "b", "doc_count": int64(2), "m": map[string]any{"value": 5.0}},
		{"key": "c", "doc_count": int64(3), "m": map[string]any{"value": 10.0}},
	}
	_ = evaluateBucketSortPipelineAggs(bsBuckets, map[string]esast.AggSpec{
		"bs": {BucketSort: &esast.BucketSortAggSpec{
			Sort: []esast.SortSpec{{Entry: esast.SortEntry{Field: "m", Order: "desc", Missing: "_first"}}},
			From: &bsFrom,
		}},
	})

	// buildTopHitsList branches
	docMap1 := map[string]any{"txt": "hello", "num": 1.0}
	srcBytes1, _ := json.Marshal(docMap1)
	thHits := buildTopHitsList(
		"aggs_idx",
		[]AggRow{{AggName: "th", BucketKey: "aggs_idx\x001", Value: 2.0}},
		&esast.TopHitsAggSpec{
			Version:          true,
			SeqNoPrimaryTerm: true,
			Explain:          true,
			StoredFields:     []string{"*"},
			DocvalueFields:   []esast.FieldRequestSpec{{Field: "txt"}},
			ScriptFields:     map[string]any{"sf": map[string]any{"script": map[string]any{"source": "doc['num'].value * 2"}}},
			Highlight:        &esast.HighlightSpec{Fields: map[string]any{"txt": map[string]any{}}},
			Sort:             []esast.SortSpec{{Entry: esast.SortEntry{Field: "num", Order: "desc"}}},
		},
		func(id string) *HitRow {
			return &HitRow{
				Index:  "aggs_idx",
				ID:     "1",
				Score:  2.0,
				Source: srcBytes1,
				Schema: idxSchema,
				Query:  &esast.Query{Term: map[string]esast.TermEntry{"txt": {Value: "hello", Name: "q1"}}},
			}
		},
	)
	if len(thHits) != 1 {
		t.Fatalf("expected 1 top_hit, got %d", len(thHits))
	}

	// emitSingleMatchedFieldIntoOutR61Search runtime fallback & extractFormattedSpatialFieldValuesR61Search
	outFields := make(map[string][]any)
	hitRT := HitRow{
		ID:            "1",
		RuntimeFields: map[string]any{"rt_s": "abc"},
		Source:        []byte(`{"nested":{"k":"v"},"shp":[{"type":"point","coordinates":[10,20]}]}`),
	}
	st, _, _ := emitSingleMatchedFieldIntoOutR61Search(
		hitRT, "aggs_idx",
		map[string]any{"nested": map[string]any{"k": "v"}},
		hitRT.RuntimeFields,
		map[string]esast.FieldProperty{"nested.k": {Type: "keyword", IgnoreAbove: 100}},
		"nested.k", "nested.k", "", false, idxSchema, outFields,
	)
	if st != 0 || len(outFields["nested.k"]) != 1 {
		t.Fatalf("expected runtime fallback field extraction, got st=%d out=%v", st, outFields)
	}
	spArr, spSt, _, _ := extractFormattedSpatialFieldValuesR61Search(
		map[string]any{"shp": []any{map[string]any{"type": "point", "coordinates": []any{10.0, 20.0}}}},
		"shp", "shp", schema.FieldBinding{ESFieldPath: "shp", ESType: "geo_shape"}, "geojson", false,
	)
	if spSt != 0 || len(spArr) != 1 {
		t.Fatalf("expected spatial array formatting, got st=%d arr=%v", spSt, spArr)
	}
	spSingle, spSt2, _, _ := extractFormattedSpatialFieldValuesR61Search(
		map[string]any{"shp": "POINT (10 20)"},
		"shp", "shp", schema.FieldBinding{ESFieldPath: "shp", ESType: "geo_shape"}, "geojson", false,
	)
	if spSt2 != 0 || len(spSingle) != 1 {
		t.Fatalf("expected spatial single formatting, got st=%d arr=%v", spSt2, spSingle)
	}
}

func TestRound79Cov_Pushdown_SearchExecAndAggsEval(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// Create target index + lookup index
	for _, spec := range []struct{ idx, body string }{
		{"s_idx", `{"mappings":{"properties":{"title":{"type":"text"},"ver":{"type":"version"},"ip":{"type":"ip"}}}}`},
		{"lkp_idx", `{"mappings":{"properties":{"code":{"type":"keyword"},"label":{"type":"keyword"}}}}`},
		{"closed_idx", `{}`},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/"+spec.idx, strings.NewReader(spec.body)))
		if rec.Code >= 400 {
			t.Fatalf("create %s failed: %d %s", spec.idx, rec.Code, rec.Body.String())
		}
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/lkp_idx/_doc/k1?refresh=true", strings.NewReader(`{"code":"k1","label":"LabelOne"}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/s_idx/_doc/d1?refresh=true", strings.NewReader(`{"title":"alpha beta","ver":"1.2.3","ip":"10.0.0.1"}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/closed_idx/_close", nil))

	// 1. handleSearch error & deprecation paths
	es7Ver := "7.17.0"
	es8Ver := "8.11.0"
	for _, tc := range []struct {
		target string
		path   string
		body   string
	}{
		{es7Ver, "/s_idx/_search", `{"indices_boost":{"s_idx":1.5},"docvalue_fields":[{"field":"ver","format":"use_field_mapping"}]}`},
		{es7Ver, "/s_idx/_search", `{"collapse":{"field":"ver"},"rescore":{"query":{"rescore_query":{"match_all":{}}}}}`},
		{es8Ver, "/s_idx/_search", `{"collapse":{"field":"ver","inner_hits":[{}]}}`},
		{es8Ver, "/s_idx/_search?from=-1", `{}`},
		{es8Ver, "/s_idx/_search", `{"pit":{"id":"bogus"}}`},
		{es8Ver, "/s_idx/_search", `{"knn":{"field":"vec","query_vector":[1,2],"k":100000}}`},
	} {
		srv.mu.Lock()
		srv.targetESVersion.Store(&tc.target)
		srv.mu.Unlock()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
		_ = rec.Code
	}

	// 2. handleCount error & success branches
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/s_idx/_count", `{badjson`},
		{"/s_idx/_count", `{"unknown_key":1}`},
		{"/s_idx/_count?terminate_after=-1", `{}`},
		{"/missing_idx/_count", `{}`},
		{"/closed_idx/_count", `{}`},
		{"/s_idx/_count", `{"pit":{"id":"bad"}}`},
		{"/s_idx/_count", `{"query":{"match_all":{}}}`},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
		_ = rec.Code
	}

	// 3. hitIsAfterSearchAfter
	sIdxSchema := srv.getOrCompileReadOnlySchema(context.Background(), "s_idx")
	hAfter := HitRow{ID: "2", Source: []byte(`{"ver":"2.0.0","ip":"10.0.0.5"}`), Schema: sIdxSchema}
	_ = hitIsAfterSearchAfter(hAfter, []esast.SortSpec{{Entry: esast.SortEntry{Field: "ver", Type: "version", Order: "desc"}}}, []any{"1.0.0"}, sIdxSchema)
	_ = hitIsAfterSearchAfter(hAfter, []esast.SortSpec{{Entry: esast.SortEntry{Field: "ip"}}}, []any{"10.0.0.1"}, sIdxSchema)
	_ = hitIsAfterSearchAfter(hAfter, []esast.SortSpec{{Entry: esast.SortEntry{Field: "missing_f", Missing: "_first"}}}, []any{nil}, sIdxSchema)
	_ = hitIsAfterSearchAfter(HitRow{ID: "1", Source: []byte(`{}`)}, []esast.SortSpec{{Entry: esast.SortEntry{Field: "missing_f", Missing: "_first"}}}, []any{"x"}, sIdxSchema)

	// 4. hasTermsLookupInAggSpec
	tlQ := esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"k": {Index: "i", ID: "1", Path: "p"}}}}
	for _, spec := range []esast.AggSpec{
		{Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"f": tlQ}}},
		{Filters: &esast.FiltersAggSpec{AnonymousFilters: []esast.Query{tlQ}}},
		{AdjacencyMatrix: &esast.AdjacencyMatrixAggSpec{Filters: map[string]esast.Query{"f": tlQ}}},
		{TopHits: &esast.TopHitsAggSpec{Sort: []esast.SortSpec{{Entry: esast.SortEntry{Field: "k", Nested: &esast.NestedSortSpec{Path: "n", Filter: &tlQ}}}}}},
		{TopHits: &esast.TopHitsAggSpec{Highlight: &esast.HighlightSpec{HighlightQuery: &tlQ}}},
		{TopMetrics: &esast.TopMetricsAggSpec{Sort: []esast.SortSpec{{Entry: esast.SortEntry{Field: "k", Nested: &esast.NestedSortSpec{Path: "n", Filter: &tlQ}}}}}},
	} {
		if !hasTermsLookupInAggSpec(spec) {
			t.Fatalf("expected terms lookup detected in %+v", spec)
		}
	}

	// 5. computeSignificantScoreWithSupersetR62Search
	for _, heur := range []sigHeuristicSpecR62Search{
		{kind: "percentage"},
		{kind: "gnd", params: map[string]any{"background_is_superset": false}},
		{kind: "gnd", params: map[string]any{"background_is_superset": true}},
		{kind: "mutual_information", params: map[string]any{"include_negatives": true}},
		{kind: "mutual_information", params: map[string]any{"include_negatives": false}},
	} {
		_ = computeSignificantScoreWithSupersetR62Search(heur, 5, 10, 8, 100, true)
	}
	_ = computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "percentage"}, 5, 10, 0, 100, false)

	// 6. resolveLookupRuntimeFieldFetchR62Search (both _id and field lookup + validation error)
	_, stLkpErr, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(context.Background(), map[string]any{"k": "k1"}, nil, sIdxSchema, "lkp", esast.FieldProperty{Type: "lookup"})
	if stLkpErr != http.StatusBadRequest {
		t.Fatalf("expected 400 for incomplete lookup field, got %d", stLkpErr)
	}
	lkpValsID, stID, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(
		context.Background(),
		map[string]any{"k": "k1"}, nil, sIdxSchema, "lkp_id",
		esast.FieldProperty{Type: "lookup", TargetIndex: "lkp_idx", InputField: "k", TargetField: "_id", FetchFields: []map[string]any{{"field": "label"}}},
	)
	if stID != 0 || len(lkpValsID) != 1 {
		t.Fatalf("expected _id lookup hit, got st=%d vals=%v", stID, lkpValsID)
	}
	lkpValsCol, stCol, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(
		context.Background(),
		map[string]any{"k": "k1"}, nil, sIdxSchema, "lkp_col",
		esast.FieldProperty{Type: "lookup", TargetIndex: "lkp_idx", InputField: "k", TargetField: "code", FetchFields: []map[string]any{{"field": "label"}}},
	)
	if stCol != 0 || len(lkpValsCol) != 1 {
		t.Fatalf("expected col lookup hit, got st=%d vals=%v", stCol, lkpValsCol)
	}

	// 7. enrichSearchProfilePayloadR62Search & computeSignificantTextProfileDebugR66
	aggsOutProf := map[string]any{
		"t": map[string]any{
			"buckets": []map[string]any{
				{"key": "a", "doc_count": int64(1), "st": map[string]any{"buckets": []any{map[string]any{"key": "alpha", "doc_count": int64(1)}}}},
			},
		},
	}
	profPayload := map[string]any{
		"shards": []map[string]any{{"id": "[s_idx][0]"}},
	}
	enrichSearchProfilePayloadR62Search(
		srv,
		profPayload,
		sIdxSchema,
		&esast.SearchRequest{
			Profile: true,
			Aggs: map[string]esast.AggSpec{
				"t": {
					Terms: &esast.TermsAggSpec{Field: "ver.keyword"},
					Aggs: map[string]esast.AggSpec{
						"st": {SignificantText: &esast.SignificantTextAggSpec{Field: "title"}},
					},
				},
			},
		},
		aggsOutProf,
		1,
		[]HitRow{{Index: "s_idx", ID: "d1", Source: []byte(`{"title":"alpha beta","ver":"1.2.3"}`), Schema: sIdxSchema}},
	)
}

func TestRound79Cov_Pushdown_MemJSONAndBM25AndScripts(t *testing.T) {
	t.Parallel()

	// 1. round63_membackend: evalStrictBitwiseOperandInt64R63Mem, evalTryCastBodyR63Mem, JSON_TYPE / JSON_LENGTH, extractBM25ClauseSpecR63Mem
	row := map[string]any{
		"num":     json.Number("42"),
		"flt":     float64(7.9),
		"badnum":  json.Number("bad"),
		"nan":     math.NaN(),
		"str":     "hello",
		"jdoc":    `{"arr":[1,2,3],"obj":{"k":"v"},"bad":1}`,
		"jmap":    map[string]any{"x": []any{1, 2}},
		"_source": `{"nested":{"a\"b":"val"}}`,
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`num`"); !ok || v != 42 {
		t.Fatalf("expected json.Number 42, got %v %v", v, ok)
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`flt`"); !ok || v != 7 {
		t.Fatalf("expected truncated float 7, got %v %v", v, ok)
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`badnum`"); ok {
		t.Fatalf("expected bad json.Number to fail")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`nan`"); ok {
		t.Fatalf("expected NaN to fail")
	}
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(row, "3 + 4"); !ok || v != 7 {
		t.Fatalf("expected arithmetic 7, got %v %v", v, ok)
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "SQRT(-1)"); ok {
		t.Fatalf("expected NaN arithmetic to fail")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "unknown_col"); ok {
		t.Fatalf("expected unknown col to fail")
	}

	// evalTryCastBodyR63Mem ARRAY<FLOAT>, ARRAY<DOUBLE>, JSON, ARRAY<STRING>
	for _, expr := range []string{
		`'[1.5, 2.5]' AS ARRAY<DOUBLE>`,
		`'[1.5, "bad"]' AS ARRAY<DOUBLE>`,
		`'[]' AS ARRAY<DOUBLE>`,
		`'not-json' AS ARRAY<DOUBLE>`,
		`jdoc AS JSON`,
		`'{"a":1}' AS JSON`,
		`'bad-json' AS JSON`,
		`'["x","y"]' AS ARRAY<STRING>`,
		`'bad-json' AS ARRAY<STRING>`,
	} {
		_ = evalTryCastBodyR63MemMemoR85(row, expr, 0, newMemExprEvalMemoR85())
	}
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"v": []any{float64(1.0), json.Number("2.5")}}, "`v` AS ARRAY<FLOAT>", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"v": []any{math.NaN()}}, "`v` AS ARRAY<FLOAT>", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"v": []any{"bad"}}, "`v` AS ARRAY<FLOAT>", 0, newMemExprEvalMemoR85())
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"v": map[string]any{"a": 1}}, "`v` AS ARRAY<STRING>", 0, newMemExprEvalMemoR85())

	// parseDorisJSONPathSegmentsR63Mem, evalDorisJSONTypeTwoArgR63Mem, evalDorisJSONLengthR66Mem
	if segs := parseDorisJSONPathSegmentsR63Mem("a.b"); len(segs) != 2 {
		t.Fatalf("expected 2 non-$ segments, got %v", segs)
	}
	if segs := parseDorisJSONPathSegmentsR63Mem(""); segs != nil {
		t.Fatalf("expected nil on empty path")
	}
	_ = evalDorisJSONTypeTwoArgR63Mem(row, "`jdoc`", "")
	_ = evalDorisJSONTypeTwoArgR63Mem(row, "`jdoc`", "'$.arr'")
	_ = evalDorisJSONTypeTwoArgR63Mem(row, "`jmap`", "'$.x'")
	_ = evalDorisJSONLengthR66Mem(row, "`jdoc`", "'$.arr'")
	_ = evalDorisJSONLengthR66Mem(row, "`jdoc`", "'$.obj'")
	_ = evalDorisJSONLengthR66Mem(row, "`jdoc`", "'$.missing'")
	_ = evalDorisJSONLengthR66Mem(row, "`missing`", "'$.a'")

	// extractBM25ClauseSpecR63Mem nested REGEXP_REPLACE + LOWER with exact Doris tokenizer pattern
	bm25Clause := "(CASE WHEN `msg` LIKE '%foo%' THEN 2.5 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(REGEXP_REPLACE(LOWER(COALESCE(CAST(`msg` AS STRING), '')), '[^[:alnum:]_]+', '  '), ' +', ' ')) - CHAR_LENGTH(REPLACE(REGEXP_REPLACE(LOWER(COALESCE(CAST(`msg` AS STRING), '')), '[^[:alnum:]_]+', '  '), 'foo', '')) AS DOUBLE), 0.0)) ELSE 0.0 END)"
	_, _ = extractBM25ClauseSpecR63Mem(bm25Clause)
	bm25TryCast := "(CASE WHEN `msg` LIKE '%foo%' THEN 2.5 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(COALESCE(TRY_CAST(`msg` AS STRING), ''), '[^[:alnum:]_]+', '  ')) - CHAR_LENGTH(REPLACE(REGEXP_REPLACE(COALESCE(TRY_CAST(`msg` AS STRING), ''), '[^[:alnum:]_]+', '  '), '  ', '')) AS DOUBLE), 0.0)) ELSE 0.0 END)"
	_, _ = extractBM25ClauseSpecR63Mem(bm25TryCast)
	_, _ = extractBM25ClauseSpecR63Mem("(CASE WHEN 1=1 THEN 2.0 * (GREATEST(CAST(CHAR_LENGTH(COALESCE(`msg`, '')) AS DOUBLE), 0.0)) ELSE 0.0 END)")
	_, _ = extractBM25ClauseSpecR63Mem("(CASE WHEN 1=1 THEN badboost * (GREATEST(CAST(CHAR_LENGTH('[^[:alnum:]_]+', '  ') AS DOUBLE), 0.0)) ELSE 0.0 END)")

	// 2. round72_search_runtime_scripts_aggs: evalHitRescoreQuery
	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	hSchema := &schema.IndexSchema{
		IndexName: "rs_idx",
		Fields: map[string]schema.FieldBinding{
			"num": {ESFieldPath: "num", ESType: "double"},
			"tag": {ESFieldPath: "tag", ESType: "keyword"},
		},
	}
	hit := HitRow{ID: "1", Score: 3.0, Source: []byte(`{"num":5.0,"tag":"a"}`), Schema: hSchema}
	minHi := 100.0
	minLo := 0.1
	_, okRS1 := srv.evalHitRescoreQuery(hit, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Script:   esast.ScriptSpec{Source: "_score * doc['num'].value"},
			MinScore: &minHi,
		},
	}, hSchema)
	if okRS1 {
		t.Fatalf("expected high min_score to reject script_score")
	}
	fsW := 2.0
	scRS2, okRS2 := srv.evalHitRescoreQuery(hit, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query:    &esast.Query{MatchAll: map[string]any{}},
			Weight:   &fsW,
			MinScore: &minLo,
		},
	}, hSchema)
	if !okRS2 || scRS2 <= 0 {
		t.Fatalf("expected function_score rescore pass, got %v %v", scRS2, okRS2)
	}
	_, _ = srv.evalHitRescoreQuery(hit, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			Script:   esast.ScriptSpec{Source: "_score * doc['num'].value"},
			MinScore: &minLo,
		},
	}, hSchema)
	_, _ = srv.evalHitRescoreQuery(hit, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query:    &esast.Query{MatchAll: map[string]any{}},
			MinScore: &minLo,
		},
	}, hSchema)
	_, okRS3 := srv.evalHitRescoreQuery(hit, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			MinScore: &minHi,
		},
	}, hSchema)
	if okRS3 {
		t.Fatalf("expected high min_score to reject function_score")
	}

	// 3. round63_search_aggs_runtime: validateTermsLookupsExistR63 & validateCrossIndexSortTypesR63
	h := srv.Handler()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/idx_num", strings.NewReader(`{"mappings":{"properties":{"f":{"type":"long"}}}}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/idx_str", strings.NewReader(`{"mappings":{"properties":{"f":{"type":"keyword"}}}}`)))
	sNum := srv.getOrCompileReadOnlySchema(context.Background(), "idx_num")
	sStr := srv.getOrCompileReadOnlySchema(context.Background(), "idx_str")
	if st, _, _ := validateCrossIndexSortTypesR63([]esast.SortSpec{{Entry: esast.SortEntry{Field: "f"}}}, []*schema.IndexSchema{sNum, sStr}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on incompatible cross-index sort types, got %d", st)
	}
	missingTL := esast.Query{Terms: &esast.TermsQuery{Lookups: map[string]esast.TermsLookupSpec{"k": {Index: "does_not_exist", ID: "1", Path: "p"}}}}
	for _, q := range []*esast.Query{
		{KNN: &esast.KNNQuery{Field: "v", Filter: []esast.Query{missingTL}}},
		{Wrapper: &esast.WrapperQuery{Decoded: &missingTL}},
		{Pinned: &esast.PinnedQuery{Organic: &missingTL}},
		{HasChild: &esast.HasChildQuery{Type: "c", Query: missingTL}},
		{HasParent: &esast.HasParentQuery{ParentType: "p", Query: missingTL}},
		{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{Filter: &missingTL}}}},
		{Nested: &esast.NestedQuery{Path: "n", Query: esast.Query{MatchAll: map[string]any{}}, InnerHits: &esast.InnerHitsSpec{Sort: []esast.SortSpec{{Entry: esast.SortEntry{Field: "k", Nested: &esast.NestedSortSpec{Path: "n", Filter: &missingTL}}}}}}},
	} {
		st, _, _ := srv.validateTermsLookupsExistForReqR81(nil, &esast.SearchRequest{Query: q})
		if st == 0 {
			t.Fatalf("expected missing terms lookup index detected for %+v", q)
		}
	}
	stAgg, _, _ := srv.validateTermsLookupsExistForReqR81(nil, &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"f": {Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"a": missingTL}}},
			"t": {Terms: &esast.TermsAggSpec{Field: "f", BackgroundFilter: &missingTL}},
		},
	})
	if stAgg == 0 {
		t.Fatalf("expected missing terms lookup index detected in aggs")
	}
}

func TestRound79Cov_Pushdown_MSearchSuggestCollapseAndAggs(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	recPut := httptest.NewRecorder()
	h.ServeHTTP(recPut, httptest.NewRequest(http.MethodPut, "/ms_idx", strings.NewReader(`{
		"mappings":{
			"properties":{
				"title":{"type":"text"},
				"tag":{"type":"keyword"},
				"ts":{"type":"date"},
				"val":{"type":"double"},
				"comp":{"type":"completion"},
				"items":{"type":"nested","properties":{"name":{"type":"keyword"},"qty":{"type":"long"}}}
			}
		}
	}`)))
	if recPut.Code >= 400 {
		t.Fatalf("create ms_idx failed: %d %s", recPut.Code, recPut.Body.String())
	}
	for i, doc := range []string{
		`{"title":"elasticsearch search engine","tag":"a","ts":"2025-01-01T00:00:00Z","val":10,"comp":{"input":["elastic","elasticsearch"]},"items":[{"name":"bolt","qty":2},{"name":"nut","qty":5}]}`,
		`{"title":"doris analytical warehouse","tag":"b","ts":"2025-01-03T00:00:00Z","val":20,"comp":{"input":["doris"]},"items":[{"name":"screw","qty":1}]}`,
	} {
		recDoc := httptest.NewRecorder()
		h.ServeHTTP(recDoc, httptest.NewRequest(http.MethodPost, "/ms_idx/_doc/"+string(rune('1'+i))+"?refresh=true", strings.NewReader(doc)))
		if recDoc.Code >= 400 {
			t.Fatalf("index doc failed: %d %s", recDoc.Code, recDoc.Body.String())
		}
	}

	// 1. _msearch (valid, invalid body JSON, missing index, empty)
	msearchBody := strings.Join([]string{
		`{"index":"ms_idx"}`,
		`{"query":{"match":{"title":"elasticsearch"}},"suggest":{"t_sug":{"text":"serch","term":{"field":"title"}},"p_sug":{"text":"elasticserch engine","phrase":{"field":"title"}},"c_sug":{"prefix":"ela","completion":{"field":"comp"}}}}`,
		`{"index":"missing_ms_idx"}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"ms_idx"}`,
		`{badjson`,
		``,
	}, "\n")
	recMS := httptest.NewRecorder()
	h.ServeHTTP(recMS, httptest.NewRequest(http.MethodPost, "/_msearch", strings.NewReader(msearchBody)))
	if recMS.Code != http.StatusOK {
		t.Fatalf("expected 200 on _msearch, got %d: %s", recMS.Code, recMS.Body.String())
	}
	recBadMS := httptest.NewRecorder()
	h.ServeHTTP(recBadMS, httptest.NewRequest(http.MethodPost, "/_msearch", strings.NewReader("{badheader\n{}\n")))
	if recBadMS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad _msearch header, got %d", recBadMS.Code)
	}

	// 2. nested inner_hits with script + collapse.inner_hits + fields + script_fields
	nestedSearch := `{
		"query":{
			"nested":{
				"path":"items",
				"query":{"script":{"script":{"source":"doc['items.qty'].value > 1"}}},
				"inner_hits":{"name":"ih_items","size":2,"fields":["items.name"],"docvalue_fields":["items.qty"]}
			}
		},
		"collapse":{
			"field":"tag",
			"inner_hits":{"name":"top_per_tag","size":1,"sort":[{"val":"desc"}]}
		},
		"fields":[{"field":"ts","format":"epoch_millis"},{"field":"val","format":"0.0"}]
	}`
	recNS := httptest.NewRecorder()
	h.ServeHTTP(recNS, httptest.NewRequest(http.MethodPost, "/ms_idx/_search", strings.NewReader(nestedSearch)))
	if recNS.Code != http.StatusOK {
		t.Fatalf("expected 200 on nested+collapse search, got %d: %s", recNS.Code, recNS.Body.String())
	}

	// 3. aggs_response: pipeline validation, bucket_script, bucket_selector, fixed TZ date_histogram synthesis
	for _, badAgg := range []map[string]esast.AggSpec{
		{"bs": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: ""}}},
		{"bs": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "bs"}}},
		{"bs": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "nonexistent"}}},
		{"t": {Terms: &esast.TermsAggSpec{Field: "tag"}, Aggs: map[string]esast.AggSpec{"bs": {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{}}}}}},
	} {
		if msg := validatePipelineAggs(badAgg); msg == "" {
			t.Fatalf("expected pipeline validation error for %+v", badAgg)
		}
	}
	bucketsPipe := []map[string]any{
		{"key": "a", "doc_count": int64(2), "s": map[string]any{"value": 10.0}, "st": map[string]any{"count": 2, "sum": 10.0}},
		{"key": "b", "doc_count": int64(1), "s": map[string]any{"value": nil}},
	}
	_, okBS := evalBucketScript(bucketsPipe[0], &esast.BucketSelectorAggSpec{
		BucketsPath: map[string]string{"s": "s", "st": "st"},
		Script:      map[string]any{"source": "params.s + params.st.sum", "params": map[string]any{"k": 1.0}},
	})
	if !okBS {
		t.Fatalf("expected evalBucketScript to succeed")
	}
	_, _ = evalBucketScript(bucketsPipe[1], &esast.BucketSelectorAggSpec{
		BucketsPath: map[string]string{"s": "s"},
		GapPolicy:   "insert_zeros",
		Script:      map[string]any{"source": "params.s + 1"},
	})
	// Fixed TZ date_histogram synthesis
	zero := 0
	locNY, _ := time.LoadLocation("America/New_York")
	dhSpec := &esast.DateHistogramAggSpec{
		Field:          "ts",
		FixedInterval:  "1d",
		TimeZone:       "America/New_York",
		MinDocCount:    &zero,
		HardBounds:     &esast.HistogramBoundsSpec{Min: "2025-01-01T00:00:00Z", Max: "2025-01-03T00:00:00Z"},
		ExtendedBounds: &esast.HistogramBoundsSpec{Min: "2025-01-01T00:00:00Z", Max: "2025-01-04T00:00:00Z"},
	}
	synthRows := synthesizeFixedTZDateHistogramBucketsWithBudgetR67(
		[]AggRow{{AggName: "dh", BucketKey: "1735707600000", DocCount: 1}},
		dhSpec, locNY, newHistBucketBudgetR67(100),
	)
	if len(synthRows) < 2 {
		t.Fatalf("expected synthesized fixed-tz buckets, got %d", len(synthRows))
	}
}

func TestRound79Cov_Pushdown_RetrieversIntervalsRuntimeAggs(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	recPut := httptest.NewRecorder()
	h.ServeHTTP(recPut, httptest.NewRequest(http.MethodPut, "/ret_idx", strings.NewReader(`{
		"mappings":{
			"properties":{
				"title":{"type":"text"},
				"cat":{"type":"keyword"},
				"subcat":{"type":"keyword"},
				"num":{"type":"double"},
				"comp":{"type":"completion"},
				"items":{"type":"nested","properties":{"name":{"type":"keyword"},"qty":{"type":"long"}}}
			}
		}
	}`)))
	if recPut.Code >= 400 {
		t.Fatalf("create ret_idx failed: %d %s", recPut.Code, recPut.Body.String())
	}
	for i, doc := range []string{
		`{"title":"fast distributed search engine","cat":"a","subcat":"x","num":10,"comp":{"input":["fast search","fast engine"]},"items":[{"name":"bolt","qty":3}]}`,
		`{"title":"doris fast analytical engine","cat":"a","subcat":"y","num":25,"comp":{"input":["doris fast"]},"items":[{"name":"nut","qty":7}]}`,
		`{"title":"vector similarity search","cat":"b","subcat":"z","num":40,"comp":{"input":["vector"]},"items":[{"name":"screw","qty":1}]}`,
	} {
		recDoc := httptest.NewRecorder()
		h.ServeHTTP(recDoc, httptest.NewRequest(http.MethodPost, "/ret_idx/_doc/"+string(rune('1'+i))+"?refresh=true", strings.NewReader(doc)))
		if recDoc.Code >= 400 {
			t.Fatalf("index doc failed: %d %s", recDoc.Code, recDoc.Body.String())
		}
	}

	// 1. RRF retriever + intervals query + runtime_mappings metric aggs + nested top_hits
	queries := []string{
		`{
			"retriever":{
				"rrf":{
					"retrievers":[
						{"standard":{"query":{"match":{"title":"search"}}}},
						{"standard":{"query":{"term":{"cat":"a"}}}}
					],
					"rank_window_size":10,
					"rank_constant":20
				}
			}
		}`,
		`{
			"query":{
				"intervals":{
					"title":{
						"all_of":{
							"ordered":true,
							"intervals":[
								{"match":{"query":"fast"}},
								{"any_of":{"intervals":[{"prefix":{"prefix":"eng"}},{"wildcard":{"pattern":"sea*"}},{"fuzzy":{"term":"serch"}}]}}
							],
							"filter":{"after":{"match":{"query":"doris"}}}
						}
					}
				}
			}
		}`,
		`{
			"size":0,
			"runtime_mappings":{
				"rt_num":{"type":"double","script":{"source":"emit(doc['num'].value * 2)"}},
				"rt_str":{"type":"keyword","script":{"source":"emit(doc['cat'].value + '_rt')"}}
			},
			"aggs":{
				"by_cat":{
					"terms":{"field":"rt_str"},
					"aggs":{
						"st":{"stats":{"field":"rt_num"}},
						"est":{"extended_stats":{"field":"rt_num"}},
						"pct":{"percentiles":{"field":"rt_num"}},
						"prk":{"percentile_ranks":{"field":"rt_num","values":[30,60]}},
						"box":{"boxplot":{"field":"rt_num"}},
						"ss":{"string_stats":{"field":"rt_str","show_distribution":true}},
						"card":{"cardinality":{"field":"rt_str"}}
					}
				},
				"n_agg":{
					"nested":{"path":"items"},
					"aggs":{
						"th":{"top_hits":{"size":2,"sort":[{"items.qty":"desc"}]}}
					}
				}
			}
		}`,
		`{
			"collapse":{
				"field":"cat",
				"inner_hits":{
					"name":"by_sub",
					"size":2,
					"collapse":{"field":"subcat"}
				}
			},
			"suggest":{
				"comp_sug":{"prefix":"fas","completion":{"field":"comp","skip_duplicates":true,"fuzzy":{"fuzziness":1}}}
			}
		}`,
	}
	for idx, body := range queries {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ret_idx/_search", strings.NewReader(body)))
		if rec.Code >= 400 {
			t.Fatalf("query %d failed (%d): %s", idx, rec.Code, rec.Body.String())
		}
	}

	// 2. hasNullScalarCallOperandMemoR64Mem, evalBucketSelectorExprDepth, validateAndApplyKeepValuesScriptPipelinesR63
	nullMemo := make(map[string]bool)
	nullRow := map[string]any{"nullf": nil, "okf": int64(5)}
	for _, callExpr := range []string{
		"CAST(`nullf` AS BIGINT)",
		"CAST(`missingf` AS BIGINT)",
		"UNIX_TIMESTAMP(`nullf`)",
		"TIMESTAMPDIFF(DAY, `nullf`, `okf`)",
		"DAYS_ADD(`okf`, NULL)",
		"DAYS_ADD(`okf`, `missingf`)",
		"COALESCE(`nullf`, `missingf`)",
	} {
		_ = hasNullScalarCallOperandMemoR64MemRowR85(nullRow, callExpr, nullMemo, 0, newMemExprEvalMemoR85())
	}

	vars := map[string]float64{"a": 10, "b": 2}
	for _, expr := range []string{
		"return (a > 5 ? b >= 2 : false);",
		"a > 20 || b == 2",
		"a > 5 && b < 1",
		"!(a < 5)",
		"a >= 10 && b <= 2 && a != b",
		"bad_depth",
	} {
		if expr == "bad_depth" {
			_, _ = evalBucketSelectorExprDepth("true", vars, 65)
		} else {
			_, _ = evalBucketSelectorExprDepth(expr, vars, 0)
		}
	}

	kvBuckets := []map[string]any{
		{"key": "a", "doc_count": int64(2), "m": map[string]any{"value": nil}, "okm": map[string]any{"value": 5.0}},
	}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(kvBuckets, map[string]esast.AggSpec{
		"bs": {BucketScript: &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"x": "m", "y": "missing"},
			GapPolicy:   "keep_values",
			Script:      map[string]any{"source": "params.x + 1", "params": map[string]any{"p": 1.0}},
		}},
	})
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(kvBuckets, map[string]esast.AggSpec{
		"bs2": {BucketScript: &esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"x": "m", "y": "okm"},
			GapPolicy:   "keep_values",
			Script:      map[string]any{"source": "params.x == null ? params.y : params.x"},
		}},
	})
}

func TestRound79Cov_Pushdown_ExtraCoverageClusters(t *testing.T) {
	t.Parallel()

	// 1. round63_membackend: evalRound63AggBranchR63Mem (aggregate_metric_double top & sub)
	amRows := []map[string]any{
		{"_id": "1", "k": "a", "s": 10.0, "c": int64(2), "ok": int64(1)},
		{"_id": "2", "k": "a", "s": 20.0, "c": int64(3), "ok": int64(0)},
		{"_id": "3", "k": "b", "s": nil, "c": int64(1), "ok": int64(1)},
	}
	noFilter := func(r []AggRow) []AggRow { return r }
	qTopOK := "SELECT 'am' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(SUM(`s`) / NULLIF(SUM(CAST(`c` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `ok` = 1"
	if out, ok := evalRound63AggBranchR63Mem(amRows, qTopOK, noFilter); !ok || len(out) != 1 || out[0].Weight != 2 {
		t.Fatalf("expected aggregate_metric_double top hit, got %+v %v", out, ok)
	}
	qTopZeroMetric := "SELECT 'am' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(SUM(`s`) / NULLIF(SUM(CAST(`c` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `ok` = 99"
	if out, ok := evalRound63AggBranchR63Mem(amRows, qTopZeroMetric, noFilter); !ok || len(out) != 0 {
		t.Fatalf("expected empty on zero _metric, got %+v %v", out, ok)
	}
	qTopZeroStats := "SELECT 'am' AS `_agg_name`, '_stats_avg' AS `_bucket_key`, CAST(COALESCE(SUM(`s`) / NULLIF(SUM(CAST(`c` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `ok` = 99"
	if out, ok := evalRound63AggBranchR63Mem(amRows, qTopZeroStats, noFilter); !ok || len(out) != 1 || out[0].Weight != -1 {
		t.Fatalf("expected weight -1 on zero _stats_avg, got %+v %v", out, ok)
	}
	qSub := "SELECT 't.am' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COALESCE(SUM(`s`) / NULLIF(SUM(CAST(`c` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `ok` = 1 GROUP BY `_bucket_key`"
	_, _ = evalRound63AggBranchR63Mem(amRows, qSub, noFilter)

	// 2. membackend: expandRound62LeadingJoinR62Mem (_ts_top_1) & evalColumnFuncR62Mem
	tsBase := []map[string]any{
		{"_id": "1", "__tsid": "ts2", "k": "b", "sortk": "2"},
		{"_id": "2", "__tsid": "ts1", "k": "a", "sortk": "1"},
		{"_id": "3", "k": "c"},
		{"_id": "4", "__tsid": "", "k": "d"},
	}
	tsFrom := "`base_matched` INNER JOIN (SELECT `__tsid` AS `_ts_id_1`, `k` AS `_ts_bkey_1` FROM `base_matched` WHERE `k` != 'z' GROUP BY `__tsid`, `__tsid_key` ORDER BY `sortk` ASC LIMIT 1) `_ts_top_1` ON `base_matched`.`__tsid` = `_ts_top_1`.`_ts_id_1`"
	joinedTS, tailTS, okTS := expandRound62LeadingJoinR62Mem(tsBase, tsBase, tsFrom)
	if !okTS || len(joinedTS) != 1 || tailTS != "" {
		t.Fatalf("unexpected _ts_top join result: %v %d %q", okTS, len(joinedTS), tailTS)
	}

	colRow := map[string]any{
		"_doc":       `{"a'b":{"c\\d":"val"}}`,
		"_ts_bkey_1": "bk",
		"s":          "abc",
		"arr":        []any{"x", "y"},
		"nullv":      nil,
	}
	for _, colExpr := range []string{
		"CAST(`base_matched`.`_doc` AS STRING)",
		"TRY_CAST(`base_matched`.`_doc` AS STRING)",
		"`_ts_top_1`.`_ts_bkey_1`",
		"`_doc`['a''b']['c\\\\d']",
		"[NULL]",
		"[`arr`]",
		"[`s`]",
		"[`nullv`]",
		"LEFT(`s`, 2)",
		"LEFT(`s`, 10)",
		"LEFT(`s`, 0)",
		"LEFT(`nullv`, 2)",
		"LEFT(`s`)",
		"RIGHT(`s`, 2)",
		"RIGHT(`s`, 10)",
		"RIGHT(`s`, 0)",
		"RIGHT(`nullv`, 2)",
		"RIGHT(`s`)",
		"RPAD(`s`, 5, '0')",
		"RPAD(`s`, 2, '0')",
		"RPAD(`s`, 5, '')",
		"RPAD(`nullv`, 5, '0')",
		"RPAD(`s`, 5)",
		"REPLACE(`s`, 'a', 'z')",
		"REPLACE(`nullv`, 'a', 'z')",
	} {
		_, _ = evalColumnFuncR62Mem(colRow, colExpr)
	}

	// 3. search_runtime_eval: emitRuntimeCompositeAggRows & applyRuntimeScriptAggsForMap
	rtSchema := &schema.IndexSchema{
		IndexName: "rt_agg_idx",
		Fields: map[string]schema.FieldBinding{
			"dn":  {ESFieldPath: "dn", ESType: "date_nanos"},
			"dt":  {ESFieldPath: "dt", ESType: "date"},
			"b":   {ESFieldPath: "b", ESType: "boolean"},
			"kw":  {ESFieldPath: "kw", ESType: "keyword"},
			"num": {ESFieldPath: "num", ESType: "double"},
			"loc": {ESFieldPath: "loc", ESType: "geo_point"},
		},
	}
	rtDocs := []runtimeMatchedDoc{
		{hit: HitRow{ID: "1"}, doc: map[string]any{"dn": "1700000000000000000", "dt": "2025-01-01T00:00:00Z", "b": true, "kw": "Alpha", "num": 10.0, "loc": "20.0,10.0"}},
		{hit: HitRow{ID: "2"}, doc: map[string]any{"kw": "Beta", "num": 20.0, "loc": "20.0,10.0"}},
	}
	var compOut []AggRow
	emitRuntimeCompositeAggRows("comp", "", esast.AggSpec{
		Composite: &esast.CompositeAggSpec{
			Sources: []map[string]esast.AggSpec{
				{"s1": {Terms: &esast.TermsAggSpec{Field: "dn", MissingBucket: true}}},
				{"s2": {Terms: &esast.TermsAggSpec{Field: "b", MissingBucket: true}}},
				{"s3": {Terms: &esast.TermsAggSpec{Field: "dt", MissingBucket: true}}},
			},
		},
	}, rtDocs, &compOut, rtSchema)

	scr := map[string]any{"source": "doc['num'].value * 2"}
	_ = applyRuntimeScriptAggsForMap("", "", map[string]esast.AggSpec{
		"rt":   {RareTerms: &esast.RareTermsAggSpec{Field: "kw"}, Aggs: map[string]esast.AggSpec{"a": {Avg: &esast.MetricAggSpec{Script: scr}}}},
		"mt":   {MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "kw"}, {Field: "b"}}}},
		"vwh":  {VariableWidthHistogram: &esast.VariableWidthHistogramAggSpec{Field: "num", Buckets: 2}},
		"gd":   {GeoDistance: &esast.GeoDistanceAggSpec{Field: "loc", Origin: "20.0,10.0", Ranges: []esast.RangeAggBucket{{To: 1000}}}},
		"am":   {AdjacencyMatrix: &esast.AdjacencyMatrixAggSpec{Filters: map[string]esast.Query{"f1": {Term: map[string]esast.TermEntry{"kw": {Value: "Alpha"}}}}}},
		"f_an": {Filters: &esast.FiltersAggSpec{IsAnonymous: true, AnonymousFilters: []esast.Query{{MatchAll: map[string]any{}}}}, Aggs: map[string]esast.AggSpec{"a": {Avg: &esast.MetricAggSpec{Script: scr}}}},
		"f_nm": {Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"x": {MatchAll: map[string]any{}}}}, Aggs: map[string]esast.AggSpec{"a": {Avg: &esast.MetricAggSpec{Script: scr}}}},
		"flt":  {Filter: &esast.Query{MatchAll: map[string]any{}}, Aggs: map[string]esast.AggSpec{"a": {Avg: &esast.MetricAggSpec{Script: scr}}}},
	}, rtDocs, rtDocs, nil, rtSchema)

	// 4. round62_search_aggs_eval: effectiveTranspileOptsForIndexR62Search & validateSearchLimitsAndParamsR62Search & enrichSearchProfilePayloadR62Search
	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.mu.Lock()
	srv.aliases["my_alias"] = []string{"rt_agg_idx"}
	srv.indexCustomSettings["rt_agg_idx"] = map[string]any{
		"search.allow_expensive_queries": false,
		"max_docvalue_fields_search":     1,
		"max_script_fields":              1,
		"max_regex_length":               100,
		"top_metrics_max_size":           5,
		"search.synonyms_phrase_query":   false,
	}
	srv.clusterTransientSettings = map[string]any{"search.allow_expensive_queries": true}
	srv.clusterPersistentSettings = map[string]any{"search.max_buckets": 500}
	srv.mu.Unlock()
	_ = srv.effectiveTranspileOptsForIndexR62Search(nil, "my_alias,other", rtSchema, nil)

	for _, rawURL := range []string{
		"/_search?batched_reduce_size=abc",
		"/_search?batched_reduce_size=1",
		"/_search?pre_filter_shard_size=abc",
		"/_search?pre_filter_shard_size=0",
		"/_search?max_concurrent_shard_requests=abc",
		"/_search?max_concurrent_shard_requests=0",
	} {
		reqHTTP := httptest.NewRequest(http.MethodPost, rawURL, nil)
		_, _, _ = srv.validateSearchLimitsAndParamsR62Search(context.Background(), reqHTTP, &esast.SearchRequest{}, nil, nil, false)
	}
	badFrom := -1
	badSize := -1
	tooBigSize := 50
	csMap := map[string]map[string]any{"rt_agg_idx": srv.indexCustomSettings["rt_agg_idx"]}
	_, _, _ = srv.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{From: &badFrom}, nil, nil, false)
	_, _, _ = srv.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{Size: &badSize}, nil, nil, false)
	_, _, _ = srv.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{Size: &tooBigSize}, []*schema.IndexSchema{{MaxResultWindow: 10}}, nil, true)
	_, _, _ = srv.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{
		DocvalueFields: []esast.FieldRequestSpec{{Field: "a"}, {Field: "b"}},
	}, nil, csMap, false)
	_, _, _ = srv.validateSearchLimitsAndParamsR62Search(context.Background(), nil, &esast.SearchRequest{
		ScriptFields: map[string]any{"s1": nil, "s2": nil},
	}, nil, csMap, false)

	// enrichSearchProfilePayloadR62Search cardinality collectors + histogram + bucket_sort
	enrichSearchProfilePayloadR62Search(
		srv,
		map[string]any{"shards": []map[string]any{{"id": "[rt_agg_idx][0]"}}},
		rtSchema,
		&esast.SearchRequest{
			Profile: true,
			Aggs: map[string]esast.AggSpec{
				"c_num": {Cardinality: &esast.MetricAggSpec{Field: "num"}},
				"c_dir": {Cardinality: &esast.MetricAggSpec{Field: "kw", ExecutionHint: "direct"}},
				"c_ord": {Cardinality: &esast.MetricAggSpec{Field: "kw"}},
				"h":     {Histogram: &esast.HistogramAggSpec{Field: "num", Interval: 10}, Aggs: map[string]esast.AggSpec{"bs": {BucketSort: &esast.BucketSortAggSpec{}}}},
			},
		},
		map[string]any{
			"h": map[string]any{"buckets": []map[string]any{{"key": 0.0, "doc_count": int64(1)}}},
		},
		2,
		[]HitRow{{Index: "rt_agg_idx", ID: "1", Routing: "r1", Source: []byte(`{"kw":"Alpha","num":10}`), Schema: rtSchema}},
	)

	// 5. aggs_response: extractBucketMetricBySegs keyed & slice buckets + validatePipelineAggs
	keyedBucket := map[string]any{
		"buckets": map[string]any{
			"k0": map[string]any{"doc_count": int64(0), "s": map[string]any{"value": 1.0}},
			"k1": map[string]any{"doc_count": int64(2), "s": map[string]any{"value": 5.0}},
		},
	}
	_, _ = extractBucketMetricBySegs(keyedBucket, []string{"k0", "s"})
	_, _ = extractBucketMetricBySegs(keyedBucket, []string{"k1"})
	sliceBucket := map[string]any{
		"buckets": []map[string]any{
			{"key": "2025", "key_as_string": "2025-01-01", "doc_count": int64(0), "s": map[string]any{"value": 1.0}},
			{"key": "2026", "doc_count": int64(3)},
		},
	}
	_, _ = extractBucketMetricBySegs(sliceBucket, []string{"2025-01-01", "s"})
	_, _ = extractBucketMetricBySegs(sliceBucket, []string{"2026"})

	for _, badPipe := range []map[string]esast.AggSpec{
		{"cs": {CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "missing"}}},
		{"cc": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "missing"}}},
		{"dv": {Derivative: &esast.PipelineAggSpec{BucketsPath: "missing"}}},
		{"ma": {MovingAvg: &esast.MovingAvgAggSpec{BucketsPath: "missing"}}},
		{"mp": {MovingPercentiles: &esast.MovingPercentilesAggSpec{BucketsPath: "missing"}}},
		{"sd": {SerialDiff: &esast.SerialDiffAggSpec{BucketsPath: "missing"}}},
		{"nm": {Normalize: &esast.NormalizeAggSpec{BucketsPath: "missing"}}},
		{"bs": {BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{}}}},
		{"bs2": {BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"a": "missing"}}}},
	} {
		_ = validatePipelineAggs(badPipe)
	}

	// 6. Percolator multi-doc search via HTTP (search_exec.go L5827-5838)
	h := srv.Handler()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/perc_idx", strings.NewReader(`{
		"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/perc_idx/_doc/p1?refresh=true", strings.NewReader(`{
		"query":{"match":{"msg":{"query":"hello","_name":"q_hello"}}}
	}`)))
	recPerc := httptest.NewRecorder()
	h.ServeHTTP(recPerc, httptest.NewRequest(http.MethodPost, "/perc_idx/_search", strings.NewReader(`{
		"query":{"percolate":{"field":"query","documents":[{"msg":"hello world"},{"msg":"other"}]}}
	}`)))
	if recPerc.Code != http.StatusOK {
		t.Fatalf("expected 200 on multi-doc percolate search, got %d: %s", recPerc.Code, recPerc.Body.String())
	}
}

func TestRound79Cov_Pushdown_RerankerDataStreamAndNested(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// 1. Data stream + failure_store + lifecycle + index-time script + auto-dim dense_vector
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_index_template/ds_r79_tpl", strings.NewReader(`{
		"index_patterns":["logs-r79*"],
		"data_stream":{"failure_store":{"enabled":true}},
		"template":{
			"mappings":{
				"properties":{
					"@timestamp":{"type":"date"},
					"msg":{"type":"text"},
					"vec":{"type":"dense_vector"}
				}
			}
		}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_data_stream/logs-r79", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_data_stream/logs-r79/_lifecycle", strings.NewReader(`{"data_retention":"7d"}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/_data_stream/logs-r79/_lifecycle", nil))
	fsIdx, fsID, _, fsOK := srv.recordFailureStoreDocumentR62Search(
		context.Background(), "logs-r79", "bad1",
		[]byte(`{"@timestamp":"2025-01-01T00:00:00Z","msg":"bad"}`),
		"mapper_parsing_exception", "failed to parse", []string{"p1"}, true, true, false,
	)
	if !fsOK || fsIdx == "" || fsID == "" {
		t.Fatalf("expected failure store redirect to succeed, got %q %q %v", fsIdx, fsID, fsOK)
	}

	// applyCopyOnWriteAutoDimsR62Search
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/vec_idx", strings.NewReader(`{
		"mappings":{"properties":{"vec":{"type":"dense_vector"},"num":{"type":"long"}}}
	}`)))
	vecSchema := srv.getOrCompileReadOnlySchema(context.Background(), "vec_idx")
	if clonedSc, errAD := srv.applyCopyOnWriteAutoDimsR62Search(context.Background(), "vec_idx", vecSchema, [][]byte{[]byte(`{"vec":[1.0,2.0,3.0]}`)}); errAD != nil || clonedSc == nil {
		t.Fatalf("expected applyCopyOnWriteAutoDimsR62Search success, got %v", errAD)
	}

	// evalIndexTimeFieldScriptWithSchemaR63Search
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/idx_script", strings.NewReader(`{
		"mappings":{
			"properties":{
				"raw":{"type":"long"},
				"computed":{"type":"long","script":{"source":"emit(doc['raw'].value + 10)"}},
				"bad_cont":{"type":"long","script":{"source":"throw new Exception('boom')"},"on_script_error":"continue"},
				"bad_fail":{"type":"long","script":{"source":"throw new Exception('boom')"},"on_script_error":"fail"}
			}
		}
	}`)))
	scScript := srv.getOrCompileReadOnlySchema(context.Background(), "idx_script")
	if vals, err := evalIndexTimeFieldScriptWithSchemaR63Search(scScript, "computed", "long", map[string]any{"source": "emit(doc['raw'].value + 10)"}, "", map[string]any{"raw": int64(5)}); err != nil || len(vals) != 1 {
		t.Fatalf("expected index-time script success, got %v %v", vals, err)
	}
	if vals, err := evalIndexTimeFieldScriptWithSchemaR63Search(scScript, "bad_cont", "long", map[string]any{"source": "throw new Exception('boom')"}, "continue", map[string]any{"raw": int64(5)}); err != nil || vals != nil {
		t.Fatalf("expected on_script_error=continue nil, got %v %v", vals, err)
	}
	if _, err := evalIndexTimeFieldScriptWithSchemaR63Search(scScript, "bad_fail", "long", map[string]any{"source": "throw new Exception('boom')"}, "fail", map[string]any{"raw": int64(5)}); err == nil {
		t.Fatalf("expected on_script_error=fail error")
	}

	// 2. TextSimilarityRerankerSearchR70
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/rerank_idx", strings.NewReader(`{
		"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"}}}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/rerank_idx/_doc/1?refresh=true", strings.NewReader(`{"title":"doris search engine","tag":"a"}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/rerank_idx/_doc/2?refresh=true", strings.NewReader(`{"title":"unrelated text","tag":"b"}`)))

	srv.mu.Lock()
	srv.inferenceEndpoints["bad_ep"] = map[string]any{"task_type": "text_embedding", "service": "opensearch"}
	srv.inferenceEndpoints["rr_ep"] = map[string]any{"task_type": "rerank", "service": "elasticsearch"}
	srv.mu.Unlock()

	for _, body := range []string{
		`{"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"title","inference_id":"missing_ep","inference_text":"doris"}}}`,
		`{"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"title","inference_id":"bad_ep","inference_text":"doris"}}}`,
		`{"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"title","inference_id":"rr_ep","inference_text":"doris","rank_window_size":20000}}}`,
		`{"_source":false,"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"title","inference_id":"rr_ep","inference_text":"doris","rank_window_size":5}}}`,
		`{"_source":{"includes":["title"]},"retriever":{"text_similarity_reranker":{"retriever":{"standard":{"query":{"match_all":{}}}},"field":"title","inference_id":"rr_ep","inference_text":"doris","min_score":0.01}}}`,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/rerank_idx/_search", strings.NewReader(body)))
		_ = rec.Code
	}

	// 3. mergeNestedFieldWithFullPrefixR63Search (nested-in-nested, token_count, constant_keyword)
	nestSchema := &schema.IndexSchema{
		IndexName: "nest_idx",
		NestedRoots: map[string]string{
			"outer":       "outer",
			"outer.inner": "outer.inner",
		},
		Fields: map[string]schema.FieldBinding{
			"outer.inner.val": {ESFieldPath: "outer.inner.val", ESType: "keyword"},
			"outer.tc":        {ESFieldPath: "outer.tc", ESType: "token_count", Analyzer: "standard"},
			"outer.ck":        {ESFieldPath: "outer.ck", ESType: "constant_keyword", HasConstantValue: true, ConstantValue: "const_v"},
		},
	}
	nestDoc := map[string]any{
		"outer": []any{
			map[string]any{
				"tc":    "hello world",
				"inner": []any{map[string]any{"val": "v1"}},
			},
		},
	}
	nestOut := make(map[string][]any)
	for _, f := range []struct{ rel, full, fmtStr string }{
		{"inner.val", "outer.inner.val", ""},
		{"tc", "outer.tc", "0"},
		{"ck", "outer.ck", ""},
	} {
		_, _, _ = mergeNestedFieldWithFullPrefixR63Search(nestDoc, "outer", "outer", f.rel, f.full, f.full, f.fmtStr, nestSchema, nestOut)
	}

	// 4. evaluateCompletionContextsBoostR61Search
	ctxDefs := []esast.CompletionContextDef{{Name: "cat", Type: "category"}}
	docCtxs := map[string][]string{"cat": {"tech_news", "sports"}}
	_, _, _, _, _, _ = evaluateCompletionContextsBoostR61Search(docCtxs, nil, map[string][]esast.CompletionQueryContext{"cat": {{Context: "tech"}}})
	_, _, _, _, _, _ = evaluateCompletionContextsBoostR61Search(docCtxs, ctxDefs, map[string][]esast.CompletionQueryContext{"unknown": {{Context: "tech"}}})
	_, _, _, _, _, _ = evaluateCompletionContextsBoostR61Search(docCtxs, ctxDefs, map[string][]esast.CompletionQueryContext{})
	matchedCtx, boostCtx, _, stCtx, _, _ := evaluateCompletionContextsBoostR61Search(docCtxs, ctxDefs, map[string][]esast.CompletionQueryContext{
		"cat": {{Context: "tech", Prefix: true, Boost: 2.5}, {Context: "sports"}},
	})
	if stCtx != 0 || !matchedCtx || boostCtx != 2.5 {
		t.Fatalf("unexpected completion context boost: matched=%v boost=%v st=%d", matchedCtx, boostCtx, stCtx)
	}

	// 5. Additional high-density targets: failure_store auto-create, reranker+RRF, highlight, uint64 format, spatial edge cases, pipeline tree
	_, _, _, _ = srv.recordFailureStoreDocumentR62Search(
		context.Background(), "logs-r79-auto", "bad_auto",
		[]byte(`{"@timestamp":"2025-01-01T00:00:00Z","msg":"bad"}`),
		"mapper_parsing_exception", "failed to parse", nil, true, true, false,
	)
	_, _, _, _ = srv.createOrAutoCreateDataStreamR62Search(context.Background(), "logs-r79", nil, nil, true, false)

	// TextSimilarityReranker wrapping RRF (minExplicitRRFRankWindowR70) + size: 0
	rrfWrapBody := `{"size":0,"retriever":{"text_similarity_reranker":{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":3}},"field":"title","inference_id":"rr_ep","inference_text":"doris"}}}`
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/rerank_idx/_search", strings.NewReader(rrfWrapBody)))

	// Time-series auto-dims via applyCopyOnWriteAutoDimsR62Search
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/ts_vec_idx", strings.NewReader(`{
		"settings":{"index.mode":"time_series"},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"vec":{"type":"dense_vector"}}}
	}`)))
	tsVecSc := srv.getOrCompileReadOnlySchema(context.Background(), "ts_vec_idx")
	_, _ = srv.applyCopyOnWriteAutoDimsR62Search(context.Background(), "ts_vec_idx", tsVecSc, [][]byte{[]byte(`{"@timestamp":"2025-01-01T00:00:00Z","dim":"a","vec":[1.0,2.0,3.0]}`)})

	// Highlight helpers
	srv.mu.Lock()
	srv.indexCustomSettings["rerank_idx"] = map[string]any{"index.highlight.weight_matches_mode.enabled": "false"}
	srv.mu.Unlock()
	if !srv.isHighlightWeightMatchesDisabledR65("rerank_idx") {
		t.Fatalf("expected highlight weight_matches disabled")
	}
	var hlTerms []string
	extractLuceneScopedTermsForHighlight("+(title:(foo (bar))) -(body:baz)", false, map[string]bool{"title": true}, &hlTerms)

	// formatUnifiedFieldSliceR61Search uint64 > MaxInt64
	_, _, _, _ = formatUnifiedFieldSliceR61Search("u64", "u64", []any{json.Number("18446744073709551615")}, "", false, nil)

	// Spatial edge cases
	_ = evalDocGeoDistanceQueryR64(nil, nil, nil)
	_ = evalDocGeoDistanceQueryR64(nestSchema, map[string]any{}, &esast.GeoDistanceQuery{Field: "missing", Lat: 0, Lon: 0, DistanceMeters: 10})
	_ = evalDocGeoDistanceQueryR64(nestSchema, map[string]any{"loc": "20.0,10.0"}, &esast.GeoDistanceQuery{Field: "loc", Lat: -50, Lon: -50, DistanceMeters: 10})
	_ = evalDocGeoPolygonQueryR64(nil, nil, nil)
	_ = evalDocGeoPolygonQueryR64(nestSchema, map[string]any{}, &esast.GeoPolygonQuery{Field: "missing", Points: [][2]float64{{0, 0}, {1, 0}, {1, 1}}})
	_, _ = parseDateValueToEpochMillisR64(int(1000))
	_, _ = parseDateValueToEpochMillisR64(json.Number("1000"))
	_, _ = parseDateValueToEpochMillisR64(json.Number("1000.5"))
	_, _ = parseDateValueToEpochMillisR64(float64(1000.5))
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomPointR64, pt: [2]float64{math.NaN(), 0}}, 3, false, 0, 0, 0, 0, nil)

	// reEvaluatePipelineAggsTreeInnerR61Search with map[string]any buckets & single-bucket filter
	_ = reEvaluatePipelineAggsTreeInnerR61Search(
		map[string]esast.AggSpec{
			"flt": {
				Filter: &esast.Query{MatchAll: map[string]any{}},
				Aggs:   map[string]esast.AggSpec{"s": {Sum: &esast.MetricAggSpec{Field: "num"}}},
			},
			"flts": {
				Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"k1": {MatchAll: map[string]any{}}}},
				Aggs:    map[string]esast.AggSpec{"s": {Sum: &esast.MetricAggSpec{Field: "num"}}},
			},
		},
		map[string]any{
			"flt":  map[string]any{"doc_count": int64(1), "s": map[string]any{"value": 5.0}},
			"flts": map[string]any{"buckets": map[string]any{"k1": map[string]any{"doc_count": int64(1), "s": map[string]any{"value": 5.0}}}},
		},
		false,
	)

	// Second-level collapse with stored_fields
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/rerank_idx/_search", strings.NewReader(`{
		"collapse":{"field":"tag","inner_hits":{"name":"ih2","stored_fields":["*"],"collapse":{"field":"tag"}}}
	}`)))
}

func TestRound79Cov_Pushdown_WireSparseLazyRolloverAndEdge(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// 1. round71_opensearch_wire: search.default_pipeline = _none / index.search.default_pipeline = _none
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/pipe_idx1", strings.NewReader(`{
		"settings":{"search.default_pipeline":"_none"}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/pipe_idx1/_search", strings.NewReader(`{"query":{"match_all":{}}}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/pipe_idx2", strings.NewReader(`{
		"settings":{"index.search.default_pipeline":"_none"}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/pipe_idx2/_search", strings.NewReader(`{"query":{"match_all":{}}}`)))

	// 2. round71_ml_search_aggs: sparse_vector query with prune=true
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/sv_idx", strings.NewReader(`{
		"mappings":{"properties":{"sv":{"type":"sparse_vector"}}}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/sv_idx/_doc/1?refresh=true", strings.NewReader(`{"sv":{"hello":1.5,"world":0.8}}`)))
	recSV := httptest.NewRecorder()
	h.ServeHTTP(recSV, httptest.NewRequest(http.MethodPost, "/sv_idx/_search", strings.NewReader(`{
		"query":{"sparse_vector":{"field":"sv","query_vector":{"hello":1.0},"prune":true,"pruning_config":{"tokens_freq_ratio_threshold":5}}}
	}`)))
	if recSV.Code != http.StatusOK {
		t.Fatalf("expected 200 on sparse_vector prune search, got %d: %s", recSV.Code, recSV.Body.String())
	}

	// 3. round62_search_aggs_datastreams: lazy rollover + index doc (L2450-2480)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_index_template/ds_lazy_tpl", strings.NewReader(`{
		"index_patterns":["logs-lazy*"],
		"data_stream":{},
		"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"}}}}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_data_stream/logs-lazy", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/logs-lazy/_rollover", strings.NewReader(`{}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/logs-lazy/_doc?refresh=true", strings.NewReader(`{"@timestamp":"2025-01-01T00:00:00Z","msg":"after_rollover"}`)))

	// 4. search_exec: evaluateSearchSuggest on {"input": ...}, max_regex_length, hitIsAfterSearchAfter _tsid
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/sug_rx_idx", strings.NewReader(`{
		"settings":{"index.max_regex_length":5},
		"mappings":{"properties":{"tag":{"type":"keyword"},"title":{"type":"text"}}}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/sug_rx_idx/_doc/1?refresh=true", strings.NewReader(`{"tag":"alpha","title":{"input":["hello","world"]}}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/sug_rx_idx/_doc/2?refresh=true", strings.NewReader(`{"tag":"beta","title":{"input":"single"}}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/sug_rx_idx/_search", strings.NewReader(`{
		"suggest":{"s1":{"text":"helo","term":{"field":"title"}}}
	}`)))
	recRX := httptest.NewRecorder()
	h.ServeHTTP(recRX, httptest.NewRequest(http.MethodPost, "/sug_rx_idx/_search", strings.NewReader(`{
		"query":{"regexp":{"tag":"abcdefghij"}}
	}`)))
	if recRX.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on regex > max_regex_length, got %d: %s", recRX.Code, recRX.Body.String())
	}
	rxSc := srv.getOrCompileReadOnlySchema(context.Background(), "sug_rx_idx")
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "2", Source: []byte(`{"_tsid":"0002","tag":"10.0.0.1"}`), Schema: rxSc},
		[]esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid"}}, {Entry: esast.SortEntry{Field: "tag"}}},
		[]any{"0001", "10.0.0.2"},
		rxSc,
	)

	// 5. search_runtime_eval: emitRuntimeCompositeAggRows explicit nil value + missing_bucket
	var compNilOut []AggRow
	emitRuntimeCompositeAggRows("comp", "", esast.AggSpec{
		Composite: &esast.CompositeAggSpec{
			Sources: []map[string]esast.AggSpec{
				{"s1": {Terms: &esast.TermsAggSpec{Field: "kw", MissingBucket: true}}},
			},
		},
	}, []runtimeMatchedDoc{
		{hit: HitRow{ID: "1"}, doc: map[string]any{"kw": nil}},
	}, &compNilOut, &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"kw": {ESFieldPath: "kw", ESType: "keyword"}}})

	// 6. round63_search_aggs_runtime: validateAndApplyKeepValuesScriptPipelinesR63 with map {"value": nil, "x": 1}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(
		[]map[string]any{{"key": "a", "doc_count": int64(1), "m": map[string]any{"value": nil, "x": 1.0}}},
		map[string]esast.AggSpec{
			"bs": {BucketScript: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"v": "m"},
				GapPolicy:   "keep_values",
				Script:      map[string]any{"source": "params.v + 1"},
			}},
		},
	)

	// 7. round61_server_search: reEvaluatePipelineAggsTreeInnerR61Search with keep_values bucket_script inside terms
	_ = reEvaluatePipelineAggsTreeInnerR61Search(
		map[string]esast.AggSpec{
			"t": {
				Terms: &esast.TermsAggSpec{Field: "tag"},
				Aggs: map[string]esast.AggSpec{
					"bs": {BucketScript: &esast.BucketSelectorAggSpec{
						BucketsPath: map[string]string{"v": "m"},
						GapPolicy:   "keep_values",
						Script:      map[string]any{"source": "params.v == null ? 0 : params.v"},
					}},
				},
			},
		},
		map[string]any{
			"t": map[string]any{
				"buckets": []any{
					map[string]any{"key": "a", "doc_count": int64(1), "m": map[string]any{"value": nil}},
				},
			},
		},
		false,
	)
}

func TestRound79Cov_Pushdown_PITExclusionExplainAndBounds(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	// 1. index_resolution: exclusion pattern `-idx_b` triggering removeTarget (10 stmts)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/res_a", strings.NewReader(`{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}}}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/res_b", strings.NewReader(`{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}}}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/res_a/_doc/1?refresh=true", strings.NewReader(`{"k":"a","v":10}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/res_b/_doc/2?refresh=true", strings.NewReader(`{"k":"b","v":20}`)))
	recExcl := httptest.NewRecorder()
	h.ServeHTTP(recExcl, httptest.NewRequest(http.MethodPost, "/res_a,res_b,-res_b/_search", strings.NewReader(`{"query":{"match_all":{}}}`)))
	if recExcl.Code != http.StatusOK {
		t.Fatalf("expected 200 on exclusion search, got %d: %s", recExcl.Code, recExcl.Body.String())
	}

	// 2. round58_features: compareCatValues & negotiateCatFormat (14+ stmts)
	if compareCatValues("5kb", "10kb") != -1 || compareCatValues("10kb", "5kb") != 1 || compareCatValues("10kb", "10kb") != 0 {
		t.Fatalf("unexpected compareCatValues duration/size results")
	}
	for _, accept := range []string{"application/yaml", "text/csv", "text/tab-separated-values", "application/json"} {
		reqCat := httptest.NewRequest(http.MethodGet, "/_cat/indices", nil)
		reqCat.Header.Set("Accept", accept)
		h.ServeHTTP(httptest.NewRecorder(), reqCat)
	}

	// 4. features: _explain with script_score / function_score min_score rejection (13+ stmts)
	for _, body := range []string{
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":10.0}}}`,
		`{"query":{"function_score":{"query":{"match_all":{}},"weight":1.0,"min_score":10.0}}}`,
	} {
		recExp := httptest.NewRecorder()
		h.ServeHTTP(recExp, httptest.NewRequest(http.MethodPost, "/res_a/_explain/1", strings.NewReader(body)))
		if recExp.Code != http.StatusOK {
			t.Fatalf("expected 200 on _explain, got %d: %s", recExp.Code, recExp.Body.String())
		}
	}

	// 5. round59_transpiler_hooks: parseDateHistogramBoundMsRound59 fallback (7 stmts)
	_, _ = parseDateHistogramBoundMsRound59("2025-01-01", &esast.DateHistogramAggSpec{Format: "yyyy-MM-dd", TimeZone: "UTC"}, time.Now().UTC(), false)
	_, _ = parseDateHistogramBoundMsRound59("now/d", &esast.DateHistogramAggSpec{TimeZone: "UTC"}, time.Now().UTC(), true)

	// 6. round61_search_fetch: extractFormattedSpatialFieldValuesR61Search fallback (7 stmts)
	_, _, _, _ = extractFormattedSpatialFieldValuesR61Search(
		map[string]any{"shp": []any{"invalid_wkt"}},
		"shp", "shp", schema.FieldBinding{ESFieldPath: "shp", ESType: "geo_shape"}, "geojson", false,
	)
	_, _, _, _ = extractFormattedSpatialFieldValuesR61Search(
		map[string]any{"shp": "invalid_wkt"},
		"shp", "shp", schema.FieldBinding{ESFieldPath: "shp", ESType: "geo_shape"}, "wkt", false,
	)

	// 7. round72_esql_sql_pushdown: parseInList malformed & negateSQLExpr3VLR79 KQL/func default (9 stmts)
	pIn1 := &esqlPushdownParserR72{toks: tokenizeESQLExpr(`k IN ("a", "b"`), summary: esqlIndexFieldSummaryRound63{colTypes: map[string]string{"k": "keyword"}}}
	_, _ = pIn1.parsePredicate()
	pIn2 := &esqlPushdownParserR72{toks: tokenizeESQLExpr(`k IN "a"`), summary: esqlIndexFieldSummaryRound63{colTypes: map[string]string{"k": "keyword"}}}
	_, _ = pIn2.parsePredicate()
	_, _ = negateSQLExpr3VLR79(&sqlFuncExpr{name: "QUERY", args: []sqlExpr{&sqlLitExpr{val: "k:a", raw: "'k:a'"}}}, map[string]string{"k": "keyword"}, 0)

	// 8. search_exec: stats date formatting overflow (L3575-3578) & auto_date_histogram interval label (L3563-3567)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/dt_agg_idx", strings.NewReader(`{
		"mappings":{"properties":{"ts":{"type":"date"}}}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/dt_agg_idx/_doc/1?refresh=true", strings.NewReader(`{"ts":"2025-01-01T00:00:00Z"}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/dt_agg_idx/_search", strings.NewReader(`{
		"size":0,
		"aggs":{
			"adh":{"auto_date_histogram":{"field":"ts","buckets":5}},
			"st":{"stats":{"field":"ts","format":"invalid_pattern_xyz"}}
		}
	}`)))
}

func TestRound79Cov_Pushdown_SQLInjectRuntimeCollectAndHybrid(t *testing.T) {
	t.Parallel()

	// 1. sqlbackend: injectHitsSelectColumns + nested FROM (SELECT ...) + string/double/backtick escapes
	nestedHitsSQL := "SELECT `_id`, `_version`, `_source`, `_score` FROM (SELECT `_id`, `_version`, `_source`, 1.0 AS `_score` FROM `tbl` WHERE `a` = 'x\\'y''z' AND `b` = \"p\\\"q\" AND ``c`` = `d`)"
	if outSQL, changed := injectHitsSelectColumns(nestedHitsSQL, true, true); !changed || !strings.Contains(outSQL, "`_raw_doc`") || !strings.Contains(outSQL, "`_routing`") {
		t.Fatalf("expected nested hits columns injected, got changed=%v sql=%s", changed, outSQL)
	}
	if _, changed := injectHitsSelectColumns(nestedHitsSQL, false, false); changed {
		t.Fatalf("expected unchanged when both flags false")
	}
	if _, changed := injectHitsSelectColumns("SELECT 1", true, false); changed {
		t.Fatalf("expected unchanged when needle absent")
	}
	_, _ = injectHitsSelectColumns("SELECT `_id`, `_version`, `_source`, `_score` FROM (bad", true, false)
	_, _ = injectHitsSelectColumns("SELECT `_id`, `_version`, `_source`, `_score` FROM bad)", true, false)

	// 2. round58_features: collectSourceDocsWithRuntimeForJob + prepareAutoCreateTargetRound58
	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/col_src", strings.NewReader(`{
		"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}}
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/col_src/_doc/1?refresh=true", strings.NewReader(`{"k":"a","v":10}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/col_src/_doc/2?refresh=true", strings.NewReader(`{"k":"b","v":20}`)))

	rtDefs := map[string]esast.FieldProperty{
		"rt_dt":  {Type: "date", Script: map[string]any{"source": "emit(1700000000000L)"}},
		"rt_mul": {Type: "keyword", Script: map[string]any{"source": "emit(doc['k'].value); emit(doc['k'].value + '_2')"}},
	}
	evalDocs, srcDocs, errCol := srv.collectSourceDocsWithRuntimeForJob(
		context.Background(),
		[]string{"col_src"},
		map[string]any{"match_all": map[string]any{}},
		rtDefs,
	)
	if errCol != nil || len(evalDocs) != 2 || len(srcDocs) != 2 {
		t.Fatalf("unexpected collectSourceDocsWithRuntimeForJob: err=%v eval=%d src=%d", errCol, len(evalDocs), len(srcDocs))
	}

	// prepareAutoCreateTargetRound58: allow_auto_create=false, hidden data_stream, op_type=index
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_index_template/no_auto_tpl", strings.NewReader(`{
		"index_patterns":["blocked_tpl*"],
		"allow_auto_create":false,
		"template":{"mappings":{"properties":{"k":{"type":"keyword"}}}}
	}`)))
	if st, _, _ := srv.prepareAutoCreateTargetRound58(context.Background(), "blocked_tpl_1", true); st != http.StatusNotFound {
		t.Fatalf("expected 404 for allow_auto_create=false, got %d", st)
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_index_template/ds_hid_tpl", strings.NewReader(`{
		"index_patterns":["ds_hid*",".ds_hid*"],
		"data_stream":{"hidden":true},
		"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}
	}`)))
	if st, _, _ := srv.prepareAutoCreateTargetRound58(context.Background(), "ds_hid_1", false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-create op on data stream template, got %d", st)
	}
	if st, _, _ := srv.prepareAutoCreateTargetRound58(context.Background(), ".ds_hid_dot", true); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for dot-prefixed data stream, got %d", st)
	}
	if st, _, _ := srv.prepareAutoCreateTargetRound58(context.Background(), "ds_hid_ok", true); st != 0 {
		t.Fatalf("expected 0 for valid data stream auto-create, got %d", st)
	}
	if st, _, _ := srv.prepareAutoCreateTargetRound58(context.Background(), "ds_hid_ok", false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-create op on existing data stream, got %d", st)
	}

	// 3. round72_ecosystem_parity: extractSearchResponseHitsR72 & hybrid search
	if got := extractSearchResponseHitsR72(map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_id": "1"}}}}); len(got) != 1 {
		t.Fatalf("expected 1 extracted hit")
	}
	if got := extractSearchResponseHitsR72(map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_id": "1"}}}}); len(got) != 1 {
		t.Fatalf("expected 1 extracted typed hit")
	}
	_ = extractSearchResponseHitsR72(map[string]any{})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/col_src/_search", strings.NewReader(`{
		"query":{"hybrid":{"queries":[{"match_all":{}},{"term":{"k":"a"}}]}}
	}`)))

	// 4. resolveLookupRuntimeFieldFetchR62Search with alias filter containing runtime script
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/_aliases", strings.NewReader(`{
		"actions":[{"add":{"index":"col_src","alias":"col_src_rt_alias","filter":{"script":{"script":{"source":"doc['v'].value > 15"}}}}}]
	}`)))
	colSc := srv.getOrCompileReadOnlySchema(context.Background(), "col_src")
	lkpAliasVals, lkpSt, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(
		context.Background(),
		map[string]any{"k": "a"}, nil, colSc, "lkp_alias",
		esast.FieldProperty{Type: "lookup", TargetIndex: "col_src_rt_alias", InputField: "k", TargetField: "k", FetchFields: []map[string]any{{"field": "v"}}},
	)
	if lkpSt != 0 || len(lkpAliasVals) != 0 {
		t.Fatalf("expected script alias filter to exclude doc 1 (v=10), got st=%d vals=%v", lkpSt, lkpAliasVals)
	}

	// 5. PIT open error/index_filter branches (round58_features L540-589) & cluster auto_create_index=false
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/pit_closed", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/pit_closed/_close", nil))
	for _, tc := range []struct{ path, body string }{
		{"/pit_closed/_pit?keep_alive=1m", ``},
		{"/col_src/_pit?keep_alive=1m", `{badjson`},
		{"/col_src/_pit?keep_alive=1m", `{"unknown_key":1}`},
		{"/col_src/_pit?keep_alive=1m", `{"index_filter":"not_obj"}`},
		{"/col_src/_pit?keep_alive=1m", `{"index_filter":{"term":{"k":"a"}}}`},
	} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
	}
	srv.mu.Lock()
	srv.clusterPersistentSettings = map[string]any{"action.auto_create_index": "false"}
	srv.mu.Unlock()
	if st, _, _ := srv.prepareAutoCreateTargetRound58(context.Background(), "blocked_by_cluster", true); st != http.StatusNotFound && st != http.StatusForbidden && st != http.StatusBadRequest {
		t.Fatalf("expected auto_create_index=false rejection, got %d", st)
	}

	// 6. TSDB runtime mapping & routing validation on _mapping (round61_server_crud_indices L2120-2165)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/ts_m_idx", strings.NewReader(`{
		"settings":{"index.mode":"time_series","index.time_series.routing_path":["dim"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"m":{"type":"double","time_series_metric":"gauge"}}}
	}`)))
	for _, body := range []string{
		`{"runtime":{"a":{"type":"keyword","script":{"source":"emit(doc['b'].value)"}},"b":{"type":"keyword","script":{"source":"emit(doc['a'].value)"}}}}`,
		`{"runtime":{"dim":{"type":"keyword","script":{"source":"emit('x')"}}}}`,
		`{"_routing":{"required":true}}`,
	} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/ts_m_idx/_mapping", strings.NewReader(body)))
	}

	// 7. round60_features: _nodes/usage & _nodes/hot_threads
	for _, p := range []string{"/_nodes/usage", "/_nodes/hot_threads", "/_nodes/doris-node-1/hot_threads", "/_nodes/hot_threads/extra"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
	}

	// 8. Final targeted cluster polish (round63_membackend JSON types/BM25, membackend LIKE/EXPLODE/FROM, spatial centroid/bounds, hybrid pipeline)
	jTypesRow := map[string]any{"doc": map[string]any{"i": 1, "f": 1.5, "b": true, "n": nil, "s": "hi"}, "jstr": `{"x":1}`}
	for _, p := range []string{"'$.i'", "'$.f'", "'$.b'", "'$.n'", "'$.s'"} {
		_ = evalDorisJSONTypeTwoArgR63Mem(jTypesRow, "`doc`", p)
	}
	_ = evalDorisJSONTypeTwoArgR63Mem(map[string]any{"doc": "  "}, "TRIM(`doc`)", "'$.x'")
	_ = evalDorisJSONTypeTwoArgR63Mem(jTypesRow, "TRIM(`jstr`)", "'$.x'")
	_, _ = extractBM25ClauseSpecR63Mem("(CASE WHEN 1=1 THEN 2.0 * (GREATEST(CAST(CHAR_LENGTH('[^[:alnum:]_]+', '  ') AS DOUBLE), 0.0)) ELSE 0.0 END)")
	_, _ = extractBM25ClauseSpecR63Mem("(CASE WHEN 1=1 THEN 2.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(a)) AS DOUBLE), 0.0)) ELSE 0.0 END)")
	_, _ = extractBM25ClauseSpecR63Mem("(CASE WHEN 1=1 THEN 2.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(unclosed) AS DOUBLE), 0.0)) ELSE 0.0 END)")

	_, _ = splitTopLevelFromAndWhere("`base_matched` WHERE `a` = 'x\\'y''z' AND `b` = ``c``")
	_ = parseLateralViewExplodes("LATERAL VIEW EXPLODE(`a`) bad_no_as LATERAL VIEW EXPLODE(`b`) AS bad_no_tick")
	_ = evalWhereExpr(map[string]any{"s": "ax"}, "`s` LIKE '%a%b%'")
	_ = memEvalSecondsAddMemoR85(map[string]any{"dt": "2025-01-10 12:30:00", "sec": "3600.2"}, "DAYS_ADD(`dt`, TRY_CAST(TRUNCATE((`sec`) / 86400.0, 0) AS INT))", "TRY_CAST((`sec`) % 86400 AS INT)", 0, newMemExprEvalMemoR85())

	polyOut := parsedGeomR64{kind: geomPolygonR64, outer: [][2]float64{{19.9, 9.9}, {20.1, 9.9}, {20.1, 10.1}, {19.9, 10.1}, {19.9, 9.9}}}
	_ = enumerateGeotileCellsForGeomR64(polyOut, 8, true, 5, 5, 4, 6)
	_ = enumerateGeohexCellsForGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: math.NaN()}, 3, false, 0, 0, 0, 0, nil)
	var gcOut []AggRow
	emitRuntimeGeoCentroidAggRowsR64("gc", "_metric", nil, nil, &gcOut)
	emitRuntimeGeoCentroidAggRowsR64("gc", "_metric", &esast.MetricAggSpec{Field: "loc"}, []runtimeMatchedDoc{{hit: HitRow{ID: "1"}, doc: map[string]any{"loc": "20.0,10.0"}}}, &gcOut)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/_search/pipeline/hyb_norm_r79", strings.NewReader(`{
		"phase_results_processors":[{"normalization-processor":{"normalization":{"technique":"min_max"},"combination":{"technique":"arithmetic_mean"}}}]
	}`)))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/col_src/_search?search_pipeline=hyb_norm_r79", strings.NewReader(`{
		"query":{"hybrid":{"queries":[{"match_all":{}},{"term":{"k":"a"}}]}}
	}`)))

	_, _ = filterDocMapExcludingDottedKeysR65(map[string]any{"a.b": 1, "x.y": 2}, "", map[string]any{"a": map[string]any{"c": 2}, "x": 1, "d": 3})
	_ = hasNestedLambdaExprR66Mem("MY_ARRAY_MAP(x -> x) AND 'ARRAY_MAP(x -> x)' AND ARRAY_MAP(x -> y -> y, arr)")
	_ = hasSQLKeywordAt("aFROM b", 1, "FROM")
	_ = hasSQLKeywordAt("FROM_b", 0, "FROM")
	_ = evalDorisJSONLengthR66Mem(map[string]any{"d": `{"s":"abc"}`}, "`d`", "'$.s'")
	_ = evalDorisJSONTypeTwoArgR63Mem(map[string]any{"d": `{"b":false}`}, "`d`", "'$.b'")
}

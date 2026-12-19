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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doReqWithStatusR77A(t *testing.T, srv *Server, method, path, body string, p *securityPrincipalR67) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if p != nil {
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), p))
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

type failingGetDocBackendR77A struct {
	*MemoryBackend
	getDocErr   error
	overrideHit *HitRow
}

func (b *failingGetDocBackendR77A) GetDocByID(ctx context.Context, db, table, docID string) (*HitRow, bool, error) {
	if b.getDocErr != nil {
		return nil, false, b.getDocErr
	}
	if b.overrideHit != nil {
		return b.overrideHit, true, nil
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, docID)
}

func TestRound77Cov_TopupA_ESQLParseComparison(t *testing.T) {
	t.Parallel()

	row := map[string]any{
		"name":    "alpha_1",
		"num":     int64(10),
		"nilval":  nil,
		"arr":     []any{int64(1), int64(5), int64(10)},
		"empty":   []any{},
		"strarr":  []any{"x", "y"},
		"missing": nil,
	}

	// IS NULL / IS NOT NULL
	if got := evalESQLExpr("nilval IS NULL", row); got != true {
		t.Fatalf("nilval IS NULL = %v, want true", got)
	}
	if got := evalESQLExpr("name IS NULL", row); got != false {
		t.Fatalf("name IS NULL = %v, want false", got)
	}
	if got := evalESQLExpr("name IS NOT NULL", row); got != true {
		t.Fatalf("name IS NOT NULL = %v, want true", got)
	}
	if got := evalESQLExpr("nilval IS NOT NULL", row); got != false {
		t.Fatalf("nilval IS NOT NULL = %v, want false", got)
	}
	// Non-literal token after IS (covers fallback matchIdentCI("NULL"))
	pCustom := &esqlParser{
		toks: []esqlTok{
			{kind: esqlTokIdent, str: "name"},
			{kind: esqlTokIdent, str: "IS"},
			{kind: esqlTokIdent, str: "NULL"},
		},
		row: row,
	}
	if got := pCustom.parseComparison(); got != false {
		t.Fatalf("custom IS NULL = %v, want false", got)
	}

	// IN / NOT IN
	if got := evalESQLExpr("num IN (5, 10, 15)", row); got != true {
		t.Fatalf("num IN = %v, want true", got)
	}
	if got := evalESQLExpr("num IN (1, 2)", row); got != false {
		t.Fatalf("num IN miss = %v, want false", got)
	}
	if got := evalESQLExpr("num NOT IN (1, 2)", row); got != true {
		t.Fatalf("num NOT IN hit = %v, want true", got)
	}
	if got := evalESQLExpr("num NOT IN (10, 20)", row); got != false {
		t.Fatalf("num NOT IN miss = %v, want false", got)
	}
	if got := evalESQLExpr("nilval IN (1, 2)", row); got != nil {
		t.Fatalf("nilval IN = %v, want nil (3VL)", got)
	}

	// LIKE / NOT LIKE / RLIKE / NOT RLIKE
	if got := evalESQLExpr(`name LIKE "alpha%"`, row); got != true {
		t.Fatalf("LIKE = %v, want true", got)
	}
	if got := evalESQLExpr(`nilval LIKE "a%"`, row); got != nil {
		t.Fatalf("nilval LIKE = %v, want nil (3VL)", got)
	}
	if got := evalESQLExpr(`name NOT LIKE "beta%"`, row); got != true {
		t.Fatalf("NOT LIKE = %v, want true", got)
	}
	if got := evalESQLExpr(`name NOT LIKE "alpha%"`, row); got != false {
		t.Fatalf("NOT LIKE miss = %v, want false", got)
	}
	if got := evalESQLExpr(`name RLIKE "alpha_[0-9]+"`, row); got != true {
		t.Fatalf("RLIKE = %v, want true", got)
	}
	if got := evalESQLExpr(`nilval RLIKE ".*"`, row); got != nil {
		t.Fatalf("nilval RLIKE = %v, want nil (3VL)", got)
	}
	if got := evalESQLExpr(`name NOT RLIKE "^beta"`, row); got != true {
		t.Fatalf("NOT RLIKE = %v, want true", got)
	}
	if got := evalESQLExpr(`nilval NOT RLIKE "^beta"`, row); got != nil {
		t.Fatalf("nilval NOT RLIKE = %v, want nil (3VL)", got)
	}
	// NOT followed by unrelated token after parseAddSub restores savedPos
	if got := evalESQLExpr("num NOT foo", row); got != int64(10) {
		t.Fatalf("num NOT foo = %v, want 10", got)
	}

	// Scalar comparisons: !=, <, <=, >, >=, =~, !~, ==
	for _, tc := range []struct {
		expr string
		want any
	}{
		{"num != 5", true},
		{"num < 20", true},
		{"num <= 10", true},
		{"num > 2", true},
		{"num >= 10", true},
		{`name =~ "ALPHA_1"`, true},
		{`name !~ "BETA"`, true},
		{"num == 10", true},
		// Array comparisons
		{"arr == 5", true},
		{"arr == 99", false},
		{"empty == 5", nil},
		{"5 == arr", true},
		{"99 == arr", false},
		{"5 == empty", nil},
	} {
		if got := evalESQLExpr(tc.expr, row); got != tc.want {
			t.Fatalf("%s = %v (%T), want %v (%T)", tc.expr, got, got, tc.want, tc.want)
		}
	}

	// Parse && and ! / NOT edge cases and unary - nil / depth abort
	if got := evalESQLExpr("num > 5 && num < 20", row); got != true {
		t.Fatalf("&& = %v, want true", got)
	}
	if got := evalESQLExpr("NOT nilval", row); got != nil {
		t.Fatalf("NOT nilval = %v, want nil (3VL)", got)
	}
	if got := evalESQLExpr("-nilval", row); got != nil {
		t.Fatalf("-nilval = %v, want nil", got)
	}
	pDeep := &esqlParser{toks: tokenizeESQLExpr("-1"), depth: maxExprDepthR74 + 1}
	if got := pDeep.parseUnary(); got != nil {
		t.Fatalf("deep parseUnary = %v, want nil", got)
	}
	pDeepNot := &esqlParser{toks: tokenizeESQLExpr("NOT true"), aborted: true}
	if got := pDeepNot.parseNot(); got != nil {
		t.Fatalf("aborted parseNot = %v, want nil", got)
	}
}

func TestRound77Cov_TopupA_ExecuteESQLQueryEngine(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	doJSON(t, srv, http.MethodPut, "/r77_esql_dyn", `{}`)
	doJSON(t, srv, http.MethodPost, "/r77_esql_dyn/_doc/1?refresh=true", `{"msg":"hello world","code":200,"tags":["a","b"],"host":"h1","port":80}`)
	doJSON(t, srv, http.MethodPost, "/r77_esql_dyn/_doc/2?refresh=true", `{"msg":"hello world","code":200,"tags":["a","b"],"host":"h1","port":80}`)
	doJSON(t, srv, http.MethodPost, "/r77_esql_dyn/_doc/3?refresh=true", `{"msg":"bye","code":404,"host":"h2","port":443}`)
	doJSON(t, srv, http.MethodPost, "/r77_esql_dyn/_doc/4?refresh=true", `{"msg":null,"code":500,"host":"h3"}`)

	doJSON(t, srv, http.MethodPut, "/r77_esql_mapped", `{
		"mappings": {
			"properties": {
				"msg": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"cnt": {"type": "aggregate_metric_double", "metrics": ["min", "max", "sum", "value_count"], "default_metric": "sum"},
				"geo": {"type": "geo_point"},
				"grp": {"type": "keyword"},
				"val": {"type": "long"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPost, "/r77_esql_mapped/_doc/1?refresh=true", `{"msg":"hi","grp":"g1","val":10}`)
	doJSON(t, srv, http.MethodPost, "/r77_esql_mapped/_doc/2?refresh=true", `{"msg":"yo","grp":"g2","val":20}`)

	// Multi-index with conflicting field type for ambiguous column check
	doJSON(t, srv, http.MethodPut, "/r77_esql_ambig_a", `{"mappings":{"properties":{"amb":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPut, "/r77_esql_ambig_b", `{"mappings":{"properties":{"amb":{"type":"long"}}}}`)
	doJSON(t, srv, http.MethodPost, "/r77_esql_ambig_a/_doc/1?refresh=true", `{"amb":"x"}`)
	doJSON(t, srv, http.MethodPost, "/r77_esql_ambig_b/_doc/1?refresh=true", `{"amb":42}`)

	// 1. ROW with trailing comma, single-element array expression, format=txt with null, keep_alive clamping
	rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/_query?format=txt", `{
		"query": "ROW a = 1, SPLIT(\"solo\", \",\"), b = NULL, ",
		"keep_alive": "365d",
		"drop_null_columns": false
	}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "col_2") {
		t.Fatalf("ROW txt failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Closed index STATS pushdown error (hits code >= 400 in executeCompositeSearchPagesR73)
	doJSON(t, srv, http.MethodPut, "/r77_esql_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPost, "/r77_esql_closed/_close", `{}`)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"FROM r77_esql_closed | STATS COUNT(*)"}`, nil)
	if rec.Code < 400 {
		t.Fatalf("expected >=400 on closed index STATS, got %d: %s", rec.Code, rec.Body.String())
	}

	// Unmapped index with a doc loaded directly into Doris/MemoryBackend (hits 5359-5377 & 5655-5691)
	doJSON(t, srv, http.MethodPut, "/r77_esql_nomap", `{}`)
	srv.mu.RLock()
	nomapTbl := srv.indices["r77_esql_nomap"].DorisTable
	srv.mu.RUnlock()
	if err := srv.streamLoad(context.Background(), nomapTbl, []byte(`{"id":"1","version":1,"_source":{"dyn_k":"v1","dyn_n":7,"dyn_arr":["only1"]}}`+"\n"), true); err != nil {
		t.Fatalf("streamLoad nomap failed: %v", err)
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"FROM r77_esql_nomap | STATS c = COUNT(*) BY dyn_k"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("FROM nomap STATS failed (%d): %s", rec.Code, rec.Body.String())
	}

	// DEDUP 2 CONSECUTIVE=true with 3 consecutive matching rows (hits 5863-5866)
	doJSON(t, srv, http.MethodPost, "/r77_esql_dyn/_doc/5?refresh=true", `{"msg":"x","code":200,"host":"h1","port":80}`)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"FROM r77_esql_dyn | SORT host ASC | DEDUP 2 CONSECUTIVE=true host"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DEDUP 2 CONSECUTIVE failed (%d): %s", rec.Code, rec.Body.String())
	}

	// STATS WHERE on bare counter field (hits 5532-5535)
	doJSON(t, srv, http.MethodPut, "/r77_esql_ts", `{
		"settings":{"index.mode":"time_series","index.routing_path":["dim"]},
		"mappings":{"properties":{"dim":{"type":"keyword","time_series_dimension":true},"ts_cnt":{"type":"long","time_series_metric":"counter"}}}
	}`)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"FROM r77_esql_ts | STATS COUNT(*) WHERE ts_cnt > 0"}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bare counter in STATS WHERE, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Invalid keep_alive in body
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{
		"query": "ROW x = 1",
		"keep_alive": "not-a-duration"
	}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid keep_alive, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Too many stages (> maxESQLStagesR73)
	manyStages := "ROW a = 1" + strings.Repeat(" | EVAL a = a + 1", maxESQLStagesR73+2)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", fmt.Sprintf(`{"query":%q}`, manyStages), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for excessive stages, got %d", rec.Code)
	}

	// 4. FROM dynamic (unmapped) index + METADATA _ignored + SORT + DEDUP CONSECUTIVE + KEEP + DROP + RENAME
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query?format=csv", `{
		"query": "FROM r77_esql_dyn METADATA _ignored, _id | SORT host ASC | DEDUP 1 CONSECUTIVE=true host, code | RENAME '' AS skip_me, host AS host_name | DROP port | KEEP host_name, code, _ignored"
	}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "host_name") {
		t.Fatalf("FROM dyn csv failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 5. DEDUP with no key fields -> 400
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"ROW a = 1 | DEDUP 2"}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for DEDUP without fields, got %d", rec.Code)
	}

	// 6. STATS pushdown error on nonexistent index (code >= 400 in executeCompositeSearchPagesR73)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"FROM r77_missing_esql_idx | STATS c = COUNT(*)"}`, nil)
	if rec.Code < 400 {
		t.Fatalf("expected >=400 for missing index STATS, got %d: %s", rec.Code, rec.Body.String())
	}

	// 7. STATS validation errors & ambiguous column branches + BY trailing comma / dynamic type inference
	for _, q := range []string{
		`FROM r77_esql_ambig_* | STATS COUNT(*) WHERE amb == "x"`,
		`FROM r77_esql_ambig_* | EVAL x = amb`,
		`FROM r77_esql_mapped | STATS VALUES(geo)`,
		`FROM r77_esql_mapped | STATS SUM(cnt)`,
		`FROM r77_esql_mapped | STATS COUNT(*) BY unknown_col`,
	} {
		rBad := doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", fmt.Sprintf(`{"query":%q}`, q), nil)
		if rBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %q, got %d: %s", q, rBad.Code, rBad.Body.String())
		}
	}

	// Non-pushed STATS (after EVAL) with trailing comma in agg & BY, plus BY column without static type
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{
		"query": "FROM r77_esql_dyn | EVAL tag = COALESCE(host, \"none\") | STATS c = COUNT(*), BY tag, "
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("non-pushed STATS failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 8. Ambiguous field in FROM raw row + SORT on missing @ field + ambiguous field
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"FROM r77_esql_ambig_* | SORT @missing"}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SORT @missing, got %d", rec.Code)
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"FROM r77_esql_ambig_* | SORT amb"}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SORT ambiguous, got %d", rec.Code)
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"FROM r77_esql_ambig_* | KEEP amb"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("FROM ambiguous KEEP failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 9. Implicit limit truncation (> 1000 rows without explicit LIMIT) via direct executeESQLQueryEngine with 1005-item MV_EXPAND
	// Build a ROW with 1005 comma elements or MV_EXPAND on SPLIT
	elems := make([]string, 1005)
	for i := range elems {
		elems[i] = "x"
	}
	bigStr := strings.Join(elems, ",")
	bigBody, _ := json.Marshal(map[string]any{
		"query": fmt.Sprintf(`ROW s = SPLIT(%q, ",") | MV_EXPAND s`, bigStr),
	})
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", string(bigBody), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("MV_EXPAND 1005 rows failed (%d): %s", rec.Code, rec.Body.String())
	}
	var outBig map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &outBig)
	if vals, ok := outBig["values"].([]any); !ok || len(vals) != 1000 {
		t.Fatalf("expected implicit limit 1000 rows, got %d", len(vals))
	}

	// 10. Principal ES|QL async quota exhaustion (non-admin)
	srv.mu.Lock()
	srv.securityRoles["esql_user_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []string{"*"}, "privileges": []string{"read"}}},
	}
	srv.mu.Unlock()
	userP := &securityPrincipalR67{username: "esql_u1", roles: []string{"esql_user_role"}, authType: "basic"}
	for i := 0; i < maxESQLAsyncPerPrincipalR74; i++ {
		rQ := doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"ROW a = 1"}`, userP)
		if rQ.Code != http.StatusOK {
			t.Fatalf("async query %d failed (%d): %s", i, rQ.Code, rQ.Body.String())
		}
	}
	rOver := doReqWithStatusR77A(t, srv, http.MethodPost, "/_query", `{"query":"ROW a = 1"}`, userP)
	if rOver.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on ES|QL async quota, got %d: %s", rOver.Code, rOver.Body.String())
	}
}

func TestRound77Cov_TopupA_SQLExprAndQueryEngine(t *testing.T) {
	t.Parallel()

	// Part A: direct evalSQLExprOnRowDepthR74 edge cases
	grp := []map[string]any{
		{"x": int64(2), "txt": "hello world"},
		{"x": int64(4), "txt": "foo bar"},
	}
	row := map[string]any{"x": int64(2), "txt": "hello world", "s": "abc"}

	if got := evalSQLExprOnRowDepthR74(&sqlCaseExpr{whens: []sqlCaseWhen{{cond: &sqlLitExpr{val: false}, result: &sqlLitExpr{val: 1}}}}, row, nil, 0); got != nil {
		t.Fatalf("CASE without matching WHEN/ELSE = %v, want nil", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlCaseExpr{whens: []sqlCaseWhen{{cond: &sqlLitExpr{val: false}, result: &sqlLitExpr{val: 1}}}, elseExpr: &sqlLitExpr{val: "fallback"}}, row, nil, 0); got != "fallback" {
		t.Fatalf("CASE ELSE = %v, want fallback", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlBinaryExpr{op: "+", left: &sqlColExpr{name: "s"}, right: &sqlLitExpr{val: 1}}, row, nil, 0); got != nil {
		t.Fatalf("non-numeric + = %v, want nil", got)
	}
	for _, zeroArgFn := range []string{"SUM", "AVG", "STDDEV_POP", "VAR_POP", "PERCENTILE", "MIN", "MAX"} {
		if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: zeroArgFn}, row, grp, 0); got != nil {
			t.Fatalf("%s() 0-arg = %v, want nil", zeroArgFn, got)
		}
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "VAR_POP", args: []sqlExpr{&sqlColExpr{name: "x"}}}, row, grp, 0); got != 1.0 {
		t.Fatalf("VAR_POP = %v, want 1.0", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "STDDEV_POP", args: []sqlExpr{&sqlColExpr{name: "x"}}}, row, grp, 0); got != 1.0 {
		t.Fatalf("STDDEV_POP = %v, want 1.0", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "PERCENTILE", args: []sqlExpr{&sqlColExpr{name: "x"}, &sqlLitExpr{val: 50}}}, row, grp, 0); got != 3.0 {
		t.Fatalf("PERCENTILE(x, 50) = %v, want 3.0", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "PERCENTILE", args: []sqlExpr{&sqlColExpr{name: "x"}, &sqlLitExpr{val: 150}}}, row, grp, 0); got != nil {
		t.Fatalf("PERCENTILE(x, 150) = %v, want nil", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "PERCENTILE", args: []sqlExpr{&sqlColExpr{name: "s"}, &sqlLitExpr{val: 50}}}, row, grp, 0); got != nil {
		t.Fatalf("PERCENTILE(s, 50) = %v, want nil", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "MATCH", args: []sqlExpr{&sqlLitExpr{val: "hello"}}}, row, nil, 0); got != true {
		t.Fatalf("MATCH(hello) = %v, want true", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "MATCH", args: []sqlExpr{&sqlLitExpr{val: nil}}}, row, nil, 0); got != false {
		t.Fatalf("MATCH(nil) = %v, want false", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "MATCH"}, row, nil, 0); got != false {
		t.Fatalf("MATCH() = %v, want false", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "QUERY", args: []sqlExpr{&sqlLitExpr{val: nil}}}, row, nil, 0); got != false {
		t.Fatalf("QUERY(nil) = %v, want false", got)
	}
	if got := evalSQLExprOnRowDepthR74(&sqlFuncExpr{name: "QUERY"}, row, nil, 0); got != false {
		t.Fatalf("QUERY() = %v, want false", got)
	}
	// Unknown sqlExpr implementation
	type unknownExpr struct{ sqlExpr }
	if got := evalSQLExprOnRowDepthR74(unknownExpr{}, row, nil, 0); got != nil {
		t.Fatalf("unknownExpr = %v, want nil", got)
	}

	// Part B: handleSQLQueryRound57 end-to-end branches
	srv, _ := newTestServer()
	doJSON(t, srv, http.MethodPut, "/r77_sql_idx", `{
		"mappings": {
			"properties": {
				"dept": {"type": "keyword"},
				"salary": {"type": "double"},
				"bonus": {"type": "double"},
				"bio": {"type": "text"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPost, "/r77_sql_idx/_doc/1?refresh=true", `{"dept":"eng","salary":100,"bonus":10,"bio":"Go developer"}`)
	doJSON(t, srv, http.MethodPost, "/r77_sql_idx/_doc/2?refresh=true", `{"dept":"eng","salary":200,"bonus":20,"bio":"Rust developer"}`)
	doJSON(t, srv, http.MethodPost, "/r77_sql_idx/_doc/3?refresh=true", `{"dept":"sales","salary":50,"bonus":null,"bio":"Account exec"}`)
	doJSON(t, srv, http.MethodPost, "/r77_sql_idx/_doc/4?refresh=true", `{"dept":"ops","salary":80,"bonus":null,"bio":"SRE"}`)

	doJSON(t, srv, http.MethodPut, "/r77_sql_idx2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	// Register data stream + overlapping alias + empty alias for SHOW TABLES & DESCRIBE wildcard
	srv.mu.Lock()
	srv.dataStreams["r77_ds_sql"] = map[string]any{"indices": []any{map[string]any{"index_name": "r77_sql_idx"}}}
	srv.dataStreams["r77_ds_nil"] = nil
	srv.dataStreams["r77_sql_idx2"] = map[string]any{"indices": []any{}} // overlaps s.indices
	srv.aliases["r77_al_sql"] = []string{"r77_sql_idx"}
	srv.aliases["r77_al_empty"] = []string{}
	srv.aliases["r77_ds_sql"] = []string{"r77_sql_idx"}   // overlaps dataStreams
	srv.aliases["r77_sql_idx2"] = []string{"r77_sql_idx"} // overlaps indices
	srv.sqlAsyncSearches = map[string]map[string]any{
		"nil_entry": nil,
		"expired":   {"__expiration_ms": int64(1)},
	}
	srv.mu.Unlock()

	// DESCRIBE wildcard matching dataStream
	rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{"query":"DESCRIBE r77_ds_*"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DESCRIBE r77_ds_* failed (%d): %s", rec.Code, rec.Body.String())
	}

	// SHOW TABLES covering dataStreams, aliases, overlaps
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{"query":"SHOW TABLES"}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "r77_al_sql") {
		t.Fatalf("SHOW TABLES failed (%d): %s", rec.Code, rec.Body.String())
	}

	// SELECT grouped pushdown error on nonexistent index (code >= 400)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{"query":"SELECT COUNT(*) FROM r77_missing_sql_idx"}`, nil)
	if rec.Code < 400 {
		t.Fatalf("expected >=400 on missing index SQL grouped, got %d", rec.Code)
	}

	// Non-pushed grouped query with GROUP BY + HAVING + ORDER BY + OFFSET + LIMIT + format=csv
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql?format=csv", `{
		"query": "SELECT LOWER(dept) AS d, VAR_POP(salary+0) AS vp, PERCENTILE(salary+0, 50) AS p50 FROM r77_sql_idx GROUP BY LOWER(dept) HAVING COUNT(*) >= 1 ORDER BY bonus ASC, p50 DESC"
	}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "eng") {
		t.Fatalf("non-pushed grouped CSV failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Non-pushed grouped query without GROUP BY (len(stmt.groupBy) == 0) + HAVING false (on both non-empty and empty index)
	doJSON(t, srv, http.MethodPut, "/r77_sql_empty", `{"mappings":{"properties":{"salary":{"type":"double"}}}}`)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{
		"query": "SELECT STDDEV_POP(salary+0) FROM r77_sql_idx HAVING COUNT(*) < 0"
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("non-pushed ungrouped HAVING failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{
		"query": "SELECT STDDEV_POP(salary+0) FROM r77_sql_empty"
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("non-pushed ungrouped empty index failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Ungrouped SELECT with non-pushed WHERE + LIMIT (hits 3219-3221)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{
		"query": "SELECT dept FROM r77_sql_idx WHERE LOWER(dept) = 'eng' LIMIT 1"
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("SELECT non-pushed WHERE LIMIT 1 failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Ungrouped SELECT with ORDER BY where two rows have nil bonus, OFFSET >= len, LIMIT
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{
		"query": "SELECT dept, bonus FROM r77_sql_idx ORDER BY bonus ASC LIMIT 2 OFFSET 1"
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ORDER BY nil + OFFSET/LIMIT failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{
		"query": "SELECT dept FROM r77_sql_idx OFFSET 99"
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("OFFSET 99 failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Grouped pushdown with metricVals alias + ORDER BY COUNT(*)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{
		"query": "SELECT dept, COUNT(*) AS cnt FROM r77_sql_idx GROUP BY dept ORDER BY COUNT(*) DESC"
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("grouped pushdown ORDER BY COUNT(*) failed (%d): %s", rec.Code, rec.Body.String())
	}

	// FLS-active SQL query with missing index + unauthenticated security check + session quota
	srv.mu.Lock()
	srv.securityUsers["sql_fls_u"] = map[string]any{"roles": []string{"sql_fls_role"}}
	srv.securityRoles["sql_fls_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []string{"*"},
				"privileges": []string{"read"},
				"field_security": map[string]any{
					"grant": []string{"dept", "salary"},
				},
			},
		},
	}
	srv.mu.Unlock()
	flsP := &securityPrincipalR67{username: "sql_fls_u", roles: []string{"sql_fls_role"}, authType: "basic"}

	// Unauthenticated request when auth is configured -> 401
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{"query":"SELECT dept FROM r77_sql_idx"}`, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated SQL, got %d: %s", rec.Code, rec.Body.String())
	}

	// FLS-active SELECT * on missing index (hits sqlTargets == 0 fallback) and on real index with post-redact filter
	_ = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{"query":"SELECT * FROM r77_sql_missing"}`, flsP)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{
		"query": "SELECT * FROM r77_sql_idx",
		"filter": {"term": {"dept": "eng"}}
	}`, flsP)
	if rec.Code != http.StatusOK {
		t.Fatalf("FLS SQL with filter failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Exhaust sql_async principal quota (reset prior anonymous queries so global 256-cap eviction never drops a flsP entry)
	srv.mu.Lock()
	clear(srv.sqlAsyncSearches)
	srv.mu.Unlock()
	for i := 0; i < maxActiveSessionsPerPrincipalR73; i++ {
		_ = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{"query":"SELECT 1"}`, flsP)
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql", `{"query":"SELECT 1"}`, flsP)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on sql_async quota, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRound77Cov_TopupA_EnrichProcessorAndExplainDoc(t *testing.T) {
	t.Parallel()

	// Part A: executeEnrichProcessor branches
	srv, _ := newTestServer()
	doJSON(t, srv, http.MethodPut, "/r77_enr_range", `{
		"mappings": {
			"properties": {
				"range": {"type": "integer_range"},
				"val": {"type": "keyword"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPost, "/r77_enr_range/_doc/1?refresh=true", `{"range":{"gte":10,"lte":20},"val":"in_band"}`)

	doJSON(t, srv, http.MethodPut, "/r77_enr_geo", `{
		"mappings": {
			"properties": {
				"loc": {"type": "geo_shape"},
				"city": {"type": "keyword"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPost, "/r77_enr_geo/_doc/1?refresh=true", `{"loc":"POINT (10 20)","city":"GeoCity"}`)

	doJSON(t, srv, http.MethodPut, "/r77_enr_exact", `{
		"mappings": {
			"properties": {
				"code": {"type": "long"},
				"msg": {"type": "text"},
				"label": {"type": "keyword"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPost, "/r77_enr_exact/_doc/1?refresh=true", `{"code":42,"msg":"Hello World","label":"forty-two"}`)

	srv.mu.Lock()
	srv.enrichPolicies = map[string]map[string]any{
		"pol_range_live": {
			"range": map[string]any{
				"indices":       []any{"", "r77_enr_missing", "r77_enr_range", "r77_enr_range"},
				"match_field":   "range",
				"enrich_fields": []any{"", "val"},
			},
		},
		"pol_geo_live": {
			"geo_match": map[string]any{
				"indices":       []any{"r77_enr_geo"},
				"match_field":   "loc",
				"enrich_fields": []any{"city"},
			},
		},
		"pol_exact_live": {
			"match": map[string]any{
				"indices":       []any{"r77_enr_exact"},
				"match_field":   "msg",
				"enrich_fields": []any{"label"},
			},
		},
		"pol_wild_live": {
			"match": map[string]any{
				"indices":       []any{"r77_enr_*"},
				"match_field":   "code",
				"enrich_fields": []any{"label"},
			},
		},
	}
	srv.mu.Unlock()

	docRange := map[string]any{"n": 15}
	if ok, err := executeEnrichProcessor(srv, docRange, map[string]any{
		"policy_name":  "pol_range_live",
		"field":        "n",
		"target_field": "enriched",
		"max_matches":  2,
	}); err != nil || !ok {
		t.Fatalf("live range enrich failed: ok=%v err=%v doc=%v", ok, err, docRange)
	}

	docGeo := map[string]any{"pt": "POINT (10 20)"}
	if ok, err := executeEnrichProcessor(srv, docGeo, map[string]any{
		"policy_name":  "pol_geo_live",
		"field":        "pt",
		"target_field": "geo_out",
	}); err != nil || !ok {
		t.Fatalf("live geo enrich failed: ok=%v err=%v doc=%v", ok, err, docGeo)
	}

	// Exact match with text phrase "Hello World" misses term query -> hits scan fallback (5486-5494)
	docExact := map[string]any{"k": "Hello World"}
	if ok, err := executeEnrichProcessor(srv, docExact, map[string]any{
		"policy_name":  "pol_exact_live",
		"field":        "k",
		"target_field": "exact_out",
	}); err != nil || !ok {
		t.Fatalf("live exact fallback enrich failed: ok=%v err=%v doc=%v", ok, err, docExact)
	}

	// entries + max_matches truncation when multiple matchKeys hit
	docMulti := map[string]any{"keys": []any{"a", "b"}}
	if ok, err := executeEnrichProcessor(srv, docMulti, map[string]any{
		"field":        "keys",
		"target_field": "out",
		"max_matches":  1,
		"entries": map[string]any{
			"a": map[string]any{"v": 1},
			"b": map[string]any{"v": 2},
		},
	}); err != nil || !ok {
		t.Fatalf("entries max_matches failed: ok=%v err=%v", ok, err)
	}

	// Auth configured -> unauthenticated enrich fails RBAC
	srv.mu.Lock()
	srv.securityUsers["deny_u"] = map[string]any{"roles": []string{"enr_deny"}}
	srv.securityRoles["enr_deny"] = map[string]any{"indices": []any{}}
	srv.mu.Unlock()
	if _, err := executeEnrichProcessor(srv, map[string]any{"n": 15}, map[string]any{
		"policy_name":  "pol_range_live",
		"field":        "n",
		"target_field": "enriched",
	}); err == nil {
		t.Fatal("expected RBAC error on unauthenticated enrich when auth configured")
	}
	denyP := &securityPrincipalR67{username: "deny_u", roles: []string{"enr_deny"}, authType: "basic"}
	if _, err := executeEnrichProcessor(srv, map[string]any{
		"n":                      15,
		"__internal_ingest_orig": map[string]any{"_security_principal": denyP},
	}, map[string]any{
		"policy_name":  "pol_range_live",
		"field":        "n",
		"target_field": "enriched",
	}); err == nil {
		t.Fatal("expected RBAC error for denied principal")
	}
	// Wildcard policy with denied principal filters targets to 0 without error (hits 5364-5366)
	_, _ = executeEnrichProcessor(srv, map[string]any{
		"n":                      42,
		"__internal_ingest_orig": map[string]any{"_security_principal": denyP},
	}, map[string]any{
		"policy_name":  "pol_wild_live",
		"field":        "n",
		"target_field": "enriched",
	})

	// Part B: handleExplainDoc branches
	srv2, _ := newTestServer()
	doJSON(t, srv2, http.MethodPut, "/r77_exp_idx", `{
		"mappings": {
			"properties": {
				"title": {"type": "text"},
				"tag": {"type": "keyword"},
				"score_num": {"type": "double"}
			}
		}
	}`)
	doJSON(t, srv2, http.MethodPost, "/r77_exp_idx/_doc/1?refresh=true", `{"title":"alpha beta","tag":"t1","score_num":5}`)
	doJSON(t, srv2, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r77_exp_idx","alias":"r77_exp_alias","filter":{"term":{"tag":"t1"}}}}]}`)

	// script_score via alias (hits origQuery.ScriptScore != nil branch + min_score failure)
	rec := doReqWithStatusR77A(t, srv2, http.MethodPost, "/r77_exp_alias/_explain/1", `{
		"query": {
			"script_score": {
				"query": {"term": {"tag": "t1"}},
				"script": {"source": "doc['score_num'].value * 2"},
				"min_score": 100.0
			}
		}
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("explain script_score min_score failed (%d): %s", rec.Code, rec.Body.String())
	}

	// function_score with Query==nil, min_score failure, and _source=false + stored_fields=_none_
	rec = doReqWithStatusR77A(t, srv2, http.MethodPost, "/r77_exp_idx/_explain/1?_source=false&stored_fields=_none_,title", `{
		"query": {
			"function_score": {
				"functions": [{"weight": 2.0}],
				"min_score": 10.0
			}
		}
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("explain function_score min_score failed (%d): %s", rec.Code, rec.Body.String())
	}

	// function_score with invalid negative script_score result -> error status from evalAndValidateSearchScriptScoreWithServerR77
	rec = doReqWithStatusR77A(t, srv2, http.MethodPost, "/r77_exp_idx/_explain/1", `{
		"query": {
			"function_score": {
				"query": {"match_all": {}},
				"functions": [{"script_score": {"script": {"source": "return -1.0;"}}}]
			}
		}
	}`, nil)
	if rec.Code < 400 {
		t.Fatalf("expected >=400 for bad script_score in explain, got %d: %s", rec.Code, rec.Body.String())
	}

	// Alias wrapping single term query (nil origQuery -> effQuery single term description) + invalid URI search param
	rec = doReqWithStatusR77A(t, srv2, http.MethodPost, "/r77_exp_alias/_explain/1", `{}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("explain alias empty body failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReqWithStatusR77A(t, srv2, http.MethodPost, "/r77_exp_alias/_explain/1?_source_includes=nonexistent", `{
		"query": {"function_score": {"functions": [{"weight": 2.0}]}}
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("explain alias function_score failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReqWithStatusR77A(t, srv2, http.MethodGet, "/r77_exp_idx/_explain/1?lenient=notabool", "", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid lenient param, got %d", rec.Code)
	}

	// RBAC forbidden on _explain
	srv2.mu.Lock()
	srv2.securityRoles["exp_deny"] = map[string]any{"indices": []any{}}
	srv2.mu.Unlock()
	expDenyP := &securityPrincipalR67{username: "exp_u", roles: []string{"exp_deny"}, authType: "basic"}
	rec = doReqWithStatusR77A(t, srv2, http.MethodPost, "/r77_exp_idx/_explain/1", `{"query":{"match_all":{}}}`, expDenyP)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on _explain RBAC deny, got %d", rec.Code)
	}

	// Direct handleExplainDoc with empty/null _source and version <= 0 on script_score
	memFail := NewMemoryBackend(false)
	failBackend := &failingGetDocBackendR77A{
		MemoryBackend: memFail,
		overrideHit:   &HitRow{ID: "1", Version: 0, Source: []byte("null")},
	}
	srv3 := NewServer("es_compat", failBackend, transpiler.TranspilerOptions{})
	doJSON(t, srv3, http.MethodPut, "/r77_exp_null", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	rec = doReqWithStatusR77A(t, srv3, http.MethodPost, "/r77_exp_null/_explain/1", `{
		"query": {"script_score": {"query": {"match_all": {}}, "script": {"source": "1.5"}}}
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("explain null source script_score failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReqWithStatusR77A(t, srv3, http.MethodPost, "/r77_exp_null/_explain/1", `{
		"query": {"function_score": {"functions": [{"weight": 2}]}}
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("explain null source function_score failed (%d): %s", rec.Code, rec.Body.String())
	}
}

func TestRound77Cov_TopupA_FieldCaps(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	srv.SetTargetESVersion("8.11.0")

	doJSON(t, srv, http.MethodPut, "/r77_fc_1", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["ts_dim"]},
		"mappings": {
			"properties": {
				"ts_dim": {"type": "keyword", "time_series_dimension": true},
				"ts_dim2": {"type": "keyword", "time_series_dimension": true},
				"ts": {"type": "date"},
				"metric_a": {"type": "long", "time_series_metric": "counter"},
				"title": {
					"type": "text",
					"meta": {"unit": "chars"},
					"fields": {
						"keyword": {"type": "keyword", "enabled": false}
					}
				},
				"sayt": {"type": "search_as_you_type"},
				"al_good": {"type": "alias", "path": "metric_a"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPut, "/r77_fc_3", `{
		"mappings": {
			"properties": {
				"nest": {"type": "nested", "properties": {"sub": {"type": "keyword"}}}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPut, "/r77_fc_2", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["ts_dim"]},
		"mappings": {
			"properties": {
				"ts_dim": {"type": "keyword", "time_series_dimension": true},
				"ts_dim2": {"type": "keyword"},
				"ts": {"type": "date"},
				"metric_a": {"type": "long", "time_series_metric": "gauge"},
				"title": {"type": "text", "meta": {"unit": "chars"}},
				"only_in_2": {"type": "keyword"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPost, "/r77_fc_1/_doc?refresh=true", `{
		"ts_dim": "d1",
		"ts": "2026-01-01T00:00:00Z",
		"@timestamp": "2026-01-01T00:00:00Z",
		"metric_a": 10,
		"title": "hello",
		"dyn_str": "world",
		"dyn_bool": true,
		"dyn_int": 5,
		"dyn_flt": 3.5,
		"nested_dyn": {"leaf": "v"},
		"empty_arr": []
	}`)

	// Register a composite field, dynamic string field without explicit raw property, and custom settings mode
	srv.mu.Lock()
	srv.indices["r77_fc_1"].Fields["comp_f"] = schema.FieldBinding{ESType: "composite"}
	srv.indices["r77_fc_1"].Fields["dyn_plain"] = schema.FieldBinding{ESType: ""}
	srv.indices["r77_fc_1"].Fields["al_bad"] = schema.FieldBinding{ESType: "alias", AliasTarget: "does_not_exist"}
	srv.indices["r77_fc_1"].Fields["al_empty"] = schema.FieldBinding{ESType: "alias"}
	srv.indices["r77_fc_3"].NestedRoots = map[string]string{"nest": "n__nest"}
	srv.indexCustomSettings["r77_fc_2"] = map[string]any{"index.mode": "time_series"}
	srv.indexCustomSettings["r77_fc_3"] = map[string]any{"mode": "time_series"}
	// Add data stream with a backing index not in s.indices to exercise line 3761-3774 and 3849-3851
	srv.dataStreams["r77_fc_ds"] = map[string]any{
		"indices": []any{map[string]any{"index_name": ".ds-r77_fc_ds-000001"}},
	}
	srv.indices[".ds-r77_fc_ds-000001"] = &schema.IndexSchema{
		IndexName: ".ds-r77_fc_ds-000001",
		Fields:    map[string]schema.FieldBinding{"host": {ESType: "keyword"}},
	}
	srv.dataStreams["r77_fc_ds_unmapped"] = map[string]any{
		"indices": []any{
			map[string]any{"index_name": ".ds-r77_fc_ds-000001"},
			map[string]any{"index_name": ".ds-r77_fc_ds_unmapped-000001"},
		},
	}
	srv.mu.Unlock()

	// 1. POST _field_caps with include_empty_fields=false + include_unmapped=true (NO index_filter so r77_fc_1 isn't excluded!)
	rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_fc_1,r77_fc_2,r77_fc_3/_field_caps", `{
		"include_empty_fields": false,
		"include_unmapped": true,
		"fields": ["*"]
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("_field_caps include_empty_fields=false failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Separate index_filter calls (matching & non-matching)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_fc_1/_field_caps", `{"index_filter":{"match_all":{}}}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("_field_caps index_filter match_all failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Unmapped data stream backing index with include_empty_fields=false
	rec = doReqWithStatusR77A(t, srv, http.MethodGet, "/r77_fc_ds_unmapped/_field_caps?include_empty_fields=false", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("_field_caps ds unmapped failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 2. Explicit unmapped field names, excluded pattern, and types filter
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_fc_1,r77_fc_2/_field_caps", `{
		"include_unmapped": true,
		"fields": ["never_mapped", "only_in_2", "-never_mapped"],
		"types": ["keyword"]
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("_field_caps types=keyword failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_fc_1,r77_fc_2/_field_caps", `{
		"include_unmapped": true,
		"fields": ["never_mapped", "only_in_2"],
		"types": ["keyword", "unmapped"]
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("_field_caps unmapped all types failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 3. Data stream _field_caps (adds @timestamp when missing)
	rec = doReqWithStatusR77A(t, srv, http.MethodGet, "/r77_fc_ds/_field_caps", "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "@timestamp") {
		t.Fatalf("_field_caps ds failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 4. FLS denied across all targets -> tests addCap idxName=="" FLS path (3646-3657)
	srv.mu.Lock()
	srv.securityRoles["fc_fls_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []string{"r77_fc_*"},
				"privileges": []string{"read", "view_index_metadata"},
				"field_security": map[string]any{
					"grant": []string{"ts"},
				},
			},
		},
	}
	srv.mu.Unlock()
	fcP := &securityPrincipalR67{username: "fc_u", roles: []string{"fc_fls_role"}, authType: "basic"}
	rec = doReqWithStatusR77A(t, srv, http.MethodGet, "/r77_fc_1,r77_fc_2/_field_caps", "", fcP)
	if rec.Code != http.StatusOK {
		t.Fatalf("_field_caps FLS failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 5. Invalid body JSON
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_fc_1/_field_caps", `{bad`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON, got %d", rec.Code)
	}
}

func TestRound77Cov_TopupA_EvaluateSearchSuggest(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	doJSON(t, srv, http.MethodPut, "/r77_sug_idx", `{
		"mappings": {
			"properties": {
				"title": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"comp": {"type": "completion"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPost, "/r77_sug_idx/_doc/1?refresh=true", `{"title":"search engine","comp":{"input":"hello"}}`)
	doJSON(t, srv, http.MethodPost, "/r77_sug_idx/_doc/2?refresh=true", `{"title":"search guide","comp":{"input":["help","halo"]}}`)
	doJSON(t, srv, http.MethodPost, "/r77_sug_idx/_doc/3?refresh=true", `{"title":"searcing"}`)

	hits := []HitRow{
		{Index: "r77_sug_idx", ID: "bad", Source: []byte("not-json")},
		{Index: "r77_sug_idx", ID: "1", Source: []byte(`{"title":"search engine","comp":{"input":"hello"}}`)},
		{Index: "r77_sug_idx", ID: "2", Source: []byte(`{"title":"search guide","comp":{"input":["help","halo"]}}`)},
		{Index: "r77_sug_idx", ID: "3", Source: []byte(`{"title":"searcing","comp":{"input":"hell"}}`)},
		{Index: "r77_sug_idx", ID: "4", Source: []byte(`{"title":"searching","comp":{"input":"helo"}}`)},
	}

	// 1. Term suggester (always mode, multiple candidates sorted & capped by Size=1) + Phrase suggester with .keyword fallback + global text skip
	specs := map[string]esast.SuggestSpec{
		"text": {Text: "helo"},
		"term_pop": {
			Text: "searcing",
			Term: &esast.TermSuggestSpec{
				Field:       "title",
				SuggestMode: "popular",
				MaxEdits:    2,
				Size:        1,
			},
		},
		"term_multi": {
			Text: "serch",
			Term: &esast.TermSuggestSpec{
				Field:       "title",
				SuggestMode: "always",
				MaxEdits:    2,
				Size:        1,
			},
		},
		"term_comp_obj": {
			Term: &esast.TermSuggestSpec{
				Field:       "comp",
				SuggestMode: "always",
				MaxEdits:    2,
				Size:        2,
			},
		},
		"phrase_kw_fallback": {
			Text: "serch engine",
			Phrase: &esast.PhraseSuggestSpec{
				Field: "title.keyword",
				Size:  2,
			},
		},
	}
	hitsMulti := append(hits,
		HitRow{Index: "r77_sug_idx", ID: "5", Source: []byte(`{"title":"serch"}`)},
		HitRow{Index: "r77_sug_idx", ID: "6", Source: []byte(`{"title":"serch"}`)},
		HitRow{Index: "r77_sug_idx", ID: "7", Source: []byte(`{"title":"search"}`)},
		HitRow{Index: "r77_sug_idx", ID: "8", Source: []byte(`{"title":"serchz"}`)},
	)
	res, st, et, er := srv.evaluateSearchSuggest(
		context.Background(),
		[]string{"r77_sug_idx"},
		nil,
		map[string]*schema.IndexSchema{},
		nil,
		&esast.SearchRequest{},
		specs,
		hitsMulti,
	)
	if st != 0 || et != "" {
		t.Fatalf("evaluateSearchSuggest failed (%d %s): %s", st, et, er)
	}
	if _, ok := res["term_pop"]; !ok {
		t.Fatalf("missing term_pop in %+v", res)
	}
	if _, ok := res["term_comp_obj"]; !ok {
		t.Fatalf("missing term_comp_obj in %+v", res)
	}

	// 2. Non-empty CandHits + runtime script aliasFilter false (hits 5022-5023)
	res2, st2, _, _ := srv.evaluateSearchSuggest(
		context.Background(),
		[]string{"r77_sug_idx"},
		map[string]*esast.Query{
			"r77_sug_idx": {
				Script: &esast.ScriptQuery{Script: map[string]any{"source": "false"}},
			},
		},
		map[string]*schema.IndexSchema{},
		nil,
		nil,
		map[string]esast.SuggestSpec{
			"t1": {Text: "serch", Term: &esast.TermSuggestSpec{Field: "title"}},
		},
		hits,
	)
	if st2 != 0 || res2 == nil {
		t.Fatalf("evaluateSearchSuggest empty hits failed: st=%d", st2)
	}

	// 3. Auth configured with nil HTTP req -> returns empty map fast path, and with FLS rule falling back to targets
	srv.mu.Lock()
	srv.securityUsers["sug_u"] = map[string]any{"roles": []string{"sug_fls"}}
	srv.securityRoles["sug_fls"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []string{"r77_sug_idx"},
				"privileges":     []string{"read"},
				"field_security": map[string]any{"grant": []string{"title"}},
			},
		},
	}
	srv.mu.Unlock()
	resNilAuth, stNilAuth, _, _ := srv.evaluateSearchSuggest(
		context.Background(),
		[]string{"r77_sug_idx"},
		nil,
		nil,
		nil,
		nil,
		specs,
		hits,
	)
	if stNilAuth != 0 || len(resNilAuth) != 0 {
		t.Fatalf("expected empty map when auth configured and no httpReq, got st=%d res=%+v", stNilAuth, resNilAuth)
	}

	sugP := &securityPrincipalR67{username: "sug_u", roles: []string{"sug_fls"}, authType: "basic"}
	reqAuth := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/r77_sug_idx/_search", sugP)
	ctxAuth := withHTTPRequestCtxR69(context.Background(), reqAuth)
	// Pass a hit whose Index is "other_idx" so fieldAllowedBySuggestFLS falls back to targets ("r77_sug_idx")
	hitsOther := []HitRow{{Index: "other_idx", ID: "1", Source: []byte(`{"title":"search","comp":{"input":"hello"}}`)}}
	_, stAuth, _, _ := srv.evaluateSearchSuggest(
		ctxAuth,
		[]string{"r77_sug_idx"},
		nil,
		nil,
		nil,
		nil,
		specs,
		hitsOther,
	)
	if stAuth != 0 {
		t.Fatalf("expected FLS suggest st=0, got %d", stAuth)
	}
	// Ensure no unused import errors
	_ = errors.New
	_ = time.Second
}

func TestRound77Cov_TopupA_SQLTranslateAndCloneIndex(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	doJSON(t, srv, http.MethodPut, "/_ingest/pipeline/p_def", `{"processors":[]}`)
	doJSON(t, srv, http.MethodPut, "/_ingest/pipeline/p_fin", `{"processors":[]}`)
	doJSON(t, srv, http.MethodPut, "/r77_tr_idx", `{
		"settings": {"index.default_pipeline": "p_def", "index.final_pipeline": "p_fin"},
		"mappings": {
			"properties": {
				"dept": {"type": "keyword"},
				"salary": {"type": "double"},
				"ts": {"type": "date"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPost, "/r77_tr_idx/_doc/1?refresh=true&routing=r1", `{"dept":"eng","salary":100,"ts":"2026-01-01T00:00:00Z"}`)

	// SQL translate branches: method not allowed, bad JSON, missing index, filter without WHERE, COUNT(DISTINCT), STDDEV_POP, VAR_POP, PERCENTILE, mappedFields sort fallback
	rec := doReqWithStatusR77A(t, srv, http.MethodDelete, "/_sql/translate", `{}`, nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on DELETE _sql/translate, got %d", rec.Code)
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql/translate", `{bad`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON _sql/translate, got %d", rec.Code)
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql/translate", `{
		"query": "SELECT COUNT(DISTINCT dept), STDDEV_POP(salary), VAR_POP(salary), PERCENTILE(salary, 90) FROM r77_tr_idx GROUP BY dept",
		"filter": {"term": {"dept": "eng"}}
	}`, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "percentiles") {
		t.Fatalf("_sql/translate agg failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/_sql/translate", `{
		"query": "SELECT * FROM r77_tr_missing ORDER BY ts DESC"
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("_sql/translate missing index failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Clone / resize branches
	rec = doReqWithStatusR77A(t, srv, http.MethodGet, "/r77_tr_idx/_clone/r77_tr_clone", "", nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _clone, got %d", rec.Code)
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_tr_idx/_clone/%20", `{}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty clone target, got %d", rec.Code)
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_tr_idx/_clone/r77_tr_clone", `{bad`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON _clone, got %d", rec.Code)
	}
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_tr_idx/_clone/r77_tr_clone", `{
		"settings": {"index.default_pipeline": "", "index.final_pipeline": ""},
		"aliases": {"r77_tr_clone_al": {}}
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("clone failed (%d): %s", rec.Code, rec.Body.String())
	}

	// Split time_series check & RBAC on _clone
	doJSON(t, srv, http.MethodPut, "/r77_ts_src", `{
		"settings":{"index.mode":"time_series","index.routing_path":["ts_dim"]},
		"mappings":{"properties":{"ts_dim":{"type":"keyword","time_series_dimension":true}}}
	}`)
	rec = doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_ts_src/_split/r77_ts_dst", `{"settings":{"index.number_of_shards":2}}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 splitting time_series index, got %d", rec.Code)
	}
	srv.mu.Lock()
	srv.securityRoles["clone_deny"] = map[string]any{"indices": []any{}}
	srv.securityRoles["clone_src_only"] = map[string]any{
		"indices": []any{map[string]any{"names": []string{"r77_tr_idx"}, "privileges": []string{"manage"}}},
	}
	srv.mu.Unlock()
	pDeny := &securityPrincipalR67{username: "c_deny", roles: []string{"clone_deny"}, authType: "basic"}
	pSrcOnly := &securityPrincipalR67{username: "c_src", roles: []string{"clone_src_only"}, authType: "basic"}
	if r403 := doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_tr_idx/_clone/r77_c2", `{}`, pDeny); r403.Code != http.StatusForbidden {
		t.Fatalf("expected 403 src deny, got %d", r403.Code)
	}
	if r403 := doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_tr_idx/_clone/r77_c2", `{}`, pSrcOnly); r403.Code != http.StatusForbidden {
		t.Fatalf("expected 403 target deny, got %d", r403.Code)
	}
	if r403 := doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_tr_idx/_clone/r77_tr_idx_dst", `{"aliases":{"denied_al":{}}}`, &securityPrincipalR67{
		username: "c_al",
		roleDescriptors: map[string]any{
			"r": map[string]any{
				"indices": []any{
					map[string]any{"names": []string{"r77_tr_idx", "r77_tr_idx_dst"}, "privileges": []string{"all"}},
				},
			},
		},
		authType: "api_key",
		apiKeyID: "ak_clone",
	}); r403.Code != http.StatusForbidden {
		t.Fatalf("expected 403 alias deny, got %d", r403.Code)
	}

	// _terms_enum error & branch paths (features.go handleTermsEnum)
	doJSON(t, srv, http.MethodPut, "/r77_te_idx", `{"mappings":{"properties":{"kw":{"type":"keyword"},"ver":{"type":"version"},"num":{"type":"long"},"flat":{"type":"flattened"}}}}`)
	doJSON(t, srv, http.MethodPost, "/r77_te_idx/_doc/1?refresh=true", `{"kw":"alpha","ver":"1.2.3","num":5,"flat":{"k":"v"}}`)
	for _, tc := range []struct {
		method, path, body string
		wantCode           int
	}{
		{http.MethodDelete, "/r77_te_idx/_terms_enum", `{}`, http.StatusMethodNotAllowed},
		{http.MethodPost, "/r77_te_idx/_terms_enum?timeout=90s", `{"field":"kw"}`, http.StatusBadRequest},
		{http.MethodPost, "/r77_te_idx/_terms_enum", `{"field":"kw","unknown_k":1}`, http.StatusBadRequest},
		{http.MethodPost, "/r77_te_idx/_terms_enum", `{"field":"kw","timeout":123}`, http.StatusBadRequest},
		{http.MethodPost, "/r77_te_idx/_terms_enum", `{"field":"kw","size":0}`, http.StatusBadRequest},
		{http.MethodPost, "/r77_te_idx/_terms_enum", `{"field":"kw","size":9999999}`, http.StatusBadRequest},
		{http.MethodPost, "/r77_te_idx/_terms_enum", `{"field":"num"}`, http.StatusBadRequest},
		{http.MethodPost, "/r77_te_idx/_terms_enum", `{"field":"ver"}`, http.StatusOK},
		{http.MethodPost, "/r77_te_idx/_terms_enum", `{"field":"flat.k"}`, http.StatusOK},
		{http.MethodPost, "/*/_terms_enum", `{"field":"ver"}`, http.StatusOK},
	} {
		if rTE := doReqWithStatusR77A(t, srv, tc.method, tc.path, tc.body, nil); rTE.Code != tc.wantCode {
			t.Fatalf("_terms_enum %s %s %s = %d, want %d: %s", tc.method, tc.path, tc.body, rTE.Code, tc.wantCode, rTE.Body.String())
		}
	}
}

func TestRound77Cov_TopupA_BonusTargets(t *testing.T) {
	t.Parallel()

	// 1. authorizeMonitoringBulkRequestR66 branches
	srv, _ := newTestServer()
	srv.authMu.Lock()
	srv.apiKey = "secret_api_key_r77"
	srv.authMu.Unlock()
	srv.mu.Lock()
	srv.securityUsers["mon_ok"] = map[string]any{"password": "pw", "roles": []string{"mon_role"}}
	srv.securityUsers["mon_dis"] = map[string]any{"password": "pw", "enabled": false, "roles": []string{"mon_role"}}
	srv.securityUsers["mon_nopriv"] = map[string]any{"password": "pw", "roles": []string{"none_role"}}
	srv.securityRoles["mon_role"] = map[string]any{"cluster": []string{"manage"}}
	srv.securityRoles["none_role"] = map[string]any{"cluster": []string{"monitor"}}
	srv.securityAPIKeys["ak_noowner"] = map[string]any{"secret": "s1"}
	srv.securityAPIKeys["ak_missowner"] = map[string]any{"secret": "s1", "username": "nobody"}
	srv.securityAPIKeys["ak_disowner"] = map[string]any{"secret": "s1", "username": "mon_dis"}
	srv.securityAPIKeys["ak_nopriv"] = map[string]any{"secret": "s1", "username": "mon_nopriv"}
	srv.securityAPIKeys["ak_baddesc"] = map[string]any{"secret": "s1", "username": "mon_ok", "role_descriptors": map[string]any{}}
	srv.securityAPIKeys["ak_denydesc"] = map[string]any{"secret": "s1", "username": "mon_ok", "role_descriptors": map[string]any{"r": map[string]any{"cluster": []string{"monitor"}}}}
	srv.mu.Unlock()

	checkMonAuth := func(hdr string, wantSt int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/_monitoring/bulk", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		st, _, _ := srv.authorizeMonitoringBulkRequestR66(req)
		if st != wantSt {
			t.Fatalf("auth(%q) = %d, want %d", hdr, st, wantSt)
		}
	}
	checkMonAuth("MalformedHeader", http.StatusUnauthorized)
	checkMonAuth("Basic !!!notb64!!!", http.StatusUnauthorized)
	checkMonAuth("Basic dXNlcm5vbG9u", http.StatusUnauthorized)      // "usernolon" (no colon)
	checkMonAuth("Basic bW9uX29rOndyb25n", http.StatusUnauthorized)  // mon_ok:wrong
	checkMonAuth("Basic bW9uX2Rpcwpw", http.StatusUnauthorized)      // malformed/disabled
	checkMonAuth("Basic bW9uX25vcHJpdjpwdw==", http.StatusForbidden) // mon_nopriv:pw
	checkMonAuth("ApiKey !!!", http.StatusUnauthorized)
	checkMonAuth("ApiKey bm9jb2xvbg==", http.StatusUnauthorized)         // "nocolon"
	checkMonAuth("ApiKey YWtfbm9vd25lcjpzMQ==", http.StatusUnauthorized) // ak_noowner:s1
	checkMonAuth("ApiKey YWtfbWlzc293bmVyOnMx", http.StatusForbidden)    // ak_missowner:s1
	checkMonAuth("ApiKey YWtfZGlzb3duZXI6czE=", http.StatusForbidden)    // ak_disowner:s1
	checkMonAuth("ApiKey YWtfbm9wcml2OnMx", http.StatusForbidden)        // ak_nopriv:s1
	checkMonAuth("ApiKey YWtfYmFkZGVzYzpzMQ==", http.StatusForbidden)    // ak_baddesc:s1
	checkMonAuth("ApiKey YWtfZGVueWRlc2M6czE=", http.StatusForbidden)    // ak_denydesc:s1
	checkMonAuth("Bearer wrong_tok", http.StatusUnauthorized)
	checkMonAuth("Digest foo", http.StatusUnauthorized)

	// 2. executeCommunityIDProcessor branches
	for _, tc := range []struct {
		doc     map[string]any
		spec    map[string]any
		wantErr bool
		wantOK  bool
	}{
		{
			doc:    map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "sp": 1234, "dp": 80, "tr": "sctp", "iana": 132},
			spec:   map[string]any{"source_ip": "sip", "destination_ip": "dip", "source_port": "sp", "destination_port": "dp", "transport": "tr", "iana_number": "iana"},
			wantOK: true,
		},
		{
			doc:     map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "iana": 999},
			spec:    map[string]any{"source_ip": "sip", "destination_ip": "dip", "iana_number": "iana"},
			wantErr: true,
		},
		{
			doc:    map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "tr": "200"},
			spec:   map[string]any{"source_ip": "sip", "destination_ip": "dip", "transport": "tr"},
			wantOK: true,
		},
		{
			doc:     map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "tr": "bogus"},
			spec:    map[string]any{"source_ip": "sip", "destination_ip": "dip", "transport": "tr"},
			wantErr: true,
		},
		{
			doc:     map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "tr": "icmp", "sp": 999},
			spec:    map[string]any{"source_ip": "sip", "destination_ip": "dip", "transport": "tr", "source_port": "sp"},
			wantErr: true,
		},
		{
			doc:     map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "tr": "icmp", "sp": 3, "dp": 999},
			spec:    map[string]any{"source_ip": "sip", "destination_ip": "dip", "transport": "tr", "source_port": "sp", "destination_port": "dp"},
			wantErr: true,
		},
		{
			doc:    map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "tr": "icmp", "sp": 3},
			spec:   map[string]any{"source_ip": "sip", "destination_ip": "dip", "transport": "tr", "source_port": "sp"},
			wantOK: true,
		},
		{
			doc:    map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "tr": "icmp", "sp": 3, "dp": 1},
			spec:   map[string]any{"source_ip": "sip", "destination_ip": "dip", "transport": "tr", "source_port": "sp", "destination_port": "dp"},
			wantOK: true,
		},
		{
			doc:     map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "sp": 1000, "dp": 70000},
			spec:    map[string]any{"source_ip": "sip", "destination_ip": "dip", "source_port": "sp", "destination_port": "dp"},
			wantErr: true,
		},
		{
			doc:     map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2", "sp": 1000},
			spec:    map[string]any{"source_ip": "sip", "destination_ip": "dip", "source_port": "sp"},
			wantErr: true,
		},
		{
			doc:     map[string]any{"sip": "10.0.0.1", "dip": "10.0.0.2"},
			spec:    map[string]any{"source_ip": "sip", "destination_ip": "dip", "ignore_missing": false},
			wantErr: true,
		},
	} {
		ok, err := executeCommunityIDProcessor(tc.doc, tc.spec)
		if (err != nil) != tc.wantErr || ok != tc.wantOK {
			t.Fatalf("community_id(%v) = ok=%v err=%v, want ok=%v err=%v", tc.doc, ok, err, tc.wantOK, tc.wantErr)
		}
	}

	// 3. handleValidateQuery & handleDorisExplain & handleMSearch branches
	srv2, _ := newTestServer()
	doJSON(t, srv2, http.MethodPut, "/r77_b_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	doJSON(t, srv2, http.MethodPut, "/r77_b_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	doJSON(t, srv2, http.MethodPost, "/r77_b_closed/_close", `{}`)
	doJSON(t, srv2, http.MethodPost, "/r77_b_idx/_doc/1?refresh=true", `{"k":"a","n":1}`)

	// _validate/query error & FLS paths
	for _, tc := range []struct {
		method, path, body string
		wantCode           int
	}{
		{http.MethodDelete, "/r77_b_idx/_validate/query", `{}`, http.StatusMethodNotAllowed},
		{http.MethodPost, "/r77_b_missing/_validate/query", `{}`, http.StatusNotFound},
		{http.MethodPost, "/r77_b_idx/_validate/query?lenient=badbool", `{}`, http.StatusBadRequest},
		{http.MethodPost, "/r77_b_idx/_validate/query", `{"pit":{"id":"invalid_pit"}}`, http.StatusOK},
		{http.MethodPost, "/r77_b_idx/_validate/query", `{"aggs":{"bad":{"avg_bucket":{"buckets_path":""}}}}`, http.StatusOK},
		{http.MethodPost, "/r77_b_idx/_validate/query", `{"query":{"unknown_bad_q":{}}}`, http.StatusOK},
	} {
		if rVQ := doReqWithStatusR77A(t, srv2, tc.method, tc.path, tc.body, nil); rVQ.Code != tc.wantCode {
			t.Fatalf("_validate/query %s %s = %d, want %d: %s", tc.method, tc.path, rVQ.Code, tc.wantCode, rVQ.Body.String())
		}
	}
	// Empty targets validate/query without index
	srv3, _ := newTestServer()
	if rVQ := doReqWithStatusR77A(t, srv3, http.MethodPost, "/_validate/query", `{"query":{"match_all":{}}}`, nil); rVQ.Code != http.StatusOK {
		t.Fatalf("_validate/query empty targets = %d: %s", rVQ.Code, rVQ.Body.String())
	}

	// _doris/explain parse error paths
	for _, body := range []string{
		`{"collapse":{"field":"k","collapse":{"field":"k"}}}`,
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1"},"unknown_x":1}}}`,
		`{"query":{"match_all":{}},"rescore":[{"query":{"rescore_query":{"match_all":{}},"window_size":-1}}]}`,
	} {
		rDE := doReqWithStatusR77A(t, srv2, http.MethodPost, "/r77_b_idx/_doris/explain", body, nil)
		if rDE.Code != http.StatusBadRequest {
			t.Fatalf("_doris/explain expected 400 for %s, got %d: %s", body, rDE.Code, rDE.Body.String())
		}
	}

	// _msearch branches: expand_wildcards=none with allow_no_indices=false & true, closed wildcard, deprecation warning, hybrid pipeline skip
	doJSON(t, srv2, http.MethodPut, "/_search/pipeline/r77_ms_pipe", `{
		"response_processors": [
			{"normalization-processor": {}},
			{"score-ranker-processor": {}}
		]
	}`)
	msBody := strings.Join([]string{
		`{"index":"r77_b_*","expand_wildcards":"none","allow_no_indices":false}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r77_b_*","expand_wildcards":"none","allow_no_indices":true}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r77_b_closed*","expand_wildcards":"open","allow_no_indices":false}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r77_b_closed*","expand_wildcards":"open","allow_no_indices":true}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r77_b_idx","search_pipeline":"r77_ms_pipe"}`,
		`{"query":{"match_all":{}},"aggs":{"a":{"terms":{"field":"k","execution_hint":"map"}}},"knn":{"field":"k","query_vector":[1],"k":1,"num_candidates":1}}`,
	}, "\n") + "\n"
	recMS := doReqWithStatusR77A(t, srv2, http.MethodPost, "/_msearch", msBody, nil)
	if recMS.Code != http.StatusOK {
		t.Fatalf("_msearch failed (%d): %s", recMS.Code, recMS.Body.String())
	}

	// 4. handleRollover with data stream + composable template pipelines/settings/aliases
	doJSON(t, srv2, http.MethodPut, "/_ingest/pipeline/r77_ro_def", `{"processors":[]}`)
	doJSON(t, srv2, http.MethodPut, "/_ingest/pipeline/r77_ro_fin", `{"processors":[]}`)
	doJSON(t, srv2, http.MethodPut, "/_index_template/r77_ro_tpl", `{
		"index_patterns": ["r77_ro_ds*"],
		"data_stream": {},
		"template": {
			"settings": {
				"index.default_pipeline": "r77_ro_def",
				"index.final_pipeline": "r77_ro_fin",
				"index.number_of_replicas": 0
			},
			"aliases": {"r77_ro_extra_al": {}},
			"mappings": {"properties": {"@timestamp": {"type": "date"}}}
		}
	}`)
	doJSON(t, srv2, http.MethodPut, "/_data_stream/r77_ro_ds", `{}`)
	doJSON(t, srv2, http.MethodPost, "/r77_ro_ds/_rollover", `{}`)

	// 5. handleMLTrainedModelSubRoute edge paths
	recML := doReqWithStatusR77A(t, srv2, http.MethodHead, "/_ml/trained_models/no_such_model/vocabulary", "", nil)
	if recML.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD missing model vocab, got %d", recML.Code)
	}
	srv2.mu.Lock()
	srv2.mlTrainedModels = map[string]map[string]any{"m_evict": {"model_id": "m_evict"}}
	srv2.mlModelDeployments = make(map[string]map[string]any)
	srv2.mlModelAliases = make(map[string]string)
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		srv2.mlModelDeployments[fmt.Sprintf("dep_%04d", i)] = map[string]any{"deployment_id": fmt.Sprintf("dep_%04d", i)}
		srv2.mlModelAliases[fmt.Sprintf("al_%04d", i)] = "other"
	}
	srv2.mu.Unlock()
	if recStart := doReqWithStatusR77A(t, srv2, http.MethodPost, "/_ml/trained_models/m_evict/deployment/_start", `{}`, nil); recStart.Code != http.StatusOK {
		t.Fatalf("expected 200 on _start with eviction, got %d: %s", recStart.Code, recStart.Body.String())
	}
	if recAl := doReqWithStatusR77A(t, srv2, http.MethodPut, "/_ml/trained_models/m_evict/model_aliases/new_al", `{}`, nil); recAl.Code != http.StatusOK {
		t.Fatalf("expected 200 on model_alias with eviction, got %d: %s", recAl.Code, recAl.Body.String())
	}
}

func TestRound77Cov_TopupA_SearchCollapseAndSecurity(t *testing.T) {
	t.Parallel()

	// 1. hitIsAfterSearchAfter branches
	sch := &schema.IndexSchema{
		IndexName: "r77_sa_idx",
		Fields: map[string]schema.FieldBinding{
			"flag": {ESType: "boolean", DorisType: schema.DorisBoolean},
			"dnan": {ESType: "date_nanos"},
			"ipf":  {ESType: "ip"},
			"ver":  {ESType: "version"},
			"tsid": {ESType: "keyword"},
		},
	}
	hHit := HitRow{
		ID:     "2",
		Source: []byte(`{"flag":true,"dnan":1700000000000000000,"ipf":"192.168.1.10","ver":"1.2.3","_tsid":"0102"}`),
	}
	if !hitIsAfterSearchAfter(hHit, nil, nil, sch) {
		t.Fatal("empty searchAfter should return true")
	}
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "flag"}}}, []any{"false", "1"}, sch)
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "flag"}}}, []any{json.Number("0")}, sch)
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "dnan"}}}, []any{json.Number("1600000000000000000")}, sch)
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "dnan"}}}, []any{int64(1600000000000000000)}, sch)
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "dnan"}}}, []any{"2023-01-01T00:00:00Z"}, sch)
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "ver", Type: "version"}}}, []any{"1.2.2"}, sch)
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid"}}}, []any{"0101"}, sch)
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "ipf"}}}, []any{"192.168.1.1"}, sch)
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "ipf"}}}, []any{"not_an_ip"}, sch)
	_ = hitIsAfterSearchAfter(hHit, []esast.SortSpec{{Entry: esast.SortEntry{Field: "flag"}}}, []any{json.Number("1.5")}, sch)

	// 2. populateCollapseInnerHits with rescore + runtime_mappings + track_scores + FLS
	srv, _ := newTestServer()
	doJSON(t, srv, http.MethodPut, "/r77_col_1", `{"mappings":{"properties":{"grp":{"type":"keyword"},"grp2":{"type":"keyword"},"title":{"type":"text"},"score_n":{"type":"long"}}}}`)
	doJSON(t, srv, http.MethodPut, "/r77_col_2", `{"mappings":{"properties":{"grp":{"type":"keyword"},"grp2":{"type":"keyword"},"title":{"type":"text"},"score_n":{"type":"long"}}}}`)
	doJSON(t, srv, http.MethodPost, "/r77_col_1/_doc/1?refresh=true", `{"grp":"g1","grp2":"s1","title":"alpha","score_n":10}`)
	doJSON(t, srv, http.MethodPost, "/r77_col_1/_doc/2?refresh=true", `{"grp":"g1","grp2":"s2","title":"alpha beta","score_n":20}`)
	doJSON(t, srv, http.MethodPost, "/r77_col_2/_doc/3?refresh=true", `{"grp":"g1","grp2":"s3","title":"gamma","score_n":30}`)

	srv.mu.Lock()
	srv.securityUsers["col_u"] = map[string]any{"roles": []string{"col_role"}}
	srv.securityRoles["col_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":          []string{"r77_col_*"},
				"privileges":     []string{"read"},
				"field_security": map[string]any{"grant": []string{"grp", "grp2", "title", "score_n"}},
			},
		},
	}
	srv.mu.Unlock()
	colP := &securityPrincipalR67{username: "col_u", roles: []string{"col_role"}, authType: "basic"}
	recCol := doReqWithStatusR77A(t, srv, http.MethodPost, "/r77_col_*/_search", `{
		"size": 1,
		"track_scores": true,
		"runtime_mappings": {
			"rt_grp": {"type": "keyword", "script": {"source": "emit(doc['grp'].value)"}}
		},
		"query": {"match_all": {}},
		"rescore": [{"window_size": 5, "query": {"rescore_query": {"match": {"title": "alpha"}}}}],
		"collapse": {
			"field": "grp",
			"inner_hits": {"name": "by_grp", "size": 3}
		}
	}`, colP)
	if recCol.Code != http.StatusOK {
		t.Fatalf("collapse search failed (%d): %s", recCol.Code, recCol.Body.String())
	}

	// 3. handleSecurityRound56: profiles labels/data/_enable/_disable/_has_privileges, settings, cross_cluster/api_key
	srv.mu.Lock()
	srv.securityProfiles["p_u1"] = map[string]any{
		"uid":     "p_u1",
		"enabled": true,
		"user":    map[string]any{"username": "sec_u1", "roles": []string{"sec_admin"}},
	}
	srv.securityUsers["sec_u1"] = map[string]any{"enabled": false, "roles": []string{"sec_admin"}}
	srv.securityRoles["sec_admin"] = map[string]any{"cluster": []string{"manage_security"}}
	srv.mu.Unlock()

	adminP := &securityPrincipalR67{username: "sec_admin_u", roles: []string{"sec_admin"}, authType: "basic"}
	unprivP := &securityPrincipalR67{username: "col_u", roles: []string{"col_role"}, authType: "basic"}

	_ = doReqWithStatusR77A(t, srv, http.MethodPut, "/_security/profile/p_u1/data", `{"labels":{"a":"1","b":null},"data":{"k":"v","del":null}}`, adminP)
	_ = doReqWithStatusR77A(t, srv, http.MethodPut, "/_security/profile/p_u1/_disable", `{}`, adminP)
	_ = doReqWithStatusR77A(t, srv, http.MethodPut, "/_security/profile/p_u1/_enable", `{}`, adminP)
	_ = doReqWithStatusR77A(t, srv, http.MethodPost, "/_security/profile/p_u1/_has_privileges", `{"cluster":["monitor"]}`, adminP)
	_ = doReqWithStatusR77A(t, srv, http.MethodPut, "/_security/settings", `{"security":{"sub":{"k":"v"},"k2":"v2","del":null},"extra":"1"}`, adminP)
	_ = doReqWithStatusR77A(t, srv, http.MethodGet, "/_security/settings?flat_settings=true", "", adminP)
	_ = doReqWithStatusR77A(t, srv, http.MethodHead, "/_security/settings", "", adminP)
	_ = doReqWithStatusR77A(t, srv, http.MethodDelete, "/_security/settings", "", adminP)
	if r403 := doReqWithStatusR77A(t, srv, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","access":{"search":[{"names":["*"]}]}}`, unprivP); r403.Code != http.StatusForbidden {
		t.Fatalf("expected 403 unpriv cross_cluster api_key create, got %d", r403.Code)
	}
	rCC := doReqWithStatusR77A(t, srv, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","expiration":"1d","access":{"search":[{"names":["*"]}]}}`, adminP)
	if rCC.Code != http.StatusOK {
		t.Fatalf("cross_cluster api_key create failed (%d): %s", rCC.Code, rCC.Body.String())
	}
	var ccResp map[string]any
	_ = json.Unmarshal(rCC.Body.Bytes(), &ccResp)
	if ccID, _ := ccResp["id"].(string); ccID != "" {
		_ = doReqWithStatusR77A(t, srv, http.MethodPut, "/_security/cross_cluster/api_key/"+ccID, `{"access":{"search":[{"names":["*"]}]}}`, unprivP)
	}
	_ = doReqWithStatusR77A(t, srv, http.MethodPut, "/_security/cross_cluster/api_key/missing_cc", `{}`, adminP)
}

func TestRound77Cov_TopupA_MLDataFrameAndInfer(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServer()
	doJSON(t, srv, http.MethodPut, "/r77_ml_src", `{
		"mappings": {
			"properties": {
				"cat": {"type": "keyword"},
				"txt": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"num": {"type": "double"},
				"dt": {"type": "date"},
				"cls": {"type": "keyword"}
			}
		}
	}`)
	doJSON(t, srv, http.MethodPut, "/r77_ml_nonempty_dst", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPost, "/r77_ml_nonempty_dst/_doc/1?refresh=true", `{"a":"x"}`)
	doJSON(t, srv, http.MethodPost, "/r77_ml_src/_doc/1?refresh=true", `{"cat":"c1","txt":"hello","num":1.5,"dt":"2026-01-01T00:00:00Z","cls":"only_one"}`)

	// Create two DFA jobs for wildcard collision & _start checks
	doJSON(t, srv, http.MethodPut, "/_ml/data_frame/analytics/r77_dfa_1", `{
		"source": {"index": "r77_ml_src"},
		"dest": {"index": "r77_ml_nonempty_dst"},
		"analysis": {"classification": {"dependent_variable": "cls"}}
	}`)
	doJSON(t, srv, http.MethodPut, "/_ml/data_frame/analytics/r77_dfa_2", `{
		"source": {"index": "r77_ml_src"},
		"dest": {"index": "r77_ml_dst_ok"},
		"analysis": {"classification": {"dependent_variable": "missing_dep"}}
	}`)

	// _explain branches
	for _, tc := range []struct {
		method, path, body string
		wantCode           int
	}{
		{http.MethodDelete, "/_ml/data_frame/analytics/_explain", `{}`, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_ml/data_frame/analytics/_explain", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_1/_explain", `{"source":{"index":"r77_ml_src"}}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_*/_explain", ``, http.StatusBadRequest},
		{http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"config":"not-obj"}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{},"analysis":{"outlier_detection":{}}}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/data_frame/analytics/_explain", `{"source":{"index":"r77_ml_missing"},"analysis":{"outlier_detection":{}}}`, http.StatusNotFound},
		{http.MethodPost, "/_ml/data_frame/analytics/_explain", `{
			"source": {"index": "r77_ml_src"},
			"analysis": {"outlier_detection": {}},
			"analyzed_fields": {"includes": ["num", "cat"], "excludes": ["cat"]}
		}`, http.StatusOK},
		{http.MethodPost, "/_ml/data_frame/analytics/_explain", `{
			"source": {"index": "r77_ml_nonempty_dst"},
			"analysis": {"outlier_detection": {}},
			"analyzed_fields": {"includes": ["nonexistent_field"]}
		}`, http.StatusOK},
	} {
		if rec := doReqWithStatusR77A(t, srv, tc.method, tc.path, tc.body, nil); rec.Code != tc.wantCode {
			t.Fatalf("DFA %s %s = %d, want %d: %s", tc.method, tc.path, rec.Code, tc.wantCode, rec.Body.String())
		}
	}

	// _start branches: non-empty dest, missing dep mapping, classification < 2 distinct values
	if rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_1/_start", `{}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 non-empty dest, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_2/_start", `{}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing_dep, got %d: %s", rec.Code, rec.Body.String())
	}
	doJSON(t, srv, http.MethodPut, "/_ml/data_frame/analytics/r77_dfa_3", `{
		"source": {"index": "r77_ml_src"},
		"dest": {"index": "r77_ml_dst_ok"},
		"analysis": {"classification": {"dependent_variable": "cls"}}
	}`)
	if rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_3/_start", `{}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 classification <2 distinct values, got %d: %s", rec.Code, rec.Body.String())
	}

	// handleMLTrainedModelInfer cache sizing & eviction
	srv.mu.Lock()
	srv.mlTrainedModels["m_inf1"] = map[string]any{"model_id": "m_inf1"}
	srv.mlTrainedModels["m_inf2"] = map[string]any{"model_id": "m_inf2"}
	srv.mlModelDeployments["m_inf1"] = map[string]any{"deployment_id": "m_inf1", "model_id": "m_inf1", "cache_size": "1b"}
	srv.mlModelDeployments["m_inf2"] = map[string]any{"deployment_id": "m_inf2", "model_id": "m_inf2", "cache_size": "100mb"}
	ex := getMLExtra(srv)
	ex.mu.Lock()
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		ex.inferenceCacheHits[fmt.Sprintf("d_%04d", i)] = map[string]bool{}
	}
	ex.mu.Unlock()
	srv.mu.Unlock()

	if rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/trained_models/m_inf1/deployment/_infer", `{"docs":[{"a":1},{"a":2}]}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("infer m_inf1 failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/trained_models/m_inf2/deployment/_infer", `{"docs":[{"a":1}]}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("infer m_inf2 failed (%d): %s", rec.Code, rec.Body.String())
	}

	// _preview with n_gram_encoding + _update + _start error branches
	if rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/_preview", `{
		"source": {"index": "r77_ml_src"},
		"dest": {"index": "r77_ml_dst_ok"},
		"analysis": {
			"classification": {
				"dependent_variable": "cls",
				"feature_processors": [
					"not-a-map",
					{"other": {}},
					{"n_gram_encoding": {"field_name": "txt", "length": 3, "n_grams": [0, 2]}}
				]
			}
		}
	}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("DFA _preview failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_1/_update", `{"description":"updated"}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("DFA _update failed (%d): %s", rec.Code, rec.Body.String())
	}
	_ = doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_missing/_update", `{}`, nil)
	_ = doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_missing/_start", `{}`, nil)
	_ = doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_1/_start", `{"id":"other_id"}`, nil)
	doJSON(t, srv, http.MethodPut, "/r77_ml_src_del", `{"mappings":{"properties":{"num":{"type":"double"}}}}`)
	doJSON(t, srv, http.MethodPut, "/_ml/data_frame/analytics/r77_dfa_nosrc", `{
		"source": {"index": "r77_ml_src_del"},
		"dest": {"index": "r77_ml_dst_ok"},
		"analysis": {"outlier_detection": {}}
	}`)
	doJSON(t, srv, http.MethodDelete, "/r77_ml_src_del", ``)
	_ = doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_nosrc/_start", `{}`, nil)
	doJSON(t, srv, http.MethodPut, "/r77_ml_onlydate", `{"mappings":{"properties":{"dt":{"type":"date"}}}}`)
	doJSON(t, srv, http.MethodPut, "/_ml/data_frame/analytics/r77_dfa_onlydate", `{
		"source": {"index": "r77_ml_onlydate"},
		"dest": {"index": "r77_ml_dst_ok"},
		"analysis": {"outlier_detection": {}}
	}`)
	_ = doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_onlydate/_start", `{}`, nil)
	doJSON(t, srv, http.MethodPut, "/r77_ml_nodocs", `{"mappings":{"properties":{"num":{"type":"double"}}}}`)
	doJSON(t, srv, http.MethodPut, "/_ml/data_frame/analytics/r77_dfa_nodocs", `{
		"source": {"index": "r77_ml_nodocs"},
		"dest": {"index": "r77_ml_dst_ok"},
		"analysis": {"outlier_detection": {}}
	}`)
	_ = doReqWithStatusR77A(t, srv, http.MethodPost, "/_ml/data_frame/analytics/r77_dfa_nodocs/_start", `{}`, nil)
}

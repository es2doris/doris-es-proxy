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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound85_P0_MemBackendGuardsAndDateCursor(t *testing.T) {
	t.Parallel()
	row := map[string]any{"_id": "1", "a": int64(10)}

	// P0-1: arity mismatches return 0 and isArithmeticSQLExpr validates outer parens + CASE WHEN...END.
	if got := evalNumericExpr(row, "POW(2)"); got != 0 {
		t.Fatalf("expected POW(2) -> 0, got %v", got)
	}
	if got := evalNumericExpr(row, "ATAN2(1)"); got != 0 {
		t.Fatalf("expected ATAN2(1) -> 0, got %v", got)
	}
	if got := evalNumericExpr(row, "TRUNCATE()"); got != 0 {
		t.Fatalf("expected TRUNCATE() -> 0, got %v", got)
	}
	if isArithmeticSQLExpr("CASE incomplete") {
		t.Fatal("expected incomplete CASE expression not to be treated as arithmetic")
	}
	if !isArithmeticSQLExpr("CASE WHEN 1=1 THEN 42 ELSE 0 END") {
		t.Fatal("expected full CASE WHEN ... END to be treated as arithmetic")
	}

	// P0-1: memoized child sharing across volatile tokens.
	base := newMemExprEvalMemoR85()
	child := base.newChildMemoR85([]string{"_off"})
	longBaseExpr := "COALESCE(`a`, 0) + COALESCE(`a`, 0) + 1"
	longOffExpr := "COALESCE(`_off`, 0) + COALESCE(`a`, 0) + 1"
	if child.memoForExprR85(longBaseExpr) != base {
		t.Fatal("expected base expression without volatile token to target parent memo")
	}
	if child.memoForExprR85(longOffExpr) != child {
		t.Fatal("expected expression containing volatile token to target child memo")
	}

	// P0-1: deep nested numeric expression terminates safely.
	deepExpr := strings.Repeat("ABS(", 80) + "5" + strings.Repeat(")", 80)
	_ = evalNumericExpr(row, deepExpr)

	// P0-2: evalDoris4SearchDSLR80Mem terminates on deep parentheses and malformed tokens.
	deepDSL := strings.Repeat("(", 80) + "hello" + strings.Repeat(")", 80)
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, deepDSL, "msg", "ANY_OF")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, "AND OR NOT ()", "msg", "ANY_OF")

	// P0-3: search_after string coercion must NOT turn DorisBigInt column cursors into epoch millis.
	sc := schema.CompileIndexSchema("es_compat", "r85-bigint", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"code": {Type: "long"},
		},
	})
	sc.Fields["code"] = schema.FieldBinding{ESFieldPath: "code", ColumnName: "c_code", DorisType: schema.DorisBigInt}
	h := HitRow{ID: "1", Source: json.RawMessage(`{"code":"2026-05-02"}`)}
	sorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "code", Order: "asc"}}}
	if !hitIsAfterSearchAfter(h, sorts, []any{"2026-05-01"}, sc) {
		t.Fatal("expected DorisBigInt string cursor comparison to keep string semantics (2026-05-02 > 2026-05-01)")
	}
}

func TestRound85_P1_ESQLMultivalueAndSQLDistinctOrderBy(t *testing.T) {
	t.Parallel()
	// []string comparisons + empty array IS NULL + MV LIKE / NOT LIKE / RLIKE / NOT RLIKE.
	eval := evalESQLExpr

	rMV := map[string]any{"tags": []string{"alpha", "beta"}}
	if got := eval(`tags LIKE "alp*"`, rMV); got != true {
		t.Fatalf("expected []string LIKE true, got %#v", got)
	}
	if got := eval(`tags NOT LIKE "alp*"`, rMV); got != false {
		t.Fatalf("expected []string NOT LIKE false, got %#v", got)
	}
	if got := eval(`tags RLIKE "bet.*"`, rMV); got != true {
		t.Fatalf("expected []string RLIKE true, got %#v", got)
	}
	if got := eval(`tags NOT RLIKE "zzz"`, rMV); got != true {
		t.Fatalf("expected []string NOT RLIKE true, got %#v", got)
	}
	if got := eval(`tags == "beta"`, rMV); got != true {
		t.Fatalf("expected []string == true, got %#v", got)
	}
	rEmpty := map[string]any{"tags": []string{}}
	if got := eval(`tags IS NULL`, rEmpty); got != true {
		t.Fatalf("expected empty []string IS NULL -> true, got %#v", got)
	}
	if got := eval(`tags IS NOT NULL`, rEmpty); got != false {
		t.Fatalf("expected empty []string IS NOT NULL -> false, got %#v", got)
	}
	if got := eval(`tags LIKE "a*"`, rEmpty); got != nil {
		t.Fatalf("expected empty []string LIKE -> nil, got %#v", got)
	}

	// P1-2: buildSQLGroupedPushdownR73 must bail out when SELECT DISTINCT has an ORDER BY metric.
	stmt := &sqlSelectStmt{
		distinct: true,
		top:      -1,
		limit:    -1,
		offset:   -1,
		items:    []sqlSelectItem{{expr: &sqlColExpr{name: "grp"}}},
		from:     "idx",
		orderBy: []sqlOrderItem{
			{expr: &sqlFuncExpr{name: "COUNT", args: []sqlExpr{&sqlColExpr{name: "*"}}}, desc: true},
		},
	}
	mapped := map[string]string{"grp": "grp"}
	colTypes := map[string]string{"grp": "keyword"}
	if plan := buildSQLGroupedPushdownR73(stmt, map[string]any{}, mapped, colTypes); plan != nil {
		t.Fatalf("expected nil pushdown plan for DISTINCT with ORDER BY COUNT(*), got %+v", plan)
	}
}

func TestRound85_P1_TextSimilarityRerankerAndRuleRetriever(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	h := srv.Handler()

	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, method, path, bytes.NewBufferString(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	if rr := do(http.MethodPut, "/r85-ret", `{"mappings":{"properties":{"rank_val":{"type":"long"},"body":{"type":"text"}}}}`); rr.Code >= 400 {
		t.Fatalf("PUT index failed: %d %s", rr.Code, rr.Body.String())
	}
	do(http.MethodPut, "/r85-ret/_doc/1?refresh=true", `{"rank_val":1,"body":"alpha query term"}`)
	do(http.MethodPut, "/r85-ret/_doc/2?refresh=true", `{"rank_val":2,"body":"beta query term"}`)
	do(http.MethodPut, "/r85-ret/_doc/3?refresh=true", `{"rank_val":3,"body":"gamma pinned term"}`)

	// P1-3: text_similarity_reranker rank_window_size <= 0 -> 400.
	rr := do(http.MethodPost, "/r85-ret/_search", `{
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match_all": {}}}},
				"field": "body",
				"inference_id": "missing-ep",
				"inference_text": "query",
				"rank_window_size": 0
			}
		}
	}`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on rank_window_size=0, got %d %s", rr.Code, rr.Body.String())
	}

	// P1-4: rule retriever clears subReq.SearchAfter, passes Sort to pinReq, deduplicates deterministically,
	// and computes max_score before applying search_after filtering.
	if rr := do(http.MethodPut, "/_query_rules/r85-ret-rules", `{"rules":[{"rule_id":"pin3","type":"pinned","criteria":[{"type":"always"}],"actions":{"ids":["3","3"]}}]}`); rr.Code >= 400 {
		t.Fatalf("PUT ruleset failed: %d %s", rr.Code, rr.Body.String())
	}
	sz2 := 2
	ruleReq := &esast.SearchRequest{
		Size:        &sz2,
		Sort:        esast.SortSlice{{Entry: esast.SortEntry{Field: "rank_val", Order: "asc"}}},
		SearchAfter: []any{int64(1)},
		Retriever: &esast.RetrieverSpec{
			Rule: &esast.RuleRetrieverSpec{
				MatchCriteria: map[string]any{},
				RulesetIDs:    []string{"r85-ret-rules"},
				Retriever:     &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
			},
		},
	}
	httpRuleReq := httptest.NewRequestWithContext(ctx, http.MethodPost, "/r85-ret/_search", nil)
	env, st, eType, eReason := srv.executeRuleRetrieverSearchR74(ctx, httpRuleReq, "r85-ret", []string{"r85-ret"}, ruleReq, time.Now().UTC())
	if st != http.StatusOK || env == nil {
		t.Fatalf("rule retriever with search_after failed: %d %s %s", st, eType, eReason)
	}
	hitsObj, _ := env["hits"].(map[string]any)
	hitsArr, _ := hitsObj["hits"].([]map[string]any)
	if len(hitsArr) != 2 {
		b, _ := json.Marshal(env)
		t.Fatalf("expected 2 hits after search_after [1], got %s", string(b))
	}
	seenIDs := make(map[string]bool)
	for _, hm := range hitsArr {
		id, _ := hm["_id"].(string)
		if seenIDs[id] {
			b, _ := json.Marshal(env)
			t.Fatalf("duplicate pinned doc _id=%s in %s", id, string(b))
		}
		seenIDs[id] = true
	}
}

func TestRound85_P2_EQLUntilMaxspanAndESQLDateTrunc2Weeks(t *testing.T) {
	t.Parallel()
	// P2-4: DATE_TRUNC('2 weeks', ts) handles distant dates without time.Duration overflow.
	ts := time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC)
	got := evalESQLFunc("DATE_TRUNC", []any{"2 weeks", ts.Format(time.RFC3339)})
	if gotStr, ok := got.(string); !ok || !strings.HasPrefix(gotStr, "2026-05-") {
		t.Fatalf("unexpected DATE_TRUNC 2 weeks result: %#v", got)
	}
	ancient := time.Date(1500, 3, 15, 0, 0, 0, 0, time.UTC)
	gotAncient := evalESQLFunc("DATE_TRUNC", []any{"2 weeks", ancient.Format(time.RFC3339)})
	if gotStr, ok := gotAncient.(string); !ok || !strings.HasPrefix(gotStr, "1500-") {
		t.Fatalf("unexpected ancient DATE_TRUNC 2 weeks result: %#v", gotAncient)
	}

	// P2-2: EQL sequence with trailing absent stage + maxspan + until preserves expired survivor.
	ctx := context.Background()
	srv := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	h := srv.Handler()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, method, path, bytes.NewBufferString(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	if rr := do(http.MethodPut, "/r85-eql", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"event":{"properties":{"category":{"type":"keyword"}}},"host":{"properties":{"name":{"type":"keyword"}}},"action":{"type":"keyword"}}}}`); rr.Code >= 400 {
		t.Fatalf("PUT /r85-eql failed: %d %s", rr.Code, rr.Body.String())
	}
	do(http.MethodPut, "/r85-eql/_doc/1?refresh=true", `{"@timestamp":"2026-05-01T00:00:00Z","event":{"category":"process"},"host":{"name":"h1"},"action":"start"}`)
	do(http.MethodPut, "/r85-eql/_doc/2?refresh=true", `{"@timestamp":"2026-05-01T00:10:00Z","event":{"category":"process"},"host":{"name":"h1"},"action":"abort"}`)

	rr := do(http.MethodPost, "/r85-eql/_eql/search", `{
		"query": "sequence by host.name with maxspan=5m [process where action == \"start\"] ![process where action == \"bad\"] until [process where action == \"abort\"]"
	}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("EQL sequence until failed: %d %s", rr.Code, rr.Body.String())
	}
	var eqlResp struct {
		Hits struct {
			Sequences []map[string]any `json:"sequences"`
		} `json:"hits"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &eqlResp); err != nil {
		t.Fatalf("unmarshal EQL response: %v", err)
	}
	if len(eqlResp.Hits.Sequences) != 1 {
		t.Fatalf("expected expired trailing-absent survivor to remain after late until, got %s", rr.Body.String())
	}
}

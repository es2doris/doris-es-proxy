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
	"net/http"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound82_PushdownParity_EQL_SQL_ESQL_PPL_Retriever_And_MemDSL(t *testing.T) {
	t.Parallel()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = s.Close(context.Background()) }()
	h := s.Handler()

	mustOK := func(method, path, body string) {
		t.Helper()
		c, _, r := doR81SecReq(t, h, method, path, body, nil)
		if c >= 400 {
			t.Fatalf("setup %s %s failed: %d %s", method, path, c, r)
		}
	}

	mustOK(http.MethodPut, "/r82-ev", `{"mappings":{"properties":{"cat_custom":{"type":"keyword"},"msg":{"type":"keyword"},"n":{"type":"long"},"@timestamp":{"type":"date"}}}}`)
	mustOK(http.MethodPut, "/r82-ev/_doc/1?refresh=true", `{"cat_custom":"process","msg":"hello_1","n":10,"@timestamp":"2026-01-01T00:00:00Z"}`)
	mustOK(http.MethodPut, "/r82-ev/_doc/2?refresh=true", `{"cat_custom":"network","msg":"world_2","@timestamp":"2026-01-01T00:01:00Z"}`)

	// 1. EQL custom event_category_field pushes down against custom field instead of event.category.
	cEQL, _, rEQL := doR81SecReq(t, h, http.MethodPost, "/r82-ev/_eql/search", `{"event_category_field":"cat_custom","query":"process where true"}`, nil)
	if cEQL != http.StatusOK || !strings.Contains(rEQL, `"hello_1"`) || strings.Contains(rEQL, `"world_2"`) {
		t.Fatalf("expected EQL custom event_category_field to match only doc 1, got %d %s", cEQL, rEQL)
	}

	// 2. EQL pushdown rejects raw anchored regexp and non-string LIKE.
	colTypes := map[string]string{"msg": "keyword", "n": "long"}
	if _, ok, _ := translateEQLExprToESDSLWithExactR81(&eqlBinExpr{op: "RLIKE", left: &eqlFieldExpr{name: "msg"}, right: &eqlLitExpr{val: "^hello.*$"}}, colTypes, 0); ok {
		t.Fatalf("expected anchored RLIKE not pushed to ES regexp")
	}
	if _, ok, _ := translateEQLExprToESDSLWithExactR81(&eqlBinExpr{op: "LIKE", left: &eqlFieldExpr{name: "n"}, right: &eqlLitExpr{val: "1%"}}, colTypes, 0); ok {
		t.Fatalf("expected non-string LIKE not pushed to ES wildcard")
	}

	// 3. ES|QL in-memory 3VL: NOT NULL == UNKNOWN (excluded by WHERE), FALSE AND NULL == FALSE, TRUE OR NULL == TRUE, 1 NOT IN (2, NULL) == UNKNOWN.
	row := map[string]any{"msg": "a", "n": nil}
	if evalESQLCond("NOT (n == 1)", row) {
		t.Fatalf("expected NOT (NULL == 1) to be UNKNOWN/false in WHERE")
	}
	if evalESQLCond("1 NOT IN (2, n)", row) {
		t.Fatalf("expected 1 NOT IN (2, NULL) to be UNKNOWN/false in WHERE")
	}
	if !evalESQLCond("msg == 'a' OR n == 1", row) {
		t.Fatalf("expected TRUE OR UNKNOWN to be TRUE")
	}
	if evalESQLCond("msg == 'b' AND n == 1", row) {
		t.Fatalf("expected FALSE AND UNKNOWN to be FALSE")
	}

	// 4. SQL in-memory 3VL.
	if v := evalSQLExprOnRow(&sqlInExpr{left: &sqlLitExpr{val: int64(1)}, list: []sqlExpr{&sqlLitExpr{val: int64(2)}, &sqlLitExpr{val: nil}}, negate: true}, row, nil); v != nil {
		t.Fatalf("expected SQL 1 NOT IN (2, NULL) == nil, got %#v", v)
	}
	if v := evalSQLExprOnRow(&sqlBinaryExpr{op: "OR", left: &sqlLitExpr{val: true}, right: &sqlLitExpr{val: nil}}, row, nil); v != true {
		t.Fatalf("expected SQL TRUE OR NULL == true, got %#v", v)
	}

	// 5. ES|QL buildESQLSearchPushdownR72 does not push WHERE past KEEP/DROP; KEEP prunes dropped columns in memory.
	plan := buildESQLSearchPushdownR72([]string{"FROM r82-ev", "KEEP msg", "WHERE n == 10"}, nil, 0, esqlIndexFieldSummaryRound63{}, nil)
	if plan.pushedWhereStages[2] {
		t.Fatalf("expected WHERE after KEEP not pushed down")
	}
	cKeep, _, rKeep := doR81SecReq(t, h, http.MethodPost, "/_query", `{"query":"FROM r82-ev | KEEP msg | WHERE n == 10"}`, nil)
	if cKeep == http.StatusOK && strings.Contains(rKeep, `"hello_1"`) {
		t.Fatalf("expected KEEP msg to drop n before WHERE n == 10, got %s", rKeep)
	}

	// 6. MemoryBackend evalDoris4SearchDSLR80Mem NOT precedence (NOT foo AND bar == (NOT foo) AND bar).
	memRow := map[string]any{"body": "bar baz"}
	if evalDoris4SearchDSLR80Mem(memRow, "NOT foo AND baz", "body", "OR") != true {
		t.Fatalf("expected 'NOT foo AND baz' to match 'bar baz'")
	}
	if evalDoris4SearchDSLR80Mem(memRow, "NOT baz AND qux", "body", "OR") != false {
		t.Fatalf("expected 'NOT baz AND qux' to NOT match 'bar baz'")
	}

	// 7. PPL rewritePPLWhereR73 supports <> and =~.
	gotPPL := rewritePPLWhereR73("a <> 'x' AND b =~ 'foo.*'")
	if !strings.Contains(gotPPL, "!=") || !strings.Contains(gotPPL, "RLIKE") {
		t.Fatalf("expected PPL <> -> != and =~ -> RLIKE, got %q", gotPPL)
	}

	// 8. Rule retriever returns "hits": [] (not null) when empty.
	mustOK(http.MethodPut, "/_query_rules/r82_empty_rs", `{"rules":[{"rule_id":"r1","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["no_match"]}],"actions":{"ids":["999"]}}]}`)
	cRet, _, rRet := doR81SecReq(t, h, http.MethodPost, "/r82-ev/_search", `{
		"retriever":{"rule":{"ruleset_ids":["r82_empty_rs"],"match_criteria":{"q":"x"},"retriever":{"standard":{"query":{"term":{"msg":"nope"}}}}}}
	}`, nil)
	if cRet != http.StatusOK {
		t.Fatalf("rule retriever empty failed: %d %s", cRet, rRet)
	}
	var retResp map[string]any
	_ = json.Unmarshal([]byte(rRet), &retResp)
	hitsObj, _ := retResp["hits"].(map[string]any)
	if hitsArr, ok := hitsObj["hits"].([]any); !ok || hitsArr == nil {
		t.Fatalf("expected rule retriever hits to be non-nil JSON array [], got %#v", hitsObj["hits"])
	}

	// 9. tryRewriteTwoPhaseAutoDateHistogramR78 bails out on runtime-eval schema.
	rtSc := schema.CompileIndexSchema("es_compat", "r82_rt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}},
	})
	rtSc.IsRuntimeEvalSchema = true
	var adhReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{"size":0,"aggs":{"h":{"auto_date_histogram":{"field":"@timestamp","buckets":5}}}}`), &adhReq)
	if rw, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(context.Background(), nil, []string{"r82_rt"}, &adhReq, nil, map[string]*schema.IndexSchema{"r82_rt": rtSc}); rw != nil {
		t.Fatalf("expected two-phase auto_date_histogram rewrite to skip runtime-eval schema")
	}
}

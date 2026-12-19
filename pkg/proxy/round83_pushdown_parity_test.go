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
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound83_Pushdown_ESQL_SQL3VL_EQL_PPL_MemBackend_And_SearchAfter(t *testing.T) {
	t.Parallel()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()
	doReq := func(method, path, body string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// 1. SQL 3VL BETWEEN / NOT BETWEEN with NULL bound.
	row := map[string]any{"x": float64(5)}
	bNot := &sqlBetweenExpr{val: &sqlColExpr{name: "x"}, low: &sqlLitExpr{val: float64(10)}, high: &sqlLitExpr{val: nil}, negate: true}
	if got := evalSQLExprOnRowDepthR74(bNot, row, nil, 0); got != true {
		t.Fatalf("expected 5 NOT BETWEEN 10 AND NULL -> true, got %#v", got)
	}
	bPos := &sqlBetweenExpr{val: &sqlColExpr{name: "x"}, low: &sqlLitExpr{val: float64(10)}, high: &sqlLitExpr{val: nil}, negate: false}
	if got := evalSQLExprOnRowDepthR74(bPos, row, nil, 0); got != false {
		t.Fatalf("expected 5 BETWEEN 10 AND NULL -> false, got %#v", got)
	}
	bUnk := &sqlBetweenExpr{val: &sqlColExpr{name: "x"}, low: &sqlLitExpr{val: float64(1)}, high: &sqlLitExpr{val: nil}, negate: false}
	if got := evalSQLExprOnRowDepthR74(bUnk, row, nil, 0); got != nil {
		t.Fatalf("expected 5 BETWEEN 1 AND NULL -> nil, got %#v", got)
	}

	// 2. PPL !~ rewritten to NOT RLIKE.
	if got := rewritePPLWhereR73(`msg !~ "foo.*"`); !strings.Contains(got, " NOT RLIKE ") {
		t.Fatalf("expected PPL !~ to rewrite to NOT RLIKE, got %q", got)
	}

	// 3. MemoryBackend +foo bar (SHOULD+MUST) and -(a OR b) / -fld:(a).
	doc := map[string]any{"msg": "foo baz", "tag": "ok"}
	if !evalDoris4SearchDSLR80Mem(doc, "+foo bar", "msg", "OR") {
		t.Fatalf("expected +foo bar to match doc containing foo without bar")
	}
	if evalDoris4SearchDSLR80Mem(map[string]any{"msg": "bar baz"}, "+foo bar", "msg", "OR") {
		t.Fatalf("expected +foo bar to reject doc missing required foo")
	}
	if evalDoris4SearchDSLR80Mem(doc, "-(foo baz)", "msg", "OR") {
		t.Fatalf("expected -(foo baz) to exclude matching doc")
	}
	if !evalDoris4SearchDSLR80Mem(doc, "-tag:(bad)", "msg", "OR") {
		t.Fatalf("expected -tag:(bad) to match doc with tag=ok")
	}

	// 4. EQL case-sensitive like vs case-insensitive like~, regex vs regex~, symmetric null == / !=.
	code, body := doReq(http.MethodPut, "/eql-r83", `{"mappings":{"properties":{"event":{"properties":{"category":{"type":"keyword"}}},"name":{"type":"keyword"}}}}`)
	if code != http.StatusOK {
		t.Fatalf("PUT /eql-r83 failed: %d %s", code, body)
	}
	doReq(http.MethodPut, "/eql-r83/_doc/1?refresh=true", `{"event":{"category":"process"},"name":"Alice"}`)
	doReq(http.MethodPut, "/eql-r83/_doc/2?refresh=true", `{"event":{"category":"process"},"name":"alice"}`)
	doReq(http.MethodPut, "/eql-r83/_doc/3?refresh=true", `{"event":{"category":"process"}}`)

	assertEQLCount := func(q string, want int) {
		t.Helper()
		c, b := doReq(http.MethodPost, "/eql-r83/_eql/search", `{"query":`+mustJSONR83(q)+`}`)
		if c != http.StatusOK {
			t.Fatalf("EQL %q failed: %d %s", q, c, b)
		}
		var resp struct {
			Hits struct {
				Events []any `json:"events"`
			} `json:"hits"`
		}
		if err := json.Unmarshal([]byte(b), &resp); err != nil {
			t.Fatalf("decode EQL response failed: %v", err)
		}
		if len(resp.Hits.Events) != want {
			t.Fatalf("EQL %q got %d events, want %d (%s)", q, len(resp.Hits.Events), want, b)
		}
	}
	assertEQLCount(`process where name like "Alice"`, 1)
	assertEQLCount(`process where name like~ "alice"`, 2)
	assertEQLCount(`process where name regex "A.*"`, 1)
	assertEQLCount(`process where name regex~ "a.*"`, 2)
	assertEQLCount(`process where null == name`, 1)
	assertEQLCount(`process where null != name`, 2)
	assertEQLCount(`process where not (name == "Alice")`, 2)

	// 5. ES|QL RENAME existing target column deduplicates colOrder; tryRewriteTwoPhaseAutoDateHistogramR78 bails on MinScore/Slice.
	code, body = doReq(http.MethodPut, "/esql-r83", `{"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"},"ts":{"type":"date"}}}}`)
	if code != http.StatusOK {
		t.Fatalf("PUT /esql-r83 failed: %d %s", code, body)
	}
	doReq(http.MethodPut, "/esql-r83/_doc/1?refresh=true", `{"a":"va","b":"vb","ts":"2026-01-01T00:00:00Z"}`)
	code, body = doReq(http.MethodPost, "/_query", `{"query":"FROM esql-r83 | KEEP a, b | RENAME a AS b"}`)
	if code != http.StatusOK {
		t.Fatalf("ES|QL RENAME failed: %d %s", code, body)
	}
	var eqResp struct {
		Columns []struct {
			Name string `json:"name"`
		} `json:"columns"`
	}
	if err := json.Unmarshal([]byte(body), &eqResp); err != nil {
		t.Fatalf("decode ES|QL response failed: %v", err)
	}
	if len(eqResp.Columns) != 1 || eqResp.Columns[0].Name != "b" {
		t.Fatalf("expected single deduplicated column [b] after RENAME a AS b, got %+v", eqResp.Columns)
	}

	minS := 0.5
	reqMin := &esast.SearchRequest{
		MinScore: &minS,
		Aggs:     map[string]esast.AggSpec{"h": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Buckets: 5}}},
	}
	if out, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(context.Background(), nil, []string{"esql-r83"}, reqMin, nil, nil); out != nil {
		t.Fatalf("expected auto_date_histogram two-phase rewrite to bail out on MinScore")
	}
	reqSlice := &esast.SearchRequest{
		Slice: &esast.SliceSpec{ID: 0, Max: 2},
		Aggs:  map[string]esast.AggSpec{"h": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "ts", Buckets: 5}}},
	}
	if out, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(context.Background(), nil, []string{"esql-r83"}, reqSlice, nil, nil); out != nil {
		t.Fatalf("expected auto_date_histogram two-phase rewrite to bail out on Slice")
	}
}

func mustJSONR83(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

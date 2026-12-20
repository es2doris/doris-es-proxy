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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound86_Parity_CompareAndSQLDistinctAndDateTrunc(t *testing.T) {
	t.Parallel()
	// String-vs-string must compare lexicographically, not numerically ("007" != "7").
	if compareESQLValues("007", "7") >= 0 {
		t.Fatal("expected string '007' < '7' lexicographically")
	}
	if sqlValuesEqual("007", "7") {
		t.Fatal("expected sqlValuesEqual('007', '7') == false")
	}
	// Exact int64 > 2^53 must not lose precision via float64.
	var bigA int64 = (1 << 53) + 1
	var bigB int64 = (1 << 53) + 2
	if compareESQLValues(bigA, bigB) >= 0 {
		t.Fatal("expected exact int64 comparison bigA < bigB")
	}
	if sqlValuesEqual(bigA, bigB) {
		t.Fatal("expected sqlValuesEqual(bigA, bigB) == false")
	}
	// Multi-week DATE_TRUNC must bail out of SQL pushdown (Monday vs Thursday epoch).
	if _, _, ok := parseBucketDateIntervalR74("2 weeks"); ok {
		t.Fatal("expected parseBucketDateIntervalR74('2 weeks') to bail out of SQL pushdown")
	}
	if _, _, ok := parseBucketDateIntervalR74("2w"); ok {
		t.Fatal("expected parseBucketDateIntervalR74('2w') to bail out of SQL pushdown")
	}
	// Multi-quarter DATE_TRUNC floors total quarters by N.
	gotQ, okQ := evalESQLFuncRound57("DATE_TRUNC", []any{"2 quarters", "2026-05-15T12:00:00Z"})
	if gs, _ := gotQ.(string); !okQ || !strings.HasPrefix(gs, "2026-01-01") {
		t.Fatalf("expected DATE_TRUNC('2 quarters', 2026-05-15) -> 2026-01-01..., got %#v ok=%v", gotQ, okQ)
	}
	// Left-associative *, /, % precedence.
	if v := evalNumericExprMemoR85(map[string]any{"a": 10.0, "b": 5.0, "c": 2.0}, "a / b * c", 0, newMemExprEvalMemoR85()); v != 4.0 {
		t.Fatalf("expected (10 / 5) * 2 == 4, got %v", v)
	}
	if v := evalNumericExprMemoR85(map[string]any{"a": 10.0, "b": 3.0, "c": 2.0}, "a % b * c", 0, newMemExprEvalMemoR85()); v != 2.0 {
		t.Fatalf("expected (10 %% 3) * 2 == 2, got %v", v)
	}
}

func TestRound86_Parity_SQLDistinctAggs_RuleScoreSearchAfter_And_MVCompare(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	srv := NewServer("es_db", mem, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	do := func(m, p, b string) (int, string) {
		req := httptest.NewRequest(m, p, strings.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	do(http.MethodPut, "/r86_sql", `{"mappings":{"properties":{"grp":{"type":"keyword"},"v":{"type":"long"}}}}`)
	do(http.MethodPut, "/r86_sql/_doc/1?refresh=true", `{"grp":"g1","v":10}`)
	do(http.MethodPut, "/r86_sql/_doc/2?refresh=true", `{"grp":"g1","v":10}`)
	do(http.MethodPut, "/r86_sql/_doc/3?refresh=true", `{"grp":"g1","v":20}`)

	code, body := do(http.MethodPost, "/_sql", `{"query":"SELECT SUM(DISTINCT v), AVG(DISTINCT v), VAR_POP(DISTINCT v), STDDEV_POP(DISTINCT v) FROM r86_sql"}`)
	if code != http.StatusOK {
		t.Fatalf("SQL DISTINCT aggs failed: %d %s", code, body)
	}
	var resp struct {
		Rows [][]any `json:"rows"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil || len(resp.Rows) != 1 {
		t.Fatalf("unexpected SQL DISTINCT response: %s (err=%v)", body, err)
	}
	sumV, _ := resp.Rows[0][0].(float64)
	avgV, _ := resp.Rows[0][1].(float64)
	varV, _ := resp.Rows[0][2].(float64)
	stdV, _ := resp.Rows[0][3].(float64)
	if sumV != 30 || avgV != 15 || varV != 25 || math.Abs(stdV-5) > 1e-9 {
		t.Fatalf("expected SUM=30 AVG=15 VAR_POP=25 STDDEV_POP=5, got %v", resp.Rows[0])
	}

	// compareRuleSortAfterR84 defaults _score to desc and handles nil values cleanly.
	sorts := esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_score"}}}
	if cmp := compareRuleSortAfterR84([]any{5.0}, []any{2.0}, sorts); cmp >= 0 {
		t.Fatalf("expected _score 5.0 before 2.0 (default desc), got %d", cmp)
	}
	if cmp := compareRuleSortAfterR84([]any{nil}, []any{1.0}, sorts); cmp <= 0 {
		t.Fatalf("expected nil after non-nil, got %d", cmp)
	}

	// MV-vs-MV and [nil] comparisons in ES|QL.
	res := evalESQLExpr("a == b", map[string]any{"a": []any{"x", "y"}, "b": []any{"y", "z"}})
	if res != true {
		t.Fatalf("expected MV-vs-MV overlap == true, got %#v", res)
	}
	resNil := evalESQLExpr(`a == "x"`, map[string]any{"a": []any{nil}})
	if resNil != nil {
		t.Fatalf("expected [nil] == 'x' to yield nil, got %#v", resNil)
	}
}

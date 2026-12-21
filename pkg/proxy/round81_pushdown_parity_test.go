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
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound81_ESQL_SQL_EQL_PushdownSoundness(t *testing.T) {
	t.Parallel()

	// 1. splitESQLTopLevelAndR80 refuses partial-AND split across top-level OR / ||, and handles &&\t\n.
	if parts := splitESQLTopLevelAndR80(`a == 1 AND b == 2 OR c == 3`); parts != nil {
		t.Fatalf("expected nil split when top-level OR is present, got %v", parts)
	}
	if parts := splitESQLTopLevelAndR80(`a == 1 AND b == 2 || c == 3`); parts != nil {
		t.Fatalf("expected nil split when top-level || is present, got %v", parts)
	}
	if parts := splitESQLTopLevelAndR80("a == 1\tAND\nb == 2 && c == 3"); len(parts) != 3 {
		t.Fatalf("expected 3 clauses for tab/newline/&& split, got %v", parts)
	}

	// 2. KQL allows leading @timestamp and case-insensitive booleans.
	kql := convertKQLToLuceneQueryR72(`@timestamp >= 2026-01-01 and status:ok Or NoT err:true`)
	if !strings.Contains(kql, `@timestamp:[2026-01-01 TO *]`) || !strings.Contains(kql, " AND ") || !strings.Contains(kql, " OR NOT ") {
		t.Fatalf("unexpected KQL conversion for @timestamp & mixed-case booleans: %q", kql)
	}

	// 3. EQL pushdown: NOT (A AND partial) must NOT negate partial sub-expression; LIKE uses case_insensitive & ES|QL wildcards; event.category pushes down.
	mb := NewMemoryBackend(false)
	srv := NewServer("es_db", mb, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	h := srv.Handler()

	_ = doMockHTTP(t, h, http.MethodPut, "/r81_eql", `{"mappings":{"properties":{"event":{"properties":{"category":{"type":"keyword"}}},"proc":{"type":"keyword"},"msg":{"type":"text"},"ts":{"type":"date"},"val":{"type":"long"}}}}`)
	_ = doMockHTTP(t, h, http.MethodPut, "/r81_eql/_doc/1?refresh=true", `{"event":{"category":"process"},"proc":"Foo_Bar","msg":"hello world","ts":"1965-01-01T00:00:00Z","val":10}`)
	_ = doMockHTTP(t, h, http.MethodPut, "/r81_eql/_doc/2?refresh=true", `{"event":{"category":"network"},"proc":"baz","msg":"other","ts":"1970-01-01T00:00:00Z","val":20}`)

	colTypes := map[string]string{
		"event.category": "keyword",
		"proc":           "keyword",
		"msg":            "text",
		"ts":             "date",
	}
	// NOT (proc == "a" and unpushable(msg)) has exact=false on the AND -> refuse NOT pushdown.
	partialAnd := &eqlNotExpr{
		sub: &eqlBinExpr{
			op:    "AND",
			left:  &eqlBinExpr{op: "==", left: &eqlFieldExpr{name: "proc"}, right: &eqlLitExpr{val: "a"}},
			right: &eqlFuncExpr{name: "unknownFn", args: []eqlExpr{&eqlFieldExpr{name: "msg"}}},
		},
	}
	if q, ok, exact := translateEQLExprToESDSLWithExactR81(partialAnd, colTypes, 0); ok || exact || q != nil {
		t.Fatalf("expected NOT over partial AND to refuse pushdown, got ok=%v exact=%v q=%v", ok, exact, q)
	}
	// EQL LIKE uses convertESQLLikeToLuceneWildcardR72 (?/* preserved, %/_ mapped to */?), ignores bare text without .keyword, and is case-sensitive (like~ is case-insensitive).
	likeExpr := &eqlBinExpr{op: "LIKE", left: &eqlFieldExpr{name: "proc"}, right: &eqlLitExpr{val: "foo_bar*"}}
	likeQ, okL, exL := translateEQLExprToESDSLWithExactR81(likeExpr, colTypes, 0)
	if !okL || !exL {
		t.Fatalf("expected keyword LIKE pushdown ok=true exact=true, got ok=%v exact=%v", okL, exL)
	}
	likeJSON, _ := json.Marshal(likeQ)
	if !strings.Contains(string(likeJSON), `"case_insensitive":false`) || !strings.Contains(string(likeJSON), `"foo?bar*"`) {
		t.Fatalf("unexpected EQL LIKE DSL: %s", string(likeJSON))
	}
	textLike := &eqlBinExpr{op: "LIKE", left: &eqlFieldExpr{name: "msg"}, right: &eqlLitExpr{val: "hello*"}}
	if qT, okT, _ := translateEQLExprToESDSLWithExactR81(textLike, colTypes, 0); okT || qT != nil {
		t.Fatalf("expected bare text field without .keyword to skip LIKE pushdown, got %v", qT)
	}

	// buildEQLPushdownQueryR79 pushes event.category when category != "any" even without where clause.
	astCat := &eqlQueryAST{single: eqlStageSpec{category: "process"}}
	if catQ := buildEQLPushdownQueryWithCatFieldR82(srv, context.Background(), "r81_eql", astCat, "event.category", nil); catQ == nil {
		t.Fatalf("expected event.category pushdown filter on bare category EQL stage")
	}

	// 4. ES|QL Top-N terms pushdown: \U0010FFFF null sentinel + COUNT(*) in second metric position.
	esqlDSL, okTopN := tryBuildESQLTopNTermsDSLR78(
		[]string{"SORT cnt DESC", "LIMIT 2"},
		nil,
		new(int),
		map[string]any{"match_all": map[string]any{}},
		[]groupedSourceSpecR74{{source: map[string]any{"g0": map[string]any{"terms": map[string]any{"field": "proc"}}}}},
		[]string{"proc"},
		map[string]string{"proc": "keyword"},
		[]pushdownAggMetricSpecR73{
			{fn: "SUM", outCol: "tot", field: "val"},
			{fn: "COUNT_STAR", outCol: "cnt"},
		},
	)
	if !okTopN {
		t.Fatalf("expected Top-N terms pushdown when COUNT(*) is metric index 1")
	}
	if !strings.HasPrefix(esqlTopNNullSentinelR78, "\U0010FFFF") {
		t.Fatalf("expected U+10FFFF null sentinel, got %q", esqlTopNNullSentinelR78)
	}
	esqlBytes, _ := json.Marshal(esqlDSL)
	if !strings.Contains(string(esqlBytes), `"_count":"desc"`) {
		t.Fatalf("expected _count:desc order in ES|QL Top-N terms DSL, got %s", string(esqlBytes))
	}

	// 5. SQL TOP N + NULLS FIRST bailout + HAVING RLIKE isRegex preservation.
	bTrue := true
	if _, _, okOrd := resolveSQLTopNGroupOrderR80(sqlOrderItem{expr: &sqlColExpr{name: "proc"}, nullsFirst: &bTrue}, "proc", "proc", nil, nil); okOrd {
		t.Fatalf("expected resolveSQLTopNGroupOrderR80 to bail out when NULLS FIRST is explicitly specified")
	}
	rebound := bindSQLPushedMetricsWithRepR74(&sqlLikeExpr{left: &sqlColExpr{name: "proc"}, pattern: &sqlLitExpr{val: "^Foo.*"}, isRegex: true}, map[string]any{}, map[string]any{})
	if reLike, okR := rebound.(*sqlLikeExpr); !okR || !reLike.isRegex {
		t.Fatalf("expected bindSQLPushedMetricsWithRepR74 to preserve isRegex=true, got %#v", rebound)
	}
}

func TestRound81_AutoDateHistPre1970_SearchDSL_RetrieverLinear_RuntimeAliasPushdown(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_db", mb, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	h := srv.Handler()

	_ = doMockHTTP(t, h, http.MethodPut, "/r81_p2", `{"mappings":{"properties":{"ts":{"type":"date"},"title":{"type":"text"},"tag":{"type":"keyword"},"val":{"type":"long"}}}}`)
	_ = doMockHTTP(t, h, http.MethodPut, "/r81_p2/_doc/1?refresh=true", `{"ts":"1960-05-01T00:00:00Z","title":"apache doris lakehouse","tag":"allow","val":10}`)
	_ = doMockHTTP(t, h, http.MethodPut, "/r81_p2/_doc/2?refresh=true", `{"ts":"1970-01-01T00:00:00Z","title":"apache hadoop","tag":"deny","val":20}`)
	_ = doMockHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r81_p2","alias":"r81_alias","filter":{"term":{"tag":"allow"}}}}]}`)

	// 1. Two-phase auto_date_histogram succeeds cleanly on pre-1970 and epoch-0 dates.
	recADH := doMockHTTP(t, h, http.MethodPost, "/r81_p2/_search", `{"size":0,"aggs":{"h":{"auto_date_histogram":{"field":"ts","buckets":5}}}}`)
	if recADH.Code != http.StatusOK || !strings.Contains(recADH.Body.String(), `"doc_count":1`) {
		t.Fatalf("expected pre-1970 + epoch-0 auto_date_histogram buckets, got %d: %s", recADH.Code, recADH.Body.String())
	}

	// 2. MemoryBackend evalDoris4SearchDSLR80Mem boolean AND / OR / NOT / parens.
	row := map[string]any{"f__title": "apache doris lakehouse"}
	if !evalDoris4SearchDSLR80Mem(row, `f__title:(doris OR hive) AND NOT f__title:hadoop`, "f__title", "OR") {
		t.Fatalf("expected boolean SEARCH DSL to match row")
	}
	if evalDoris4SearchDSLR80Mem(row, `f__title:(doris OR hive) AND f__title:hadoop`, "f__title", "OR") {
		t.Fatalf("did not expect row without hadoop to match AND boolean SEARCH DSL")
	}

	// 3. retriever.linear enforces rank_window_size >= from + size and honors integer track_total_hits.
	recLinErr := doMockHTTP(t, h, http.MethodPost, "/r81_p2/_search", `{
		"from": 10, "size": 5,
		"retriever": {"linear": {"retrievers": [{"retriever": {"standard": {"query": {"match_all": {}}}}, "weight": 1.0}], "rank_window_size": 12}}
	}`)
	if recLinErr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when rank_window_size (12) < from + size (15), got %d: %s", recLinErr.Code, recLinErr.Body.String())
	}

	env := srv.buildCombinedSearchEnvelopeR72(
		[]string{"r81_p2"},
		&esast.SearchRequest{TrackTotalHits: 1},
		[]map[string]any{{"_id": "1"}, {"_id": "2"}},
		5,
		1.0,
		nil,
		time.Now(),
	)
	hitsMap := env["hits"].(map[string]any)
	totMap := hitsMap["total"].(map[string]any)
	if totMap["relation"] != "gte" || totMap["value"] != int64(1) {
		t.Fatalf("expected integer track_total_hits=1 to set relation=gte value=1 for total=5, got %+v", totMap)
	}

	// 4. Runtime-mappings query against filtered alias pushes pure-SQL alias filter (`tag == "allow"`) so denied doc 2 is excluded before runtime eval,
	// while alias/DLS filters referencing runtime fields are NOT pushed into SQL and still evaluate in runtime.
	recRT := doMockHTTP(t, h, http.MethodPost, "/r81_alias/_search", `{
		"runtime_mappings": {"rt_double": {"type": "long", "script": {"source": "emit(doc['val'].value * 2)"}}},
		"fields": ["rt_double"],
		"query": {"match_all": {}}
	}`)
	if recRT.Code != http.StatusOK || !strings.Contains(recRT.Body.String(), `"_id":"1"`) || strings.Contains(recRT.Body.String(), `"_id":"2"`) {
		t.Fatalf("expected runtime_mappings search on filtered alias to return only allowed doc 1, got %d: %s", recRT.Code, recRT.Body.String())
	}

	_ = doMockHTTP(t, h, http.MethodPut, "/r81_p2_rt", `{
		"mappings": {
			"properties": {"tag": {"type": "keyword"}},
			"runtime": {"rt_tag": {"type": "keyword", "script": {"source": "emit(doc['tag'].value + '_rt')"}}}
		}
	}`)
	_ = doMockHTTP(t, h, http.MethodPut, "/r81_p2_rt/_doc/1?refresh=true", `{"tag":"allow"}`)
	_ = doMockHTTP(t, h, http.MethodPut, "/r81_p2_rt/_doc/2?refresh=true", `{"tag":"deny"}`)
	_ = doMockHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r81_p2_rt","alias":"r81_rt_alias","filter":{"term":{"rt_tag":"allow_rt"}}}}]}`)
	recRTAlias := doMockHTTP(t, h, http.MethodPost, "/r81_rt_alias/_search", `{"query":{"match_all":{}}}`)
	if recRTAlias.Code != http.StatusOK || !strings.Contains(recRTAlias.Body.String(), `"_id":"1"`) || strings.Contains(recRTAlias.Body.String(), `"_id":"2"`) {
		t.Fatalf("expected runtime-field filtered alias to match doc 1 via runtime eval, got %d: %s", recRTAlias.Code, recRTAlias.Body.String())
	}
}

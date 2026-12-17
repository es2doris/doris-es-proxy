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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r80CutoffSQLMockBackend struct {
	*MemoryBackend
	rows []map[string]any
	err  error
}

func (b *r80CutoffSQLMockBackend) QueryRows(_ context.Context, _ string) ([]map[string]any, error) {
	if b.err != nil {
		return nil, b.err
	}
	return b.rows, nil
}

func TestRound80Cov_ProxyR80HelpersAndErrorBranches(t *testing.T) {
	t.Parallel()

	// 1. sqlExprGuaranteesNonNullOnFieldR80 & resolveSQLTopNGroupOrderR80
	colCat := &sqlColExpr{name: "cat"}
	colOther := &sqlColExpr{name: "other"}
	litA := &sqlLitExpr{val: "a"}
	if sqlExprGuaranteesNonNullOnFieldR80(nil, "cat") || sqlExprGuaranteesNonNullOnFieldR80(colCat, "") {
		t.Fatalf("expected false for nil/empty")
	}
	if !sqlExprGuaranteesNonNullOnFieldR80(&sqlIsNullExpr{sub: colCat, negate: true}, "cat") {
		t.Fatalf("expected IS NOT NULL on cat to guarantee non-null")
	}
	if sqlExprGuaranteesNonNullOnFieldR80(&sqlIsNullExpr{sub: colCat, negate: false}, "cat") {
		t.Fatalf("expected IS NULL to return false")
	}
	andExpr := &sqlBinaryExpr{op: "AND", left: &sqlBinaryExpr{op: "=", left: colCat, right: litA}, right: &sqlBinaryExpr{op: "=", left: colOther, right: litA}}
	if !sqlExprGuaranteesNonNullOnFieldR80(andExpr, "cat") {
		t.Fatalf("expected AND with cat = 'a' to guarantee non-null")
	}
	if !sqlExprGuaranteesNonNullOnFieldR80(&sqlBinaryExpr{op: ">=", left: litA, right: colCat}, "cat") {
		t.Fatalf("expected 'a' >= cat to guarantee non-null")
	}
	if !sqlExprGuaranteesNonNullOnFieldR80(&sqlInExpr{left: colCat, list: []sqlExpr{litA}, negate: false}, "cat") {
		t.Fatalf("expected cat IN ('a') to guarantee non-null")
	}

	items := []sqlSelectItem{
		{alias: "c_alias", expr: &sqlFuncExpr{name: "COUNT"}},
		{alias: "sum_p", expr: &sqlColExpr{name: "SUM_P"}},
	}
	metrics := []pushdownAggMetricSpecR73{
		{outCol: "c_star", fn: "COUNT_STAR"},
		{outCol: "SUM_P", fn: "SUM"},
	}
	if _, _, ok := resolveSQLTopNGroupOrderR80(sqlOrderItem{}, "cat", "cat", items, metrics); ok {
		t.Fatalf("expected nil ord.expr to return false")
	}
	if k, d, ok := resolveSQLTopNGroupOrderR80(sqlOrderItem{expr: colCat, desc: true}, "cat", "cat", items, metrics); !ok || k != "_key" || d != "desc" {
		t.Fatalf("unexpected group col order: %q %q %v", k, d, ok)
	}
	if k, d, ok := resolveSQLTopNGroupOrderR80(sqlOrderItem{expr: &sqlColExpr{name: "c_alias"}, desc: true}, "cat", "cat", items, metrics); !ok || k != "_count" || d != "desc" {
		t.Fatalf("unexpected alias COUNT order: %q %q %v", k, d, ok)
	}
	if k, _, ok := resolveSQLTopNGroupOrderR80(sqlOrderItem{expr: &sqlFuncExpr{name: "COUNT", args: []sqlExpr{&sqlStarExpr{}}}}, "cat", "cat", items, metrics); !ok || k != "_count" {
		t.Fatalf("unexpected COUNT(*) order: %q %v", k, ok)
	}
	if k, _, ok := resolveSQLTopNGroupOrderR80(sqlOrderItem{expr: &sqlColExpr{name: "sum_p"}}, "cat", "cat", items, metrics); !ok || k != "a1" {
		t.Fatalf("unexpected SUM metric order: %q %v", k, ok)
	}
	if _, _, ok := resolveSQLTopNGroupOrderR80(sqlOrderItem{expr: &sqlColExpr{name: "unknown_col"}}, "cat", "cat", items, metrics); ok {
		t.Fatalf("expected unknown col to return false")
	}

	// splitESQLTopLevelAndR80 with quotes, backticks, escapes, parens
	parts := splitESQLTopLevelAndR80(`(a == "x \"y\" AND z" AND ` + "`k AND m`" + ` == 'p AND q') AND b == 1`)
	if len(parts) != 2 {
		t.Fatalf("expected 2 top-level AND parts, got %v", parts)
	}

	// 2. canSkipSourceForSortsR80, knnSliceNeedsSourceR80 & queryNeedsSourceR80 branches
	if canSkipSourceForSortsR80([]esast.SortSpec{{Entry: esast.SortEntry{Field: "_geo_distance"}}}) {
		t.Fatalf("expected _geo_distance to disallow skipping _source")
	}
	if canSkipSourceForSortsR80([]esast.SortSpec{{Entry: esast.SortEntry{Field: "_script", Script: map[string]any{"source": "1"}}}}) {
		t.Fatalf("expected script sort to disallow skipping _source")
	}
	if canSkipSourceForSortsR80([]esast.SortSpec{{Entry: esast.SortEntry{Field: "items.k", Nested: &esast.NestedSortSpec{Path: "items"}}}}) {
		t.Fatalf("expected nested sort to disallow skipping _source")
	}
	if !canSkipSourceForSortsR80([]esast.SortSpec{
		{Entry: esast.SortEntry{Field: ""}},
		{Entry: esast.SortEntry{Field: "_id"}},
		{Entry: esast.SortEntry{Field: "_doc"}},
		{Entry: esast.SortEntry{Field: "_score"}},
		{Entry: esast.SortEntry{Field: "_index"}},
		{Entry: esast.SortEntry{Field: "_shard_doc"}},
	}) {
		t.Fatalf("expected metadata-only sorts to allow skipping _source")
	}
	if canSkipSourceForSortsR80([]esast.SortSpec{{Entry: esast.SortEntry{Field: "k"}}}) {
		t.Fatalf("expected non-metadata field sort to disallow skipping _source")
	}
	if canSkipSourceForSortsR80([]esast.SortSpec{{Entry: esast.SortEntry{Field: "unmapped_obj"}}}) {
		t.Fatalf("expected unmapped field to disallow skipping _source")
	}

	if queryNeedsSourceR80(nil) {
		t.Fatalf("expected nil query to return false")
	}
	plainQ := esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "v"}}}
	needIH := &esast.InnerHitsSpec{Name: "ih"}
	nestedIHQ := esast.Query{Nested: &esast.NestedQuery{Path: "items", Query: plainQ, InnerHits: needIH}}
	if !knnSliceNeedsSourceR80([]esast.KNNQuery{{Field: "v", InnerHits: needIH}}) {
		t.Fatalf("expected knn inner_hits to require _source")
	}
	if !knnSliceNeedsSourceR80([]esast.KNNQuery{{Field: "v", Filter: esast.QuerySlice{nestedIHQ}}}) {
		t.Fatalf("expected knn filter inner_hits to require _source")
	}
	if knnSliceNeedsSourceR80([]esast.KNNQuery{{Field: "v", Filter: esast.QuerySlice{plainQ}}}) {
		t.Fatalf("expected plain knn without inner_hits to return false")
	}
	for i, tc := range []esast.Query{
		{Percolate: &esast.PercolateQuery{Field: "q"}},
		nestedIHQ,
		{HasChild: &esast.HasChildQuery{Type: "c", Query: plainQ, InnerHits: needIH}},
		{HasParent: &esast.HasParentQuery{ParentType: "p", Query: plainQ, InnerHits: needIH}},
		{Ids: &esast.IdsQuery{Values: []string{"1"}, InnerHitsSpec: needIH}},
		{KNN: &esast.KNNQuery{Field: "v", InnerHits: needIH}},
		{Bool: &esast.BoolQuery{MustNot: esast.QuerySlice{nestedIHQ}}},
		{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{nestedIHQ}}},
		{Boosting: &esast.BoostingQuery{Positive: plainQ, Negative: nestedIHQ}},
		{ConstantScore: &esast.ConstantScoreQuery{Filter: nestedIHQ}},
		{FunctionScore: &esast.FunctionScoreQuery{Query: &nestedIHQ}},
		{FunctionScore: &esast.FunctionScoreQuery{Query: &plainQ, Functions: []esast.ScoreFunctionSpec{{Filter: &nestedIHQ}}}},
		{ScriptScore: &esast.ScriptScoreQuery{Query: &nestedIHQ}},
		{Pinned: &esast.PinnedQuery{Organic: &nestedIHQ}},
		{Wrapper: &esast.WrapperQuery{Decoded: &nestedIHQ}},
		{Hybrid: &esast.HybridQuerySpec{Queries: esast.QuerySlice{nestedIHQ}}},
		{Hybrid: &esast.HybridQuerySpec{Queries: esast.QuerySlice{plainQ}, Filter: &nestedIHQ}},
	} {
		if !queryNeedsSourceR80(&tc) {
			t.Fatalf("case %d: expected queryNeedsSourceR80=true", i)
		}
	}
	if queryNeedsSourceR80(&esast.Query{
		Bool: &esast.BoolQuery{
			Must:   esast.QuerySlice{plainQ},
			Filter: esast.QuerySlice{{Nested: &esast.NestedQuery{Path: "items", Query: plainQ}}},
		},
		DisMax:        &esast.DisMaxQuery{Queries: esast.QuerySlice{plainQ}},
		Boosting:      &esast.BoostingQuery{Positive: plainQ, Negative: plainQ},
		ConstantScore: &esast.ConstantScoreQuery{Filter: plainQ},
		FunctionScore: &esast.FunctionScoreQuery{Query: &plainQ, Functions: []esast.ScoreFunctionSpec{{Filter: &plainQ}}},
		ScriptScore:   &esast.ScriptScoreQuery{Query: &plainQ},
		Pinned:        &esast.PinnedQuery{Organic: &plainQ},
		Wrapper:       &esast.WrapperQuery{Decoded: &plainQ},
		Hybrid:        &esast.HybridQuerySpec{Queries: esast.QuerySlice{plainQ}, Filter: &plainQ},
	}) {
		t.Fatalf("expected non-source compound query to return false")
	}

	// 3. nextBackfillCutoffR80 time.Time & string timestamps
	sc := schema.CompileIndexSchema("es_compat", "r80_cov", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"k": {Type: "keyword"},
		},
	})
	beTime := &r80CutoffSQLMockBackend{
		MemoryBackend: NewMemoryBackend(false),
		rows:          []map[string]any{{"cutoff": time.Date(2026, 5, 1, 10, 20, 30, 0, time.UTC)}},
	}
	srvTime := NewServer("es_compat", beTime, transpiler.TranspilerOptions{})
	defer func() { _ = srvTime.Close(context.Background()) }()
	sc.DorisTable = "r80_cov"
	if _, lit := srvTime.nextBackfillCutoffR80(context.Background(), sc); lit != "2026-05-01 10:20:30.000" {
		t.Fatalf("unexpected time cutoff literal: %q", lit)
	}
	beTime.rows = []map[string]any{{"cutoff": "2026-06-02T11:22:33Z"}}
	if _, lit := srvTime.nextBackfillCutoffR80(context.Background(), sc); lit != "2026-06-02 11:22:33.000" {
		t.Fatalf("unexpected RFC3339 cutoff literal: %q", lit)
	}
	beTime.err = errors.New("boom")
	if _, lit := srvTime.nextBackfillCutoffR80(context.Background(), sc); lit == "" {
		t.Fatalf("expected fallback cutoff literal on query error")
	}

	// 4. resolveDirectKNNTopKSubqueriesR80 edge & ASC branch
	rows := []map[string]any{
		{"_id": "1", "f__vec": []float64{0, 0}},
		{"_id": "2", "f__vec": []float64{3, 4}},
	}
	ascExpr := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `es_compat`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY l2_distance_approximate(`f__vec`, [0, 0]) ASC, `_id` ASC LIMIT 1) `_knn_top`)"
	if res := resolveDirectKNNTopKSubqueriesR80(rows, true, ascExpr); !strings.Contains(res, "'1'") || strings.Contains(res, "'2'") {
		t.Fatalf("expected ASC KNN subquery to pick _id '1', got %q", res)
	}
	badLimitExpr := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `es_compat`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY 1.0 DESC, `_id` ASC LIMIT 0) `_knn_top`)"
	if res := resolveDirectKNNTopKSubqueriesR80(rows, true, badLimitExpr); res != "FALSE" {
		t.Fatalf("expected LIMIT 0 to become FALSE, got %q", res)
	}

	// 5. applyFusedSourceFilterR80 branches & parseJSONBodyUseNumberR80 & handleOpenSearchMLPluginR80 errors
	var nilSrv *Server
	nilSrv.applyFusedSourceFilterR80(context.Background(), nil, &esast.SourceFilter{Disabled: true})
	hits := []map[string]any{
		nil,
		{"_index": "idx", "_source": `{"a":1,"b":2}`},
		{"_index": "idx", "_source": []byte(`{"a":3,"b":4}`)},
		{"_index": "idx", "_source": json.RawMessage(`{"a":5,"b":6}`)},
		{"_index": "idx", "_source": map[string]any{"a": 7, "b": 8}},
	}
	srvTime.applyFusedSourceFilterR80(context.Background(), hits, &esast.SourceFilter{Includes: []string{"a"}})
	srvTime.applyFusedSourceFilterR80(context.Background(), hits, &esast.SourceFilter{Disabled: true})
	if _, exists := hits[1]["_source"]; exists {
		t.Fatalf("expected _source removed when Disabled=true")
	}

	h := srvTime.Handler()
	for _, tc := range []struct {
		m, p, b string
		want    int
	}{
		{http.MethodGet, "/_plugins/_ml/unknown/x/y", "", http.StatusNotFound},
		{http.MethodGet, "/_plugins/_ml/_predict/a/b", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_plugins/_ml/_predict/only_one", "{}", http.StatusNotFound},
		{http.MethodPost, "/_plugins/_ml/_predict/algo/missing", "{}", http.StatusNotFound},
		{http.MethodGet, "/_plugins/_ml/models/_register", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_plugins/_ml/models/_register", "{bad", http.StatusBadRequest},
		{http.MethodPost, "/_plugins/_ml/models/_register", `{"name":""}`, http.StatusBadRequest},
		{http.MethodPost, "/_plugins/_ml/models/_register", `{"name":"undeployed","model_id":"m_u"}`, http.StatusOK},
		{http.MethodPost, "/_plugins/_ml/_predict/algo/m_u", `{}`, http.StatusBadRequest},
		{http.MethodHead, "/_plugins/_ml/models/m_u", "", http.StatusOK},
		{http.MethodGet, "/_plugins/_ml/models/m_u", "", http.StatusOK},
		{http.MethodPost, "/_plugins/_ml/models/m_u", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_plugins/_ml/models/notfound", "", http.StatusNotFound},
		{http.MethodDelete, "/_plugins/_ml/models/notfound", "", http.StatusNotFound},
		{http.MethodDelete, "/_plugins/_ml/models/_search", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_plugins/_ml/models/m_u/_deploy", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_plugins/_ml/models/notfound/_deploy", "", http.StatusNotFound},
		{http.MethodPost, "/_plugins/_ml/models/m_u/extra/path", "", http.StatusNotFound},
	} {
		code, _, raw := doR80WireReq(t, h, tc.m, tc.p, tc.b)
		if code != tc.want {
			t.Fatalf("%s %s -> got %d want %d: %s", tc.m, tc.p, code, tc.want, raw)
		}
	}

	// 6. Cat Master / Nodeattrs / ILM Start / Mustache error formatting / Dissect strip
	for _, tc := range []struct {
		m, p string
		want int
	}{
		{http.MethodGet, "/_cat/master?full_id=true&format=json", http.StatusOK},
		{http.MethodPost, "/_cat/master", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_cat/nodeattrs?full_id=true&format=json", http.StatusOK},
		{http.MethodPost, "/_cat/nodeattrs", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_cat/segments?format=json", http.StatusOK},
		{http.MethodPost, "/_ilm/start", http.StatusOK},
	} {
		req := httptest.NewRequest(tc.m, tc.p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("%s %s -> got %d want %d: %s", tc.m, tc.p, rec.Code, tc.want, rec.Body.String())
		}
	}

	if et, er := mustacheErrTypeAndReason(errors.New("bad")); et != "parsing_exception" || er != "bad" {
		t.Fatalf("unexpected mustacheErrTypeAndReason: %q %q", et, er)
	}
	rES7 := httptest.NewRequest(http.MethodPost, "/_render/template", nil)
	rES7.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=7")
	_, erES7 := formatMustacheEOFErrorForServerR64(srvTime, rES7, "x_content_e_o_f_exception", "Unexpected end of file")
	if !strings.Contains(erES7, "Unexpected end-of-input") {
		t.Fatalf("expected ES7 EOF rewrite, got %q", erES7)
	}
	_, erES8 := formatMustacheEOFErrorForServerR64(srvTime, httptest.NewRequest(http.MethodPost, "/_render/template", nil), "json_e_o_f_exception", "Unexpected end-of-input")
	if !strings.Contains(erES8, "Unexpected end of file") {
		t.Fatalf("expected ES8 EOF rewrite, got %q", erES8)
	}
	if stripDissectRightPadding("xxabcxx", "x", true) != "abcxx" || stripDissectRightPadding("xxabcxx", "xx", false) != "xxabc" {
		t.Fatalf("unexpected stripDissectRightPadding result")
	}

	// 7. queryWithMissingColumnFallbackWithMetaR80 & injectDorisQueryTimeoutHintR80 non-SELECT pass-through
	if same := injectDorisQueryTimeoutHintR80(context.Background(), "SHOW TABLES"); same != "SHOW TABLES" {
		t.Fatalf("expected non-SELECT unchanged, got %q", same)
	}
	pastCtx, cancelPast := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelPast()
	if hinted := injectDorisQueryTimeoutHintR80(pastCtx, "SELECT 1"); !strings.Contains(hinted, "query_timeout=1") {
		t.Fatalf("expected minimum query_timeout=1 for expired deadline, got %q", hinted)
	}
}

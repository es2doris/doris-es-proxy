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
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r87TopBMockBackend struct {
	*MemoryBackend
	queryHitsFn  func(ctx context.Context, sql string) ([]HitRow, error)
	queryAggsFn  func(ctx context.Context, sql string) ([]AggRow, error)
	getDocByIDFn func(ctx context.Context, db, table, id string) (*HitRow, bool, error)
}

func (m *r87TopBMockBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if m.queryHitsFn != nil {
		return m.queryHitsFn(ctx, sql)
	}
	return m.MemoryBackend.QueryHits(ctx, sql)
}

func (m *r87TopBMockBackend) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	if m.queryAggsFn != nil {
		return m.queryAggsFn(ctx, sql)
	}
	return m.MemoryBackend.QueryAggs(ctx, sql)
}

func (m *r87TopBMockBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	if m.getDocByIDFn != nil {
		return m.getDocByIDFn(ctx, db, table, id)
	}
	return m.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func TestRound87CovB_SearchExecHelpers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, mem := newTestServer()

	// 1. convertTotalHitsToIntInMap with []map[string]any slice (search_exec.go L566).
	nestedMap := map[string]any{
		"items": []map[string]any{
			{
				"hits": map[string]any{
					"total": map[string]any{"value": 7, "relation": "eq"},
				},
			},
		},
	}
	convertTotalHitsToIntInMap(nestedMap)
	if got := nestedMap["items"].([]map[string]any)[0]["hits"].(map[string]any)["total"]; got != 7 {
		t.Fatalf("expected converted total 7, got %v", got)
	}

	// 2. handleSearch & handleDorisExplain error prefix switch arms (L156, L162, L165, L636, L645).
	errBodies := []string{
		`{"size":"not_an_int"}`,
		`{"query":{"unknown_clause_r87":{}}}`,
	}
	// Collapse inner_hits nested collapse path (exercises handler without assuming 4xx).
	collapseReq := httptest.NewRequest(http.MethodPost, "/r87b_missing/_search", strings.NewReader(`{"collapse":{"field":"a","inner_hits":{"name":"x","collapse":{"field":"b"}}}}`))
	collapseReq.Header.Set("Content-Type", "application/json")
	collapseRec := httptest.NewRecorder()
	srv.handleSearch(collapseRec, collapseReq)
	_ = collapseRec.Code
	for _, body := range errBodies {
		req := httptest.NewRequest(http.MethodPost, "/r87b_missing/_search", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.handleSearch(rec, req)
		if rec.Code < 400 {
			t.Fatalf("expected error status for handleSearch body=%s, got %d", body, rec.Code)
		}

		reqExp := httptest.NewRequest(http.MethodPost, "/r87b_missing/_doris_explain", strings.NewReader(body))
		reqExp.Header.Set("Content-Type", "application/json")
		recExp := httptest.NewRecorder()
		srv.handleDorisExplain(recExp, reqExp)
		if recExp.Code < 400 {
			t.Fatalf("expected error status for handleDorisExplain body=%s, got %d", body, recExp.Code)
		}
	}

	// 3. hitIsAfterSearchAfter & comparePreparedSortKeysR75 IPv4 uint32 branches (L4731-4734, L4843-4846).
	ipSchema := schema.CompileIndexSchema("es_compat", "r87b_ip", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"addr": {Type: "ip"},
		},
	})
	ipSorts := []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "addr", Order: "asc"}}}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"10.0.0.2"}, ipSorts); cmp >= 0 {
		t.Fatalf("expected 10.0.0.1 < 10.0.0.2, got %d", cmp)
	}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.9"}, []any{"10.0.0.2"}, ipSorts); cmp <= 0 {
		t.Fatalf("expected 10.0.0.9 > 10.0.0.2, got %d", cmp)
	}
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "1", Source: json.RawMessage(`{"addr":"10.0.0.1"}`)},
		ipSorts,
		[]any{"10.0.0.2"},
		ipSchema,
	)
	_ = hitIsAfterSearchAfter(
		HitRow{ID: "2", Source: json.RawMessage(`{"addr":"10.0.0.9"}`)},
		ipSorts,
		[]any{"10.0.0.2"},
		ipSchema,
	)

	// 4. evaluateSearchSuggest completion object input string & slice (L5406, L5424-5433, L5449, L5452).
	sugSchema := schema.CompileIndexSchema("es_compat", "r87b_sug", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"suggest_f": {Type: "completion"},
			"title":     {Type: "text"},
		},
	})
	fetched := []HitRow{
		{Index: "r87b_sug", ID: "1", Source: json.RawMessage(`{"suggest_f":{"input":"alpha"},"title":"alpha"}`)},
		{Index: "r87b_sug", ID: "2", Source: json.RawMessage(`{"suggest_f":{"input":["alpaca","alpine"]},"title":"alpine"}`)},
	}
	sugOut, status, _, _ := srv.evaluateSearchSuggest(
		ctx,
		[]string{"r87b_sug"},
		nil,
		map[string]*schema.IndexSchema{"r87b_sug": sugSchema},
		sugSchema,
		&esast.SearchRequest{},
		map[string]esast.SuggestSpec{
			"c1": {
				Prefix:     "alp",
				Completion: &esast.CompletionSuggestSpec{Field: "suggest_f", Size: 5},
			},
			"t1": {
				Text: "alp",
				Term: &esast.TermSuggestSpec{Field: "title", Size: 5},
			},
		},
		fetched,
	)
	if status != 0 && status != http.StatusOK {
		t.Fatalf("evaluateSearchSuggest failed status=%d out=%v", status, sugOut)
	}

	// 5. buildESResponseWithSchemasAndBudgetR67 percolate else-if branch (L5985-5996).
	percSchema := schema.CompileIndexSchema("es_compat", "r87b_perc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"query": {Type: "percolator"},
			"msg":   {Type: "text"},
		},
	})
	percReq := &esast.SearchRequest{
		Query: &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:    "query",
				Document: map[string]any{"msg": "hello world"},
			},
		},
	}
	percHits := []HitRow{
		{
			Index:  "r87b_perc",
			ID:     "p1",
			Source: json.RawMessage(`{"query":{"match":{"msg":{"query":"hello","_name":"m_hello"}}}}`),
		},
	}
	if _, err := buildESResponseWithSchemasAndBudgetR67(
		"r87b_perc",
		percSchema,
		map[string]*schema.IndexSchema{"r87b_perc": percSchema},
		percReq,
		percHits,
		nil,
		1,
		nil,
		1000,
	); err != nil {
		t.Fatalf("buildESResponseWithSchemasAndBudgetR67 percolate failed: %v", err)
	}

	// 6. buildNestedInnerHitsForHitWithOpts nil hitSchema + runtime script + sort tie offset (L6677, L6720, L6724, L6755).
	nq := &esast.NestedQuery{
		Path: "items",
		Query: esast.Query{
			Script: &esast.ScriptQuery{
				Script: map[string]any{"source": "doc['items.val'].value >= 1"},
			},
		},
		InnerHits: &esast.InnerHitsSpec{
			Name: "items_ih",
			Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "items.val", Order: "asc"}}},
		},
	}
	nhHit := HitRow{
		Index:  "r87b_nh",
		ID:     "n1",
		Source: json.RawMessage(`{"items":[{"val":2},{"val":2}]}`),
	}
	_ = buildNestedInnerHitsForHitWithOpts(nhHit, "r87b_nh", nil, nq, false)

	// 7. populateCollapseInnerHits nil collapse, nil cand schema, nil field value, duplicate group key (L7158, L7180, L7186, L7190).
	colSchema := schema.CompileIndexSchema("es_compat", "r87b_col", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"grp": {Type: "keyword", MultiValued: true},
		},
	})
	_ = mem.ExecDDL(ctx, schema.GenerateCreateTableDDL(colSchema))
	srv.indices["r87b_col"] = colSchema
	colSize := 2
	colReq := &esast.SearchRequest{
		Collapse: &esast.CollapseSpec{
			Field:     "grp",
			InnerHits: esast.CollapseInnerHits{{Name: "top_grp", Size: &colSize}},
		},
	}
	colHits := []HitRow{
		{Index: "r87b_col", ID: "c1", Source: json.RawMessage(`{"grp":["g1","g1"]}`)},
		{Index: "r87b_col", ID: "c2", Source: json.RawMessage(`{"grp":null}`)},
	}
	colResp := map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{
				{"_index": "r87b_col", "_id": "c1", "fields": map[string]any{"grp": []any{"g1"}}},
			},
		},
	}
	srv.populateCollapseInnerHits(ctx, []string{"r87b_col"}, nil, map[string]*schema.IndexSchema{}, colSchema, colReq, colHits, colResp)

	// 8. buildDorisExplainObject empty request edge (L758).
	_ = srv.buildDorisExplainObject(ctx, "r87b_col", &esast.SearchRequest{})
}

func TestRound87CovB_MemBackendHelpers(t *testing.T) {
	t.Parallel()

	// 1. sortMemCompositeBucketsWithPrefixR87 with isSubComposite=true (membackend.go L9167-9185, L9218, L9221).
	compRows := []AggRow{
		{BucketKey: "p2\x1f2.5", DocCount: 1},
		{BucketKey: "p1\x1fnotnum", DocCount: 2},
		{BucketKey: "p1\x1f10.0", DocCount: 3},
		{BucketKey: "p1\x1f1.5", DocCount: 4},
		{BucketKey: "1.0", DocCount: 5},
		{BucketKey: "p1\x1fextra\x1f3.0", DocCount: 6},
	}
	sortMemCompositeBucketsWithPrefixR87(compRows, "CAST(`k` AS DOUBLE) ASC", true)

	// 2. splitTopLevelMulDivModR86 with double-quoted string containing operator (L4270-4274, L4285).
	ops, terms, ok := splitTopLevelMulDivModR86(`"a*b" * 2`)
	if !ok || len(ops) != 1 || len(terms) != 2 {
		t.Fatalf("expected 1 op and 2 terms, got ops=%v terms=%v ok=%v", ops, terms, ok)
	}

	// 3. memEvalDaysAddR79 with arithmetic dayExpr (L7483-7488).
	row := map[string]any{"dt": "2026-01-01 00:00:00"}
	if got := memEvalDaysAddR79MemoR85(row, "`dt`", "1 + 2", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil date addition result for arithmetic expr")
	}
	if got := memEvalDaysAddR79MemoR85(row, "`dt`", "1 / 0", 0, newMemExprEvalMemoR85()); got == nil {
		t.Fatalf("expected non-nil date addition result (1/0 evaluates to 0 in memExprEval)")
	}

	// 4. resolveKNNTopKSubqueriesRowsR70 malformed & nested branches (L7841, L7848, L7857, L7860).
	knnRows := []map[string]any{
		{"_id": "1", "s": 1.0},
		{"_id": "2", "s": 2.0},
	}
	prefix := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (ORDER BY "
	missingDel := prefix + "`s` DESC, `_id` ASC) AS `_rn` FROM `db`.`t`) `_knn_top` WHERE `_rn` <= 1)"
	_ = resolveKNNTopKSubqueriesRowsR70(knnRows, true, missingDel)

	missingRN := prefix + "`s` DESC, `_id` ASC) AS `_rn` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_knn_top`)"
	_ = resolveKNNTopKSubqueriesRowsR70(knnRows, true, missingRN)

	innerSub := prefix + "`s` DESC, `_id` ASC) AS `_rn` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_knn_top` WHERE `_rn` <= 1)"
	nestedKNN := prefix + "CASE WHEN " + innerSub + " THEN 1.0 ELSE 0.0 END DESC, `_id` ASC) AS `_rn` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND " + innerSub + ") `_knn_top` WHERE `_rn` <= 1)"
	_ = resolveKNNTopKSubqueriesRowsR70(knnRows, true, nestedKNN)

	// 5. resolveDirectKNNTopKSubqueriesR80 nested & NaN score branches (L7998, L8001, L8017).
	directInner := "`_id` IN (SELECT `_id` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `s` DESC, `_id` ASC LIMIT 1)"
	directNested := "`_id` IN (SELECT `_id` FROM `db`.`t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND " + directInner + " ORDER BY CASE WHEN " + innerSub + " THEN (0.0/0.0) ELSE 1.0 END DESC, `_id` ASC LIMIT 1)"
	_ = resolveDirectKNNTopKSubqueriesR80(knnRows, true, directNested)

	// 6. expandRound62LeadingJoinR62Mem _jc_ branch with nil pid, empty pid, empty bk (L8699, L8703, L8707).
	baseRows := []map[string]any{
		{"_id": "p1", "pid": nil, "bk": "x"},
		{"_id": "p2", "pid": "", "bk": "y"},
		{"_id": "p3", "pid": "p1", "bk": ""},
		{"_id": "p4", "pid": "p1", "bk": "valid"},
	}
	jcFrom := "`base_matched` INNER JOIN (SELECT DISTINCT `pid` AS `_jc_pid_1`, `bk` AS `_jc_bkey_1` FROM `base_matched`) `_jc_1` ON `base_matched`.`_id` = `_jc_1`.`_jc_pid_1`"
	_, _, okJC := expandRound62LeadingJoinR62Mem(baseRows, baseRows, jcFrom)
	if !okJC {
		t.Fatalf("expected _jc_ leading join to parse and expand")
	}
}

func TestRound87CovB_AggsResponseHelpers(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// 1. matchesTermsFilterPrecompiled (aggs_response.go L2359, L2371).
	if matchesTermsFilterPrecompiled("z", []string{"a", "b"}, nil) {
		t.Fatalf("expected []string miss to return false")
	}
	if matchesTermsFilterPrecompiled("z", map[string]any{"num_partitions": 0, "partition": 0}, nil) {
		t.Fatalf("expected invalid partition map to return false")
	}

	// 2. validateChildBucketMetricDep & validatePipelineAggs (L2598, L2618, L2732-2736, L2765).
	keyedSub := map[string]esast.AggSpec{
		"flts": {
			Filters: &esast.FiltersAggSpec{
				Filters: map[string]esast.Query{"ok": {MatchAll: map[string]any{}}},
			},
			Aggs: map[string]esast.AggSpec{
				"s": {Sum: &esast.MetricAggSpec{Field: "v"}},
			},
		},
	}
	if msg := validateChildBucketMetricDep("p", "c", "flts._count", keyedSub); msg == "" {
		t.Fatalf("expected validation error for direct bucket agg ref flts._count")
	}
	_ = validateChildBucketMetricDep("p", "c", "flts.seg1.seg2", keyedSub)
	_ = validatePipelineAggs(map[string]esast.AggSpec{
		"flts": keyedSub["flts"],
		"bad_avg": {
			AvgBucket: &esast.PipelineAggSpec{BucketsPath: "flts.missing_leaf"},
		},
		"bad_multi": {
			AvgBucket: &esast.PipelineAggSpec{BucketsPath: "flts.seg1.seg2"},
		},
	})

	// 3. evaluateChildPipelineAggsWithoutBucketSort (L3084, L3097, L3105).
	shiftBig := 10
	shiftNeg := -10
	pipeBuckets := []map[string]any{
		{"key": "a", "doc_count": 2, "m": map[string]any{"value": 4.0}},
		{"key": "b", "doc_count": 3, "m": map[string]any{"value": 8.0}},
	}
	pipeSubs := map[string]esast.AggSpec{
		"ma_big": {
			MovingAvg: &esast.MovingAvgAggSpec{
				BucketsPath: "m",
				Window:      2,
				Shift:       &shiftBig,
			},
		},
		"ma_neg": {
			MovingAvg: &esast.MovingAvgAggSpec{
				BucketsPath: "m",
				Window:      2,
				Shift:       &shiftNeg,
			},
		},
		"mf_str": {
			MovingFn: &esast.MovingAvgAggSpec{
				BucketsPath: "m",
				Window:      2,
				Script:      map[string]any{"source": "return 'not_a_number';"},
			},
		},
	}
	_ = evaluateChildPipelineAggsWithoutBucketSort(pipeBuckets, pipeSubs)

	// 4. evaluateBucketSortPipelineAggs (L3237, L3240, L3249, L3266, L3277).
	bsBuckets := []map[string]any{
		{"key": map[string]any{"a": "x"}, "doc_count": 2, "label": "z", "m": map[string]any{"value": 1.0}},
		{"key": map[string]any{"a": "y"}, "doc_count": 2, "label": "a"},
		{"key": map[string]any{"a": "x"}, "doc_count": 2, "label": "b", "m": map[string]any{"value": 2.0}},
	}
	_ = evaluateBucketSortPipelineAggs(bsBuckets, map[string]esast.AggSpec{
		"bs_key": {
			BucketSort: &esast.BucketSortAggSpec{
				Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_key", Order: "asc"}}},
			},
		},
	})
	_ = evaluateBucketSortPipelineAggs(bsBuckets, map[string]esast.AggSpec{
		"bs_num": {
			BucketSort: &esast.BucketSortAggSpec{
				Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "m", Order: "asc", Missing: "5"}}},
			},
		},
	})
	_ = evaluateBucketSortPipelineAggs(bsBuckets, map[string]esast.AggSpec{
		"bs_str": {
			BucketSort: &esast.BucketSortAggSpec{
				Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "label", Order: "asc"}}},
			},
		},
	})
	scalarTie := []map[string]any{
		{"key": "same", "doc_count": 1},
		{"key": "same", "doc_count": 1},
	}
	_ = evaluateBucketSortPipelineAggs(scalarTie, map[string]esast.AggSpec{
		"bs_scalar": {
			BucketSort: &esast.BucketSortAggSpec{
				Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_key", Order: "asc"}}},
			},
		},
	})

	// 5. evaluateSiblingPipelineAggsWithStrict (L3513, L3737).
	keyedFalse := false
	evaluateSiblingPipelineAggsWithStrict(
		true,
		map[string]esast.AggSpec{
			"p1": {
				PercentilesBucket: &esast.PercentilesBucketAggSpec{
					BucketsPath: "t>m",
					Percents:    []float64{50},
					Keyed:       &keyedFalse,
				},
			},
			"p2": {
				AvgBucket: &esast.PipelineAggSpec{
					BucketsPath: "t[p1].m",
				},
			},
		},
		map[string]any{
			"t": map[string]any{"buckets": []map[string]any{}},
		},
	)

	// 6. extractBucketMetricBySegs (L4300, L4316, L4409, L4471, L4472).
	_, _ = extractBucketMetricBySegs(map[string]any{
		"buckets": map[string]any{"k1": map[string]any{"doc_count": 4}},
	}, []string{"k1"})
	_, _ = extractBucketMetricBySegs(map[string]any{
		"buckets": []map[string]any{{"key": "k2", "doc_count": 6}},
	}, []string{"k2"})
	if v, ok := extractBucketMetricBySegs(map[string]any{
		"sub": map[string]any{"doc_count": 9},
	}, []string{"sub", "_count"}); !ok || v != 9 {
		t.Fatalf("expected sub _count 9, got %v %v", v, ok)
	}
	if v, ok := extractBucketMetricBySegs(map[string]any{
		"pct": map[string]any{
			"values": []map[string]any{{"key": 50.0, "value": 12.5}},
		},
	}, []string{"pct", "50"}); !ok || v != 12.5 {
		t.Fatalf("expected float-matched percentile 12.5, got %v %v", v, ok)
	}

	// 7. evalBucketScript Painless fallback with script params & map var (L4697, L4700).
	bsVal, bsOK := evalBucketScript(
		map[string]any{
			"m":  map[string]any{"value": 3.0},
			"st": map[string]any{"avg": 2.0, "sum": 6.0},
		},
		&esast.BucketSelectorAggSpec{
			BucketsPath: map[string]string{"x": "m", "s": "st"},
			Script: map[string]any{
				"source": "def r = params.x + params.s.avg + params.k; return r;",
				"params": map[string]any{"k": 1.0},
			},
		},
	)
	if !bsOK || bsVal != 6.0 {
		t.Fatalf("expected evalBucketScript=6.0, got %v %v", bsVal, bsOK)
	}

	// 8. evalBucketArithmeticExprDepth failing left operand for '-' and '/' (L4981, L5006).
	if _, ok := evalBucketArithmeticExprDepth("missing - 1", map[string]float64{}, 0); ok {
		t.Fatalf("expected '-' with missing var to return false")
	}
	if _, ok := evalBucketArithmeticExprDepth("missing / 2", map[string]float64{}, 0); ok {
		t.Fatalf("expected '/' with missing var to return false")
	}

	// 9. recordUnmergedOverwrittenSourceR66 global FIFO eviction (L5410, L5417).
	srv.unmergedDeletedSources = map[string][][]byte{
		"empty_idx": {},
		"one_idx":   {make([]byte, 2048)},
		"two_idx":   {make([]byte, 2048), make([]byte, 2048)},
	}
	srv.unmergedDeletedBytes = map[string]int64{
		"empty_idx": 0,
		"one_idx":   2048,
		"two_idx":   4096,
	}
	srv.unmergedDeletedOrder = []string{"empty_idx", "one_idx", "two_idx"}
	srv.unmergedTotalBytes = maxUnmergedTotalBytesR67 - 1024
	srv.recordUnmergedOverwrittenSourceR66("new_idx", make([]byte, 4096))

	// 10. synthesizeFixedTZDateHistogramBucketsWithBudgetR67 (L5567, L5592).
	nyLoc := time.FixedZone("TEST_TZ", -5*3600)
	dhRows := []AggRow{
		{BucketKey: "1700000000000", DocCount: 1},
		{BucketKey: "1700086400000", DocCount: 1},
	}
	dhSpec := &esast.DateHistogramAggSpec{
		ExtendedBounds: &esast.HistogramBoundsSpec{Min: float64(1700086400000), Max: float64(1700259200000)},
	}
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(dhRows, dhSpec, nyLoc, newHistBucketBudgetR67(1))

	// 11. synthesizeHistogramBucketsWithBudgetR67 (L5790, L5793, L5817).
	hSpec := &esast.HistogramAggSpec{
		Interval: 10,
	}
	hRows := []AggRow{
		{BucketKey: "10", DocCount: 1},
		{BucketKey: "30", DocCount: 2},
		{BucketKey: "9223372036854775807", DocCount: 1},
	}
	_ = synthesizeHistogramBucketsWithBudgetR67(hRows, hSpec, newHistBucketBudgetR67(10))
}

func TestRound87CovB_Round63SearchAggsRuntime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. backfillIndexSchemaPreserveVersionR63 with 1000-row batch boundary cases (round63 L1840-1874, L1890).
	bfSchema := schema.CompileIndexSchema("es_compat", "r87b_bf", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	callCountA := 0
	mockA := &r87TopBMockBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(_ context.Context, _ string) ([]HitRow, error) {
			callCountA++
			if callCountA == 1 {
				batch := make([]HitRow, 1000)
				for i := range batch {
					batch[i] = HitRow{ID: "same_id", Version: 1, Source: json.RawMessage(`{"k":"v"}`)}
				}
				return batch, nil
			}
			return nil, nil
		},
		getDocByIDFn: func(_ context.Context, _, _, id string) (*HitRow, bool, error) {
			return &HitRow{ID: id, Version: 5, Source: json.RawMessage(`{"k":"latest"}`)}, true, nil
		},
	}
	_ = mockA.ExecDDL(ctx, schema.GenerateCreateTableDDL(bfSchema))
	srvA := NewServer("es_compat", mockA, transpiler.TranspilerOptions{})
	if err := srvA.backfillIndexSchemaPreserveVersionR63(ctx, "r87b_bf", bfSchema); err != nil {
		t.Fatalf("backfill case A failed: %v", err)
	}

	callCountB := 0
	mockB := &r87TopBMockBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryHitsFn: func(_ context.Context, _ string) ([]HitRow, error) {
			callCountB++
			if callCountB == 1 {
				batch := make([]HitRow, 1000)
				batch[0] = HitRow{ID: "a", Version: 1, Source: nil}
				for i := 1; i < len(batch); i++ {
					batch[i] = HitRow{ID: "z", Version: 1, Source: json.RawMessage(`{"k":"v"}`)}
				}
				return batch, nil
			}
			if callCountB == 2 {
				batch := make([]HitRow, 1000)
				for i := range batch {
					batch[i] = HitRow{ID: "a", Version: 1, Source: json.RawMessage(`{"k":"v"}`)}
				}
				return batch, nil
			}
			return nil, nil
		},
	}
	_ = mockB.ExecDDL(ctx, schema.GenerateCreateTableDDL(bfSchema))
	srvB := NewServer("es_compat", mockB, transpiler.TranspilerOptions{})
	if err := srvB.backfillIndexSchemaPreserveVersionR63(ctx, "r87b_bf", bfSchema); err != nil {
		t.Fatalf("backfill case B failed: %v", err)
	}

	// 2. validateAndApplyKeepValuesScriptPipelinesR63 with nested map var containing nil (L2984, L3006, L3013-3019).
	kvBuckets := []map[string]any{
		{"key": "a", "doc_count": 1, "m": map[string]any{"value": nil}, "st": map[string]any{"avg": nil, "sum": 1.0}},
	}
	kvAggs := map[string]esast.AggSpec{
		"bs": {
			BucketScript: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"x": "m", "s": "st"},
				GapPolicy:   "keep_values",
				Script:      map[string]any{"source": "params.s.avg + 1"},
			},
		},
	}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(kvBuckets, kvAggs)

	// 3. handleIndexOpenR63 with closed backing index on data stream (L1102, L1104, L1113).
	srv, mem := newTestServer()
	dsSchema := schema.CompileIndexSchema("es_compat", ".ds-r87b-ds-2026.01.01-000001", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"@timestamp": {Type: "date"}},
	})
	_ = mem.ExecDDL(ctx, schema.GenerateCreateTableDDL(dsSchema))
	srv.indices[".ds-r87b-ds-2026.01.01-000001"] = dsSchema
	srv.closedIndices[".ds-r87b-ds-2026.01.01-000001"] = true
	srv.dataStreams["r87b-ds"] = map[string]any{
		"name": "r87b-ds",
		"indices": []any{
			map[string]any{"index_name": ".ds-r87b-ds-2026.01.01-000001"},
		},
	}
	openReq := httptest.NewRequest(http.MethodPost, "/r87b-ds/_open", nil)
	openReq.SetPathValue("index", "r87b-ds")
	openRec := httptest.NewRecorder()
	srv.handleIndexOpenR63(openRec, openReq)

	// 4. handleDataStreamLifecycleR63 GET (L1235-1254).
	lcReq := httptest.NewRequest(http.MethodGet, "/_data_stream/r87b-ds/_lifecycle", nil)
	lcRec := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(lcRec, lcReq, "r87b-ds")

	// 5. sortedRuntimeRangeAggIndicesAscR63 nil To / unparseable numeric From (L3176, L3185, L3188).
	_ = sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{
		Ranges: []esast.RangeAggBucket{
			{From: "bad", To: nil},
			{From: 10.0, To: "bad"},
		},
	}, false, false, time.Now().UTC())

	// 6. extractIgnoredFieldValuesMapR63 invalid JSON & nil & float json.Number (L2686, L2699, L2707).
	ig := true
	igSchema := schema.CompileIndexSchema("es_compat", "r87b_ig", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"num": {Type: "integer", IgnoreMalformed: &ig},
		},
	})
	_ = extractIgnoredFieldValuesMapR63(HitRow{ID: "i1", Source: json.RawMessage(`{invalid`)}, igSchema)
	_ = extractIgnoredFieldValuesMapR63(HitRow{ID: "i2", Source: json.RawMessage(`{"num":[null,1.5]}`)}, igSchema)

	// 7. emitRawBodyDeprecationWarningsR63 invalid JSON & ES8 mode suppression (L3340, L3345).
	srv.SetTargetESVersion("8.15.0")
	reqWarn := httptest.NewRequest(http.MethodPost, "/_search", nil)
	recWarn := httptest.NewRecorder()
	emitRawBodyDeprecationWarningsR63(recWarn, srv, reqWarn, []byte(`{"query":{"common":{"a":"b"},"cutoff_frequency":0.1}}`))
	emitRawBodyDeprecationWarningsR63(recWarn, srv, reqWarn, []byte(`{invalid`))

	// 8. validateScriptedMetricAllowListR63Search nil and non-string script (L651, L658).
	srv.clusterTransientSettings = map[string]any{
		"search.aggs.only_allowed_metric_scripts":   true,
		"search.aggs.allowed_inline_metric_scripts": []any{"ok"},
	}
	_, _, _ = validateScriptedMetricAllowListR63Search(srv, map[string]esast.AggSpec{
		"sm1": {ScriptedMetric: &esast.ScriptedMetricAggSpec{InitScript: nil, MapScript: 123}},
	})

	// 9. populateMissingTokenCountValuesFromBackendR63 empty flsTargets + empty QueryAggs (L3448, L3485).
	tcSchema := schema.CompileIndexSchema("es_compat", "r87b_tc", &esast.MappingSpec{
		Source:     map[string]any{"enabled": false},
		Properties: map[string]esast.FieldProperty{"toks": {Type: "token_count"}},
	})
	mockEmptyAgg := &r87TopBMockBackend{
		MemoryBackend: NewMemoryBackend(false),
		queryAggsFn: func(_ context.Context, _ string) ([]AggRow, error) {
			return nil, nil
		},
	}
	srvTC := NewServer("es_compat", mockEmptyAgg, transpiler.TranspilerOptions{})
	srvTC.populateMissingTokenCountValuesFromBackendR63(tcSchema, "d1", map[string]any{}, "r87b_tc", nil, nil)

	// 10. collectPercolateMultiDocMatchedQueriesMapR63 (L3761, L3770, L3771).
	percSchema := schema.CompileIndexSchema("es_compat", "r87b_pc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"q":   {Type: "percolator"},
			"msg": {Type: "text"},
		},
	})
	_ = collectPercolateMultiDocMatchedQueriesMapR63(
		percSchema,
		map[string]any{"q": map[string]any{"match": map[string]any{"msg": map[string]any{"query": "hi", "_name": "m1"}}}},
		&esast.Query{
			Bool: &esast.BoolQuery{
				Must: esast.QuerySlice{
					{Percolate: &esast.PercolateQuery{Field: "q", Documents: []map[string]any{{"msg": "hi"}, {"msg": "bye"}}}},
					{Percolate: &esast.PercolateQuery{Field: "q", Documents: []map[string]any{{"msg": "hi"}}}},
				},
			},
		},
	)

	// 11. evalIndexTimeFieldScriptWithSchemaR63Search empty script field type (L408, L414).
	itSchema := schema.CompileIndexSchema("es_compat", "r87b_it", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"rt": {Script: map[string]any{"source": "emit('ok')"}},
		},
	})
	_, _ = evalIndexTimeFieldScriptWithSchemaR63Search(itSchema, "rt", "keyword", map[string]any{"source": "emit('ok')"}, "fail", map[string]any{"a": "b"})
}

func TestRound87CovB_Round72RuntimeScriptsAggs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	srv, mem := newTestServer()

	// 1. validateTopHitsAndPipelineScriptErrorsR65 ([]any buckets, top_hits missing path, empty script, missing agg out) (round72 L2207-2441).
	thSize := 1
	bsAggs := map[string]esast.AggSpec{
		"missing_out": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"s": {Sum: &esast.MetricAggSpec{Field: "v"}},
			},
		},
		"grp": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"th": {TopHits: &esast.TopHitsAggSpec{Size: &thSize}},
				"bs_empty": {
					BucketScript: &esast.BucketSelectorAggSpec{
						BucketsPath: map[string]string{"x": "th._source.missing_f"},
						Script:      "",
					},
				},
				"bs_bad": {
					BucketScript: &esast.BucketSelectorAggSpec{
						BucketsPath: map[string]string{"x": "th._source.missing_f"},
						Script:      map[string]any{"source": "params.x + 1"},
					},
				},
			},
		},
	}
	bsOut := map[string]any{
		"grp": map[string]any{
			"buckets": []any{
				map[string]any{
					"key":       "a",
					"doc_count": 1,
					"th": map[string]any{
						"hits": map[string]any{
							"hits": []any{
								map[string]any{"_id": "1", "_source": map[string]any{"other": 1}},
							},
						},
					},
				},
				map[string]any{
					"key":       "b",
					"doc_count": 1,
					"th":        map[string]any{"hits": map[string]any{"hits": []any{}}},
				},
			},
		},
	}
	if err := validateTopHitsAndPipelineScriptErrorsR65(bsAggs, nil, bsOut, nil); err == nil {
		t.Fatalf("expected validation error for missing top_hits _source path")
	}

	// 2. applyRuntimeSearchScriptsWithMatchedAndGlobal (L271, L274, L304, L309, L312).
	minSc := 10.0
	rtSchema := schema.CompileIndexSchema("es_compat", "r87b_rt", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}},
	})
	hits := []HitRow{{ID: "1", Score: 1.0, Source: json.RawMessage(`{"k":"a"}`)}}
	globalHits := []HitRow{{ID: "g1", Score: 1.0, Source: nil}}
	reqFS := &esast.SearchRequest{
		Query: &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{MinScore: &minSc},
		},
	}
	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal(hits, globalHits, nil, 1, reqFS, rtSchema, false)
	reqSS := &esast.SearchRequest{
		Query: &esast.Query{
			ScriptScore: &esast.ScriptScoreQuery{
				Script:   map[string]any{"source": "1.0"},
				MinScore: &minSc,
			},
		},
	}
	_, _, _, _, _ = applyRuntimeSearchScriptsWithMatchedAndGlobal(hits, globalHits, nil, 1, reqSS, rtSchema, false)

	// 3. evalHitRescoreQuery & applyRescoreToHits (L490-494, L583, L607, L613, L620, L623).
	resMin := 5.0
	_, okFS := srv.evalHitRescoreQuery(
		HitRow{ID: "r1", Score: 1.0, Source: json.RawMessage(`{"k":"a"}`)},
		&esast.Query{FunctionScore: &esast.FunctionScoreQuery{MinScore: &resMin}},
		rtSchema,
	)
	if okFS {
		t.Fatalf("expected rescore FunctionScore min_score filter to reject hit")
	}
	_, okSS := srv.evalHitRescoreQuery(
		HitRow{ID: "r2", Score: 1.0, Source: json.RawMessage(`{"k":"a"}`)},
		&esast.Query{
			ScriptScore: &esast.ScriptScoreQuery{
				Script:   map[string]any{"source": "1.0"},
				MinScore: &resMin,
			},
		},
		rtSchema,
	)
	if okSS {
		t.Fatalf("expected rescore ScriptScore min_score filter to reject hit")
	}
	win := 2
	_ = srv.applyRescoreToHits(
		&esast.SearchRequest{
			Rescore: esast.RescoreSlice{
				{
					WindowSize:     &win,
					LearningToRank: &esast.LearningToRankRescoreSpec{ModelID: "m_r87"},
				},
			},
		},
		[]HitRow{
			{ID: "b", Score: 2.0, Source: json.RawMessage(`{"k":"a"}`)},
			{ID: "a", Score: 1.0, Source: json.RawMessage(`{"k":"b"}`)},
		},
		map[string]*schema.IndexSchema{"r87b_rt": rtSchema},
		rtSchema,
		2,
	)

	// 4. runtimeChildrenMatchedDocsR65 & runtimeParentMatchedDocsR65 (L1480, L1501, L1504, L1535, L1560, L1565, L1573).
	joinSchema := schema.CompileIndexSchema("es_compat", "r87b_join", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"rel": {
				Type:      "join",
				Relations: map[string]any{"parent": "child"},
			},
		},
	})
	_ = runtimeChildrenMatchedDocsR65(nil, nil, nil, "")
	_ = runtimeParentMatchedDocsR65(nil, nil, nil, "")
	parents := []runtimeMatchedDoc{
		{hit: HitRow{Index: "r87b_join"}, doc: map[string]any{"__meta_id": "p1", "rel": "parent"}},
		{hit: HitRow{Index: "r87b_join"}, doc: map[string]any{"rel": "parent"}},
	}
	children := []runtimeMatchedDoc{
		{hit: HitRow{Index: "r87b_join", ID: "c1"}, doc: map[string]any{"rel": map[string]any{"name": "child", "parent": "p1"}}},
	}
	corpus := append(append([]runtimeMatchedDoc(nil), parents...), children...)
	_ = runtimeChildrenMatchedDocsR65(joinSchema, parents, corpus, "child")
	_ = runtimeParentMatchedDocsR65(joinSchema, children, corpus, "child")
	_ = runtimeParentMatchedDocsR65(joinSchema, []runtimeMatchedDoc{{doc: map[string]any{"rel": "parent"}}}, corpus, "child")

	// 5. recomputeMultiIndexMultiTermsR65 (L1398, L1406, L1411).
	scA := schema.CompileIndexSchema("es_compat", "r87b_mt_a", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"v": {Type: "keyword"}},
	})
	scB := schema.CompileIndexSchema("es_compat", "r87b_mt_b", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"v": {Type: "integer"}},
	})
	_ = recomputeMultiIndexMultiTermsR65(
		map[string]esast.AggSpec{
			"mt": {MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "v"}}}},
		},
		[]HitRow{
			{Index: "r87b_mt_a", ID: "1", Source: json.RawMessage(`{"v":"10"}`)},
			{Index: "r87b_mt_b", ID: "2", Source: json.RawMessage(`{"v":10}`)},
		},
		map[string]*schema.IndexSchema{"r87b_mt_a": scA, "r87b_mt_b": scB},
		scA,
		[]AggRow{{AggName: "mt", BucketKey: "10", DocCount: 1}},
	)

	// 6. parseExactNumberForMultiTermsR65 & parseAnyDateValueMillisR65 (L1589, L1604, L1805, L1816).
	if isNum, _, _, isI64, i64, _ := parseExactNumberForMultiTermsR65(42); !isNum || !isI64 || i64 != 42 {
		t.Fatalf("expected int 42")
	}
	if isNum, isU64, u64, _, _, _ := parseExactNumberForMultiTermsR65(json.Number("18446744073709551615")); !isNum || !isU64 || u64 != math.MaxUint64 {
		t.Fatalf("expected uint64 max")
	}
	if _, ok := parseAnyDateValueMillisR65(uint64(math.MaxUint64), ""); ok {
		t.Fatalf("expected overflow uint64 date millis to return false")
	}
	if ms, ok := parseAnyDateValueMillisR65(json.Number("1700000000000.5"), ""); !ok || ms != 1700000000000 {
		t.Fatalf("expected float json.Number date millis, got %d %v", ms, ok)
	}

	// 7. emitRuntimeHistogramFieldHDRRawRowsR65 nil pSpec (L2479) and injectZeroFieldTermsAggRowsR65 (L2655, L2659, L2669).
	_ = emitRuntimeHistogramFieldHDRRawRowsR65("p", "", nil, nil, nil)
	zero := 0
	nSchema := schema.CompileIndexSchema("es_compat", "r87b_nested_t", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {Type: "nested", Properties: map[string]esast.FieldProperty{"k": {Type: "keyword"}}},
		},
	})
	_ = mem.ExecDDL(ctx, schema.GenerateCreateTableDDL(nSchema))
	srv.indices["r87b_nested_t"] = nSchema
	_ = srv.injectZeroFieldTermsAggRowsR65(
		ctx,
		&esast.SearchRequest{
			Aggs: map[string]esast.AggSpec{
				"t_nested": {Terms: &esast.TermsAggSpec{Field: "items.k", MinDocCount: &zero}},
			},
		},
		[]string{"r87b_nested_t", "r87b_nonexistent"},
		nil,
		nil,
	)
}

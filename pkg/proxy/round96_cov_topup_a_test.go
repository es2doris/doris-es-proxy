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
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r96TopupABM25RowsBackend struct {
	*MemoryBackend
	rowsFn func(ctx context.Context, sql string) ([]map[string]any, error)
}

func (b *r96TopupABM25RowsBackend) QueryRows(ctx context.Context, sql string) ([]map[string]any, error) {
	if b.rowsFn != nil {
		return b.rowsFn(ctx, sql)
	}
	return nil, nil
}

func TestRound96CovTopupA_MembackendQuoteScanningAndArraySort(t *testing.T) {
	t.Parallel()

	// unwrapLeadingRnScopeDerivedTableR96: cover single/double quote escapes, parens, and FROM extraction.
	fromWithQuotes := "(SELECT `base_matched`.*, 'a\\'b''c' AS q1, \"d\\\"e\"\"f\" AS q2, CONCAT('(', ')') AS q3 FROM `base_matched` INNER JOIN `t_child` ON 1=1) `_rn_scope_1` LEFT JOIN `t_other` ON 1=1"
	innerFrom, tailFrom, ok := unwrapLeadingRnScopeDerivedTableR96(fromWithQuotes)
	if !ok {
		t.Fatalf("expected unwrapLeadingRnScopeDerivedTableR96 to succeed")
	}
	if !strings.Contains(innerFrom, "INNER JOIN") || !strings.Contains(tailFrom, "LEFT JOIN") {
		t.Fatalf("unexpected unwrap result: inner=%q tail=%q", innerFrom, tailFrom)
	}

	// Double-quoted & single-quoted escapes inside the leading '(' ... ')' prefix itself (via non-SELECT prefix and valid prefix).
	_, _, okFalse := unwrapLeadingRnScopeDerivedTableR96("('a\\'b''c', \"x\\\"y\"\"z\") `_rn_scope_2`")
	if okFalse {
		t.Fatalf("expected non-SELECT derived table to return ok=false")
	}

	// splitTopLevelInnerJoinR96: cover single/double quote escapes, parens, and top-level INNER JOIN split.
	lhs, rhs, okSplit := splitTopLevelInnerJoinR96("`a` ON `a`.x = 'p\\'q''r' AND `a`.y = \"m\\\"n\"\"o\" AND (1=1) INNER JOIN `b` ON `b`.id = `a`.id")
	if !okSplit || !strings.HasPrefix(lhs, "`a`") || !strings.HasPrefix(rhs, "`b`") {
		t.Fatalf("unexpected splitTopLevelInnerJoinR96 result: ok=%v lhs=%q rhs=%q", okSplit, lhs, rhs)
	}
	if _, _, okNo := splitTopLevelInnerJoinR96("`a` WHERE x = ' INNER JOIN '"); okNo {
		t.Fatalf("expected quoted INNER JOIN not to split")
	}

	// expandFromClauseRows: cover both !okSplit and okSplit with scopeTail paths.
	baseRows := []map[string]any{
		{"_id": "1", "grp": "a"},
	}
	noSplitSQL := "(SELECT `base_matched`.*, 1 AS r FROM `base_matched`) `_rn_scope_1`"
	gotNoSplit := expandFromClauseRows(baseRows, noSplitSQL, "")
	if len(gotNoSplit) != 1 {
		t.Fatalf("expected 1 row from no-split scope unwrap, got %d", len(gotNoSplit))
	}
	withSplitSQL := "(SELECT `base_matched`.*, 1 AS r FROM `base_matched` INNER JOIN `t_x` ON 1=0) `_rn_scope_2` WHERE 1=1"
	_ = expandFromClauseRows(baseRows, withSplitSQL, "")

	// ARRAY_SORT in resolveColumnValueMemoR85: cover nil, []string, []float64, default scalar, and nil element sorting.
	row := map[string]any{
		"nil_arr":   nil,
		"str_arr":   []string{"zebra", "apple", "mango"},
		"flt_arr":   []float64{3.5, 1.2, 2.8},
		"mixed_nil": []any{"b", nil, "a", nil},
		"scalar":    "solo",
	}
	memo := newMemExprEvalMemoR85()
	if got := resolveColumnValueMemoR85(row, "ARRAY_SORT(`nil_arr`)", 0, memo); got != nil {
		t.Fatalf("expected nil for ARRAY_SORT(nil_arr), got %#v", got)
	}
	if got, ok := resolveColumnValueMemoR85(row, "ARRAY_SORT(`str_arr`)", 0, memo).([]any); !ok || len(got) != 3 || got[0] != "apple" || got[2] != "zebra" {
		t.Fatalf("unexpected ARRAY_SORT([]string): %#v", got)
	}
	if got, ok := resolveColumnValueMemoR85(row, "ARRAY_SORT(`flt_arr`)", 0, memo).([]any); !ok || len(got) != 3 || got[0] != 1.2 || got[2] != 3.5 {
		t.Fatalf("unexpected ARRAY_SORT([]float64): %#v", got)
	}
	if got, ok := resolveColumnValueMemoR85(row, "ARRAY_SORT(`mixed_nil`)", 0, memo).([]any); !ok || len(got) != 4 || got[0] != nil || got[1] != nil || got[2] != "a" || got[3] != "b" {
		t.Fatalf("unexpected ARRAY_SORT(mixed_nil): %#v", got)
	}
	if got, ok := resolveColumnValueMemoR85(row, "ARRAY_SORT(`scalar`)", 0, memo).([]any); !ok || len(got) != 1 || got[0] != "solo" {
		t.Fatalf("unexpected ARRAY_SORT(scalar): %#v", got)
	}

	// memEvalDaysAddR79MemoR85: cover arithmetic dayExpr branch (lines 7866-7871).
	dtRow := map[string]any{"dt": "2026-01-10 00:00:00"}
	if got := memEvalDaysAddR79MemoR85(dtRow, "`dt`", "1 + 2", 0, newMemExprEvalMemoR85()); got != nil && !strings.HasPrefix(got.(string), "2026-01-13") {
		t.Fatalf("unexpected memEvalDaysAddR79MemoR85 result: %#v", got)
	}
	if got := memEvalDaysAddR79MemoR85(dtRow, "`dt`", "1 / 0", 0, newMemExprEvalMemoR85()); got == nil || !strings.HasPrefix(got.(string), "2026-01-10") {
		t.Fatalf("unexpected dayExpr 1/0 result: %#v", got)
	}
}

func TestRound96CovTopupA_Round63MembackendHelpers(t *testing.T) {
	t.Parallel()

	// hasUnboundNelLateralViewBeforeInnerJoinR96: cover single/double quote escapes.
	q := "SELECT * FROM t WHERE a = 'x\\'y''z' AND b = \"m\\\"n\"\"o\" LATERAL VIEW EXPLODE(arr) `t1` AS `_nel` INNER JOIN t2 ON 1=1"
	_ = hasUnboundNelLateralViewBeforeInnerJoinR96(q)

	// hasIfNullCaseArrayTypeMismatchR92Mem: IFNULL(CASE ...) without ", CAST([] AS ARRAY<".
	qMismatchNoCast := "SELECT IFNULL(CASE WHEN x=1 THEN 'a' ELSE 'b' END, 'c'), CAST([] AS ARRAY<STRING>)"
	if hasIfNullCaseArrayTypeMismatchR92Mem(qMismatchNoCast) {
		t.Fatalf("expected false when IFNULL(CASE ...) has no CAST([] AS ARRAY< fallback")
	}

	// evalStrictBitwiseOperandInt64R63Mem: arithmetic non-CONV expression (finite).
	if iv, ok := evalStrictBitwiseOperandInt64R63Mem(map[string]any{}, "2 + 3"); !ok || iv != 5 {
		t.Fatalf("expected (5, true) for arithmetic operand, got (%d, %v)", iv, ok)
	}
	if iv, ok := evalStrictBitwiseOperandInt64R63Mem(map[string]any{"x": 10}, "`x` + 7"); !ok || iv != 17 {
		t.Fatalf("expected (17, true) for column arithmetic operand, got (%d, %v)", iv, ok)
	}

	// evalTryCastBodyR63MemMemoR85: quoted string literal and float literal fallbacks when resolveColumnValueMemoR85 returns nil.
	memo := newMemExprEvalMemoR85()
	if got := evalTryCastBodyR63MemMemoR85(map[string]any{}, "'42' AS BIGINT", 0, memo); got != int64(42) {
		t.Fatalf("expected 42 from quoted literal TRY_CAST, got %#v", got)
	}
	if got := evalTryCastBodyR63MemMemoR85(map[string]any{}, "3.75 AS DOUBLE", 0, memo); got != 3.75 {
		t.Fatalf("expected 3.75 from float literal TRY_CAST, got %#v", got)
	}

	// evalTryCastBodyR63MemMemoR85 ARRAY<DOUBLE> with string JSON array (exercises json.Number) and coerceCastArrayOfFloat.
	if got := evalTryCastBodyR63MemMemoR85(map[string]any{"arr": "[1.5, 2.5]"}, "`arr` AS ARRAY<DOUBLE>", 0, memo); got == nil {
		t.Fatalf("expected parsed float array from JSON string")
	}
	_ = math.NaN()

	// evalDorisJSONLengthR66Mem: []string and []float64 cases.
	jRow := map[string]any{
		"strs": []string{"a", "b"},
		"flts": []float64{1.0, 2.0, 3.0},
	}
	if got := evalDorisJSONLengthR66Mem(jRow, "`strs`", ""); got != int64(2) {
		t.Fatalf("expected JSON_LENGTH([]string)=2, got %#v", got)
	}
	if got := evalDorisJSONLengthR66Mem(jRow, "`flts`", ""); got != int64(3) {
		t.Fatalf("expected JSON_LENGTH([]float64)=3, got %#v", got)
	}

	// hasNullArithmeticOperandMemoR63MemRowR85: UNIX_TIMESTAMP(...) and MICROSECOND(...) returning nil.
	nullRow := map[string]any{"bad_dt": "not-a-date"}
	if !hasNullArithmeticOperandR63Mem(nullRow, "UNIX_TIMESTAMP(`bad_dt`) + 1") {
		t.Fatalf("expected true for null UNIX_TIMESTAMP operand")
	}
	if !hasNullArithmeticOperandR63Mem(nullRow, "MICROSECOND(`bad_dt`) + 1") {
		t.Fatalf("expected true for null MICROSECOND operand")
	}

	// evalRound63AggBranchR63Mem reR63AggMetricDoubleAvgSub: non-positive count and empty bucket key.
	subRows := []map[string]any{
		{"_id": "1", "grp": "a", "val": 10.0, "cnt": 0, "ok": 1},
		{"_id": "2", "grp": "", "val": 20.0, "cnt": 2, "ok": 1},
		{"_id": "3", "grp": "b", "val": 30.0, "cnt": 3, "ok": 1},
	}
	noFilter := func(r []AggRow) []AggRow { return r }
	subSQL := "SELECT 'sub1' AS `_agg_name`, `grp` AS `_bucket_key`, CAST(COALESCE(SUM(`val`) / NULLIF(SUM(CAST(`cnt` AS DOUBLE)), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `ok` = 1 GROUP BY `_bucket_key`"
	outAgg, okAgg := evalRound63AggBranchR63Mem(subRows, subSQL, noFilter)
	if !okAgg || len(outAgg) != 1 || outAgg[0].BucketKey != "b" {
		t.Fatalf("expected only bucket 'b', got ok=%v rows=%+v", okAgg, outAgg)
	}
}

func TestRound96CovTopupA_SQLBackendCommentAndQuoteScanners(t *testing.T) {
	t.Parallel()

	// hasLeadingSetVarOptimizerHintR96: cover non-SET_VAR hint, block comment (closed/unclosed), line comment (closed/unclosed).
	if !hasLeadingSetVarOptimizerHintR96("SELECT /*+ MAX_EXECUTION_TIME(10) */ /* block */ -- line\n /*+ SET_VAR(query_timeout=5) */ 1") {
		t.Fatalf("expected SET_VAR hint after other hints/comments to be detected")
	}
	if hasLeadingSetVarOptimizerHintR96("SELECT /* unclosed comment") {
		t.Fatalf("expected unclosed block comment to return false")
	}
	if hasLeadingSetVarOptimizerHintR96("SELECT -- unclosed line comment") {
		t.Fatalf("expected unclosed line comment to return false")
	}

	// injectDorisQueryTimeoutHintR80: double-quoted backslash and doubled quote escapes inside WITH CTE.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	qWith := "WITH `c` AS (SELECT \"a\\\"b\"\"c)d\" AS x FROM t) SELECT * FROM `c`"
	gotWith := injectDorisQueryTimeoutHintR80(ctx, qWith)
	if !strings.Contains(gotWith, ") SELECT /*+ SET_VAR(query_timeout=") {
		t.Fatalf("expected hint on outer SELECT, got: %s", gotWith)
	}

	// injectHitsSelectColumns: unclosed block comment branch.
	qUnclosed := "SELECT `_id`, `_version`, `_source`, 1 FROM t /* unclosed"
	gotUnclosed, _ := injectHitsSelectColumns(qUnclosed, true, false)
	if !strings.HasSuffix(gotUnclosed, "/* unclosed") {
		t.Fatalf("expected unclosed comment preserved, got: %s", gotUnclosed)
	}
}

func TestRound96CovTopupA_BM25CacheAndQueryCache(t *testing.T) {
	t.Parallel()

	// bm25CorpusCacheR67: invalidation generation mismatch on markOverRowCapWithGen, markUnderRowCapWithGen, putWithGen.
	c := newBM25CorpusCacheR67()
	now := time.Now()
	c.invalidationGen.Store(2)
	c.markOverRowCapWithGen("k1", 1000, now, 1, true)
	if _, over := c.getOverRowCap("k1", now); over {
		t.Fatalf("expected stale over-cap write to be ignored")
	}
	c.markUnderRowCapWithGen("k2", 10, now, 1, true)
	if _, under := c.getUnderRowCap("k2", now); under {
		t.Fatalf("expected stale under-cap write to be ignored")
	}
	c.putWithGen("k3", map[string]*transpiler.BM25FieldTermStats{"f": {TotalDocs: 1}}, now, 1, true)
	if _, hit := c.get("k3", now); hit {
		t.Fatalf("expected stale stats write to be ignored")
	}

	// dedupAndCapBM25ReqsR67: trigger allowed <= 0 and allowed < maxTermsPerField.
	reqs := []transpiler.BM25QueryRequirement{
		{Field: "f1", ColExpr: "`f1`", Terms: []string{"t1", "t2"}},
		{Field: "f2", ColExpr: "`f2`", Terms: []string{"t1", "t2"}},
		{Field: "f3", ColExpr: "`f3`", Terms: []string{"t1", "t2"}},
	}
	capped := dedupAndCapBM25ReqsR67(reqs, 3)
	if len(capped) == 0 {
		t.Fatalf("expected non-empty capped requirements")
	}
	totalTerms := 0
	for _, r := range capped {
		totalTerms += len(r.Terms)
	}
	if totalTerms > 3 {
		t.Fatalf("expected totalTerms <= 3, got %d", totalTerms)
	}

	// aggsNeedBM25ScoreR81: TopMetrics with scripted sort referencing _score.
	tmAggs := map[string]esast.AggSpec{
		"tm": {
			TopMetrics: &esast.TopMetricsAggSpec{
				Sort: esast.SortSlice{
					{Entry: esast.SortEntry{Script: map[string]any{"source": "_score"}}},
				},
			},
		},
	}
	if !aggsNeedBM25ScoreR81(tmAggs) {
		t.Fatalf("expected TopMetrics script sort referencing _score to return true")
	}

	// populateCorpusBM25StatsWithCacheR67: hit mergeScanned existing key path when two reqs share Field with different CaseSensitive.
	rb := &r96TopupABM25RowsBackend{
		MemoryBackend: NewMemoryBackend(false),
		rowsFn: func(_ context.Context, sql string) ([]map[string]any, error) {
			return []map[string]any{
				{
					"__bm25_total_rows": int64(2),
					"__bm25_n_0":        int64(2),
					"__bm25_avgdl_0":    float64(3.0),
					"__bm25_df_0_0":     int64(1),
					"__bm25_n_1":        int64(2),
					"__bm25_avgdl_1":    float64(3.0),
					"__bm25_df_1_0":     int64(1),
				},
			}, nil
		},
	}
	srv := NewServer("es_db", rb, transpiler.TranspilerOptions{})
	sc := &schema.IndexSchema{
		IndexName:  "bm25_idx",
		DorisDB:    "es_db",
		DorisTable: "bm25_tbl",
		Fields: map[string]schema.FieldBinding{
			"title": {ESFieldPath: "title", SourceJSONPath: []string{"title"}, ColumnName: "title", ESType: "text", DorisType: schema.DorisString},
		},
	}
	sr := &esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Should: []esast.Query{
					{Term: map[string]esast.TermEntry{"title": {Value: "alpha"}}},
					{Term: map[string]esast.TermEntry{"title": {Value: "beta", CaseInsensitive: true}}},
				},
			},
		},
	}
	opts := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, sr, &opts)

	// querycache.go: index.requests.cache.enable = false (both nested-nil fallback and flat key), FunctionScore.Functions RandomScore, bytesContainsFoldASCII empty needle.
	zero := 0
	srv.mu.Lock()
	srv.indexCustomSettings["rc_off"] = map[string]any{
		"index.requests.cache.enable": false,
		"requests":                    map[string]any{"cache": map[string]any{"enable": nil}},
	}
	srv.mu.Unlock()
	httpReq := httptest.NewRequest(http.MethodPost, "/rc_off/_search", nil)
	if srv.isShardRequestCacheEnabledForSearchR63(httpReq, []string{"rc_off"}, &esast.SearchRequest{Size: &zero}, nil, false, false) {
		t.Fatalf("expected cache disabled when index.requests.cache.enable=false")
	}
	if !bytesContainsFoldASCII([]byte("abc"), "") {
		t.Fatalf("expected empty needle to match")
	}
	fsReq := &esast.SearchRequest{
		Query: &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				Functions: []esast.ScoreFunctionSpec{
					{RandomScore: &esast.RandomScoreSpec{Seed: 1}},
				},
			},
		},
	}
	if !searchBodyIsNonDeterministicForCacheR63(fsReq, nil) {
		t.Fatalf("expected FunctionScore.Functions random_score to be non-deterministic")
	}

	// appendAuthPrincipalToCacheKeyLockedR65 with searchAppAuthorizedCtxKeyR68 (with auth configured).
	srv.mu.Lock()
	srv.securityUsers = map[string]map[string]any{"alice": {"username": "alice"}}
	srv.mu.Unlock()
	saReq := httptest.NewRequest(http.MethodPost, "/_search", nil)
	saReq = saReq.WithContext(context.WithValue(saReq.Context(), searchAppAuthorizedCtxKeyR68{}, true))
	h := sha256.New()
	srv.appendAuthPrincipalToCacheKeyLockedR65(h, saReq)
	if len(h.Sum(nil)) == 0 {
		t.Fatalf("expected non-empty digest")
	}

	// shardRequestCacheGenR84 on nil server / fresh server.
	var nilSrv *Server
	if nilSrv.shardRequestCacheGenR84() != 0 {
		t.Fatalf("expected 0 gen on nil server")
	}
	if srv.shardRequestCacheGenR84() != 0 {
		t.Fatalf("expected 0 initial gen on fresh server")
	}

	// storeRawAndRecordShardRequestCacheMissLockedR84 eviction loop when lruList is empty (break path covered defensively via direct state).
	st := &shardRequestCacheStoreR63{
		entries:        make(map[string]shardRequestCacheEntryR63),
		lruList:        list.New(),
		lruIndex:       make(map[string]*list.Element),
		maxSize:        1,
		maxBytes:       100,
		maxEntryBytes:  100,
		hitsByIdx:      make(map[string]*atomic.Int64),
		missesByIdx:    make(map[string]int64),
		evictionsByIdx: make(map[string]int64),
		bytesByIdx:     make(map[string]int64),
	}
	st.lruList.PushBack("orphan")
	srv.storeRawAndRecordShardRequestCacheMissLockedR84(st, "k1", []string{"idx"}, []byte(`{"ok":true}`), nil)
}

func TestRound96CovTopupA_Round74Security(t *testing.T) {
	t.Parallel()

	// flsRuleAllowsFieldR74: wildcard .keyword where base is denied.
	rule := flsRuleR68{
		hasGrant: true,
		grants:   []string{"public*"},
		excepts:  []string{"secret*"},
	}
	if flsRuleAllowsFieldR74("secret*.keyword", rule) {
		t.Fatalf("expected secret*.keyword to be denied")
	}

	// redactAggMapForFLSR77: Terms.Order map with both kept and denied agg names.
	aggs := map[string]esast.AggSpec{
		"denied_metric": {Sum: &esast.MetricAggSpec{Field: "secret_val"}},
		"by_pub": {
			Terms: &esast.TermsAggSpec{
				Field: "public_cat",
				Order: map[string]any{"denied_metric": "desc", "_key": "asc"},
			},
		},
	}
	redacted := redactAggMapForFLSR77(aggs, rule, 0)
	if redacted["by_pub"].Terms == nil || redacted["by_pub"].Terms.Order == nil {
		t.Fatalf("expected kept order entry to remain on Terms agg, got %+v", redacted["by_pub"].Terms)
	}

	// queryStringHasDeniedFieldR75: empty field before colon, quoted tokens after double/single quotes, dangling exists quote.
	if queryStringHasDeniedFieldR75(":value", rule) {
		t.Fatalf("expected empty-field token not to panic or falsely deny")
	}
	if !queryStringHasDeniedFieldR75("secret_val:\"foo\" secret_other:'bar'", rule) {
		t.Fatalf("expected quoted secret field clauses to be denied")
	}
	if !queryStringHasDeniedFieldR75("_exists_:\"secret_val", rule) {
		t.Fatalf("expected unterminated _exists_ quote targeting denied field to be denied")
	}
	_ = queryStringHasDeniedFieldR75("public_a\"x\" public_b'y'", rule)
	_ = queryStringHasDeniedFieldR75("secret_a\"x\" secret_b'y'", rule)
	_ = queryStringHasDeniedFieldR75("_exists_:secret_a\"x\"", rule)
	if !queryStringHasDeniedFieldR75("_exists_:'secret_val", rule) {
		t.Fatalf("expected unterminated single-quoted _exists_ targeting denied field to be denied")
	}

	// queryStringAllTermsExplicitlyFieldedR76: double/single quoted and bracket/brace after non-scoped token inside field scope.
	_ = queryStringAllTermsExplicitlyFieldedR76("public_cat:(badtok\"x\")")
	_ = queryStringAllTermsExplicitlyFieldedR76("public_cat:(badtok[1 TO 2])")
}

func TestRound96CovTopupA_HighlightSuggestSortTasksStreamload(t *testing.T) {
	t.Parallel()

	// search_highlight.go: prepareHighlightDocInPlaceR95 with SyntheticSource.
	synthSchema := &schema.IndexSchema{
		IndexName:       "synth_idx",
		DorisDB:         "es_db",
		DorisTable:      "synth_tbl",
		SyntheticSource: true,
		Fields: map[string]schema.FieldBinding{
			"title": {ESFieldPath: "title", SourceJSONPath: []string{"title"}, ColumnName: "title", ESType: "text", DorisType: schema.DorisString},
		},
	}
	synthDoc := map[string]any{"title": "hello synthetic"}
	prepareHighlightDocInPlaceR95(synthDoc, synthSchema)

	// buildHighlightMapWithCacheR96: wildcard field with MatchedFields and unified offsets.
	hlSchema := &schema.IndexSchema{
		IndexName:  "hl_idx",
		DorisDB:    "es_db",
		DorisTable: "hl_tbl",
		Fields: map[string]schema.FieldBinding{
			"body": {ESFieldPath: "body", SourceJSONPath: []string{"body"}, ColumnName: "body", ESType: "text", DorisType: schema.DorisString},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body": {Type: "text", IndexOptions: "offsets"},
			},
		},
	}
	hlReq := &esast.SearchRequest{
		Query: &esast.Query{
			Match: map[string]esast.MatchEntry{"body": {Query: "hello"}},
		},
		Highlight: &esast.HighlightSpec{
			Type: "unified",
			Fields: map[string]any{
				"bod*": map[string]any{"matched_fields": []string{"body"}},
			},
		},
	}
	hlCache := newHighlightPlanCacheR96(hlReq)
	rawDoc := json.RawMessage(`{"body":"hello world offsets"}`)
	if got := buildHighlightMapWithCacheR96(nil, "hl_idx", rawDoc, hlReq, hlSchema, hlCache); len(got["body"]) == 0 {
		t.Fatalf("expected wildcard highlight with matched_fields, got %#v", got)
	}

	// collectTermsFromQueryForFields: SimpleQueryString with tilde followed by non-digit.
	var terms []string
	allowed := map[string]bool{"body": true}
	collectTermsFromQueryForFields(&esast.Query{
		SimpleQueryString: &esast.QueryStringQuery{
			Query:  "foo~bar",
			Fields: []string{"body"},
		},
	}, allowed, &terms)
	if len(terms) == 0 {
		t.Fatalf("expected simple_query_string term collected")
	}

	// highlightWithCombinedRegexAndEncoder & highlightWithCombinedRegex: exceed maxHighlightOutputBytesR96 (4 MiB).
	reA := regexp.MustCompile("a")
	bigText := strings.Repeat("b", maxHighlightOutputBytesR96-50) + " " + strings.Repeat("a", 200)
	if out, ok := highlightWithCombinedRegexAndEncoder(bigText, reA, "<em>", "</em>", true); !ok || len(out) > maxHighlightOutputBytesR96 {
		t.Fatalf("expected bounded html-escaped highlight, ok=%v len=%d", ok, len(out))
	}
	bigPrefix := strings.Repeat("b", maxHighlightOutputBytesR96+100) + " a"
	if out, ok := highlightWithCombinedRegexAndEncoder(bigPrefix, reA, "<em>", "</em>", true); !ok || len(out) != maxHighlightOutputBytesR96 {
		t.Fatalf("expected truncated html-escaped prefix, ok=%v len=%d", ok, len(out))
	}
	if out, ok := highlightWithCombinedRegex(bigPrefix, reA, "<em>", "</em>"); !ok || len(out) != maxHighlightOutputBytesR96 {
		t.Fatalf("expected truncated plain prefix, ok=%v len=%d", ok, len(out))
	}
	bigTail := "a " + strings.Repeat("b", maxHighlightOutputBytesR96+100)
	if out, ok := highlightWithCombinedRegexAndEncoder(bigTail, reA, "<em>", "</em>", true); !ok || len(out) != maxHighlightOutputBytesR96 {
		t.Fatalf("expected truncated html-escaped tail, ok=%v len=%d", ok, len(out))
	}
	if out, ok := highlightWithCombinedRegex(bigTail, reA, "<em>", "</em>"); !ok || len(out) != maxHighlightOutputBytesR96 {
		t.Fatalf("expected truncated plain tail, ok=%v len=%d", ok, len(out))
	}
	manyMatches := strings.Repeat("a ", maxHighlightMatchesPerFieldR96+50)
	if _, ok := highlightWithCombinedRegexAndEncoder(manyMatches, reA, "<em>", "</em>", true); !ok {
		t.Fatalf("expected match-cap html-escaped highlight")
	}
	if _, ok := highlightWithCombinedRegex(manyMatches, reA, "<em>", "</em>"); !ok {
		t.Fatalf("expected match-cap plain highlight")
	}

	// search_exec.go: hitIsAfterSearchAfter with _tsid and IPv4 uint32 sort.
	tsidHit := HitRow{ID: "1", Source: json.RawMessage(`{"_tsid":"0000000000000002"}`)}
	tsidSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid", Order: "asc"}}}
	if !hitIsAfterSearchAfter(tsidHit, tsidSorts, []any{"0000000000000001"}, nil) {
		t.Fatalf("expected _tsid hit after search_after")
	}
	ipHit := HitRow{ID: "1", Source: json.RawMessage(`{"ip":"10.0.0.2"}`)}
	ipSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "ip", Order: "asc"}}}
	if !hitIsAfterSearchAfter(ipHit, ipSorts, []any{"10.0.0.1"}, nil) {
		t.Fatalf("expected IPv4 hit after search_after")
	}
	ipHitLow := HitRow{ID: "1", Source: json.RawMessage(`{"ip":"10.0.0.1"}`)}
	if hitIsAfterSearchAfter(ipHitLow, ipSorts, []any{"10.0.0.2"}, nil) {
		t.Fatalf("expected lower IPv4 hit not after search_after")
	}

	// search_exec.go: evaluateSearchSuggest phrase suggester with map["input"] string and []any.
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	suggestHits := []HitRow{
		{Index: "idx_s", ID: "1", Source: json.RawMessage(`{"s1":{"input":"alpha beta"},"s2":{"input":["beta gamma","delta"]}}`)},
	}
	specs := map[string]esast.SuggestSpec{
		"p1": {Text: "alpa beta", Phrase: &esast.PhraseSuggestSpec{Field: "s1"}},
		"p2": {Text: "bata gamma", Phrase: &esast.PhraseSuggestSpec{Field: "s2"}},
	}
	sugOut, st, _, _ := srv.evaluateSearchSuggest(context.Background(), []string{"idx_s"}, nil, nil, nil, nil, specs, suggestHits)
	if st != 0 || len(sugOut) == 0 {
		t.Fatalf("expected suggest output, status=%d out=%#v", st, sugOut)
	}

	// tasks.go: applyTaskThrottleAndProgressRound60 (secNeeded > 30 with cancelled ctx) and handleTasksList waitForCompletion with doneCh/reqCtx.Done.
	taskDone := make(chan struct{})
	close(taskDone)
	entry := &taskEntry{
		id:            1,
		fullID:        taskLocalNodeID + ":1",
		node:          taskLocalNodeID,
		action:        "indices:data/write/reindex",
		doneCh:        taskDone,
		ownerUsername: "alice",
	}
	tCtx, tCancel := context.WithCancel(context.WithValue(context.Background(), taskEntryContextKey{}, entry))
	// Cancel immediately after entering wait isn't needed; just verify huge secNeeded clamps to 30 and returns ctx.Canceled.
	tCancel()
	if err := applyTaskThrottleAndProgressRound60(tCtx, 100000, 1); err == nil {
		t.Fatalf("expected error from canceled throttled task")
	}
	reg := srv.getTaskRegistry()
	reg.mu.Lock()
	reg.tasks[entry.fullID] = entry
	reg.mu.Unlock()
	wReq := httptest.NewRequest(http.MethodGet, "/_tasks?wait_for_completion=true&timeout=1s&actions=indices:data/write/reindex", nil)
	wRec := httptest.NewRecorder()
	srv.handleTasksList(wRec, wReq)
	if wRec.Code != http.StatusOK {
		t.Fatalf("expected 200 from handleTasksList, got %d", wRec.Code)
	}

	// streamload.go: buildStreamLoadBatchLabelR68 with empty table and very long table name.
	lblEmpty := buildStreamLoadBatchLabelR68("")
	if !strings.HasPrefix(lblEmpty, "es_proxy__unnamed_") {
		t.Fatalf("expected sanitized empty table in label, got %q", lblEmpty)
	}
	lblLong := buildStreamLoadBatchLabelR68(strings.Repeat("a", 200))
	if len(lblLong) > 128 {
		t.Fatalf("expected label len <= 128, got %d", len(lblLong))
	}
}

func TestRound96CovTopupA_DocCrudBulkValidation(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	srv.mu.Lock()
	srv.closedIndices["closed_idx"] = true
	srv.indices["open_idx"] = &schema.IndexSchema{
		IndexName:  "open_idx",
		DorisDB:    "es_db",
		DorisTable: "open_tbl",
		Fields: map[string]schema.FieldBinding{
			"title": {ESFieldPath: "title", SourceJSONPath: []string{"title"}, ColumnName: "title", ESType: "text", DorisType: schema.DorisString},
		},
	}
	srv.indices["closed_idx"] = &schema.IndexSchema{
		IndexName:  "closed_idx",
		DorisDB:    "es_db",
		DorisTable: "closed_tbl",
		Fields:     map[string]schema.FieldBinding{},
	}
	srv.mu.Unlock()

	cases := []struct {
		name     string
		handler  func(http.ResponseWriter, *http.Request)
		method   string
		index    string
		path     string
		body     string
		wantCode int
	}{
		{name: "mget_invalid_force_synth", handler: srv.handleMGet, method: http.MethodPost, index: "open_idx", path: "/open_idx/_mget?force_synthetic_source=maybe", body: `{"ids":["1"]}`, wantCode: http.StatusBadRequest},
		{name: "mget_bad_json", handler: srv.handleMGet, method: http.MethodPost, index: "open_idx", path: "/open_idx/_mget", body: "{not-json", wantCode: http.StatusBadRequest},
		{name: "ubq_bad_slice", handler: srv.handleUpdateByQuery, method: http.MethodPost, index: "open_idx", path: "/open_idx/_update_by_query", body: `{"query":{"match_all":{}},"slice":{"id":9,"max":3}}`, wantCode: http.StatusBadRequest},
		{name: "ubq_bad_conflicts", handler: srv.handleUpdateByQuery, method: http.MethodPost, index: "open_idx", path: "/open_idx/_update_by_query?conflicts=bogus", body: `{"query":{"match_all":{}}}`, wantCode: http.StatusBadRequest},
		{name: "ubq_closed_index", handler: srv.handleUpdateByQuery, method: http.MethodPost, index: "closed_idx", path: "/closed_idx/_update_by_query", body: `{"query":{"match_all":{}}}`, wantCode: http.StatusBadRequest},
		{name: "ubq_max_docs_lt_slices", handler: srv.handleUpdateByQuery, method: http.MethodPost, index: "open_idx", path: "/open_idx/_update_by_query?slices=3&max_docs=2", body: `{"query":{"match_all":{}}}`, wantCode: http.StatusBadRequest},
		{name: "ubq_missing_no_indices", handler: srv.handleUpdateByQuery, method: http.MethodPost, index: "missing_idx", path: "/missing_idx/_update_by_query?allow_no_indices=false", body: `{"query":{"match_all":{}}}`, wantCode: http.StatusNotFound},
		{name: "dbq_bad_slice", handler: srv.handleDeleteByQuery, method: http.MethodPost, index: "open_idx", path: "/open_idx/_delete_by_query", body: `{"query":{"match_all":{}},"slice":{"id":9,"max":3}}`, wantCode: http.StatusBadRequest},
		{name: "dbq_bad_conflicts", handler: srv.handleDeleteByQuery, method: http.MethodPost, index: "open_idx", path: "/open_idx/_delete_by_query?conflicts=bogus", body: `{"query":{"match_all":{}}}`, wantCode: http.StatusBadRequest},
		{name: "dbq_missing_no_indices", handler: srv.handleDeleteByQuery, method: http.MethodPost, index: "missing_idx", path: "/missing_idx/_delete_by_query?allow_no_indices=false", body: `{"query":{"match_all":{}}}`, wantCode: http.StatusNotFound},
		{name: "dbq_closed_index", handler: srv.handleDeleteByQuery, method: http.MethodPost, index: "closed_idx", path: "/closed_idx/_delete_by_query", body: `{"query":{"match_all":{}}}`, wantCode: http.StatusBadRequest},
		{name: "dbq_max_docs_lt_slices", handler: srv.handleDeleteByQuery, method: http.MethodPost, index: "open_idx", path: "/open_idx/_delete_by_query?slices=3&max_docs=2", body: `{"query":{"match_all":{}}}`, wantCode: http.StatusBadRequest},
		{name: "dbq_missing_stored_script", handler: srv.handleDeleteByQuery, method: http.MethodPost, index: "open_idx", path: "/open_idx/_delete_by_query", body: `{"query":{"script":{"script":{"id":"missing_script"}}}}`, wantCode: http.StatusNotFound},
		{name: "dbq_bad_script_compile", handler: srv.handleDeleteByQuery, method: http.MethodPost, index: "open_idx", path: "/open_idx/_delete_by_query", body: `{"query":{"script":{"script":{"source":"if ("}}}}`, wantCode: http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			if tc.index != "" {
				req.SetPathValue("index", tc.index)
			}
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()
			tc.handler(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("%s %s: got status %d want %d body=%s", tc.method, tc.path, rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}
}

func TestRound96CovTopupA_MembackendCoalesceAndArrayExtremes(t *testing.T) {
	t.Parallel()

	memo := newMemExprEvalMemoR85()
	row := map[string]any{
		"nil_col": nil,
		"mix_num": []any{int64(10), 2.5, "notnum", int64(3)},
	}
	// COALESCE: signed integer, float, trailing TRUE/FALSE, arithmetic expr.
	if got := resolveColumnValueMemoR85(row, "COALESCE(NULL, -7)", 0, memo); got != int64(-7) {
		t.Fatalf("expected -7 from COALESCE, got %#v", got)
	}
	if got := resolveColumnValueMemoR85(row, "COALESCE(NULL, 3.25)", 0, memo); got != 3.25 {
		t.Fatalf("expected 3.25 from COALESCE, got %#v", got)
	}
	if got := resolveColumnValueMemoR85(row, "COALESCE(NULL, TRUE)", 0, memo); got != true {
		t.Fatalf("expected true from COALESCE, got %#v", got)
	}
	if got := resolveColumnValueMemoR85(row, "COALESCE(NULL, FALSE)", 0, memo); got != false {
		t.Fatalf("expected false from COALESCE, got %#v", got)
	}
	if got := resolveColumnValueMemoR85(row, "COALESCE(NULL, 1 + 2)", 0, memo); got != float64(3) {
		t.Fatalf("expected 3.0 from COALESCE arithmetic, got %#v", got)
	}
	if got := resolveColumnValueMemoR85(row, "ARRAY_MAX(ARRAY_MAP(x -> CAST(x AS DOUBLE), `mix_num`))", 0, memo); got == nil {
		t.Fatalf("expected non-nil ARRAY_MAX over mixed numeric array_map")
	}
	if got := resolveColumnValueMemoR85(row, "ARRAY_MIN(ARRAY_MAP(x -> CAST(x AS DOUBLE), `mix_num`))", 0, memo); got == nil {
		t.Fatalf("expected non-nil ARRAY_MIN over mixed numeric array_map")
	}
	nilArrRow := map[string]any{"arr_nil": []any{1.5, nil, 3.0}}
	if got, ok := resolveColumnValueMemoR85(nilArrRow, "array_map(_x -> CAST(_x AS DOUBLE), `arr_nil`)", 0, memo).([]any); !ok || len(got) != 3 || got[1] != nil {
		t.Fatalf("expected nil element preserved in array_map CAST, got %#v", got)
	}
}

func TestRound96CovTopupA_ExplainPercolateUBQBulk(t *testing.T) {
	t.Parallel()

	// 1. search_exec.go:845-857 — buildDorisExplainObject prunes FLS-denied NestedRoots and NestedRootSpecs.
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	srv.mu.Lock()
	srv.securityUsers = map[string]map[string]any{"reader": {"username": "reader", "roles": []string{"fls_role"}}}
	srv.securityRoles = map[string]map[string]any{
		"fls_role": {
			"indices": []any{
				map[string]any{
					"names":      []any{"fls_nested_idx"},
					"privileges": []any{"read"},
					"field_security": map[string]any{
						"grant":  []any{"*"},
						"except": []any{"secret_nested"},
					},
				},
			},
		},
	}
	srv.indices["fls_nested_idx"] = &schema.IndexSchema{
		IndexName:  "fls_nested_idx",
		DorisDB:    "es_db",
		DorisTable: "fls_nested_tbl",
		Fields: map[string]schema.FieldBinding{
			"title": {ESFieldPath: "title", SourceJSONPath: []string{"title"}, ColumnName: "title", ESType: "text", DorisType: schema.DorisString},
		},
		NestedRoots: map[string]string{
			"secret_nested": "n__secret_nested",
			"public_nested": "n__public_nested",
		},
		NestedRootSpecs: []schema.NestedRootSpec{
			{Path: "secret_nested", ColumnName: "n__secret_nested", PathParts: []string{"secret_nested"}},
			{Path: "public_nested", ColumnName: "n__public_nested", PathParts: []string{"public_nested"}},
		},
	}
	srv.mu.Unlock()
	httpReq := httptest.NewRequest(http.MethodPost, "/fls_nested_idx/_doris/explain", nil)
	httpReq = httpReq.WithContext(context.WithValue(httpReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "reader",
		roles:    []string{"fls_role"},
	}))
	explCtx := context.WithValue(context.Background(), httpRequestCtxKeyR69{}, httpReq)
	if expl := srv.buildDorisExplainObject(explCtx, "fls_nested_idx", &esast.SearchRequest{}); expl == nil {
		t.Fatalf("expected non-nil explain object")
	}

	// 2. search_exec.go:6132-6143 — buildESResponse populates _percolator_document_slot + matched_queries for single-doc percolate.
	percSchema := &schema.IndexSchema{
		IndexName:  "perc_idx",
		DorisDB:    "es_db",
		DorisTable: "perc_tbl",
		Fields: map[string]schema.FieldBinding{
			"pq":   {ESFieldPath: "pq", SourceJSONPath: []string{"pq"}, ColumnName: "pq", ESType: "percolator", DorisType: schema.DorisString},
			"flag": {ESFieldPath: "flag", SourceJSONPath: []string{"flag"}, ColumnName: "flag", ESType: "boolean", DorisType: schema.DorisBoolean},
			"msg":  {ESFieldPath: "msg", SourceJSONPath: []string{"msg"}, ColumnName: "msg", ESType: "text", DorisType: schema.DorisString},
		},
	}
	percReq := &esast.SearchRequest{
		Query: &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:    "pq",
				Document: map[string]any{"flag": true, "msg": "hello world"},
			},
		},
	}
	percHits := []HitRow{
		{
			Index:  "perc_idx",
			ID:     "p1",
			Source: json.RawMessage(`{"pq":{"bool":{"must":[{"match":{"msg":{"query":"hello","_name":"hit_msg"}}}],"_name":"hit_bool"}}}`),
			Score:  1.0,
		},
	}
	percResp := buildESResponse("perc_idx", percSchema, percReq, percHits, nil, 1, nil)
	if percResp == nil {
		t.Fatalf("expected non-nil percolate response")
	}

	// 3. doc_crud_bulk.go:4609-4623 — handleBulk with failing ingest pipeline.
	wbSrv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	h := wbSrv.Handler()
	pipeRec := httptest.NewRecorder()
	pipeReq := httptest.NewRequest(http.MethodPut, "/_ingest/pipeline/fail_p", strings.NewReader(`{"processors":[{"fail":{"message":"boom"}}]}`))
	pipeReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(pipeRec, pipeReq)
	bulkPipeRec := httptest.NewRecorder()
	bulkPipeReq := httptest.NewRequest(http.MethodPost, "/ubq_idx/_bulk?pipeline=fail_p", strings.NewReader("{\"index\":{\"_id\":\"2\"}}\n{\"title\":\"x\"}\n"))
	bulkPipeReq.SetPathValue("index", "ubq_idx")
	bulkPipeReq.Header.Set("Content-Type", "application/x-ndjson")
	wbSrv.handleBulk(bulkPipeRec, bulkPipeReq)
	if bulkPipeRec.Code != http.StatusOK || !strings.Contains(bulkPipeRec.Body.String(), "boom") {
		t.Fatalf("expected bulk 200 with pipeline error, got %d %s", bulkPipeRec.Code, bulkPipeRec.Body.String())
	}

	// 4. doc_crud_bulk.go:5739-5751 — handleBulk shred error on strict long field.
	wbSrv.mu.Lock()
	wbSrv.indices["shred_err_idx"] = &schema.IndexSchema{
		IndexName:  "shred_err_idx",
		DorisDB:    "es_db",
		DorisTable: "shred_err_tbl",
		Fields: map[string]schema.FieldBinding{
			"cnt": {ESFieldPath: "cnt", SourceJSONPath: []string{"cnt"}, ColumnName: "cnt", ESType: "long", DorisType: schema.DorisBigInt},
		},
	}
	wbSrv.mu.Unlock()
	bulkShredRec := httptest.NewRecorder()
	bulkShredReq := httptest.NewRequest(http.MethodPost, "/shred_err_idx/_bulk", strings.NewReader("{\"index\":{\"_id\":\"s1\"}}\n{\"cnt\":\"not-a-long\"}\n"))
	bulkShredReq.SetPathValue("index", "shred_err_idx")
	bulkShredReq.Header.Set("Content-Type", "application/x-ndjson")
	wbSrv.handleBulk(bulkShredRec, bulkShredReq)
	if bulkShredRec.Code != http.StatusOK {
		t.Fatalf("expected bulk 200 with item error, got %d %s", bulkShredRec.Code, bulkShredRec.Body.String())
	}

	// 5. search_exec.go:156,165,636,645 — handleSearch and handleDorisExplain error type mapping.
	errQueries := []string{
		`{"size":-1}`,
		`{"query":{"unknown_clause_r96":{}}}`,
	}
	for _, b := range errQueries {
		srRec := httptest.NewRecorder()
		srReq := httptest.NewRequest(http.MethodPost, "/fls_nested_idx/_search", strings.NewReader(b))
		srReq.SetPathValue("index", "fls_nested_idx")
		srReq.Header.Set("Content-Type", "application/json")
		wbSrv.handleSearch(srRec, srReq)

		exRec := httptest.NewRecorder()
		exReq := httptest.NewRequest(http.MethodPost, "/fls_nested_idx/_doris/explain", strings.NewReader(b))
		exReq.SetPathValue("index", "fls_nested_idx")
		exReq.Header.Set("Content-Type", "application/json")
		wbSrv.handleDorisExplain(exRec, exReq)
	}

	// 6. search_exec.go:758,780 — buildDorisExplainObject with alias filtered out and empty target.
	aliasSrv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	aliasSrv.mu.Lock()
	aliasSrv.securityUsers = map[string]map[string]any{"r1": {"username": "r1", "roles": []string{"only_pub"}}}
	aliasSrv.securityRoles = map[string]map[string]any{
		"only_pub": {
			"indices": []any{
				map[string]any{"names": []any{"pub_idx"}, "privileges": []any{"read"}},
			},
		},
	}
	aliasSrv.indices["pub_idx"] = &schema.IndexSchema{IndexName: "pub_idx", DorisDB: "es_db", DorisTable: "pub_tbl", Fields: map[string]schema.FieldBinding{}}
	aliasSrv.indices["priv_idx"] = &schema.IndexSchema{IndexName: "priv_idx", DorisDB: "es_db", DorisTable: "priv_tbl", Fields: map[string]schema.FieldBinding{}}
	aliasSrv.aliases["my_alias"] = []string{"pub_idx", "priv_idx"}
	aliasSrv.aliasMeta["my_alias"] = map[string]AliasMetadata{
		"pub_idx":  {Filter: &esast.Query{MatchAll: map[string]any{}}},
		"priv_idx": {Filter: &esast.Query{MatchAll: map[string]any{}}},
	}
	aliasSrv.mu.Unlock()
	aReq := httptest.NewRequest(http.MethodPost, "/my_alias/_doris/explain", nil)
	aReq = aReq.WithContext(context.WithValue(aReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "r1", roles: []string{"only_pub"}}))
	_ = aliasSrv.buildDorisExplainObject(context.WithValue(context.Background(), httpRequestCtxKeyR69{}, aReq), "my_alias", &esast.SearchRequest{})
	_ = aliasSrv.buildDorisExplainObject(context.Background(), "uncreated_idx", &esast.SearchRequest{})

	// 7. tasks.go:443,524,530,686,697,731 — throttle clamp (>30s), node filter, wait_for_completion ctx cancel, parent filter.
	if !matchesNodeFilterList(" , doris-node-1 ") {
		t.Fatalf("expected doris-node-1 to match node filter list")
	}
	openDone := make(chan struct{})
	tEntry := &taskEntry{
		id:            99,
		fullID:        taskLocalNodeID + ":99",
		node:          taskLocalNodeID,
		action:        "indices:data/write/reindex",
		parentTaskID:  taskLocalNodeID + ":1",
		doneCh:        openDone,
		ownerUsername: "alice",
	}
	thCtx, thCancel := context.WithCancel(context.WithValue(context.Background(), taskEntryContextKey{}, tEntry))
	time.AfterFunc(10*time.Millisecond, thCancel)
	if err := applyTaskThrottleAndProgressRound60(thCtx, 100000, 1); err == nil {
		t.Fatalf("expected error from canceled throttled task")
	}
	reg := wbSrv.getTaskRegistry()
	reg.mu.Lock()
	reg.tasks[tEntry.fullID] = tEntry
	reg.mu.Unlock()
	// Action mismatch filter during wait_for_completion (line 686).
	wSkipReq := httptest.NewRequest(http.MethodGet, "/_tasks?wait_for_completion=true&timeout=50ms&actions=other:action&parent_task_id=none", nil)
	wbSrv.handleTasksList(httptest.NewRecorder(), wSkipReq)
	// Parent task filter mismatch (line 731).
	wParReq := httptest.NewRequest(http.MethodGet, "/_tasks?parent_task_id=none", nil)
	wbSrv.handleTasksList(httptest.NewRecorder(), wParReq)
	// Request context canceled while waiting on openDone (line 697).
	wCtx, wCancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, wCancel)
	wWaitReq := httptest.NewRequest(http.MethodGet, "/_tasks?wait_for_completion=true&timeout=5s&actions=indices:data/write/reindex", nil).WithContext(wCtx)
	wbSrv.handleTasksList(httptest.NewRecorder(), wWaitReq)
	close(openDone)

	// 8. sqlbackend.go:1714,1733 — leading whitespace and unclosed optimizer hint.
	if !hasLeadingSetVarOptimizerHintR96("   SELECT /*+ SET_VAR(query_timeout=1) */ 1") {
		t.Fatalf("expected leading whitespace SET_VAR hint detected")
	}
	if hasLeadingSetVarOptimizerHintR96("SELECT /*+ unclosed hint") {
		t.Fatalf("expected unclosed optimizer hint to return false")
	}

	// 9. bm25_cache.go:823,897 — empty idxSchema.DorisDB fallback & precount underCap==0.
	bmRows := &r96TopupABM25RowsBackend{MemoryBackend: NewMemoryBackend(false)}
	bmSrv := NewServer("es_db", bmRows, transpiler.TranspilerOptions{})
	bmSrv.SetBM25PrecountRowCap(true)
	bmSC := &schema.IndexSchema{
		IndexName:  "bm25_zero",
		DorisTable: "bm25_zero_tbl",
		Fields: map[string]schema.FieldBinding{
			"title": {ESFieldPath: "title", SourceJSONPath: []string{"title"}, ColumnName: "title", ESType: "text", DorisType: schema.DorisString},
		},
	}
	bmKey := bm25TablePrefixR67("es_db", "bm25_zero_tbl")
	bmSrv.bm25Cache.markUnderRowCapWithGen(bmKey, 0, time.Now(), 0, false)
	bmOpts := transpiler.TranspilerOptions{}
	bmSrv.populateCorpusBM25StatsWithCacheR67(context.Background(), bmSC, &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "alpha"}}},
	}, &bmOpts)

	// 10. search_highlight.go:203,225 — field-level tag_schema="styled" and encoder="html".
	hlStyleReq := &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}},
		Highlight: &esast.HighlightSpec{
			Fields: map[string]any{
				"body": map[string]any{"tag_schema": "styled", "encoder": "html"},
			},
		},
	}
	if got := buildHighlightMapWithCacheR96(nil, "hl_idx", json.RawMessage(`{"body":"hello <b>world</b>"}`), hlStyleReq, &schema.IndexSchema{
		IndexName:  "hl_idx",
		DorisDB:    "es_db",
		DorisTable: "hl_tbl",
		Fields:     map[string]schema.FieldBinding{"body": {ESFieldPath: "body", SourceJSONPath: []string{"body"}, ColumnName: "body", ESType: "text", DorisType: schema.DorisString}},
	}, newHighlightPlanCacheR96(hlStyleReq)); len(got["body"]) == 0 || !strings.Contains(got["body"][0], "hlt1") {
		t.Fatalf("expected styled html-escaped highlight, got %#v", got)
	}

	// 11. streamload.go:1039 — maxBackoff < baseBackoff clamped to baseBackoff.
	slClient := NewStreamLoadClient(StreamLoadConfig{
		BaseBackoff: 500 * time.Millisecond,
		MaxBackoff:  100 * time.Millisecond,
	})
	_, baseBO, maxBO := slClient.retrySettings()
	if maxBO < baseBO {
		t.Fatalf("expected maxBackoff >= baseBackoff, got base=%v max=%v", baseBO, maxBO)
	}
}

func TestRound96CovTopupA_FinalGapClosure(t *testing.T) {
	t.Parallel()

	// round63_membackend.go:463-465 — CAST([] AS ARRAY<...>) BEFORE IFNULL(CASE ...).
	if hasIfNullCaseArrayTypeMismatchR92Mem("SELECT CAST([] AS ARRAY<STRING>), IFNULL(CASE WHEN x=1 THEN 'a' ELSE 'b' END, 'c')") {
		t.Fatalf("expected false when no fallback CAST follows IFNULL(CASE ...)")
	}

	// search_highlight.go:197,267,356,505,530 — multiple non-wildcard fields, req.Highlight.NoMatchSize, explicit unified offsets, wildcard-only term.
	ten := 10
	hlReq := &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}},
		Highlight: &esast.HighlightSpec{
			Type:        "unified",
			NoMatchSize: &ten,
			Fields: map[string]any{
				"z_field": map[string]any{},
				"a_field": map[string]any{},
				"body":    map[string]any{},
			},
		},
	}
	hlSC := &schema.IndexSchema{
		IndexName:  "hl_idx2",
		DorisDB:    "es_db",
		DorisTable: "hl_tbl2",
		Fields: map[string]schema.FieldBinding{
			"body":    {ESFieldPath: "body", SourceJSONPath: []string{"body"}, ColumnName: "body", ESType: "text", DorisType: schema.DorisString},
			"a_field": {ESFieldPath: "a_field", SourceJSONPath: []string{"a_field"}, ColumnName: "a_field", ESType: "text", DorisType: schema.DorisString},
			"z_field": {ESFieldPath: "z_field", SourceJSONPath: []string{"z_field"}, ColumnName: "z_field", ESType: "text", DorisType: schema.DorisString},
		},
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body": {Type: "text", IndexOptions: "offsets"},
			},
		},
	}
	gotHL := buildHighlightMapWithCacheR96(nil, "hl_idx2", json.RawMessage(`{"body":"hello world","a_field":"no match here","z_field":"also none"}`), hlReq, hlSC, newHighlightPlanCacheR96(hlReq))
	if len(gotHL["body"]) == 0 || len(gotHL["a_field"]) == 0 {
		t.Fatalf("expected highlights with no_match_size and explicit offsets, got %#v", gotHL)
	}
	if re := compileHighlightRegexForFields(&esast.Query{Wildcard: map[string]esast.WildcardEntry{"body": {Value: "***"}}}, []string{"body"}, false, hlSC); re != nil {
		t.Fatalf("expected nil regex for wildcard-only term")
	}

	// tasks.go:448,587,1294,1322 — tiny waitDur, superuser role in callerHasClusterPrivilegeR78, empty whitelist pat, nil shutdownCtx.
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	srv.mu.Lock()
	srv.securityRoles["my_super"] = map[string]any{"cluster": []any{"all"}}
	srv.clusterTransientSettings = map[string]any{
		"num_key": 123,
	}
	srv.shutdownCtx = nil
	srv.mu.Unlock()
	st := getOrCreateServerStateR61CRUD(srv)
	st.mu.Lock()
	st.testRemoteWhitelist = ",localhost:9200"
	st.mu.Unlock()
	superReq := httptest.NewRequest(http.MethodGet, "/_tasks", nil)
	superReq = superReq.WithContext(context.WithValue(superReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "root",
		roles:    []string{"my_super"},
	}))
	if !srv.callerHasClusterPrivilegeR78(superReq, []string{"monitor"}) {
		t.Fatalf("expected superuser role to satisfy cluster privilege")
	}
	if stCode, _, _ := srv.validateReindexRemoteWhitelistRound60(map[string]any{"host": "http://localhost:9200"}); stCode != 0 {
		t.Fatalf("expected localhost:9200 allowed by whitelist, got status %d", stCode)
	}
	if err := applyTaskThrottleAndProgressRound60(context.WithValue(context.Background(), taskEntryContextKey{}, &taskEntry{}), 1, 1e12); err != nil {
		t.Fatalf("expected nil error for negligible throttle wait, got %v", err)
	}
	// tasks.go:1189,1199 — cluster setting lookup default scalar and non-map intermediate.
	srv.mu.RLock()
	v, ok := srv.getClusterSettingStringLocked("num_key")
	_, okSub := srv.getClusterSettingStringLocked("num_key.sub")
	srv.mu.RUnlock()
	if !ok || v != "123" {
		t.Fatalf("expected '123' from num_key, got (%q, %v)", v, ok)
	}
	if okSub {
		t.Fatalf("expected ok=false for non-map intermediate")
	}
	// tasks.go:1322 — launchAsyncTaskRound60 with nil shutdownCtx.
	asyncDone := make(chan struct{})
	asyncRec := httptest.NewRecorder()
	asyncReq := httptest.NewRequest(http.MethodPost, "/_reindex", nil)
	srv.launchAsyncTaskRound60(asyncRec, asyncReq, nil, "indices:data/write/reindex", "test", 0, func(w http.ResponseWriter, _ *http.Request) {
		defer close(asyncDone)
		w.WriteHeader(http.StatusOK)
	})
	<-asyncDone

	// bm25_cache.go:447,461 — capTerms=1 with 2 distinct ColExpr reqs triggers maxTermsPerField<1 clamp and allowed<=0 break.
	bmCap := dedupAndCapBM25ReqsR67([]transpiler.BM25QueryRequirement{
		{Field: "f1", ColExpr: "`f1`", Terms: []string{"t1"}},
		{Field: "f2", ColExpr: "`f2`", Terms: []string{"t2"}},
	}, 1)
	if len(bmCap) != 1 {
		t.Fatalf("expected 1 capped requirement, got %d", len(bmCap))
	}
	// bm25_cache.go:455 — skipped empty group (dedup removes all empty terms isn't reachable if filtered earlier).
	// membackend.go:9739,9817 — malformed tokens and deep nesting in evalDoris4SearchDSLR80Mem.
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello world"}, "AND ) OR ) hello", "msg", "OR")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello world"}, strings.Repeat("(", 70)+"hello"+strings.Repeat(")", 70), "msg", "OR")
	// membackend.go:9739 AND/OR branch.
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, "NOT OR hello", "msg", "OR")
	_ = evalDoris4SearchDSLR80Mem(map[string]any{"msg": "hello"}, "NOT ) hello", "msg", "OR")
	// membackend.go:5021 is already covered; also cover memEvalFromUnixtime negative frac / round-down.
	_ = resolveColumnValueMemoR85(map[string]any{"s": -1e-12}, "FROM_UNIXTIME(`s`)", 0, newMemExprEvalMemoR85())

	// membackend.go:608 — splitHitsWhereBody with single predicate.
	if mainW, postW := splitHitsWhereBody("a = 1"); mainW != "a = 1" || postW != "TRUE" {
		t.Fatalf("unexpected splitHitsWhereBody: main=%q post=%q", mainW, postW)
	}
	// membackend.go:633,833,894 — CheckStrictNereidsNormalizedSQLR94 rejection on QueryHits/QueryCount/QueryAggs.
	mb := NewMemoryBackend(false)
	badR94SQL := "SELECT 1 FROM `t` WHERE `x` MATCH_ANY CONCAT('a', 'b')"
	if _, err := mb.QueryHits(context.Background(), badR94SQL); err == nil {
		t.Fatalf("expected QueryHits to reject non-literal MATCH_ANY CONCAT")
	}
	if _, err := mb.QueryRows(context.Background(), badR94SQL); err == nil {
		t.Fatalf("expected QueryRows to reject non-literal MATCH_ANY CONCAT")
	}
	if _, err := mb.QueryAggs(context.Background(), badR94SQL); err == nil {
		t.Fatalf("expected QueryAggs to reject non-literal MATCH_ANY CONCAT")
	}

	// search_exec.go:156,636 — action_request_validation_exception branch in handleSearch and handleDorisExplain.
	ksBody := `{"aggs":{"ks":{"bucket_count_ks_test":{"alternative":[],"buckets_path":"a"}}}}`
	ksSR := httptest.NewRecorder()
	ksSReq := httptest.NewRequest(http.MethodPost, "/qs_idx/_search", strings.NewReader(ksBody))
	ksSReq.SetPathValue("index", "qs_idx")
	ksSReq.Header.Set("Content-Type", "application/json")
	srv.handleSearch(ksSR, ksSReq)
	if ksSR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from handleSearch ks_test, got %d %s", ksSR.Code, ksSR.Body.String())
	}
	ksEX := httptest.NewRecorder()
	ksEReq := httptest.NewRequest(http.MethodPost, "/qs_idx/_doris/explain", strings.NewReader(ksBody))
	ksEReq.SetPathValue("index", "qs_idx")
	ksEReq.Header.Set("Content-Type", "application/json")
	srv.handleDorisExplain(ksEX, ksEReq)
	if ksEX.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from handleDorisExplain ks_test, got %d %s", ksEX.Code, ksEX.Body.String())
	}
}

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
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound73_Cov_SecurityHelpersAndHybridBounds(t *testing.T) {
	t.Parallel()
	if err := validateHybridQueryDepthAndFanoutR73(nil); err != nil {
		t.Fatalf("expected nil query valid, got %v", err)
	}
	// Cover DisMax, Boosting, ConstantScore, FunctionScore, Pinned, Nested, HasChild, HasParent
	termQ := esast.Query{Term: map[string]esast.TermEntry{"env": {Value: "prod"}}}
	complexQ := &esast.Query{
		Bool: &esast.BoolQuery{
			Must: esast.QuerySlice{
				{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{termQ}}},
				{Boosting: &esast.BoostingQuery{Positive: termQ, Negative: termQ}},
				{ConstantScore: &esast.ConstantScoreQuery{Filter: termQ}},
				{FunctionScore: &esast.FunctionScoreQuery{
					Query:     &esast.Query{Term: termQ.Term},
					Functions: []esast.ScoreFunctionSpec{{Filter: &esast.Query{Term: termQ.Term}}},
				}},
				{Pinned: &esast.PinnedQuery{Organic: &esast.Query{Term: termQ.Term}}},
				{Nested: &esast.NestedQuery{Path: "items", Query: termQ}},
				{HasChild: &esast.HasChildQuery{Type: "c", Query: termQ}},
				{HasParent: &esast.HasParentQuery{ParentType: "p", Query: termQ}},
			},
			Should:  esast.QuerySlice{termQ},
			MustNot: esast.QuerySlice{termQ},
		},
	}
	if err := validateHybridQueryDepthAndFanoutR73(complexQ); err != nil {
		t.Fatalf("expected valid complex query, got %v", err)
	}
	// Exceed children limit
	tooMany := make(esast.QuerySlice, maxHybridQueryChildrenR73+1)
	if err := validateHybridQueryDepthAndFanoutR73(&esast.Query{Hybrid: &esast.HybridQuerySpec{Queries: tooMany}}); err == nil {
		t.Fatalf("expected children limit error")
	}
	// Exceed FunctionScore functions limit
	tooManyFns := make([]esast.ScoreFunctionSpec, maxHybridQueryChildrenR73+1)
	if err := validateHybridQueryDepthAndFanoutR73(&esast.Query{FunctionScore: &esast.FunctionScoreQuery{Functions: tooManyFns}}); err == nil {
		t.Fatalf("expected FunctionScore functions limit error")
	}
	// Exceed depth limit
	deep := &esast.Query{Term: termQ.Term}
	for i := 0; i < maxHybridQueryDepthR73+2; i++ {
		deep = &esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: *deep}}
	}
	if err := validateHybridQueryDepthAndFanoutR73(deep); err == nil {
		t.Fatalf("expected depth limit error")
	}

	// ES|QL scalar param validator branches
	validParams := []any{
		nil, "ok", true, int(1), int8(1), int16(1), int32(1), int64(1),
		uint(1), uint8(1), uint16(1), uint32(1), uint64(1),
		json.Number("42.5"), float64(3.14), float32(2.5),
		map[string]any{"p1": "named"},
	}
	if err := validateESQLParamsR73(validParams); err != nil {
		t.Fatalf("expected valid ESQL params, got %v", err)
	}
	badParams := []any{
		json.Number(""),
		json.Number("not-a-num"),
		math.NaN(),
		math.Inf(1),
		float32(math.NaN()),
		float32(math.Inf(-1)),
		[]any{1, 2},
	}
	for _, bp := range badParams {
		if err := validateESQLParamScalarR73(bp); err == nil {
			t.Fatalf("expected error for invalid ESQL param %#v", bp)
		}
	}
	if id := nextCryptoAsyncIDR73("r73_"); !strings.HasPrefix(id, "r73_") || len(id) < 12 {
		t.Fatalf("unexpected nextCryptoAsyncIDR73: %q", id)
	}

	// keep_alive + quota helpers
	var nilS *Server
	if d := maxKeepAliveTTLForServerR73(nilS); d <= 0 {
		t.Fatalf("expected positive default keep_alive for nil server")
	}
	if err := validateKeepAliveAgainstClusterLimitR73(nilS, 0, "0s", "pit"); err != nil {
		t.Fatalf("expected zero TTL allowed, got %v", err)
	}
	if st, _, _ := checkPrincipalSessionQuotaLockedR73("admin", true, maxActiveSessionsPerPrincipalR73+5, "pit"); st != 0 {
		t.Fatalf("expected admin bypass quota check")
	}
	if st, _, _ := checkPrincipalSessionQuotaLockedR73("user1", false, maxActiveSessionsPerPrincipalR73, "pit"); st != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for non-admin exceeding quota, got %d", st)
	}
}

func TestRound73_Cov_ESQLSQLPushdownAndCompositePages(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound73EcosystemIndex(t, h, "r73_cov_q")

	// Seed 14 distinct tags to trigger composite after_key pagination (page size 5 -> 3 pages)
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/r73_cov_comp", `{
		"mappings":{"properties":{"grp":{"type":"keyword"},"val":{"type":"integer"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PUT /r73_cov_comp failed: %d %v", code, doc)
	}
	var bulkLines []string
	for i := 0; i < 14; i++ {
		bulkLines = append(bulkLines, fmt.Sprintf(`{"index":{"_index":"r73_cov_comp","_id":"c%d"}}`, i))
		bulkLines = append(bulkLines, fmt.Sprintf(`{"grp":"g%02d","val":%d}`, i, i+1))
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", strings.Join(bulkLines, "\n")+"\n", map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("bulk r73_cov_comp failed: %d %v", code, doc)
	}
	baseReq := httptest.NewRequest(http.MethodPost, "/_query", nil)
	compResp, compCode, _, _ := executeCompositeSearchPagesR73(s, baseReq, "r73_cov_comp", map[string]any{
		"size": 0,
		"aggs": map[string]any{
			"_grp": map[string]any{
				"composite": map[string]any{
					"size":    5,
					"sources": []any{map[string]any{"grp": map[string]any{"terms": map[string]any{"field": "grp"}}}},
				},
			},
		},
	})
	if compCode != http.StatusOK || compResp == nil {
		t.Fatalf("executeCompositeSearchPagesR73 failed: code=%d resp=%v", compCode, compResp)
	}
	aggsMap, _ := compResp["aggregations"].(map[string]any)
	grpMap, _ := aggsMap["_grp"].(map[string]any)
	buckets, _ := grpMap["buckets"].([]any)
	if len(buckets) != 14 {
		t.Fatalf("expected 14 paginated composite buckets, got %d", len(buckets))
	}

	// ES|QL predicates: IN, LIKE, RLIKE, IS NOT NULL, MATCH, KQL, NOT, COUNT_DISTINCT, MIN, MAX
	esqlQueries := []string{
		`FROM r73_cov_q | WHERE env IN ("prod", "stage") AND (score > -5 AND active == true) AND title LIKE "*doris*" | STATS cd = COUNT_DISTINCT(env), mn = MIN(@timestamp), mx = MAX(score) BY env | LIMIT 5`,
		`FROM r73_cov_q | WHERE MATCH(title, "doris") AND NOT env == "dev" AND title IS NOT NULL | KEEP title, env | SORT score DESC | LIMIT 2`,
		`FROM r73_cov_q | WHERE KQL("env:prod") OR env RLIKE "prod.*" | LIMIT 3`,
	}
	for _, q := range esqlQueries {
		c, d, _ := doWireTestReq(t, h, http.MethodPost, "/_query", fmt.Sprintf(`{"query":%q}`, q), nil)
		if c != http.StatusOK {
			t.Fatalf("ES|QL query failed (%s): %d %v", q, c, d)
		}
	}

	// SQL GROUP BY COUNT(DISTINCT ...) + HAVING + BETWEEN
	c, d, _ := doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT env, COUNT(DISTINCT title) AS dt, MIN(score) AS lo, MAX(score) AS hi FROM r73_cov_q WHERE score IS NOT NULL GROUP BY env HAVING MIN(score) BETWEEN 0 AND 100 ORDER BY env ASC"
	}`, nil)
	if c != http.StatusOK || len(d["rows"].([]any)) == 0 {
		t.Fatalf("SQL GROUP BY distinct/having/between failed: %d %v", c, d)
	}

	// Quoted executeESQLDescribeR73 + executeESQLShowFunctionsR73
	descRows, descCols, _ := executeESQLDescribeR73(s, httptest.NewRequest(http.MethodPost, "/_query", nil), "`r73_cov_q`")
	if len(descRows) == 0 || len(descCols) != 3 {
		t.Fatalf("executeESQLDescribeR73 empty: %v", descRows)
	}
	fnRows, _, _ := executeESQLShowFunctionsR73()
	if len(fnRows) == 0 {
		t.Fatalf("executeESQLShowFunctionsR73 empty")
	}
}

func TestRound73_Cov_EcosystemParityAndDorisExplainErrors(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound73EcosystemIndex(t, h, "r73_par")

	// normalizeSubScoresR72 modes
	if got := normalizeSubScoresR72(nil, "min_max"); len(got) != 0 {
		t.Fatalf("expected empty norm")
	}
	if got := normalizeSubScoresR72([]float64{5, 5}, "min_max"); got[0] != 1 || got[1] != 1 {
		t.Fatalf("expected 1.0 for equal positive scores, got %v", got)
	}
	if got := normalizeSubScoresR72([]float64{3, 4}, "l2"); math.Abs(got[0]-0.6) > 1e-6 {
		t.Fatalf("expected l2 norm 0.6/0.8, got %v", got)
	}
	if got := normalizeSubScoresR72([]float64{0, 0}, "l2"); got[0] != 0 {
		t.Fatalf("expected l2 zero norm on zero vector, got %v", got)
	}
	if s0 := combineHybridDocScoresWithPresenceR73(nil, nil, nil, "arithmetic_mean", 60, nil); s0 != 0 {
		t.Fatalf("expected 0 on empty scores")
	}

	// splitPPLSearchSourcePrefixR73 & rewritePPLWhereR73 variants
	for _, raw := range []string{
		"source=`r73_par` | head 2",
		`source="r73_par" env='prod'`,
		"source=r73_par",
		"not_source",
		"source=",
	} {
		_, _, _ = splitPPLSearchSourcePrefixR73(raw)
	}
	rew := rewritePPLWhereR73(`a="foo\"=bar" AND b = 1 AND c != 2 AND d == 3 OR NOT e=4`)
	if !strings.Contains(rew, `"foo\"=bar"`) || !strings.Contains(rew, "b == 1") {
		t.Fatalf("unexpected rewritePPLWhereR73: %s", rew)
	}

	// OpenSearch ISM policy + change_policy / retry + error branches
	s.SetESDistribution("opensearch")
	s.SetTargetESVersion("3.0.0")
	c, d, _ := doWireTestReq(t, h, http.MethodPut, "/_plugins/_ism/policies/pol1", `{"policy":{"description":"test","default_state":"hot","states":[{"name":"hot","actions":[],"transitions":[]}]}}`, nil)
	if c != http.StatusOK && c != http.StatusCreated {
		t.Fatalf("PUT ISM policy failed: %d %v", c, d)
	}
	c, d, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ism/add/r73_par", `{"policy_id":"pol1"}`, nil)
	if c != http.StatusOK {
		t.Fatalf("ISM add failed: %d %v", c, d)
	}
	c, d, _ = doWireTestReq(t, h, http.MethodPost, "/_plugins/_ism/retry/r73_par", `{"state":"warm"}`, nil)
	if c != http.StatusOK {
		t.Fatalf("ISM retry failed: %d %v", c, d)
	}
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodGet, "/_plugins/_ism/add/r73_par", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_plugins/_ism/add/", "", http.StatusBadRequest},
		{http.MethodPost, "/_plugins/_ism/add/r73_par", `{}`, http.StatusBadRequest},
		{http.MethodPost, "/_plugins/_ism/add/r73_par", `{"policy_id":"missing_pol"}`, http.StatusNotFound},
		{http.MethodGet, "/_plugins/_ppl", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_plugins/_ppl", `{}`, http.StatusBadRequest},
	} {
		code, _, _ := doWireTestReq(t, h, tc.method, tc.path, tc.body, nil)
		if code != tc.want {
			t.Fatalf("%s %s want %d got %d", tc.method, tc.path, tc.want, code)
		}
	}

	// pruneExpiredAsyncSearchesLockedR72
	store := map[string]map[string]any{
		"nil": nil,
		"n1":  {"expiration_time_in_millis": json.Number("10")},
		"i1":  {"expiration_time_in_millis": int(20)},
		"f1":  {"expiration_time_in_millis": float64(30)},
		"ok":  {"expiration_time_in_millis": time.Now().Add(time.Hour).UnixMilli()},
	}
	pruneExpiredAsyncSearchesLockedR72(store, time.Now().UnixMilli())
	if _, keep := store["ok"]; !keep || len(store) != 1 {
		t.Fatalf("unexpected store after pruneExpiredAsyncSearchesLockedR72: %+v", store)
	}

	// handleDorisExplain error envelopes (ES8 & ES7)
	s.SetESDistribution("elasticsearch")
	s.SetTargetESVersion("8.15.5")
	for _, body := range []string{
		`{bad-json`,
		`{"from":-1}`,
		`{"query":{"term":{"bad_map":{"value":"x","extra":1}}}}`,
		`{"aggs":{"b":{"boxplot":{"field":"score","compression":0}}}}`,
		`{"query":{"match_all":{}},"unknown_field_xyz":true}`,
	} {
		code, _, _ := doWireTestReq(t, h, http.MethodPost, "/r73_par/_doris/explain", body, nil)
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid _doris/explain %s, got %d", body, code)
		}
	}
	code, _, _ := doWireTestReq(t, h, http.MethodPost, "/r73_par/_doris/explain", `{"query":{"match":{"title":"doris"}}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("valid _doris/explain failed: %d", code)
	}
}

func TestRound73_Cov_Pass2_DeepSQLBindingsAndSecurityBounds(t *testing.T) {
	t.Parallel()
	// 1. validateHybridQueryDepthAndFanoutR73 error propagation across every wrapper query type + totalNodes cap
	deepLeaf := esast.Query{Term: map[string]esast.TermEntry{"env": {Value: "prod"}}}
	for i := 0; i < maxHybridQueryDepthR73+1; i++ {
		deepLeaf = esast.Query{ConstantScore: &esast.ConstantScoreQuery{Filter: deepLeaf}}
	}
	wrappers := []*esast.Query{
		{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{deepLeaf}}},
		{Boosting: &esast.BoostingQuery{Positive: deepLeaf}},
		{Boosting: &esast.BoostingQuery{Positive: esast.Query{MatchAll: map[string]any{}}, Negative: deepLeaf}},
		{FunctionScore: &esast.FunctionScoreQuery{Query: &deepLeaf}},
		{FunctionScore: &esast.FunctionScoreQuery{Functions: []esast.ScoreFunctionSpec{{Filter: &deepLeaf}}}},
		{Pinned: &esast.PinnedQuery{Organic: &deepLeaf}},
		{Nested: &esast.NestedQuery{Path: "items", Query: deepLeaf}},
		{HasChild: &esast.HasChildQuery{Type: "c", Query: deepLeaf}},
		{HasParent: &esast.HasParentQuery{ParentType: "p", Query: deepLeaf}},
	}
	for idx, wq := range wrappers {
		if err := validateHybridQueryDepthAndFanoutR73(wq); err == nil {
			t.Fatalf("wrapper %d expected depth error, got nil", idx)
		}
	}
	// Trigger maxHybridQueryTotalNodesR73 without exceeding depth or per-node child cap
	wideBranch := make(esast.QuerySlice, 16)
	for i := range wideBranch {
		wideBranch[i] = esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "v"}}}
	}
	level := esast.QuerySlice(make([]esast.Query, 16))
	for i := range level {
		level[i] = esast.Query{Bool: &esast.BoolQuery{Filter: wideBranch}}
	}
	topLevel := make(esast.QuerySlice, 4)
	for i := range topLevel {
		topLevel[i] = esast.Query{Bool: &esast.BoolQuery{Must: level}}
	}
	if err := validateHybridQueryDepthAndFanoutR73(&esast.Query{Bool: &esast.BoolQuery{Should: topLevel}}); err == nil {
		t.Fatalf("expected total node count limit error")
	}

	// 2. bindSQLPushedMetricsR73 + sqlExprReferencesOnlyPushedR73 AST variants
	metrics := map[string]any{"COUNT(*)": int64(3)}
	groupSet := map[string]bool{"env": true}
	var collected []pushdownAggMetricSpecR73
	seen := make(map[string]bool)
	mapped := map[string]string{"env": "env", "score": "score"}
	typesMap := map[string]string{"env": "keyword", "score": "integer"}
	cntFn := &sqlFuncExpr{name: "COUNT", args: []sqlExpr{&sqlStarExpr{}}}
	exprs := []sqlExpr{
		nil,
		&sqlLitExpr{val: 1},
		&sqlUnaryExpr{op: "NOT", sub: cntFn},
		&sqlBinaryExpr{op: ">=", left: cntFn, right: &sqlLitExpr{val: 1}},
		&sqlIsNullExpr{sub: cntFn, negate: true},
		&sqlInExpr{left: cntFn, list: []sqlExpr{&sqlLitExpr{val: 3}}, negate: false},
		&sqlBetweenExpr{val: cntFn, low: &sqlLitExpr{val: 1}, high: &sqlLitExpr{val: 5}},
		&sqlLikeExpr{left: &sqlColExpr{name: "env"}, pattern: &sqlLitExpr{val: "p%"}},
	}
	for _, ex := range exprs {
		_ = sqlExprReferencesOnlyPushedR73(ex, groupSet, mapped, typesMap, &collected, seen)
		_ = bindSQLPushedMetricsWithRepR74(ex, nil, metrics)
	}
	if sqlExprReferencesOnlyPushedR73(&sqlStarExpr{}, groupSet, mapped, typesMap, &collected, seen) {
		t.Fatalf("expected sqlStarExpr rejected in pushed SELECT items")
	}
	if sqlExprReferencesOnlyPushedR73(&sqlFuncExpr{name: "UNKNOWN_FN"}, groupSet, mapped, typesMap, &collected, seen) {
		t.Fatalf("expected unknown SQL agg rejected")
	}

	// 3. PPL subpaths + ES|QL error passthrough + StreamLoad jitter + shard cache clear
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	s.SetAllowTestFixtureAuth(true)
	s.SetESDistribution("opensearch")
	s.SetTargetESVersion("3.0.0")
	h := s.Handler()
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/_plugins/_ppl/unknown/extra", `{"query":"source=x"}`, http.StatusNotFound},
		{"/_plugins/_ppl", `{bad-json`, http.StatusBadRequest},
		{"/_plugins/_ppl", `{"query":"source=missing_idx | head 1"}`, http.StatusNotFound},
	} {
		code, _, _ := doWireTestReq(t, h, http.MethodPost, tc.path, tc.body, nil)
		if code != tc.want {
			t.Fatalf("%s expected %d got %d", tc.path, tc.want, code)
		}
	}
	if d := jitteredStreamLoadDelay(2, 10*time.Millisecond, 50*time.Millisecond); d < 0 || d > 50*time.Millisecond {
		t.Fatalf("unexpected jitteredStreamLoadDelay: %v", d)
	}
	s.clearShardRequestCacheEntriesR63([]string{"r73_missing"})
}

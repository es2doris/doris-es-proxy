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

package transpiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func newRound97NestedSchema() *schema.IndexSchema {
	sc := schema.CompileIndexSchema("es_db", "r97_nested", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
			"ip":   {Type: "ip"},
			"pop":  {Type: "double"},
			"rf":   {Type: "rank_feature"},
			"tag":  {Type: "keyword"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"tags":   {Type: "keyword"},
					"name":   {Type: "keyword"},
					"ver":    {Type: "version"},
					"ip":     {Type: "ip"},
					"ts":     {Type: "date"},
					"scores": {Type: "double"},
					"wts":    {Type: "double"},
				},
			},
		},
	})
	for _, f := range []string{"items.tags", "items.ver", "items.ip", "items.ts", "items.scores", "items.wts"} {
		b := sc.Fields[f]
		b.IsMultiValued = true
		sc.Fields[f] = b
	}
	return sc
}

func TestRound97_ScalarSafeNestedMaybeArrayHelperAndQuerySites(t *testing.T) {
	t.Parallel()
	expr := sqlNestedMaybeArrayExprR97("`_nel`", `$.a'b`, "json_extract_string(`_nel`, '$.a''b')")
	if !strings.Contains(expr, "LOWER(JSON_TYPE(TRY_CAST(`_nel` AS JSON), '$.a''b')) = 'array'") {
		t.Fatalf("expected escaped JSON_TYPE check, got: %s", expr)
	}
	if !strings.Contains(expr, "ELSE ARRAY(") {
		t.Fatalf("expected Doris 4.1.3-safe ARRAY(...), got: %s", expr)
	}

	sc := newRound97NestedSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	nctx := &nestedCtx{nestedPath: "items", elemVar: "`_nel`"}

	queries := []struct {
		name string
		raw  string
	}{
		{"regexp", `{"regexp":{"items.tags":"ab.*"}}`},
		{"prefix", `{"prefix":{"items.tags":"ab"}}`},
		{"wildcard", `{"wildcard":{"items.tags":"a*b"}}`},
		{"term_ip_cidr", `{"term":{"items.ip":"10.0.0.0/8"}}`},
		{"term_version", `{"term":{"items.ver":"1.2.3"}}`},
		{"terms_version", `{"terms":{"items.ver":["1.2.3","2.0.0"]}}`},
		{"range_version", `{"range":{"items.ver":{"gte":"1.0.0","lt":"2.0.0"}}}`},
		{"range_ip", `{"range":{"items.ip":{"gte":"10.0.0.1","lte":"10.0.0.9"}}}`},
		{"range_double", `{"range":{"items.scores":{"gte":1,"lte":5}}}`},
	}
	for _, tc := range queries {
		var q esast.Query
		if err := json.Unmarshal([]byte(tc.raw), &q); err != nil {
			t.Fatalf("%s: unmarshal: %v", tc.name, err)
		}
		cq := tr.CompileQuery(&q, false, nctx)
		if !strings.Contains(cq.WhereSQL, "JSON_TYPE(TRY_CAST(`_nel` AS JSON)") || !strings.Contains(cq.WhereSQL, "ELSE ARRAY(") {
			t.Fatalf("%s: expected scalar-safe sqlNestedMaybeArrayExprR97, got: %s", tc.name, cq.WhereSQL)
		}
	}

	szExpr, ok := tr.parseSafeThresholdExpr("doc['items.tags'].size()", nil, 0, nctx, 0)
	if !ok || !strings.Contains(szExpr, "JSON_TYPE") || !strings.Contains(szExpr, "ARRAY_SIZE") || !strings.Contains(szExpr, "ELSE 1 END") {
		t.Fatalf("expected scalar-safe .size() expression, got ok=%v expr=%q", ok, szExpr)
	}
}

func TestRound97_NestedMultiValuedAggregationsDirectAndGrouped(t *testing.T) {
	t.Parallel()
	sc := newRound97NestedSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})

	// 1. Direct nested sub-aggs (terms with child sub-agg, avg, stats, percentiles, percentile_ranks, boxplot, string_stats, cardinality, value_count)
	reqJSON := `{
		"size": 0,
		"aggs": {
			"by_items": {
				"nested": {"path": "items"},
				"aggs": {
					"mv_terms": {
						"terms": {"field": "items.tags"},
						"aggs": {
							"mv_avg": {"avg": {"field": "items.scores"}},
							"mv_stats": {"stats": {"field": "items.scores"}},
							"mv_pct": {"percentiles": {"field": "items.scores"}},
							"mv_pr": {"percentile_ranks": {"field": "items.scores", "values": [5]}},
							"mv_bp": {"boxplot": {"field": "items.scores"}},
							"mv_mad": {"median_absolute_deviation": {"field": "items.scores"}},
							"mv_ss": {"string_stats": {"field": "items.tags"}},
							"mv_card": {"cardinality": {"field": "items.tags"}},
							"mv_vc": {"value_count": {"field": "items.tags"}},
							"mv_wa": {"weighted_avg": {"value": {"field": "items.scores"}, "weight": {"field": "items.wts"}}},
							"mv_rare": {"rare_terms": {"field": "items.tags"}},
							"mv_multi": {"multi_terms": {"terms": [{"field": "items.tags"}, {"field": "items.name"}]}},
							"mv_hist": {"histogram": {"field": "items.scores", "interval": 1}},
							"mv_dh": {"date_histogram": {"field": "items.ts", "calendar_interval": "day"}}
						}
					},
					"direct_avg": {"avg": {"field": "items.scores"}},
					"direct_stats": {"stats": {"field": "items.scores"}},
					"direct_pct": {"percentiles": {"field": "items.scores"}},
					"direct_pr": {"percentile_ranks": {"field": "items.scores", "values": [5]}},
					"direct_bp": {"boxplot": {"field": "items.scores"}},
					"direct_ss": {"string_stats": {"field": "items.tags"}},
					"direct_card": {"cardinality": {"field": "items.tags"}},
					"direct_vc": {"value_count": {"field": "items.tags"}}
				}
			}
		}
	}`
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		t.Fatalf("unmarshal req: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan: %v", err)
	}
	for _, want := range []string{
		"LATERAL VIEW EXPLODE(CASE WHEN json_extract_string(`_nel`,",
		"JSON_TYPE(TRY_CAST(`_nel` AS JSON),",
		"AS `_mvel_",
		"COUNT(DISTINCT CONCAT(LENGTH(`_id`), ':', `_id`, ':', COALESCE(json_extract_string(`_nel`, '$._nested_id'), '')))",
		"`_rn_scope_",
	} {
		if !strings.Contains(plan.AggsSQL, want) {
			t.Fatalf("expected %q in nested multi-val AggsSQL, got:\n%s", want, plan.AggsSQL)
		}
	}

	// Verify grouped composite inside nested context handles multi-valued subfields.
	var compBranches []string
	compSubIdx := 0
	nctx := &nestedCtx{nestedPath: "items", elemVar: "`_nel`"}
	var compAggs map[string]esast.AggSpec
	if err := json.Unmarshal([]byte(`{
		"mv_comp": {
			"composite": {"sources": [{"t": {"terms": {"field": "items.tags"}}}]},
			"aggs": {"cnt": {"value_count": {"field": "items.tags"}}}
		}
	}`), &compAggs); err != nil {
		t.Fatalf("unmarshal compAggs: %v", err)
	}
	tr.appendGroupedBucketSubAggsWithNested(&compBranches, &compSubIdx, "by_items", "`_p`", "`base_matched`", "1=1", nctx, compAggs)
	compSQL := strings.Join(compBranches, "\n")
	if !strings.Contains(compSQL, "AS `_mvel_") || !strings.Contains(compSQL, "JSON_TYPE(TRY_CAST(`_nel` AS JSON),") || !strings.Contains(compSQL, "`_rn_scope_") {
		t.Fatalf("expected multi-val explode and _rn_scope_ for nested composite agg, got:\n%s", compSQL)
	}
}

func TestRound97_NativeDorisScoreFilterMustNotBypass(t *testing.T) {
	t.Parallel()
	sc := newRound97NestedSchema()

	var qScoring, qFilterFT, qMustNotFT, qNestedFilterFT esast.Query
	if err := json.Unmarshal([]byte(`{"bool":{"must":[{"match":{"body":"doris"}}],"filter":[{"term":{"tag":"prod"}}]}}`), &qScoring); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"bool":{"filter":[{"match":{"body":"doris"}}]}}`), &qFilterFT); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"bool":{"must_not":[{"match":{"body":"spam"}}]}}`), &qMustNotFT); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"bool":{"must":[{"match":{"body":"doris"}}],"filter":[{"bool":{"filter":[{"match":{"body":"other"}}]}}]}}`), &qNestedFilterFT); err != nil {
		t.Fatal(err)
	}

	if !queryContainsFulltextMatchR86(&qScoring) {
		t.Fatal("expected scoring bool.must match to be detected by queryContainsFulltextMatchR86")
	}
	if queryContainsFulltextMatchR86(&qFilterFT) {
		t.Fatal("bool.filter-only match must not trigger queryContainsFulltextMatchR86")
	}
	if queryContainsFulltextMatchR86(&qMustNotFT) {
		t.Fatal("bool.must_not-only match must not trigger queryContainsFulltextMatchR86")
	}
	if querySupportsNativeDorisScoreForSchemaWithRTR89(&qFilterFT, sc, nil) {
		t.Fatal("expected querySupportsNativeDorisScoreForSchemaWithRTR89=false when bool.filter has fulltext")
	}
	if querySupportsNativeDorisScoreForSchemaWithRTR89(&qMustNotFT, sc, nil) {
		t.Fatal("expected querySupportsNativeDorisScoreForSchemaWithRTR89=false when bool.must_not has fulltext")
	}
	if QueryCanUseNativeDorisScoreR86(&esast.SearchRequest{Query: &qNestedFilterFT}) {
		t.Fatal("expected QueryCanUseNativeDorisScoreR86=false when nested bool.filter has fulltext")
	}
}

func TestRound97_GuardedScoreSQLAvgWeightsAndRankFeatureLog(t *testing.T) {
	t.Parallel()
	sc := newRound97NestedSchema()
	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})

	// script_score ScoreSQL guarded by safeWhereSQL
	var ssQ esast.Query
	if err := json.Unmarshal([]byte(`{"script_score":{"query":{"term":{"tag":"a"}},"script":{"source":"doc['pop'].value + 1"}}}`), &ssQ); err != nil {
		t.Fatal(err)
	}
	ssCQ := tr.CompileQuery(&ssQ, true, nil)
	if !strings.HasPrefix(ssCQ.ScoreSQL, "(CASE WHEN ") || !strings.HasSuffix(ssCQ.ScoreSQL, " ELSE 0.0 END)") {
		t.Fatalf("expected script_score ScoreSQL wrapped in CASE WHEN safeWhereSQL THEN ... ELSE 0.0 END, got: %s", ssCQ.ScoreSQL)
	}

	// function_score len(funcs)==0 ScoreSQL guarded by safeWhereSQL
	var fsEmptyQ esast.Query
	if err := json.Unmarshal([]byte(`{"function_score":{"query":{"term":{"tag":"a"}},"boost_mode":"sum"}}`), &fsEmptyQ); err != nil {
		t.Fatal(err)
	}
	fsEmptyCQ := tr.CompileQuery(&fsEmptyQ, true, nil)
	if !strings.HasPrefix(fsEmptyCQ.ScoreSQL, "(CASE WHEN ") || !strings.HasSuffix(fsEmptyCQ.ScoreSQL, " ELSE 0.0 END)") {
		t.Fatalf("expected empty function_score ScoreSQL guarded by safeWhereSQL, got: %s", fsEmptyCQ.ScoreSQL)
	}

	// function_score score_mode: avg weighted average + div-by-zero guard
	var fsAvgQ esast.Query
	if err := json.Unmarshal([]byte(`{
		"function_score": {
			"query": {"term": {"tag": "a"}},
			"score_mode": "avg",
			"boost_mode": "replace",
			"functions": [
				{"filter": {"term": {"tag": "x"}}, "weight": 3, "field_value_factor": {"field": "pop"}},
				{"filter": {"term": {"tag": "y"}}, "weight": 5}
			]
		}
	}`), &fsAvgQ); err != nil {
		t.Fatal(err)
	}
	fsAvgCQ := tr.CompileQuery(&fsAvgQ, true, nil)
	if !strings.Contains(fsAvgCQ.ScoreSQL, "THEN 3 ELSE 0.0 END") || !strings.Contains(fsAvgCQ.ScoreSQL, "THEN 5 ELSE 0.0 END") {
		t.Fatalf("expected weighted avg denominator (3 for weighted inner fn, 5 for pure weight), got: %s", fsAvgCQ.ScoreSQL)
	}
	if !strings.Contains(fsAvgCQ.ScoreSQL, "> 0 THEN") {
		t.Fatalf("expected divide-by-zero guard on score_mode avg, got: %s", fsAvgCQ.ScoreSQL)
	}

	// rank_feature positive log guarded against NULL / <= 0
	var rfQ esast.Query
	if err := json.Unmarshal([]byte(`{"rank_feature":{"field":"rf","log":{"scaling_factor":2}}}`), &rfQ); err != nil {
		t.Fatal(err)
	}
	rfCQ := tr.CompileQuery(&rfQ, true, nil)
	if !strings.Contains(rfCQ.ScoreSQL, "(CASE WHEN `f__rf` IS NOT NULL AND TRY_CAST(`f__rf` AS DOUBLE) > 0 THEN") {
		t.Fatalf("expected rank_feature positive log guarded against NULL/<=0, got: %s", rfCQ.ScoreSQL)
	}
}

func TestRound97_IPv4PrefixES8155Parity(t *testing.T) {
	t.Parallel()
	_, _, validCond := buildIPPrefixBucketKeySQL("`f__ip`", &esast.IPPrefixAggSpec{PrefixLength: 24, IsIPv6: false})
	if strings.Contains(validCond, "= '00000000000000000000FFFF'") || !strings.Contains(validCond, "IS NOT NULL") {
		t.Fatalf("expected IPv4 ip_prefix validCondSQL to match ES 8.15.5 aggregations/ip_prefix.yml (allow non-null IPv6 low-32-bit bucketing), got: %s", validCond)
	}
	_, _, validCondV6 := buildIPPrefixBucketKeySQL("`f__ip`", &esast.IPPrefixAggSpec{PrefixLength: 48, IsIPv6: true})
	if strings.Contains(validCondV6, "LEFT(") {
		t.Fatalf("IPv6 ip_prefix must not reject IPv6 rows, got: %s", validCondV6)
	}
}

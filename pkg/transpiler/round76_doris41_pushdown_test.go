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
	"fmt"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func r76BoolPtr(v bool) *bool { return &v }

func buildRound76Doris41Schema(t *testing.T) *schema.IndexSchema {
	t.Helper()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"title":      {Type: "text", Analyzer: "standard"},
			"body":       {Type: "text", Analyzer: "standard"},
			"tag":        {Type: "keyword"},
			"tag_lower":  {Type: "keyword", Normalizer: "lowercase"},
			"score":      {Type: "integer"},
			"vec_l2":     {Type: "dense_vector", Dims: 2, Index: r76BoolPtr(true), Similarity: "l2_norm"},
			"vec_cos":    {Type: "dense_vector", Dims: 2, Index: r76BoolPtr(true), Similarity: "cosine"},
			"vec_dp":     {Type: "dense_vector", Dims: 2, Index: r76BoolPtr(true), Similarity: "dot_product"},
			"vec_mip":    {Type: "dense_vector", Dims: 2, Index: r76BoolPtr(true), Similarity: "max_inner_product"},
		},
	}
	sch := schema.CompileIndexSchema("es_db", "r76_doris41_idx", spec)
	sch.Fields["arr_tags"] = schema.FieldBinding{
		ESFieldPath:   "arr_tags",
		ESType:        "keyword",
		ColumnName:    "f__arr_tags",
		DorisType:     schema.DorisString,
		Kind:          schema.StoragePromotedArray,
		IsMultiValued: true,
	}
	sch.VectorANNActive = true
	sch.VectorNormalizeCosine = true
	sch.VectorANNMode = "hnsw"
	return sch
}

func TestRound76_Doris41_SearchFuncPushdownAndFallback(t *testing.T) {
	t.Parallel()
	sch := buildRound76Doris41Schema(t)

	trOn := NewTranspiler(sch, TranspilerOptions{
		ES8Compat:           true,
		UseDoris4SearchFunc: true,
	})
	trOff := NewTranspiler(sch, TranspilerOptions{
		ES8Compat:           true,
		UseDoris4SearchFunc: false,
	})

	// 1. query_string + aggs: SEARCH() in WhereSQL, score() only in HitsSQL SELECT (never in WhereSQL or AggsSQL).
	var reqMatch esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {"query_string": {"query": "title:doris AND title:vector"}},
		"aggs": {"by_tag": {"terms": {"field": "tag"}}}
	}`), &reqMatch); err != nil {
		t.Fatalf("unmarshal query_string request failed: %v", err)
	}
	cqOn := trOn.CompileQuery(reqMatch.Query, true, nil)
	if !strings.Contains(cqOn.WhereSQL, "SEARCH(") {
		t.Fatalf("expected SEARCH() in WhereSQL when UseDoris4SearchFunc=true, got:\n%s", cqOn.WhereSQL)
	}
	if strings.Contains(cqOn.WhereSQL, "score(") || strings.Contains(cqOn.SafeWhereSQL, "score(") {
		t.Fatalf("score() must never appear inside WhereSQL/SafeWhereSQL:\nwhere=%s\nsafe=%s", cqOn.WhereSQL, cqOn.SafeWhereSQL)
	}
	planOn, err := trOn.BuildSearchPlan(&reqMatch)
	if err != nil {
		t.Fatalf("BuildSearchPlan Doris4 SEARCH on failed: %v", err)
	}
	// Per Round 89 P1-5, fielded query_string (containing ':') uses SEARCH() in WHERE
	// but falls back from native Doris score() in SELECT.
	if strings.Contains(planOn.HitsSQL, "score()") {
		t.Fatalf("did not expect score() in HitsSQL SELECT for fielded query_string containing ':', got:\n%s", planOn.HitsSQL)
	}
	var reqPlainQS esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {"query_string": {"default_field": "title", "query": "doris vector"}}
	}`), &reqPlainQS); err != nil {
		t.Fatalf("unmarshal plain query_string failed: %v", err)
	}
	planPlainQS, err := trOn.BuildSearchPlan(&reqPlainQS)
	if err != nil {
		t.Fatalf("BuildSearchPlan plain query_string failed: %v", err)
	}
	if !strings.Contains(planPlainQS.HitsSQL, "score()") {
		t.Fatalf("expected score() in HitsSQL SELECT for plain query_string when UseDoris4SearchFunc=true, got:\n%s", planPlainQS.HitsSQL)
	}
	if whereIdx := strings.Index(planOn.HitsSQL, " WHERE "); whereIdx < 0 || strings.Contains(planOn.HitsSQL[whereIdx:], "score(") {
		t.Fatalf("score() must never appear inside HitsSQL WHERE:\n%s", planOn.HitsSQL)
	}
	if strings.Contains(planOn.AggsSQL, "score(") {
		t.Fatalf("score() must never appear inside AggsSQL:\n%s", planOn.AggsSQL)
	}

	cqOff := trOff.CompileQuery(reqMatch.Query, true, nil)
	planOff, err := trOff.BuildSearchPlan(&reqMatch)
	if err != nil {
		t.Fatalf("BuildSearchPlan Doris4 SEARCH off failed: %v", err)
	}
	if strings.Contains(cqOff.WhereSQL, "SEARCH(") || strings.Contains(planOff.HitsSQL, "score(") {
		t.Fatalf("did not expect SEARCH()/score() when UseDoris4SearchFunc=false:\nwhere=%s\nhits=%s", cqOff.WhereSQL, planOff.HitsSQL)
	}

	// 2. min_score with UseDoris4SearchFunc must NOT emit score() inside WHERE predicate.
	var reqMinScore esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"min_score": 0.5,
		"query": {"query_string": {"query": "title:doris"}}
	}`), &reqMinScore); err != nil {
		t.Fatalf("unmarshal min_score request failed: %v", err)
	}
	planMin, err := trOn.BuildSearchPlan(&reqMinScore)
	if err != nil {
		t.Fatalf("BuildSearchPlan min_score failed: %v", err)
	}
	if whereIdx := strings.Index(planMin.HitsSQL, " WHERE "); whereIdx < 0 || strings.Contains(planMin.HitsSQL[whereIdx:], "score(") {
		t.Fatalf("min_score must use nonScoreMainScoreSQL instead of score() in HitsSQL WHERE:\n%s", planMin.HitsSQL)
	}

	// 3. Unsupported syntax / dynamic variant / regex / keyword uppercase fall back cleanly.
	fallbackPayloads := []struct {
		name string
		body string
	}{
		{"grouped_field_parens", `{"query":{"query_string":{"query":"title:(doris AND vector)"}}}`},
		{"exists_qstr", `{"query":{"query_string":{"query":"_exists_:title"}}}`},
		{"regex_qstr", `{"query":{"query_string":{"query":"title:/dor.*/"}}}`},
		{"leading_wildcard", `{"query":{"query_string":{"query":"title:*oris"}}}`},
		{"keyword_uppercase", `{"query":{"query_string":{"query":"tag_lower:PROD"}}}`},
		{"variant_subcolumn", `{"query":{"match":{"dyn_notes":"hello"}}}`},
	}
	for _, tc := range fallbackPayloads {
		var r esast.SearchRequest
		if err := json.Unmarshal([]byte(tc.body), &r); err != nil {
			t.Fatalf("unmarshal %s failed: %v", tc.name, err)
		}
		cq := trOn.CompileQuery(r.Query, true, nil)
		p, err := trOn.BuildSearchPlan(&r)
		if err != nil {
			t.Fatalf("BuildSearchPlan %s failed: %v", tc.name, err)
		}
		if strings.Contains(cq.WhereSQL, "SEARCH(") || strings.Contains(p.HitsSQL, "SEARCH(") {
			t.Fatalf("expected %s to fall back from SEARCH(), got:\nwhere=%s\nhits=%s", tc.name, cq.WhereSQL, p.HitsSQL)
		}
	}
}

func TestRound76_Doris41_SearchAfter_CoalesceAndTieBreakers(t *testing.T) {
	t.Parallel()
	sch := buildRound76Doris41Schema(t)
	sch.AutoPartitionInterval = "day"
	sch.AutoPartitionColumn = "@timestamp"

	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})

	cases := []struct {
		name      string
		body      string
		wantParts []string
	}{
		{
			name: "missing_first_orders_nulls_first",
			body: `{
				"sort": [{"score": {"order": "desc", "missing": "_first"}}, {"_id": "asc"}],
				"search_after": [10, "doc-1"]
			}`,
			wantParts: []string{"NULLS FIRST", "`_id` > 'doc-1'"},
		},
		{
			name: "missing_last_includes_is_null",
			body: `{
				"sort": [{"score": {"order": "desc", "missing": "_last"}}, {"_id": "asc"}],
				"search_after": [10, "doc-1b"]
			}`,
			wantParts: []string{"IS NULL", "`_id` > 'doc-1b'"},
		},
		{
			name: "explicit_missing_uses_coalesce",
			body: `{
				"sort": [{"score": {"order": "asc", "missing": 0}}, {"_id": "asc"}],
				"search_after": [5, "doc-2"]
			}`,
			wantParts: []string{"COALESCE(", "`f__score`", "`_id` > 'doc-2'"},
		},
		{
			name: "nil_sort_value_with_id_tiebreaker",
			body: `{
				"sort": [{"score": "asc"}, {"_id": "asc"}],
				"search_after": [null, "doc-3"]
			}`,
			wantParts: []string{"FALSE", "IS NULL", "`_id` > 'doc-3'"},
		},
		{
			name: "score_and_id_tiebreaker",
			body: `{
				"query": {"match": {"title": "doris"}},
				"sort": [{"_score": "desc"}, {"_id": "asc"}],
				"search_after": [1.5, "doc-4"]
			}`,
			wantParts: []string{"CAST(`_score` AS DOUBLE)", "`_id` > 'doc-4'"},
		},
		{
			name: "auto_partition_timestamp_tiebreaker",
			body: `{
				"sort": [{"@timestamp": "desc"}, {"_id": "asc"}],
				"search_after": ["2026-01-10T00:00:00Z", "doc-5"]
			}`,
			wantParts: []string{"`f___40_timestamp`", "`_id` > 'doc-5'"},
		},
	}

	for _, tc := range cases {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(tc.body), &req); err != nil {
			t.Fatalf("%s unmarshal failed: %v", tc.name, err)
		}
		plan, err := tr.BuildSearchPlan(&req)
		if err != nil {
			t.Fatalf("%s BuildSearchPlan failed: %v", tc.name, err)
		}
		for _, want := range tc.wantParts {
			if !strings.Contains(plan.HitsSQL, want) {
				t.Fatalf("%s expected %q in HitsSQL:\n%s", tc.name, want, plan.HitsSQL)
			}
		}
	}
}

func TestRound76_Doris41_ANN_DDL_And_Pushdown(t *testing.T) {
	t.Parallel()
	sch := buildRound76Doris41Schema(t)

	// 1. DDL contracts for HNSW, IVF, and Unique Key gating.
	ddlDupHNSW := schema.GenerateCreateTableDDLWithOptions(sch, schema.DorisDDLOptions{
		TableKeyModel: "duplicate",
		VectorANNMode: "hnsw",
	})
	if !strings.Contains(ddlDupHNSW, `USING ANN PROPERTIES("index_type" = "hnsw", "metric_type" = "l2_distance"`) {
		t.Fatalf("expected HNSW l2_distance USING ANN in DUPLICATE KEY DDL:\n%s", ddlDupHNSW)
	}
	if !strings.Contains(ddlDupHNSW, `USING ANN PROPERTIES("index_type" = "hnsw", "metric_type" = "inner_product"`) {
		t.Fatalf("expected HNSW inner_product USING ANN in DUPLICATE KEY DDL:\n%s", ddlDupHNSW)
	}

	ddlDupIVF := schema.GenerateCreateTableDDLWithOptions(sch, schema.DorisDDLOptions{
		TableKeyModel:  "duplicate",
		VectorANNMode:  "ivf",
		VectorANNNList: 256,
	})
	if !strings.Contains(ddlDupIVF, `"index_type" = "ivf", "metric_type" = "inner_product", "dim" = "2", "nlist" = "256"`) {
		t.Fatalf("expected IVF inner_product with nlist=256 in DDL:\n%s", ddlDupIVF)
	}

	ddlUniqueNoANN := schema.GenerateCreateTableDDLWithOptions(sch, schema.DorisDDLOptions{
		TableKeyModel:     "unique",
		VectorANNMode:     "hnsw",
		AllowUniqueKeyANN: false,
	})
	if strings.Contains(ddlUniqueNoANN, "USING ANN") {
		t.Fatalf("did not expect USING ANN on UNIQUE KEY when AllowUniqueKeyANN=false:\n%s", ddlUniqueNoANN)
	}
	ddlUniqueANN := schema.GenerateCreateTableDDLWithOptions(sch, schema.DorisDDLOptions{
		TableKeyModel:     "unique",
		VectorANNMode:     "hnsw",
		AllowUniqueKeyANN: true,
	})
	if !strings.Contains(ddlUniqueANN, "USING ANN") {
		t.Fatalf("expected USING ANN on UNIQUE KEY when AllowUniqueKeyANN=true:\n%s", ddlUniqueANN)
	}

	// 2. Transpiler ANN pushdown across l2_norm, dot_product, max_inner_product, and normalized cosine.
	trANN := NewTranspiler(sch, TranspilerOptions{
		ES8Compat:              true,
		VectorANNMode:          "hnsw",
		AllowANNPushdown:       true,
		AllowCosineANNPushdown: true,
	})

	annCases := []struct {
		name      string
		body      string
		wantParts []string
	}{
		{
			name:      "l2_norm_pushdown",
			body:      `{"knn":{"field":"vec_l2","query_vector":[1.0,2.0],"k":5,"num_candidates":20}}`,
			wantParts: []string{"l2_distance_approximate(", "ASC", "LIMIT 5"},
		},
		{
			name:      "dot_product_pushdown",
			body:      `{"knn":{"field":"vec_dp","query_vector":[0.6,0.8],"k":5,"num_candidates":20}}`,
			wantParts: []string{"inner_product_approximate(", "DESC", "LIMIT 5"},
		},
		{
			name:      "max_inner_product_pushdown",
			body:      `{"knn":{"field":"vec_mip","query_vector":[1.0,2.0],"k":5,"num_candidates":20}}`,
			wantParts: []string{"inner_product_approximate(", "DESC", "LIMIT 5"},
		},
		{
			name:      "cosine_normalized_pushdown",
			body:      `{"knn":{"field":"vec_cos","query_vector":[3.0,4.0],"k":5,"num_candidates":20}}`,
			wantParts: []string{"inner_product_approximate(", "0.6, 0.8", "DESC", "LIMIT 5"},
		},
	}
	for _, tc := range annCases {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(tc.body), &req); err != nil {
			t.Fatalf("%s unmarshal failed: %v", tc.name, err)
		}
		plan, err := trANN.BuildSearchPlan(&req)
		if err != nil {
			t.Fatalf("%s BuildSearchPlan failed: %v", tc.name, err)
		}
		for _, want := range tc.wantParts {
			if !strings.Contains(plan.HitsSQL, want) {
				t.Fatalf("%s expected %q in HitsSQL:\n%s", tc.name, want, plan.HitsSQL)
			}
		}
	}

	// 3. Fallback to exact L2_DISTANCE() when similarity, min_score, or non-simple prefilter is present.
	fallbackCases := []struct {
		name string
		body string
	}{
		{"similarity_threshold", `{"knn":{"field":"vec_l2","query_vector":[1.0,2.0],"k":5,"num_candidates":20,"similarity":0.5}}`},
		{"min_score_present", `{"min_score":0.2,"knn":{"field":"vec_l2","query_vector":[1.0,2.0],"k":5,"num_candidates":20}}`},
		{"non_simple_wildcard_filter", `{"knn":{"field":"vec_l2","query_vector":[1.0,2.0],"k":5,"num_candidates":20,"filter":{"wildcard":{"tag":"prod*"}}}}`},
	}
	for _, tc := range fallbackCases {
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(tc.body), &req); err != nil {
			t.Fatalf("%s unmarshal failed: %v", tc.name, err)
		}
		plan, err := trANN.BuildSearchPlan(&req)
		if err != nil {
			t.Fatalf("%s BuildSearchPlan failed: %v", tc.name, err)
		}
		if strings.Contains(plan.HitsSQL, "_approximate(") {
			t.Fatalf("%s expected exact fallback instead of ANN pushdown:\n%s", tc.name, plan.HitsSQL)
		}
		if !strings.Contains(plan.HitsSQL, "L2_DISTANCE(") {
			t.Fatalf("%s expected exact L2_DISTANCE() fallback:\n%s", tc.name, plan.HitsSQL)
		}
	}
}

func TestRound76_Doris41_ChunkedIN_Over4096(t *testing.T) {
	t.Parallel()
	sch := buildRound76Doris41Schema(t)
	tr := NewTranspiler(sch, TranspilerOptions{ES8Compat: true})

	const totalItems = 4100
	items := make([]string, totalItems)
	for i := range items {
		items[i] = fmt.Sprintf("item-%04d", i)
	}

	// 1. ids query > 4096 chunks `_id IN (...) OR _id IN (...)`.
	idsReq := &esast.SearchRequest{
		Query: &esast.Query{
			Ids: &esast.IdsQuery{Values: items},
		},
	}
	idsCQ := tr.CompileQuery(idsReq.Query, true, nil)
	if got := strings.Count(idsCQ.WhereSQL, "`_id` IN ("); got != 2 {
		t.Fatalf("expected 2 chunked `_id` IN predicates for %d IDs, got %d in:\n%s", totalItems, got, idsCQ.WhereSQL)
	}
	if !strings.Contains(idsCQ.WhereSQL, " OR ") || !strings.Contains(idsCQ.WhereSQL, "'item-4099'") {
		t.Fatalf("expected OR-joined chunks including last item 'item-4099'")
	}
	if _, err := tr.BuildSearchPlan(idsReq); err != nil {
		t.Fatalf("ids BuildSearchPlan failed: %v", err)
	}

	// 2. scalar keyword terms > 4096 chunks `f__tag IN (...) OR f__tag IN (...)`.
	termsPayload, err := json.Marshal(map[string]any{
		"query": map[string]any{
			"terms": map[string]any{
				"tag": items,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal scalar terms failed: %v", err)
	}
	var termsReq esast.SearchRequest
	if err := json.Unmarshal(termsPayload, &termsReq); err != nil {
		t.Fatalf("unmarshal scalar terms failed: %v", err)
	}
	termsCQ := tr.CompileQuery(termsReq.Query, true, nil)
	if got := strings.Count(termsCQ.WhereSQL, "`f__tag` IN ("); got != 2 {
		t.Fatalf("expected 2 chunked `f__tag` IN predicates for %d terms, got %d", totalItems, got)
	}
	if _, err := tr.BuildSearchPlan(&termsReq); err != nil {
		t.Fatalf("scalar terms BuildSearchPlan failed: %v", err)
	}

	// 3. array keyword terms > 4096 chunks `arrays_overlap(...) OR arrays_overlap(...)`.
	arrTermsPayload, err := json.Marshal(map[string]any{
		"query": map[string]any{
			"terms": map[string]any{
				"arr_tags": items,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal array terms failed: %v", err)
	}
	var arrTermsReq esast.SearchRequest
	if err := json.Unmarshal(arrTermsPayload, &arrTermsReq); err != nil {
		t.Fatalf("unmarshal array terms failed: %v", err)
	}
	arrCQ := tr.CompileQuery(arrTermsReq.Query, true, nil)
	if got := strings.Count(arrCQ.WhereSQL, "arrays_overlap("); got != 2 {
		t.Fatalf("expected 2 chunked arrays_overlap predicates for %d terms, got %d", totalItems, got)
	}
	if _, err := tr.BuildSearchPlan(&arrTermsReq); err != nil {
		t.Fatalf("array terms BuildSearchPlan failed: %v", err)
	}
}

func TestRound76_Doris41_AutoPartitionAndVariantSubcolumns(t *testing.T) {
	t.Parallel()

	// 1. AUTO PARTITION BY RANGE on UNIQUE KEY with @timestamp vs missing date field vs DUPLICATE KEY fallback.
	withTS := schema.CompileIndexSchema("es_db", "r76_part_ts", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"msg":        {Type: "text"},
		},
	})
	ddlUniqueTS := schema.GenerateCreateTableDDLWithOptions(withTS, schema.DorisDDLOptions{
		TableKeyModel:         "unique",
		AutoPartitionInterval: "day",
	})
	if !strings.Contains(ddlUniqueTS, "UNIQUE KEY(`_id`, `f___40_timestamp`)") ||
		!strings.Contains(ddlUniqueTS, "AUTO PARTITION BY RANGE (date_trunc(`f___40_timestamp`, 'day')) ()") {
		t.Fatalf("expected UNIQUE KEY AUTO PARTITION BY RANGE on @timestamp:\n%s", ddlUniqueTS)
	}
	if !strings.Contains(ddlUniqueTS, "INDEX `idx_doc_variant` (`_doc`) USING INVERTED") {
		t.Fatalf("expected idx_doc_variant USING INVERTED on _doc VARIANT column:\n%s", ddlUniqueTS)
	}

	noDateUnique := schema.CompileIndexSchema("es_db", "r76_part_nodate_uniq", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}},
	})
	ddlNoDateUnique := schema.GenerateCreateTableDDLWithOptions(noDateUnique, schema.DorisDDLOptions{
		TableKeyModel:         "unique",
		AutoPartitionInterval: "day",
	})
	if strings.Contains(ddlNoDateUnique, "AUTO PARTITION BY RANGE") {
		t.Fatalf("mutable UNIQUE KEY index without date column must not auto-partition on _indexed_at:\n%s", ddlNoDateUnique)
	}

	noDateDup := schema.CompileIndexSchema("es_db", "r76_part_nodate_dup", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}},
	})
	ddlNoDateDup := schema.GenerateCreateTableDDLWithOptions(noDateDup, schema.DorisDDLOptions{
		TableKeyModel:         "duplicate",
		AutoPartitionInterval: "day",
	})
	if !strings.Contains(ddlNoDateDup, "AUTO PARTITION BY RANGE (date_trunc(`_indexed_at`, 'day')) ()") {
		t.Fatalf("expected DUPLICATE KEY fallback AUTO PARTITION BY RANGE on _indexed_at:\n%s", ddlNoDateDup)
	}

	// 2. Dynamic VARIANT subcolumn transpilation for unmapped term and numeric range.
	tr := NewTranspiler(withTS, TranspilerOptions{ES8Compat: true})
	var dynReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"must": [{"term": {"dyn_env": "prod"}}],
				"filter": [{"range": {"dyn_latency": {"gte": 100}}}]
			}
		}
	}`), &dynReq); err != nil {
		t.Fatalf("unmarshal dynamic variant query failed: %v", err)
	}
	dynPlan, err := tr.BuildSearchPlan(&dynReq)
	if err != nil {
		t.Fatalf("BuildSearchPlan variant subcolumn failed: %v", err)
	}
	if !strings.Contains(dynPlan.HitsSQL, "`_doc`['dyn_env']") || !strings.Contains(dynPlan.HitsSQL, "`_doc`['dyn_latency']") {
		t.Fatalf("expected VARIANT _doc subcolumn references in HitsSQL:\n%s", dynPlan.HitsSQL)
	}

	// 3. GeneratePromoteVariantFieldDDL places ADD COLUMN before ADD INDEX (USING INVERTED).
	promDDLs := schema.GeneratePromoteVariantFieldDDL(withTS, "dyn_title", "text")
	if len(promDDLs) < 2 {
		t.Fatalf("expected >= 2 ALTER statements from GeneratePromoteVariantFieldDDL, got %v", promDDLs)
	}
	firstAddColIdx := -1
	firstAddIndexIdx := -1
	for i, stmt := range promDDLs {
		if strings.Contains(stmt, "ADD COLUMN") && firstAddColIdx == -1 {
			firstAddColIdx = i
		}
		if strings.Contains(stmt, "ADD INDEX") && firstAddIndexIdx == -1 {
			firstAddIndexIdx = i
		}
	}
	if firstAddColIdx == -1 || firstAddIndexIdx == -1 || firstAddColIdx > firstAddIndexIdx {
		t.Fatalf("expected ADD COLUMN before ADD INDEX in promotion DDL: %v", promDDLs)
	}
}

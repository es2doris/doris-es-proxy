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
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound78_FusedPostProcessing_NoMetaIDLeak_CollapseAfterPostFilterAndSort(t *testing.T) {
	t.Parallel()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	h := s.Handler()
	if code, _, _ := doWireTestReq(t, h, http.MethodPut, "/r78_fused", `{
		"mappings":{"properties":{"grp":{"type":"keyword"},"tag":{"type":"keyword"},"prio":{"type":"integer"}}}
	}`, nil); code != http.StatusOK {
		t.Fatal("create index failed")
	}

	callerSrc := map[string]any{"grp": "g1", "tag": "keep", "prio": 20}
	hits := []map[string]any{
		{"_index": "r78_fused", "_id": "d1", "_score": 10.0, "_source": map[string]any{"grp": "g1", "tag": "drop", "prio": 99}},
		{"_index": "r78_fused", "_id": "d2", "_score": 8.0, "_source": callerSrc},
		{"_index": "r78_fused", "_id": "d3", "_score": 7.0, "_source": map[string]any{"grp": "g2", "tag": "keep", "prio": 30}},
	}
	req := &esast.SearchRequest{
		PostFilter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "keep"}}},
		Collapse:   &esast.CollapseSpec{Field: "grp"},
		Sort:       []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "prio", Order: "desc"}}},
	}
	outHits, total, _ := s.applyFusedPostProcessingR77(context.Background(), []string{"r78_fused"}, req, hits, 0, 10)
	if total != 2 || len(outHits) != 2 {
		t.Fatalf("expected 2 collapsed post-filtered hits, got total=%d hits=%v", total, outHits)
	}
	if outHits[0]["_id"] != "d3" || outHits[1]["_id"] != "d2" {
		t.Fatalf("expected sort->collapse order d3,d2, got %v,%v", outHits[0]["_id"], outHits[1]["_id"])
	}
	if _, leaked := callerSrc["__meta_id"]; leaked {
		t.Fatalf("applyFusedPostProcessingR77 leaked __meta_id into caller _source map: %v", callerSrc)
	}
}

func TestRound78_Reranker_HonorReqMinScore_And_PostProcessing(t *testing.T) {
	t.Parallel()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	if code, _, _ := doWireTestReq(t, h, http.MethodPut, "/r78_rerank", `{
		"mappings":{"properties":{"grp":{"type":"keyword"},"title":{"type":"text"}}}
	}`, nil); code != http.StatusOK {
		t.Fatal("create index failed")
	}
	bulk := strings.Join([]string{
		`{"index":{"_index":"r78_rerank","_id":"1"}}`, `{"grp":"g1","title":"doris search vector"}`,
		`{"index":{"_index":"r78_rerank","_id":"2"}}`, `{"grp":"g1","title":"doris vector index"}`,
		`{"index":{"_index":"r78_rerank","_id":"3"}}`, `{"grp":"g2","title":"unrelated noise"}`,
	}, "\n") + "\n"
	if code, _, _ := doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, nil); code != http.StatusOK {
		t.Fatal("bulk failed")
	}
	if code, _, _ := doWireTestReq(t, h, http.MethodPut, "/_inference/rerank/r78-rr", `{
		"service":"test_reranking_service","service_settings":{"similarity":"dot_product"},"task_settings":{}
	}`, nil); code != http.StatusOK {
		t.Fatal("create inference failed")
	}
	code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r78_rerank/_search", `{
		"post_filter": {"term": {"_id": "1"}},
		"highlight": {"fields": {"title": {}}},
		"retriever": {
			"text_similarity_reranker": {
				"retriever": {"standard": {"query": {"match": {"title": "doris"}}}},
				"field": "title",
				"inference_id": "r78-rr",
				"inference_text": "doris vector",
				"min_score": 0.4
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("reranker search failed: %d %v", code, resp)
	}
	hitsMap := resp["hits"].(map[string]any)
	hitsArr := hitsMap["hits"].([]any)
	if len(hitsArr) != 1 {
		t.Fatalf("expected tsr.min_score + post_filter to yield 1 hit, got %d (%v)", len(hitsArr), hitsArr)
	}
	hit0 := hitsArr[0].(map[string]any)
	if hit0["highlight"] == nil {
		t.Fatalf("expected highlight on reranker hit: %v", hit0)
	}
	highMin := 0.99
	directReq := &esast.SearchRequest{
		MinScore: &highMin,
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				Retriever:     &esast.RetrieverSpec{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
				Field:         "title",
				InferenceID:   "r78-rr",
				InferenceText: "doris vector",
			},
		},
	}
	dResp, dCode, _, _ := s.executeTextSimilarityRerankerSearchR70(context.Background(), httptest.NewRequest(http.MethodPost, "/r78_rerank/_search", nil), "r78_rerank", []string{"r78_rerank"}, directReq, time.Now())
	if dCode != http.StatusOK {
		t.Fatalf("direct reranker search failed: %d %v", dCode, dResp)
	}
	dHits := dResp["hits"].(map[string]any)["hits"].([]map[string]any)
	if len(dHits) != 0 {
		t.Fatalf("expected req.MinScore=0.99 to filter hits, got %d (%v)", len(dHits), dHits)
	}
}

func TestRound78_TwoPhaseAutoDate_Slice_MinScoreZero_SearchAfterParallelCount_CollapseTerms(t *testing.T) {
	t.Parallel()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	h := s.Handler()
	if code, _, _ := doWireTestReq(t, h, http.MethodPut, "/r78_pd", `{
		"mappings":{"properties":{"ts":{"type":"date"},"grp":{"type":"keyword"},"title":{"type":"text"}}}
	}`, nil); code != http.StatusOK {
		t.Fatal("create index failed")
	}
	bulk := strings.Join([]string{
		`{"index":{"_index":"r78_pd","_id":"d1"}}`, `{"ts":"2026-01-01T00:00:00Z","grp":"alpha","title":"doris search engine"}`,
		`{"index":{"_index":"r78_pd","_id":"d2"}}`, `{"ts":"2026-01-02T00:00:00Z","grp":"alpha","title":"doris secondary doc"}`,
		`{"index":{"_index":"r78_pd","_id":"d3"}}`, `{"ts":"2026-01-03T00:00:00Z","grp":"beta","title":"unrelated text"}`,
		`{"index":{"_index":"r78_pd","_id":"d4"}}`, `{"ts":"2026-01-04T00:00:00Z","grp":"gamma","title":"more doris search"}`,
	}, "\n") + "\n"
	if code, _, _ := doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, nil); code != http.StatusOK {
		t.Fatal("bulk failed")
	}

	// 1. 2-phase auto_date_histogram returns buckets and selected interval.
	code, resp, _ := doWireTestReq(t, h, http.MethodPost, "/r78_pd/_search", `{
		"size": 0,
		"aggs": {"adh": {"auto_date_histogram": {"field": "ts", "buckets": 4}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("auto_date_histogram failed: %d %v", code, resp)
	}
	adhMap := resp["aggregations"].(map[string]any)["adh"].(map[string]any)
	if adhMap["interval"] == "" || len(adhMap["buckets"].([]any)) == 0 {
		t.Fatalf("expected non-empty interval & buckets from 2-phase auto_date_histogram, got %v", adhMap)
	}

	// 2. req.Slice pushes down and disjoint slices partition all 4 docs cleanly.
	seenIDs := make(map[string]bool)
	for sid := 0; sid < 2; sid++ {
		code, sResp, _ := doWireTestReq(t, h, http.MethodPost, "/r78_pd/_search",
			`{"size":10,"slice":{"id":`+string(rune('0'+sid))+`,"max":2}}`, nil)
		if code != http.StatusOK {
			t.Fatalf("slice=%d failed: %d %v", sid, code, sResp)
		}
		for _, rawH := range sResp["hits"].(map[string]any)["hits"].([]any) {
			id := rawH.(map[string]any)["_id"].(string)
			if seenIDs[id] {
				t.Fatalf("duplicate doc %s across slices", id)
			}
			seenIDs[id] = true
		}
	}
	if len(seenIDs) != 4 {
		t.Fatalf("expected union of slices to cover all 4 docs, got %d (%v)", len(seenIDs), seenIDs)
	}

	// 3. min_score + size=0 filters total count and aggs (constant_score pushes down in SQL; fulltext BM25 matches exact per-doc scores).
	code, msResp, _ := doWireTestReq(t, h, http.MethodPost, "/r78_pd/_search", `{
		"size": 0,
		"min_score": 1.5,
		"query": {"constant_score": {"filter": {"term": {"grp": "alpha"}}, "boost": 2.0}},
		"aggs": {"by_grp": {"terms": {"field": "grp"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("min_score size=0 failed: %d %v", code, msResp)
	}
	if tot := int(msResp["hits"].(map[string]any)["total"].(map[string]any)["value"].(float64)); tot != 2 {
		t.Fatalf("expected 2 docs matching constant_score min_score=1.5, got %d (%v)", tot, msResp)
	}
	if cCode, cResp, _ := doWireTestReq(t, h, http.MethodGet, "/r78_pd/_count?q=title:doris&min_score=0.5", "", nil); cCode != http.StatusOK || int(cResp["count"].(float64)) == 0 {
		t.Fatalf("expected _count with fulltext BM25 min_score to succeed, got %d %v", cCode, cResp)
	}

	// 4. Flat search_after with track_total_hits=true returns total + next page.
	code, saResp, _ := doWireTestReq(t, h, http.MethodPost, "/r78_pd/_search", `{
		"size": 2,
		"track_total_hits": true,
		"sort": [{"_id": "asc"}],
		"search_after": ["d1"]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("search_after failed: %d %v", code, saResp)
	}
	saHits := saResp["hits"].(map[string]any)["hits"].([]any)
	saTot := int(saResp["hits"].(map[string]any)["total"].(map[string]any)["value"].(float64))
	if saTot != 4 || len(saHits) != 2 || saHits[0].(map[string]any)["_id"] != "d2" {
		t.Fatalf("unexpected flat search_after result: tot=%d hits=%v", saTot, saHits)
	}

	// 5. Collapse inner_hits still populates per-group docs after terms-filter pushdown.
	code, cResp, _ := doWireTestReq(t, h, http.MethodPost, "/r78_pd/_search", `{
		"size": 1,
		"sort": [{"_id": "asc"}],
		"collapse": {
			"field": "grp",
			"inner_hits": {"name": "recent", "size": 5, "sort": [{"_id": "desc"}]}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("collapse inner_hits failed: %d %v", code, cResp)
	}
	firstHit := cResp["hits"].(map[string]any)["hits"].([]any)[0].(map[string]any)
	recent := firstHit["inner_hits"].(map[string]any)["recent"].(map[string]any)["hits"].(map[string]any)["hits"].([]any)
	if len(recent) != 2 || recent[0].(map[string]any)["_id"] != "d2" {
		t.Fatalf("expected 2 inner_hits for alpha group starting at d2, got %v", recent)
	}
}

func TestRound78_ESQLKeepDropTopN_SQLOffsetNotBetween_OpenSearchPipeline_RuntimeFieldInspect(t *testing.T) {
	t.Parallel()

	// 1. ES|QL Keep/Drop rejection on STATS WHERE and BUCKET, plus Top-N terms pushdown.
	sum := esqlIndexFieldSummaryRound63{
		hasMappings: true,
		colTypes:    map[string]string{"env": "keyword", "score": "integer", "ts": "date"},
	}
	if plan := buildESQLStatsPushdownR73([]string{"FROM idx", "DROP score", `STATS c = COUNT(*) WHERE score > 5 BY env`}, map[string]any{}, 0, sum, nil); plan.ok {
		t.Fatal("expected dropped column referenced in STATS WHERE to block pushdown")
	}
	if plan := buildESQLStatsPushdownR73([]string{"FROM idx", "KEEP env", "WHERE score > 5", `STATS c = COUNT(*) BY env`}, map[string]any{}, 0, sum, nil); plan.ok {
		t.Fatal("expected WHERE after KEEP dropping score to block pushdown")
	}
	if plan := buildESQLStatsPushdownR73([]string{"FROM idx", "KEEP env", `STATS c = COUNT(*) BY BUCKET(ts, 1 hour)`}, map[string]any{}, 0, sum, nil); plan.ok {
		t.Fatal("expected dropped ts in BUCKET to block pushdown")
	}
	topN := buildESQLStatsPushdownR73([]string{"FROM idx", "STATS c = COUNT(*) BY env", "SORT c DESC", "LIMIT 2"}, map[string]any{}, 0, sum, nil)
	if !topN.ok || !topN.usesTopNTerms {
		t.Fatalf("expected Top-N terms pushdown plan, got %#v", topN)
	}
	grpAgg := topN.searchDSL["aggs"].(map[string]any)["_grp"].(map[string]any)
	if _, hasTerms := grpAgg["terms"]; !hasTerms {
		t.Fatalf("expected terms agg in Top-N plan, got %#v", grpAgg)
	}

	// 2. SQL OFFSET & NOT BETWEEN e2e via /_sql.
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetESDistribution("opensearch")
	s.SetTargetESVersion("2.15.0")
	h := s.Handler()
	if code, _, _ := doWireTestReq(t, h, http.MethodPut, "/r78_sql", `{
		"mappings":{"properties":{"name":{"type":"text","fields":{"keyword":{"type":"keyword"}}},"score":{"type":"integer"}}}
	}`, nil); code != http.StatusOK {
		t.Fatal("create index failed")
	}
	bulk := strings.Join([]string{
		`{"index":{"_index":"r78_sql","_id":"1"}}`, `{"name":"hybrid alpha","score":10}`,
		`{"index":{"_index":"r78_sql","_id":"2"}}`, `{"name":"beta","score":20}`,
		`{"index":{"_index":"r78_sql","_id":"3"}}`, `{"name":"gamma","score":30}`,
		`{"index":{"_index":"r78_sql","_id":"4"}}`, `{"name":"delta","score":40}`,
	}, "\n") + "\n"
	if code, _, _ := doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, nil); code != http.StatusOK {
		t.Fatal("bulk failed")
	}

	code, sqlResp, _ := doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT _id, score FROM r78_sql WHERE score NOT BETWEEN 15 AND 25 ORDER BY score ASC LIMIT 2 OFFSET 1"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL NOT BETWEEN + OFFSET failed: %d %v", code, sqlResp)
	}
	rows := sqlResp["rows"].([]any)
	if len(rows) != 2 || int(rows[0].([]any)[1].(float64)) != 30 || int(rows[1].([]any)[1].(float64)) != 40 {
		t.Fatalf("expected score 30,40 without double-offsetting, got %v", rows)
	}

	// SQL NOT BETWEEN translator emits exists on targetCol (.keyword for text).
	pred, okNB := translateSQLExprToESDSLR72(&sqlBetweenExpr{
		val:    &sqlColExpr{name: "name"},
		low:    &sqlLitExpr{val: "a"},
		high:   &sqlLitExpr{val: "c"},
		negate: true,
	}, map[string]string{"name": "text", "name.keyword": "keyword"})
	if !okNB {
		t.Fatal("expected NOT BETWEEN pushdown")
	}
	nbJSON, _ := json.Marshal(pred)
	if !strings.Contains(string(nbJSON), `"field":"name.keyword"`) {
		t.Fatalf("expected exists targetCol name.keyword in NOT BETWEEN, got %s", nbJSON)
	}

	// 3. Structural hybrid query detection does not false-trigger on literal term "hybrid".
	if requestBodyHasHybridQueryR78([]byte(`{"query":{"match":{"name":"hybrid"}}}`)) {
		t.Fatal("literal match term \"hybrid\" must not be treated as a hybrid query")
	}
	if !requestBodyHasHybridQueryR78([]byte(`{"query":{"hybrid":{"queries":[{"match_all":{}}]}}}`)) {
		t.Fatal("actual top-level hybrid query must be detected")
	}

	// 4. searchRequestUsesRuntimeFieldsR77 inspects KNN and Collapse.InnerHits.
	rtFields := map[string]esast.FieldProperty{"rt_score": {Type: "double"}}
	if !searchRequestUsesRuntimeFieldsR77(&esast.SearchRequest{
		KNN: []esast.KNNQuery{{Field: "rt_score"}},
	}, nil, nil, rtFields) {
		t.Fatal("expected KNN field using runtime field to be detected")
	}
	if !searchRequestUsesRuntimeFieldsR77(&esast.SearchRequest{
		Collapse: &esast.CollapseSpec{
			Field:     "id",
			InnerHits: []esast.InnerHitsSpec{{DocvalueFields: []esast.FieldRequestSpec{{Field: "rt_score"}}}},
		},
	}, nil, nil, rtFields) {
		t.Fatal("expected Collapse.InnerHits docvalue_fields using runtime field to be detected")
	}

	// Suppress unused import if schema package is needed cleanly.
	_ = schema.StoragePromotedScalar
	_ = httptest.NewRequest
}

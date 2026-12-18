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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound81_WindowSelectColsAndDoris4ScoreGating(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r81_tr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":      {Type: "text"},
			"grp":        {Type: "keyword"},
			"@timestamp": {Type: "date"},
			"emb":        {Type: "dense_vector", Dims: 3, Similarity: "l2_norm"},
		},
	})
	sc.VectorANNActive = true

	// 1. collectWindowSelectColsR80 with SkipSourceColumn=true allows `_source` when referenced by collapse/sort,
	// allows `_all_text`/`_ignored`/`__tsid_key`, and excludes unneeded scoring columns.
	trSkip := NewTranspiler(sc, TranspilerOptions{ES8Compat: true, SkipSourceColumn: true})
	winCols := trSkip.collectWindowSelectColsR80("json_extract_string(`_source`, '$.dyn')", "`_all_text` ASC, `_ignored` ASC, `__tsid_key` ASC")
	for _, wantCol := range []string{"`_source`", "`_all_text`", "`_ignored`", "`__tsid_key`"} {
		if !strings.Contains(winCols, wantCol) {
			t.Fatalf("expected %s in collectWindowSelectColsR80 output, got: %s", wantCol, winCols)
		}
	}

	// Collapse query with match(title) should NOT project `f__title` through ROW_NUMBER() window buffers when scoring uses `_score`.
	size := 5
	collapseReq := &esast.SearchRequest{
		Size:     &size,
		Query:    &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}},
		Collapse: &esast.CollapseSpec{Field: "grp"},
	}
	colPlan, err := trSkip.BuildSearchPlan(collapseReq)
	if err != nil {
		t.Fatalf("collapse BuildSearchPlan failed: %v", err)
	}
	if strings.Contains(colPlan.HitsSQL, "SELECT `_id`, `_version`, `f__grp`, `f__title`") {
		t.Fatalf("did not expect nonScoreMainScoreSQL column `f__title` dragged into collapse window select: %s", colPlan.HitsSQL)
	}

	// 2. Doris 4.1 score() gating:
	// - Flat score-primary match query emits score() AND CAST(-1 AS BIGINT) AS _total_hits (no COUNT(*) OVER()).
	// - Non-score primary sort (@timestamp desc or _score asc) MUST NOT emit score().
	// - Hybrid req.KNN + req.Query MUST NOT emit score().
	trD4 := NewTranspiler(sc, TranspilerOptions{
		ES8Compat:           true,
		UseDoris4SearchFunc: true,
		AllowANNPushdown:    true,
		VectorANNMode:       "hnsw",
	})
	matchQ := &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}}

	flatScorePlan, err := trD4.BuildSearchPlan(&esast.SearchRequest{Size: &size, Query: matchQ})
	if err != nil {
		t.Fatalf("flat score BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(flatScorePlan.HitsSQL, "score()") {
		t.Fatalf("expected score() in flat score-primary HitsSQL, got: %s", flatScorePlan.HitsSQL)
	}
	if strings.Contains(flatScorePlan.HitsSQL, "COUNT(*) OVER()") {
		t.Fatalf("Doris 4.1 must not mix COUNT(*) OVER() with score() in same SELECT: %s", flatScorePlan.HitsSQL)
	}

	nonScoreCases := []struct {
		name string
		req  *esast.SearchRequest
	}{
		{
			name: "timestamp_sort",
			req: &esast.SearchRequest{
				Size:  &size,
				Query: matchQ,
				Sort:  esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "@timestamp", Order: "desc"}}},
			},
		},
		{
			name: "score_asc",
			req: &esast.SearchRequest{
				Size:  &size,
				Query: matchQ,
				Sort:  esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_score", Order: "asc"}}},
			},
		},
		{
			name: "hybrid_knn",
			req: &esast.SearchRequest{
				Size:  &size,
				Query: matchQ,
				KNN:   []esast.KNNQuery{{Field: "emb", QueryVector: []float64{1, 0, 0}, K: 3, NumCandidates: 10}},
			},
		},
	}
	for _, tc := range nonScoreCases {
		p, pErr := trD4.BuildSearchPlan(tc.req)
		if pErr != nil {
			t.Fatalf("%s BuildSearchPlan failed: %v", tc.name, pErr)
		}
		if strings.Contains(p.HitsSQL, "score()") {
			t.Fatalf("%s must not emit Doris score() in HitsSQL: %s", tc.name, p.HitsSQL)
		}
	}

	// 3. SEARCH() must never be emitted for a field shadowed by runtime_mappings.
	trRT := NewTranspiler(sc, TranspilerOptions{
		ES8Compat:           true,
		UseDoris4SearchFunc: true,
		RuntimeMappings: map[string]esast.FieldProperty{
			"title": {Type: "keyword"},
		},
	})
	if trRT.isDoris4SearchableField("title") {
		t.Fatalf("expected runtime_mappings field title not to be Doris SEARCH() searchable")
	}
	rtPlan, err := trRT.BuildSearchPlan(&esast.SearchRequest{
		Size:  &size,
		Query: &esast.Query{QueryString: &esast.QueryStringQuery{Query: "doris", DefaultField: "title"}},
	})
	if err != nil {
		t.Fatalf("runtime query_string BuildSearchPlan failed: %v", err)
	}
	if strings.Contains(rtPlan.HitsSQL, "SEARCH(") {
		t.Fatalf("did not expect SEARCH() on runtime-shadowed field, got: %s", rtPlan.HitsSQL)
	}
}

func TestRound81_AggsAutoPartitionSemiJoinMultiIndexAndNumericTieBreak(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "r81_aggs", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"tag":        {Type: "keyword"},
			"grp":        {Type: "keyword"},
			"num":        {Type: "long"},
		},
	})
	sc.AutoPartitionColumn = "@timestamp"
	sc.AutoPartitionInterval = "day"

	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
	sizeZero := 0

	// 1. Auto-partition @timestamp epoch millis expression applied in composite, rare_terms, value_count, multi_terms, and sub-aggs.
	planAggs, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Size: &sizeZero,
		Aggs: map[string]esast.AggSpec{
			"comp": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"ts": {Terms: &esast.TermsAggSpec{Field: "@timestamp"}}}}}},
			"rare": {RareTerms: &esast.RareTermsAggSpec{Field: "@timestamp"}},
			"vc":   {ValueCount: &esast.MetricAggSpec{Field: "@timestamp"}},
			"mt":   {MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "@timestamp"}, {Field: "tag"}}}},
			"by_grp": {
				Terms: &esast.TermsAggSpec{Field: "grp"},
				Aggs: map[string]esast.AggSpec{
					"sub_ts":   {Terms: &esast.TermsAggSpec{Field: "@timestamp"}},
					"sub_vc":   {ValueCount: &esast.MetricAggSpec{Field: "@timestamp"}},
					"sub_card": {Cardinality: &esast.MetricAggSpec{Field: "@timestamp"}},
					"sub_rate": {Rate: &esast.RateAggSpec{Field: "@timestamp", Unit: "day"}},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildSearchPlan aggs failed: %v", err)
	}
	if strings.Contains(planAggs.AggsSQL, "COALESCE(CAST(`f___40_timestamp` AS STRING)") {
		t.Fatalf("expected raw auto-partition DATETIME column converted via autoPartitionEpochMillisSQLExpr in AggsSQL, got:\n%s", planAggs.AggsSQL)
	}

	// 2. significant_terms must NOT use top-terms semi-join limit optimization.
	sigPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Size: &sizeZero,
		Aggs: map[string]esast.AggSpec{
			"sig": {
				SignificantTerms: &esast.TermsAggSpec{Field: "grp", Size: 2},
				Aggs:             map[string]esast.AggSpec{"c": {ValueCount: &esast.MetricAggSpec{Field: "num"}}},
			},
		},
	})
	if err != nil {
		t.Fatalf("significant_terms BuildSearchPlan failed: %v", err)
	}
	if strings.Contains(sigPlan.AggsSQL, "_top_terms_") {
		t.Fatalf("significant_terms must not apply top-terms semi-join, got:\n%s", sigPlan.AggsSQL)
	}

	// 3. numeric terms agg tie-breaking uses TRY_CAST instead of string ordering.
	numTermsPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Size: &sizeZero,
		Aggs: map[string]esast.AggSpec{"nums": {Terms: &esast.TermsAggSpec{Field: "num"}}},
	})
	if err != nil {
		t.Fatalf("numeric terms BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(numTermsPlan.AggsSQL, "TRY_CAST(`_bucket_key` AS BIGINT) ASC") {
		t.Fatalf("expected numeric TRY_CAST BIGINT tie-breaker order, got:\n%s", numTermsPlan.AggsSQL)
	}

	// 4. multi_terms in MultiIndex mode omits per-index HAVING min_doc_count > 1 and bumps LIMIT to maxAggBuckets.
	trMulti := NewTranspiler(sc, TranspilerOptions{ES8Compat: true, MultiIndex: true})
	minDC := 5
	mtPlan, err := trMulti.BuildSearchPlan(&esast.SearchRequest{
		Size: &sizeZero,
		Aggs: map[string]esast.AggSpec{
			"mt": {MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "grp"}, {Field: "tag"}}, Size: 3, MinDocCount: &minDC}},
		},
	})
	if err != nil {
		t.Fatalf("multi_terms MultiIndex BuildSearchPlan failed: %v", err)
	}
	if strings.Contains(mtPlan.AggsSQL, "HAVING ") || strings.Contains(mtPlan.AggsSQL, "LIMIT 3") {
		t.Fatalf("multi_terms in MultiIndex mode must omit HAVING min_doc_count and not truncate to size=3, got:\n%s", mtPlan.AggsSQL)
	}
}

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

package sdkconformance_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/typedapi/core/search"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/esqlformat"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/refresh"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/sortorder"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func runRound78SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	baseCfg elasticsearch.Config,
	esClient *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()

	t.Run("Round78_01_ES_SDK_Pushdowns_AutoDate_Slice_SearchAfter_Collapse_SQL_ESQL", func(t *testing.T) {
		r78Idx := fmt.Sprintf("r78-sdk-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r78Idx).Do(context.Background())
		}()

		mapping := &types.TypeMapping{
			Properties: map[string]types.Property{
				"@timestamp": types.NewDateProperty(),
				"grp":        types.NewKeywordProperty(),
				"title":      types.NewTextProperty(),
				"score":      types.NewIntegerNumberProperty(),
			},
		}
		if _, err := typedClient.Indices.Create(r78Idx).Mappings(mapping).Do(ctx); err != nil {
			t.Fatalf("Indices.Create(%s) failed: %v", r78Idx, err)
		}
		for _, item := range []struct {
			id  string
			doc map[string]any
		}{
			{"1", map[string]any{"@timestamp": "2026-04-01T00:00:00Z", "grp": "alpha", "title": "doris hybrid search", "score": 10}},
			{"2", map[string]any{"@timestamp": "2026-04-02T00:00:00Z", "grp": "alpha", "title": "doris index", "score": 20}},
			{"3", map[string]any{"@timestamp": "2026-04-03T00:00:00Z", "grp": "beta", "title": "other engine", "score": 30}},
			{"4", map[string]any{"@timestamp": "2026-04-04T00:00:00Z", "grp": "gamma", "title": "doris engine", "score": 40}},
		} {
			if _, err := typedClient.Index(r78Idx).Id(item.id).Document(item.doc).Refresh(refresh.True).Do(ctx); err != nil {
				t.Fatalf("Index(%s/%s) failed: %v", r78Idx, item.id, err)
			}
		}

		// 1. TypedClient flat search_after with track_total_hits=true
		saRes, err := typedClient.Search().Index(r78Idx).
			Size(2).
			TrackTotalHits(true).
			Sort(types.SortOptions{SortOptions: map[string]types.FieldSort{"_id": {Order: &sortorder.Asc}}}).
			SearchAfter("1").
			Do(ctx)
		if err != nil || saRes.Hits.Total == nil || saRes.Hits.Total.Value != 4 || len(saRes.Hits.Hits) != 2 {
			t.Fatalf("TypedClient search_after failed: err=%v res=%+v", err, saRes)
		}

		// 2. TypedClient 2-phase auto_date_histogram
		adhRes, err := typedClient.Search().Index(r78Idx).
			Size(0).
			Aggregations(map[string]types.Aggregations{
				"adh": {
					AutoDateHistogram: &types.AutoDateHistogramAggregation{
						Field:   someStrPtrR78("@timestamp"),
						Buckets: someIntPtrR78(4),
					},
				},
			}).
			Do(ctx)
		if err != nil || adhRes.Aggregations["adh"] == nil {
			t.Fatalf("TypedClient auto_date_histogram failed: %v", err)
		}

		// 3. TypedClient min_score + size=0 (low threshold keeps all 3 matches; high threshold filters all out)
		msRes, err := typedClient.Search().Index(r78Idx).
			Size(0).
			MinScore(0.1).
			Query(&types.Query{Match: map[string]types.MatchQuery{"title": {Query: "doris"}}}).
			Do(ctx)
		if err != nil || msRes.Hits.Total == nil || msRes.Hits.Total.Value != 3 {
			t.Fatalf("TypedClient min_score=0.1 + size=0 failed: err=%v res=%+v", err, msRes)
		}
		msZeroRes, err := typedClient.Search().Index(r78Idx).
			Size(0).
			MinScore(5.0).
			Query(&types.Query{Match: map[string]types.MatchQuery{"title": {Query: "doris"}}}).
			Do(ctx)
		if err != nil || msZeroRes.Hits.Total == nil || msZeroRes.Hits.Total.Value != 0 {
			t.Fatalf("TypedClient min_score=5.0 + size=0 failed: err=%v res=%+v", err, msZeroRes)
		}

		// 4. TypedClient collapse with inner_hits
		colRes, err := typedClient.Search().Index(r78Idx).
			Request(&search.Request{
				Size: someIntPtrR78(2),
				Collapse: &types.FieldCollapse{
					Field: "grp",
					InnerHits: []types.InnerHits{{
						Name: someStrPtrR78("top_docs"),
						Size: someIntPtrR78(5),
					}},
				},
			}).
			Do(ctx)
		if err != nil || len(colRes.Hits.Hits) != 2 || len(colRes.Hits.Hits[0].InnerHits) == 0 {
			t.Fatalf("TypedClient collapse inner_hits failed: err=%v hits=%+v", err, colRes)
		}

		// 5. ES|QL Top-N STATS pushdown
		esqlRaw, err := typedClient.Esql.Query().Format(esqlformat.Json).Query(
			fmt.Sprintf("FROM %s | STATS cnt = COUNT(*) BY grp | SORT cnt DESC | LIMIT 1", r78Idx),
		).Do(ctx)
		if err != nil {
			t.Fatalf("Esql Top-N STATS failed: %v", err)
		}
		var esqlResp map[string]any
		if json.Unmarshal(esqlRaw, &esqlResp) != nil || len(esqlResp["values"].([]any)) != 1 {
			t.Fatalf("unexpected ES|QL Top-N response: %s", esqlRaw)
		}

		// 6. SQL OFFSET + NOT BETWEEN
		sqlResp, sErr := esClient.SQL.Query(
			strings.NewReader(fmt.Sprintf(`{"query":"SELECT score FROM %s WHERE score NOT BETWEEN 15 AND 25 ORDER BY score ASC LIMIT 2 OFFSET 1"}`, r78Idx)),
			esClient.SQL.Query.WithContext(ctx),
		)
		if sErr != nil {
			t.Fatalf("SQL Query failed: %v", sErr)
		}
		sqlBytes, _ := io.ReadAll(sqlResp.Body)
		_ = sqlResp.Body.Close()
		if sqlResp.IsError() || !strings.Contains(string(sqlBytes), "[30]") {
			t.Fatalf("expected score 30 after OFFSET 1 & NOT BETWEEN, got %s: %s", sqlResp.Status(), sqlBytes)
		}

		_ = baseCfg
		wireTransport.assertNoViolations(t, "Round78_01_ES_SDK_Pushdowns_AutoDate_Slice_SearchAfter_Collapse_SQL_ESQL")
	})

	t.Run("Round78_02_OpenSearch_SearchPipeline_LiteralHybrid_NotSkipped", func(t *testing.T) {
		srv := proxy.NewServer("es_compat", proxy.NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		srv.SetAllowTestFixtureAuth(true)
		srv.SetESDistribution("opensearch")
		srv.SetTargetESVersion("2.15.0")
		ts := httptest.NewServer(srv.Handler())
		defer func() {
			ts.Close()
			_ = srv.Close(context.Background())
		}()

		client := &http.Client{Timeout: 10 * time.Second}
		doRaw := func(method, path, body string) (int, string) {
			req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, strings.NewReader(body))
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s %s failed: %v", method, path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}

		if c, b := doRaw(http.MethodPut, "/r78_os", `{"mappings":{"properties":{"title":{"type":"text"},"old_f":{"type":"keyword"}}}}`); c != http.StatusOK {
			t.Fatalf("PUT index failed: %d %s", c, b)
		}
		if c, b := doRaw(http.MethodPost, "/r78_os/_doc/1?refresh=true", `{"title":"hybrid search test","old_f":"v1"}`); c != http.StatusCreated && c != http.StatusOK {
			t.Fatalf("index doc failed: %d %s", c, b)
		}
		if c, b := doRaw(http.MethodPut, "/_search/pipeline/r78_norm_rn", `{"response_processors":[{"rename_field":{"field":"old_f","target_field":"new_f"}}]}`); c != http.StatusOK {
			t.Fatalf("put search pipeline failed: %d %s", c, b)
		}
		if c, b := doRaw(http.MethodPost, "/r78_os/_search?search_pipeline=r78_norm_rn", `{"query":{"match":{"title":"hybrid"}}}`); c != http.StatusOK || !strings.Contains(b, `"new_f":"v1"`) {
			t.Fatalf("expected rename_field processor to run on literal hybrid query, got %d %s", c, b)
		}
	})
}

func someStrPtrR78(s string) *string { return &s }
func someIntPtrR78(i int) *int       { return &i }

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
	"strings"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/refresh"
)

func runRound79SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	baseCfg elasticsearch.Config,
	esClient *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()

	t.Run("Round79_01_ES_SDK_XOpaqueID_MSearch_TermsOrderHaving_CompositeDescAfter_RRF_LinearMinScore", func(t *testing.T) {
		r79Idx := fmt.Sprintf("r79-sdk-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r79Idx).Do(context.Background())
		}()

		_, err := typedClient.Indices.Create(r79Idx).
			Mappings(&types.TypeMapping{
				Properties: map[string]types.Property{
					"cat":   types.NewKeywordProperty(),
					"num":   types.NewLongNumberProperty(),
					"title": types.NewTextProperty(),
				},
			}).
			Do(ctx)
		if err != nil {
			t.Fatalf("TypedClient.Indices.Create(%s) failed: %v", r79Idx, err)
		}

		docs := []struct {
			id    string
			cat   string
			num   int
			title string
		}{
			{"1", "alpha", 10, "doris pushdown engine"},
			{"2", "beta", 20, "doris search composite"},
			{"3", "beta", 30, "doris rrf retriever"},
			{"4", "gamma", 5, "doris linear retriever"},
		}
		for _, d := range docs {
			_, iErr := typedClient.Index(r79Idx).Id(d.id).
				Document(map[string]any{"cat": d.cat, "num": d.num, "title": d.title}).
				Refresh(refresh.True).
				Do(ctx)
			if iErr != nil {
				t.Fatalf("index %s failed: %v", d.id, iErr)
			}
		}

		// 1. X-Opaque-Id echoed via low-level client Search with opaque header.
		res, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(r79Idx),
			esClient.Search.WithOpaqueID("sdk-r79-opaque"),
			esClient.Search.WithBody(strings.NewReader(`{
				"size": 0,
				"aggs": {
					"cats": {
						"terms": {
							"field": "cat",
							"min_doc_count": 1,
							"include": ["alpha", "beta"],
							"order": {"_key": "desc"}
						}
					},
					"comp": {
						"composite": {
							"size": 2,
							"sources": [
								{"cat": {"terms": {"field": "cat", "order": "desc"}}},
								{"num": {"terms": {"field": "num", "order": "asc"}}}
							]
						}
					}
				}
			}`)),
		)
		if err != nil {
			t.Fatalf("Search with opaque header failed: %v", err)
		}
		rawBytes, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.IsError() {
			t.Fatalf("Search error status=%s body=%s", res.Status(), rawBytes)
		}
		if gotOpaque := res.Header.Get("X-Opaque-Id"); gotOpaque != "sdk-r79-opaque" {
			t.Fatalf("expected X-Opaque-Id=sdk-r79-opaque, got %q", gotOpaque)
		}
		var searchResp map[string]any
		if err := json.Unmarshal(rawBytes, &searchResp); err != nil {
			t.Fatalf("unmarshal search resp: %v", err)
		}
		aggs := searchResp["aggregations"].(map[string]any)
		cats := aggs["cats"].(map[string]any)["buckets"].([]any)
		if len(cats) != 2 || cats[0].(map[string]any)["key"] != "beta" || cats[1].(map[string]any)["key"] != "alpha" {
			t.Fatalf("unexpected terms pushdown buckets: %v", cats)
		}

		// Composite page 2 with numeric after_key
		comp1 := aggs["comp"].(map[string]any)
		afterJSON, _ := json.Marshal(comp1["after_key"])
		cRes, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(r79Idx),
			esClient.Search.WithBody(strings.NewReader(fmt.Sprintf(`{
				"size": 0,
				"aggs": {
					"comp": {
						"composite": {
							"size": 2,
							"sources": [
								{"cat": {"terms": {"field": "cat", "order": "desc"}}},
								{"num": {"terms": {"field": "num", "order": "asc"}}}
							],
							"after": %s
						}
					}
				}
			}`, afterJSON))),
		)
		if err != nil || cRes.IsError() {
			t.Fatalf("composite page 2 failed: err=%v status=%s", err, cRes.Status())
		}
		cBytes, _ := io.ReadAll(cRes.Body)
		_ = cRes.Body.Close()
		var cResp map[string]any
		_ = json.Unmarshal(cBytes, &cResp)
		cBuckets := cResp["aggregations"].(map[string]any)["comp"].(map[string]any)["buckets"].([]any)
		if len(cBuckets) != 2 {
			t.Fatalf("expected 2 remaining composite buckets, got %v", cBuckets)
		}

		// 2. Concurrent _msearch via SDK
		msBody := strings.Join([]string{
			`{}`, `{"query":{"term":{"_id":"4"}}}`,
			`{}`, `{"query":{"term":{"_id":"1"}}}`,
			``,
		}, "\n")
		msRes, err := esClient.Msearch(
			strings.NewReader(msBody),
			esClient.Msearch.WithContext(ctx),
			esClient.Msearch.WithIndex(r79Idx),
			esClient.Msearch.WithMaxConcurrentSearches(2),
		)
		if err != nil {
			t.Fatalf("Msearch failed: %v", err)
		}
		msBytes, _ := io.ReadAll(msRes.Body)
		_ = msRes.Body.Close()
		if msRes.IsError() {
			t.Fatalf("Msearch error: %s %s", msRes.Status(), msBytes)
		}
		var msMap map[string]any
		_ = json.Unmarshal(msBytes, &msMap)
		resps := msMap["responses"].([]any)
		if len(resps) != 2 || resps[0].(map[string]any)["hits"].(map[string]any)["hits"].([]any)[0].(map[string]any)["_id"] != "4" {
			t.Fatalf("unexpected msearch ordering: %v", resps)
		}

		// 3. RRF post_filter + collapse + _score: nil, and linear retriever min_score isolation vs top-level min_score.
		rrfRes, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(r79Idx),
			esClient.Search.WithBody(strings.NewReader(`{
				"sub_searches": [
					{"query": {"match": {"title": "doris"}}},
					{"query": {"range": {"num": {"gte": 5}}}}
				],
				"rank": {
					"rrf": {
						"rank_window_size": 10
					}
				},
				"post_filter": {"term": {"cat": "beta"}},
				"collapse": {"field": "cat"}
			}`)),
		)
		if err != nil {
			t.Fatalf("RRF search failed: %v", err)
		}
		rrfBytes, _ := io.ReadAll(rrfRes.Body)
		_ = rrfRes.Body.Close()
		if rrfRes.IsError() {
			t.Fatalf("RRF error: %s %s", rrfRes.Status(), rrfBytes)
		}
		var rrfMap map[string]any
		_ = json.Unmarshal(rrfBytes, &rrfMap)
		rrfHits := rrfMap["hits"].(map[string]any)["hits"].([]any)
		if len(rrfHits) != 1 || rrfHits[0].(map[string]any)["_score"] != nil {
			t.Fatalf("expected 1 RRF collapsed/post-filtered hit with nil _score, got %v", rrfHits)
		}

		linRes, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(r79Idx),
			esClient.Search.WithBody(strings.NewReader(`{
				"retriever": {
					"linear": {
						"retrievers": [{"retriever": {"standard": {"query": {"match": {"title": "doris"}}}}}],
						"min_score": 100.0
					}
				},
				"aggs": {"by_cat": {"terms": {"field": "cat"}}}
			}`)),
		)
		if err != nil {
			t.Fatalf("Linear search failed: %v", err)
		}
		linBytes, _ := io.ReadAll(linRes.Body)
		_ = linRes.Body.Close()
		var linMap map[string]any
		_ = json.Unmarshal(linBytes, &linMap)
		if len(linMap["hits"].(map[string]any)["hits"].([]any)) != 0 ||
			len(linMap["aggregations"].(map[string]any)["by_cat"].(map[string]any)["buckets"].([]any)) == 0 {
			t.Fatalf("expected linear.min_score to filter hits while keeping aggs intact: %s", linBytes)
		}

		// Top-level min_score filters hits and aggs on standard query.
		topMinRes, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(r79Idx),
			esClient.Search.WithBody(strings.NewReader(`{
				"query": {"match": {"title": "doris"}},
				"min_score": 100.0,
				"aggs": {"by_cat": {"terms": {"field": "cat"}}}
			}`)),
		)
		if err != nil {
			t.Fatalf("Linear top-level min_score failed: %v", err)
		}
		topMinBytes, _ := io.ReadAll(topMinRes.Body)
		_ = topMinRes.Body.Close()
		var topMinMap map[string]any
		_ = json.Unmarshal(topMinBytes, &topMinMap)
		if len(topMinMap["aggregations"].(map[string]any)["by_cat"].(map[string]any)["buckets"].([]any)) != 0 {
			t.Fatalf("expected top-level min_score to filter aggs too: %s", topMinBytes)
		}

		_ = http.StatusOK
		_ = baseCfg
		wireTransport.assertNoViolations(t, "Round79_01_ES_SDK_XOpaqueID_MSearch_TermsOrderHaving_CompositeDescAfter_RRF_LinearMinScore")
	})
}

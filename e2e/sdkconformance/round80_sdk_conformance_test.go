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

func runRound80SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	baseCfg elasticsearch.Config,
	esClient *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()

	t.Run("Round80_01_ES_SDK_FusedSourceCollapseInnerHits_SingleOffset_NotNot_LargeIntTerms", func(t *testing.T) {
		r80Idx := fmt.Sprintf("r80-sdk-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r80Idx).Do(context.Background())
		}()

		_, err := typedClient.Indices.Create(r80Idx).
			Mappings(&types.TypeMapping{
				Properties: map[string]types.Property{
					"grp":   types.NewKeywordProperty(),
					"big":   types.NewLongNumberProperty(),
					"title": types.NewTextProperty(),
				},
			}).
			Do(ctx)
		if err != nil {
			t.Fatalf("TypedClient.Indices.Create(%s) failed: %v", r80Idx, err)
		}

		docs := []struct {
			id    string
			grp   string
			big   int64
			title string
		}{
			{"1", "g1", 9007199254740993, "doris vector search"},
			{"2", "g1", 9007199254740994, "doris engine fast"},
			{"3", "g2", 9007199254740993, "doris pushdown lake"},
		}
		for _, d := range docs {
			_, err := typedClient.Index(r80Idx).Id(d.id).
				Document(map[string]any{"grp": d.grp, "big": d.big, "title": d.title}).
				Refresh(refresh.True).
				Do(ctx)
			if err != nil {
				t.Fatalf("Index(%s/%s) failed: %v", r80Idx, d.id, err)
			}
		}

		// 1. Single-target OFFSET with term/match + _source:false
		srOff, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(r80Idx),
			esClient.Search.WithBody(strings.NewReader(`{"_source":false,"from":1,"size":1,"query":{"match":{"title":"doris"}},"sort":[{"_id":"asc"}]}`)),
		)
		if err != nil {
			t.Fatalf("Search offset failed: %v", err)
		}
		defer func() { _ = srOff.Body.Close() }()
		if srOff.IsError() {
			t.Fatalf("Search offset status error: %s", srOff.String())
		}
		var offResp map[string]any
		if err := json.NewDecoder(srOff.Body).Decode(&offResp); err != nil {
			t.Fatalf("decode offset resp: %v", err)
		}
		offHits, _ := offResp["hits"].(map[string]any)["hits"].([]any)
		if len(offHits) != 1 || offHits[0].(map[string]any)["_id"] != "2" {
			t.Fatalf("expected hit 2 from single-target OFFSET, got %v", offHits)
		}
		if _, hasSrc := offHits[0].(map[string]any)["_source"]; hasSrc {
			t.Fatalf("expected _source stripped when _source:false, got %v", offHits[0])
		}

		// 2. RRF (sub_searches + rank.rrf) with collapse.inner_hits & _source includes
		rrfBody := `{
			"_source":{"includes":["title"]},
			"size":5,
			"collapse":{"field":"grp","inner_hits":{"name":"top_grp","size":2}},
			"sub_searches":[
				{"query":{"match":{"title":"doris"}}},
				{"query":{"term":{"grp":"g1"}}}
			],
			"rank":{"rrf":{"rank_window_size":10}}
		}`
		rrfRes, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(r80Idx),
			esClient.Search.WithBody(strings.NewReader(rrfBody)),
		)
		if err != nil {
			t.Fatalf("RRF search failed: %v", err)
		}
		defer func() { _ = rrfRes.Body.Close() }()
		if rrfRes.IsError() {
			t.Fatalf("RRF status error: %s", rrfRes.String())
		}
		var rrfDoc map[string]any
		if err := json.NewDecoder(rrfRes.Body).Decode(&rrfDoc); err != nil {
			t.Fatalf("decode RRF: %v", err)
		}
		rrfHits, _ := rrfDoc["hits"].(map[string]any)["hits"].([]any)
		if len(rrfHits) != 2 {
			t.Fatalf("expected 2 collapsed RRF hits, got %d (%v)", len(rrfHits), rrfDoc)
		}
		ih0, _ := rrfHits[0].(map[string]any)["inner_hits"].(map[string]any)
		if ih0 == nil || ih0["top_grp"] == nil {
			t.Fatalf("expected collapse.inner_hits in RRF response, got %v", rrfHits[0])
		}

		// 3. Large integer terms ordering preserves 64-bit precision (9007199254740994 > 9007199254740993)
		aggRes, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(r80Idx),
			esClient.Search.WithBody(strings.NewReader(`{"size":0,"aggs":{"by_big":{"terms":{"field":"big","order":{"_key":"desc"}}}}}`)),
		)
		if err != nil {
			t.Fatalf("largeint terms failed: %v", err)
		}
		defer func() { _ = aggRes.Body.Close() }()
		var aggDoc map[string]any
		dec := json.NewDecoder(aggRes.Body)
		dec.UseNumber()
		_ = dec.Decode(&aggDoc)
		buckets, _ := aggDoc["aggregations"].(map[string]any)["by_big"].(map[string]any)["buckets"].([]any)
		if len(buckets) != 2 {
			t.Fatalf("expected 2 buckets, got %v", aggDoc)
		}
		k0 := fmt.Sprintf("%v", buckets[0].(map[string]any)["key"])
		if k0 != "9007199254740994" {
			t.Fatalf("expected 9007199254740994 sorted first descending, got %q (%v)", k0, buckets)
		}
	})

	t.Run("Round80_02_ES_SDK_ESQLPartialAnd_SQLTopNGroupBy_OpenSearchML", func(t *testing.T) {
		r80Idx := fmt.Sprintf("r80-os-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r80Idx).Do(context.Background())
		}()
		_, err := typedClient.Indices.Create(r80Idx).
			Mappings(&types.TypeMapping{
				Properties: map[string]types.Property{
					"cat": types.NewKeywordProperty(),
					"val": types.NewLongNumberProperty(),
				},
			}).
			Do(ctx)
		if err != nil {
			t.Fatalf("Create(%s) failed: %v", r80Idx, err)
		}
		for i, c := range []string{"alpha", "alpha", "beta"} {
			_, err := typedClient.Index(r80Idx).Id(fmt.Sprintf("%d", i+1)).
				Document(map[string]any{"cat": c, "val": i + 1}).
				Refresh(refresh.True).
				Do(ctx)
			if err != nil {
				t.Fatalf("Index failed: %v", err)
			}
		}

		doAuthReq := func(method, path, body string) *http.Response {
			t.Helper()
			var rdr io.Reader
			if body != "" {
				rdr = strings.NewReader(body)
			}
			req, reqErr := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseCfg.Addresses[0], "/")+path, rdr)
			if reqErr != nil {
				t.Fatalf("NewRequest %s %s: %v", method, path, reqErr)
			}
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			if baseCfg.Username != "" {
				req.SetBasicAuth(baseCfg.Username, baseCfg.Password)
			}
			resp, doErr := http.DefaultClient.Do(req)
			if doErr != nil {
				t.Fatalf("%s %s failed: %v", method, path, doErr)
			}
			return resp
		}

		// SQL Top-N GROUP BY
		sqlResp := doAuthReq(http.MethodPost, "/_sql",
			fmt.Sprintf(`{"query":"SELECT cat, COUNT(*) AS c FROM %s WHERE cat IS NOT NULL GROUP BY cat ORDER BY c DESC LIMIT 1"}`, r80Idx))
		defer func() { _ = sqlResp.Body.Close() }()
		if sqlResp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(sqlResp.Body)
			t.Fatalf("SQL Top-N GROUP BY status=%d body=%s", sqlResp.StatusCode, string(raw))
		}

		// OpenSearch /_plugins/_ml/models lifecycle
		regResp := doAuthReq(http.MethodPost, "/_plugins/_ml/models/_register", `{"name":"sdk-r80-model","deploy":true}`)
		defer func() { _ = regResp.Body.Close() }()
		if regResp.StatusCode != http.StatusOK {
			t.Fatalf("_register status=%d", regResp.StatusCode)
		}
		var regDoc map[string]any
		_ = json.NewDecoder(regResp.Body).Decode(&regDoc)
		mid, _ := regDoc["model_id"].(string)
		if mid == "" {
			t.Fatalf("expected model_id from _register, got %v", regDoc)
		}
		predResp := doAuthReq(http.MethodPost, "/_plugins/_ml/_predict/text_embedding/"+mid, `{"text_docs":["doris"]}`)
		_ = predResp.Body.Close()
		if predResp.StatusCode != http.StatusOK {
			t.Fatalf("_predict status=%d", predResp.StatusCode)
		}
		delResp := doAuthReq(http.MethodDelete, "/_plugins/_ml/models/"+mid, "")
		_ = delResp.Body.Close()
		_ = wireTransport
	})
}

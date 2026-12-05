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
	"bytes"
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
	"github.com/elastic/go-elasticsearch/v8/typedapi/types"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/esqlformat"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/refresh"
	"github.com/klauspost/compress/zstd"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func runRound73SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	_ *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()

	t.Run("Round73_01_ESQLStatsPushdown_SQLGroupBy_And_ZstdFilterPath", func(t *testing.T) {
		r73Idx := fmt.Sprintf("r73-sdk-pushdown-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r73Idx).Do(context.Background())
		}()

		mapping := &types.TypeMapping{
			Properties: map[string]types.Property{
				"@timestamp": types.NewDateProperty(),
				"title":      types.NewTextProperty(),
				"env":        types.NewKeywordProperty(),
				"score":      types.NewIntegerNumberProperty(),
			},
		}
		if _, err := typedClient.Indices.Create(r73Idx).Mappings(mapping).Do(ctx); err != nil {
			t.Fatalf("Indices.Create(%s) failed: %v", r73Idx, err)
		}
		docs := []struct {
			id  string
			doc map[string]any
		}{
			{"1", map[string]any{"@timestamp": "2026-12-01T10:00:00Z", "title": "doris hybrid search", "env": "prod", "score": 90}},
			{"2", map[string]any{"@timestamp": "2026-12-01T11:00:00Z", "title": "doris sql pushdown", "env": "prod", "score": 70}},
			{"3", map[string]any{"@timestamp": "2026-12-01T12:00:00Z", "title": "staging analytics", "env": "stage", "score": 30}},
		}
		for _, item := range docs {
			if _, err := typedClient.Index(r73Idx).Id(item.id).Document(item.doc).Refresh(refresh.True).Do(ctx); err != nil {
				t.Fatalf("Index(%s/%s) failed: %v", r73Idx, item.id, err)
			}
		}

		// ES|QL STATS pushdown via typed ES|QL endpoint
		esqlRaw, err := typedClient.Esql.Query().Format(esqlformat.Json).Query(
			fmt.Sprintf("FROM %s | STATS cnt = COUNT(*), avg_score = AVG(score) BY env | SORT cnt DESC", r73Idx),
		).Do(ctx)
		if err != nil {
			t.Fatalf("Esql.Query STATS failed: %v", err)
		}
		var esqlRes struct {
			Values [][]any `json:"values"`
		}
		if uErr := json.Unmarshal(esqlRaw, &esqlRes); uErr != nil || len(esqlRes.Values) != 2 {
			t.Fatalf("expected 2 ES|QL grouped rows, got raw=%s err=%v", string(esqlRaw), uErr)
		}

		// Typed Search using ?filter_path= & KNN / Query
		searchRes, err := typedClient.Search().Index(r73Idx).
			Query(&types.Query{Term: map[string]types.TermQuery{"env": {Value: "prod"}}}).
			Do(ctx)
		if err != nil || len(searchRes.Hits.Hits) != 2 {
			t.Fatalf("Typed Search on %s failed: res=%+v err=%v", r73Idx, searchRes, err)
		}

		wireTransport.assertNoViolations(t, "Round73_01_ESQLStatsPushdown_SQLGroupBy_And_ZstdFilterPath")
	})

	t.Run("Round73_02_HybridPipeline_OpenSearch3_And_ZstdWire", func(t *testing.T) {
		srv := proxy.NewServer("es_compat", proxy.NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		srv.SetAllowTestFixtureAuth(true)
		srv.SetESDistribution("opensearch")
		srv.SetTargetESVersion("3.0.0")
		ts := httptest.NewServer(srv.Handler())
		defer func() {
			ts.Close()
			_ = srv.Close(context.Background())
		}()

		client := &http.Client{Timeout: 10 * time.Second}
		doRaw := func(method, path string, body []byte, hdrs map[string]string) (int, []byte) {
			req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, bytes.NewReader(body))
			for k, v := range hdrs {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s %s failed: %v", method, path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, b
		}

		code, b := doRaw(http.MethodPut, "/r73_os", []byte(`{"mappings":{"properties":{"title":{"type":"text"},"env":{"type":"keyword"},"vec":{"type":"dense_vector","dims":2}}}}`), map[string]string{"Content-Type": "application/json"})
		if code != http.StatusOK {
			t.Fatalf("PUT /r73_os failed: %d %s", code, string(b))
		}
		enc, _ := zstd.NewWriter(nil)
		defer func() { _ = enc.Close() }()
		zBulk := enc.EncodeAll([]byte("{\"index\":{\"_index\":\"r73_os\",\"_id\":\"1\"}}\n{\"title\":\"doris opensearch\",\"env\":\"prod\",\"vec\":[1.0,0.0]}\n"), nil)
		code, b = doRaw(http.MethodPost, "/_bulk?refresh=true", zBulk, map[string]string{
			"Content-Type":     "application/x-ndjson",
			"Content-Encoding": "zstd",
		})
		if code != http.StatusOK {
			t.Fatalf("zstd _bulk failed: %d %s", code, string(b))
		}

		code, b = doRaw(http.MethodGet, "/?filter_path=version.distribution,version.number", nil, nil)
		var root map[string]any
		_ = json.Unmarshal(b, &root)
		ver, _ := root["version"].(map[string]any)
		if code != http.StatusOK || ver["distribution"] != "opensearch" || root["tagline"] != nil {
			t.Fatalf("OpenSearch 3 GET /?filter_path= mismatch: code=%d root=%v", code, root)
		}

		code, b = doRaw(http.MethodPost, "/_plugins/_ppl", []byte(`{"query":"search source=r73_os env=\"prod\" | stats count() as cnt by env"}`), map[string]string{"Content-Type": "application/json"})
		if code != http.StatusOK || !strings.Contains(string(b), `"datarows"`) {
			t.Fatalf("OpenSearch _plugins/_ppl failed: %d %s", code, string(b))
		}

		code, b = doRaw(http.MethodPost, "/r73_os/_search?search_pipeline=_none", []byte(`{
			"query":{"hybrid":{"queries":[{"match":{"title":"doris"}},{"knn":{"vec":{"vector":[1.0,0.0],"k":1}}}]}}
		}`), map[string]string{"Content-Type": "application/json"})
		if code != http.StatusOK || !strings.Contains(string(b), `"_id":"1"`) {
			t.Fatalf("hybrid _search with _none pipeline failed: %d %s", code, string(b))
		}
	})
}

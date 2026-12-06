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
	"encoding/csv"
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

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func runRound74SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	baseCfg elasticsearch.Config,
	esClient *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()

	t.Run("Round74_01_ES_SDK_SQL_Histogram_Offset_CSV_And_ESQL_Bucket", func(t *testing.T) {
		r74Idx := fmt.Sprintf("r74-sdk-sql-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r74Idx).Do(context.Background())
		}()

		mapping := &types.TypeMapping{
			Properties: map[string]types.Property{
				"@timestamp": types.NewDateProperty(),
				"title":      types.NewTextProperty(),
				"note":       types.NewKeywordProperty(),
				"price":      types.NewIntegerNumberProperty(),
			},
		}
		if _, err := typedClient.Indices.Create(r74Idx).Mappings(mapping).Do(ctx); err != nil {
			t.Fatalf("Indices.Create(%s) failed: %v", r74Idx, err)
		}
		for _, item := range []struct {
			id  string
			doc map[string]any
		}{
			{"1", map[string]any{"@timestamp": "2026-01-15T10:05:00Z", "title": "alpha", "note": `quote "x", y`, "price": 12}},
			{"2", map[string]any{"@timestamp": "2026-01-15T10:45:00Z", "title": "beta", "note": "plain", "price": 18}},
			{"3", map[string]any{"@timestamp": "2026-02-01T11:15:00Z", "title": "gamma", "note": "third", "price": 25}},
		} {
			if _, err := typedClient.Index(r74Idx).Id(item.id).Document(item.doc).Refresh(refresh.True).Do(ctx); err != nil {
				t.Fatalf("Index(%s/%s) failed: %v", r74Idx, item.id, err)
			}
		}

		// ES|QL BUCKET pushdown via official typed client
		esqlRaw, err := typedClient.Esql.Query().Format(esqlformat.Json).Query(
			fmt.Sprintf("FROM %s | STATS cnt = COUNT(*) BY h = BUCKET(@timestamp, 1 hour) | SORT h ASC", r74Idx),
		).Do(ctx)
		if err != nil {
			t.Fatalf("Esql.Query BUCKET failed: %v", err)
		}
		if !strings.Contains(string(esqlRaw), "2026-01-15T10:00:00.000Z") {
			t.Fatalf("expected ISO-8601 BUCKET timestamp, got %s", string(esqlRaw))
		}

		// SQL HISTOGRAM + GROUP BY alias via official SQL.Query client
		sqlRes, err := esClient.SQL.Query(
			strings.NewReader(fmt.Sprintf(
				`{"query":"SELECT HISTOGRAM(price, 10) AS pbucket, COUNT(*) AS cnt FROM %s GROUP BY pbucket ORDER BY pbucket ASC"}`,
				r74Idx,
			)),
			esClient.SQL.Query.WithContext(ctx),
		)
		if err != nil {
			t.Fatalf("SQL.Query HISTOGRAM failed: %v", err)
		}
		sqlBytes, _ := io.ReadAll(sqlRes.Body)
		_ = sqlRes.Body.Close()
		if sqlRes.IsError() || !strings.Contains(string(sqlBytes), `"pbucket"`) {
			t.Fatalf("SQL.Query HISTOGRAM response mismatch: status=%s body=%s", sqlRes.Status(), string(sqlBytes))
		}

		// SQL OFFSET + FETCH FIRST (JSON wire-validated) via official SQL.Query client
		offRes, err := esClient.SQL.Query(
			strings.NewReader(fmt.Sprintf(
				`{"query":"SELECT note FROM %s ORDER BY price ASC OFFSET 0 ROWS FETCH FIRST 1 ROW ONLY"}`,
				r74Idx,
			)),
			esClient.SQL.Query.WithContext(ctx),
		)
		if err != nil {
			t.Fatalf("SQL.Query OFFSET+FETCH failed: %v", err)
		}
		offBytes, _ := io.ReadAll(offRes.Body)
		_ = offRes.Body.Close()
		if offRes.IsError() || !strings.Contains(string(offBytes), `"rows"`) {
			t.Fatalf("SQL.Query OFFSET+FETCH failed: status=%s body=%s", offRes.Status(), string(offBytes))
		}

		// SQL CSV RFC-4180 validation (non-JSON body checked outside schema.json JSON validator)
		baseURL := strings.TrimRight(baseCfg.Addresses[0], "/")
		csvReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/_sql?format=csv", strings.NewReader(fmt.Sprintf(
			`{"query":"SELECT note FROM %s ORDER BY price ASC OFFSET 0 ROWS FETCH FIRST 1 ROW ONLY"}`,
			r74Idx,
		)))
		csvReq.Header.Set("Content-Type", "application/json")
		if baseCfg.Username != "" || baseCfg.Password != "" {
			csvReq.SetBasicAuth(baseCfg.Username, baseCfg.Password)
		}
		csvResp, err := (&http.Client{Timeout: 10 * time.Second}).Do(csvReq)
		if err != nil {
			t.Fatalf("SQL CSV HTTP request failed: %v", err)
		}
		csvBytes, _ := io.ReadAll(csvResp.Body)
		_ = csvResp.Body.Close()
		rows, csvErr := csv.NewReader(strings.NewReader(string(csvBytes))).ReadAll()
		if csvResp.StatusCode != http.StatusOK || csvErr != nil || len(rows) != 2 || rows[1][0] != `quote "x", y` {
			t.Fatalf("expected valid RFC-4180 CSV row, status=%d err=%v rows=%#v raw=%q", csvResp.StatusCode, csvErr, rows, string(csvBytes))
		}

		wireTransport.assertNoViolations(t, "Round74_01_ES_SDK_SQL_Histogram_Offset_CSV_And_ESQL_Bucket")
	})

	t.Run("Round74_02_OpenSearch_Neural_RuleRetriever_PPL_And_Plugins", func(t *testing.T) {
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

		if code, body := doRaw(http.MethodPut, "/r74_os_sdk", `{"mappings":{"properties":{"category":{"type":"keyword"},"vec":{"type":"dense_vector","dims":2}}}}`); code != http.StatusOK {
			t.Fatalf("PUT index failed: %d %s", code, body)
		}
		if code, body := doRaw(http.MethodPut, "/_inference/text_embedding/r74-emb", `{"service":"test_service","service_settings":{"dimensions":2}}`); code != http.StatusOK {
			t.Fatalf("PUT _inference failed: %d %s", code, body)
		}
		if code, body := doRaw(http.MethodPost, "/r74_os_sdk/_doc/1?refresh=true", `{"category":"books","vec":[1.0,0.0]}`); code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index doc failed: %d %s", code, body)
		}
		if code, body := doRaw(http.MethodPost, "/r74_os_sdk/_search", `{"query":{"neural":{"vec":{"query_text":"doris","model_id":"r74-emb","k":1}}}}`); code != http.StatusOK || !strings.Contains(body, `"_id":"1"`) {
			t.Fatalf("neural search failed: %d %s", code, body)
		}
		if code, body := doRaw(http.MethodPost, "/_plugins/_ppl", `{"query":"search source=r74_os_sdk | dedup category | stats dc(category) as cats"}`); code != http.StatusOK || !strings.Contains(body, `"cats"`) {
			t.Fatalf("PPL dedup + dc failed: %d %s", code, body)
		}
		if code, body := doRaw(http.MethodGet, "/_plugins/_security/dashboardsinfo", ""); code != http.StatusOK || !strings.Contains(body, "multitenancy_enabled") {
			t.Fatalf("dashboardsinfo failed: %d %s", code, body)
		}
		code, catBody := doRaw(http.MethodGet, "/_cat/plugins?format=json", "")
		var plugins []map[string]any
		if code != http.StatusOK || json.Unmarshal([]byte(catBody), &plugins) != nil || len(plugins) == 0 {
			t.Fatalf("_cat/plugins failed: %d %s", code, catBody)
		}
	})
}

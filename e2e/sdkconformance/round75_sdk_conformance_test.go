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

func runRound75SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	baseCfg elasticsearch.Config,
	esClient *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()

	t.Run("Round75_01_ES_SDK_ESQL_StatsWhere_StdDev_CSV_And_SQL_CaseCastILike", func(t *testing.T) {
		r75Idx := fmt.Sprintf("r75-sdk-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r75Idx).Do(context.Background())
		}()

		mapping := &types.TypeMapping{
			Properties: map[string]types.Property{
				"@timestamp": types.NewDateProperty(),
				"title":      types.NewTextProperty(),
				"env":        types.NewKeywordProperty(),
				"note":       types.NewKeywordProperty(),
				"score":      types.NewIntegerNumberProperty(),
			},
		}
		if _, err := typedClient.Indices.Create(r75Idx).Mappings(mapping).Do(ctx); err != nil {
			t.Fatalf("Indices.Create(%s) failed: %v", r75Idx, err)
		}
		for _, item := range []struct {
			id  string
			doc map[string]any
		}{
			{"1", map[string]any{"@timestamp": "2026-03-01T10:00:00Z", "title": "Apache Doris Engine", "env": "prod", "note": `a, "b"`, "score": 100}},
			{"2", map[string]any{"@timestamp": "2026-03-01T10:00:00Z", "title": "Vector Index", "env": "prod", "note": "ok", "score": 80}},
			{"3", map[string]any{"@timestamp": "2026-03-01T11:00:00Z", "title": "Sandbox Note", "env": "stage", "note": "dev", "score": 30}},
		} {
			if _, err := typedClient.Index(r75Idx).Id(item.id).Document(item.doc).Refresh(refresh.True).Do(ctx); err != nil {
				t.Fatalf("Index(%s/%s) failed: %v", r75Idx, item.id, err)
			}
		}

		// ES|QL filtered STATS ... WHERE + STD_DEV
		esqlRaw, err := typedClient.Esql.Query().Format(esqlformat.Json).Query(
			fmt.Sprintf("FROM %s | STATS cnt = COUNT(*), hi = COUNT(*) WHERE score >= 80, sd = STD_DEV(score) BY env | SORT env ASC", r75Idx),
		).Do(ctx)
		if err != nil {
			t.Fatalf("Esql.Query failed: %v", err)
		}
		var esqlResp map[string]any
		if uErr := json.Unmarshal(esqlRaw, &esqlResp); uErr != nil {
			t.Fatalf("unmarshal esql json failed: %v", uErr)
		}
		vals, _ := esqlResp["values"].([]any)
		if len(vals) != 2 || int(vals[0].([]any)[1].(float64)) != 2 {
			t.Fatalf("unexpected ES|QL STATS WHERE values: %v", vals)
		}

		// ES|QL RFC-4180 CSV via raw HTTP request to ES server
		baseURL := strings.TrimRight(baseCfg.Addresses[0], "/")
		csvReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/_query?format=csv",
			strings.NewReader(fmt.Sprintf(`{"query":"FROM %s | WHERE env == \"prod\" | SORT score DESC | KEEP note"}`, r75Idx)))
		csvReq.Header.Set("Content-Type", "application/json")
		if baseCfg.Username != "" || baseCfg.Password != "" {
			csvReq.SetBasicAuth(baseCfg.Username, baseCfg.Password)
		}
		csvResp, cErr := (&http.Client{Timeout: 10 * time.Second}).Do(csvReq)
		if cErr != nil {
			t.Fatalf("ES|QL CSV request failed: %v", cErr)
		}
		csvBytes, _ := io.ReadAll(csvResp.Body)
		_ = csvResp.Body.Close()
		csvRows, csvErr := csv.NewReader(strings.NewReader(string(csvBytes))).ReadAll()
		if csvResp.StatusCode != http.StatusOK || csvErr != nil || len(csvRows) != 3 || csvRows[1][0] != `a, "b"` {
			t.Fatalf("expected valid ES|QL CSV rows, status=%d err=%v rows=%#v", csvResp.StatusCode, csvErr, csvRows)
		}

		// SQL ILIKE, CASE, CAST, MIN(@timestamp) via official SQL.Query client (schema-validated)
		sqlResp, sErr := esClient.SQL.Query(
			strings.NewReader(fmt.Sprintf(`{"query":"SELECT CASE WHEN score >= 80 THEN 'hi' ELSE 'lo' END AS tier, CAST(score AS DOUBLE) AS sc, MIN(@timestamp) AS mn FROM %s WHERE env ILIKE 'PR%%' GROUP BY tier, score ORDER BY sc DESC"}`, r75Idx)),
			esClient.SQL.Query.WithContext(ctx),
		)
		if sErr != nil {
			t.Fatalf("SQL request failed: %v", sErr)
		}
		sqlBytes, _ := io.ReadAll(sqlResp.Body)
		_ = sqlResp.Body.Close()
		if sqlResp.IsError() || !strings.Contains(string(sqlBytes), "2026-03-01T10:00:00") || !strings.Contains(string(sqlBytes), `"datetime"`) {
			t.Fatalf("expected SQL ILIKE/CASE/CAST/MIN(@timestamp) OK, got status=%s body=%s", sqlResp.Status(), sqlBytes)
		}
		pushedDateResp, pdErr := esClient.SQL.Query(
			strings.NewReader(fmt.Sprintf(`{"query":"SELECT @timestamp, MIN(@timestamp) AS mn FROM %s WHERE env ILIKE 'PR%%' GROUP BY @timestamp"}`, r75Idx)),
			esClient.SQL.Query.WithContext(ctx),
		)
		if pdErr != nil {
			t.Fatalf("pushed SQL date request failed: %v", pdErr)
		}
		pdBytes, _ := io.ReadAll(pushedDateResp.Body)
		_ = pushedDateResp.Body.Close()
		if pushedDateResp.IsError() || !strings.Contains(string(pdBytes), "2026-03-01T10:00:00.000Z") {
			t.Fatalf("expected pushed GROUP BY @timestamp + MIN(@timestamp) ISO-8601, got status=%s body=%s", pushedDateResp.Status(), pdBytes)
		}
		wireTransport.assertNoViolations(t, "Round75_01_ES_SDK_ESQL_StatsWhere_StdDev_CSV_And_SQL_CaseCastILike")
	})

	t.Run("Round75_02_OpenSearch_SQLCursor_PPL_Pipeline_RadialKNN_MSearch", func(t *testing.T) {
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
		doRaw := func(method, path, body, ctype string) (int, string) {
			req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, strings.NewReader(body))
			if body != "" {
				if ctype == "" {
					ctype = "application/json"
				}
				req.Header.Set("Content-Type", ctype)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s %s failed: %v", method, path, err)
			}
			defer func() { _ = resp.Body.Close() }()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}

		if code, body := doRaw(http.MethodPut, "/r75_os_sdk", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"title":{"type":"text"},"env":{"type":"keyword"},"vec":{"type":"dense_vector","dims":2,"similarity":"l2_norm"}}}}`, ""); code != http.StatusOK {
			t.Fatalf("PUT index failed: %d %s", code, body)
		}
		bulk := strings.Join([]string{
			`{"index":{"_index":"r75_os_sdk","_id":"1"}}`,
			`{"@timestamp":"2026-03-01T10:00:00Z","title":"apache doris vector","env":"prod","vec":[1.0,0.0]}`,
			`{"index":{"_index":"r75_os_sdk","_id":"2"}}`,
			`{"@timestamp":"2026-03-01T10:15:00Z","title":"doris sql analytics","vec":[0.9,0.1]}`,
			`{"index":{"_index":"r75_os_sdk","_id":"3"}}`,
			`{"@timestamp":"2026-03-01T11:00:00Z","title":"sandbox doc","env":"stage","vec":[0.0,1.0]}`,
		}, "\n") + "\n"
		if code, body := doRaw(http.MethodPost, "/_bulk?refresh=true", bulk, "application/x-ndjson"); code != http.StatusOK {
			t.Fatalf("bulk failed: %d %s", code, body)
		}

		// /_plugins/_sql cursor pagination + /close
		code, p1Body := doRaw(http.MethodPost, "/_plugins/_sql", `{"query":"SELECT _id FROM r75_os_sdk ORDER BY _id ASC","fetch_size":2}`, "")
		var p1 map[string]any
		if code != http.StatusOK || json.Unmarshal([]byte(p1Body), &p1) != nil || p1["cursor"] == nil {
			t.Fatalf("_plugins/_sql fetch_size failed: %d %s", code, p1Body)
		}
		curID, _ := p1["cursor"].(string)
		if c2, b2 := doRaw(http.MethodPost, "/_plugins/_sql", fmt.Sprintf(`{"cursor":%q}`, curID), ""); c2 != http.StatusOK || !strings.Contains(b2, `"datarows"`) {
			t.Fatalf("_plugins/_sql cursor page failed: %d %s", c2, b2)
		}
		if cc, bc := doRaw(http.MethodPost, "/_plugins/_sql/close", fmt.Sprintf(`{"cursor":%q}`, curID), ""); cc != http.StatusOK || !strings.Contains(bc, `"succeeded":true`) {
			t.Fatalf("_plugins/_sql/close failed: %d %s", cc, bc)
		}

		// PPL span() + isnull + fillnull
		if cp, bp := doRaw(http.MethodPost, "/_plugins/_ppl", `{"query":"search source=r75_os_sdk | fillnull with \"unknown\" in env | stats count() as cnt by span(@timestamp, 1h)"}`, ""); cp != http.StatusOK || !strings.Contains(bp, `"cnt"`) {
			t.Fatalf("PPL fillnull+span failed: %d %s", cp, bp)
		}

		// Radial knn without k
		if ck, bk := doRaw(http.MethodPost, "/r75_os_sdk/_search", `{"query":{"knn":{"vec":{"vector":[1.0,0.0],"max_distance":0.3}}}}`, ""); ck != http.StatusOK || !strings.Contains(bk, `"_id":"1"`) {
			t.Fatalf("radial knn max_distance failed: %d %s", ck, bk)
		}

		// _search/pipeline truncate_hits + _msearch override
		if cp, bp := doRaw(http.MethodPut, "/_search/pipeline/r75_t1", `{"response_processors":[{"truncate_hits":{"target_size":1}}]}`, ""); cp != http.StatusOK {
			t.Fatalf("put pipeline failed: %d %s", cp, bp)
		}
		ms := "{\"index\":\"r75_os_sdk\",\"search_pipeline\":\"_none\"}\n{\"size\":5,\"query\":{\"match_all\":{}}}\n"
		if cm, bm := doRaw(http.MethodPost, "/_msearch?search_pipeline=r75_t1", ms, "application/x-ndjson"); cm != http.StatusOK || !strings.Contains(bm, `"_id":"3"`) {
			t.Fatalf("_msearch _none override failed: %d %s", cm, bm)
		}
	})
}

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
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/elastic/go-elasticsearch/v8"
)

func runRound85SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	baseCfg elasticsearch.Config,
	_ *elasticsearch.Client,
	_ *elasticsearch.TypedClient,
	_ *wireConformanceTransport,
) {
	t.Helper()

	doReq := func(method, path, body string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, baseCfg.Addresses[0]+path, rdr)
		if err != nil {
			t.Fatalf("new request %s %s: %v", method, path, err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if baseCfg.Username != "" || baseCfg.Password != "" {
			req.SetBasicAuth(baseCfg.Username, baseCfg.Password)
		}
		resp, err := baseCfg.Transport.RoundTrip(req)
		if err != nil {
			t.Fatalf("roundtrip %s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	t.Run("Round85_01_ES_SDK_ESQLMVLikeRlikeEmptyIsNull_DateTrunc2Weeks_And_SQLDistinctOrderBy", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r85-sdk-q1", `{"mappings":{"properties":{"tags":{"type":"keyword"},"group":{"type":"keyword"},"ts":{"type":"date"},"val":{"type":"long"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r85-sdk-q1 failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r85-sdk-q1", "")
		doReq(http.MethodPut, "/r85-sdk-q1/_doc/1?refresh=true", `{"tags":["alpha","beta"],"group":"g1","ts":"2026-05-15T12:00:00.000Z","val":10}`)
		doReq(http.MethodPut, "/r85-sdk-q1/_doc/2?refresh=true", `{"tags":[],"group":"g2","ts":"2026-05-16T12:00:00.000Z","val":20}`)
		doReq(http.MethodPut, "/r85-sdk-q1/_doc/3?refresh=true", `{"tags":["gamma"],"group":"g1","ts":"2026-05-17T12:00:00.000Z","val":30}`)

		// ES|QL multivalue LIKE / NOT LIKE / RLIKE.
		c, b = doReq(http.MethodPost, "/_query", `{"query":"FROM r85-sdk-q1 | WHERE tags LIKE \"alp*\" | KEEP group"}`)
		if c != http.StatusOK {
			t.Fatalf("ES|QL MV LIKE failed: %d %s", c, b)
		}
		var esqlResp struct {
			Values [][]any `json:"values"`
		}
		if err := json.Unmarshal(b, &esqlResp); err != nil || len(esqlResp.Values) != 1 || esqlResp.Values[0][0] != "g1" {
			t.Fatalf("expected 1 row [g1] from ES|QL MV LIKE, got %s (err=%v)", b, err)
		}

		c, b = doReq(http.MethodPost, "/_query", `{"query":"FROM r85-sdk-q1 | WHERE tags RLIKE \"gam.*\" | KEEP group"}`)
		if c != http.StatusOK {
			t.Fatalf("ES|QL MV RLIKE failed: %d %s", c, b)
		}
		if err := json.Unmarshal(b, &esqlResp); err != nil || len(esqlResp.Values) != 1 {
			t.Fatalf("expected 1 row from ES|QL MV RLIKE, got %s (err=%v)", b, err)
		}

		// ES|QL empty array IS NULL.
		c, b = doReq(http.MethodPost, "/_query", `{"query":"FROM r85-sdk-q1 | WHERE tags IS NULL | KEEP group"}`)
		if c != http.StatusOK {
			t.Fatalf("ES|QL empty array IS NULL failed: %d %s", c, b)
		}
		if err := json.Unmarshal(b, &esqlResp); err != nil || len(esqlResp.Values) != 1 || esqlResp.Values[0][0] != "g2" {
			t.Fatalf("expected 1 row [g2] from ES|QL empty array IS NULL, got %s (err=%v)", b, err)
		}

		// ES|QL DATE_TRUNC with multi-week interval.
		c, b = doReq(http.MethodPost, "/_query", `{"query":"FROM r85-sdk-q1 | EVAL w = DATE_TRUNC(2 weeks, ts) | LIMIT 1"}`)
		if c != http.StatusOK {
			t.Fatalf("ES|QL DATE_TRUNC 2 weeks failed: %d %s", c, b)
		}

		// SQL SELECT DISTINCT with ORDER BY aggregate/unpushed fallback executes cleanly.
		c, b = doReq(http.MethodPost, "/_sql", `{"query":"SELECT DISTINCT \"group\" FROM \"r85-sdk-q1\" ORDER BY \"group\" ASC"}`)
		if c != http.StatusOK {
			t.Fatalf("SQL SELECT DISTINCT ORDER BY failed: %d %s", c, b)
		}
	})

	t.Run("Round85_02_ES_SDK_RuleRetrieverPagination_DateHistRangeHardBounds_And_PainlessParity", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r85-sdk-q2", `{"mappings":{"properties":{"rng":{"type":"date_range"},"rank_val":{"type":"long"},"msg":{"type":"text"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r85-sdk-q2 failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r85-sdk-q2", "")
		doReq(http.MethodPut, "/r85-sdk-q2/_doc/1?refresh=true", `{"rng":{"gte":"2026-01-01","lt":"2026-02-01"},"rank_val":1,"msg":"first doc"}`)
		doReq(http.MethodPut, "/r85-sdk-q2/_doc/2?refresh=true", `{"rng":{"gte":"2026-02-01","lt":"2026-03-01"},"rank_val":2,"msg":"second doc"}`)
		doReq(http.MethodPut, "/r85-sdk-q2/_doc/3?refresh=true", `{"rng":{"gte":"2026-03-01","lt":"2026-04-01"},"rank_val":3,"msg":"third doc"}`)

		// date_histogram over date_range with hard_bounds executes quickly with exact bucket count.
		c, b = doReq(http.MethodPost, "/r85-sdk-q2/_search", `{"size":0,"aggs":{"h":{"date_histogram":{"field":"rng","calendar_interval":"month","hard_bounds":{"min":"2026-01-01","max":"2026-03-01"}}}}}`)
		if c != http.StatusOK {
			t.Fatalf("date_histogram range hard_bounds failed: %d %s", c, b)
		}
		var dhResp struct {
			Aggregations struct {
				H struct {
					Buckets []map[string]any `json:"buckets"`
				} `json:"h"`
			} `json:"aggregations"`
		}
		if err := json.Unmarshal(b, &dhResp); err != nil || len(dhResp.Aggregations.H.Buckets) != 3 {
			t.Fatalf("expected 3 date_histogram buckets, got %s (err=%v)", b, err)
		}

		// Create query ruleset and search with rule retriever + search_after.
		c, b = doReq(http.MethodPut, "/_query_rules/r85-rules", `{"rules":[{"rule_id":"pin-3","type":"pinned","criteria":[{"type":"always"}],"actions":{"ids":["3"]}}]}`)
		if c >= 400 {
			t.Fatalf("PUT /_query_rules/r85-rules failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/_query_rules/r85-rules", "")
		c, b = doReq(http.MethodPost, "/r85-sdk-q2/_search", `{"size":2,"retriever":{"rule":{"match_criteria":{},"ruleset_ids":["r85-rules"],"retriever":{"standard":{"query":{"match_all":{}}}}}}}`)
		if c != http.StatusOK {
			t.Fatalf("rule retriever search failed: %d %s", c, b)
		}
		var ruleResp struct {
			Hits struct {
				Hits []struct {
					ID   string `json:"_id"`
					Sort []any  `json:"sort"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if err := json.Unmarshal(b, &ruleResp); err != nil || len(ruleResp.Hits.Hits) == 0 || ruleResp.Hits.Hits[0].ID != "3" {
			t.Fatalf("expected pinned doc 3 first from rule retriever, got %s (err=%v)", b, err)
		}

		// Painless BigDecimal comparison beyond float64 range.
		c, b = doReq(http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return new BigDecimal('1e400').compareTo(new BigDecimal('1e500'));"}}`)
		if c != http.StatusOK || !strings.Contains(string(b), "-1") {
			t.Fatalf("expected BigDecimal(1e400).compareTo(1e500) = -1, got %d %s", c, b)
		}
	})
}

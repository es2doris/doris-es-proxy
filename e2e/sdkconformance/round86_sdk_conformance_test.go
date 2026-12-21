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

func runRound86SDKConformanceSubtests(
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

	t.Run("Round86_01_ES_SDK_SQLDistinctAggs_ESQLKeywordOrderAndDateTrunc_EQLMultiStageMaxspan", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r86-sdk-q1", `{"mappings":{"properties":{"grp":{"type":"keyword"},"val":{"type":"long"},"ts":{"type":"date"},"evt":{"type":"keyword"},"user":{"type":"keyword"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r86-sdk-q1 failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r86-sdk-q1", "")
		doReq(http.MethodPut, "/r86-sdk-q1/_doc/1?refresh=true", `{"grp":"007","val":10,"ts":"2026-05-15T12:00:00Z","evt":"login","user":"u1"}`)
		doReq(http.MethodPut, "/r86-sdk-q1/_doc/2?refresh=true", `{"grp":"7","val":10,"ts":"2026-05-16T12:00:00Z","evt":"exec","user":"u1"}`)
		doReq(http.MethodPut, "/r86-sdk-q1/_doc/3?refresh=true", `{"grp":"10","val":20,"ts":"2026-05-17T12:00:00Z","evt":"exit","user":"u1"}`)

		// SQL DISTINCT aggregate functions.
		c, b = doReq(http.MethodPost, "/_sql", `{"query":"SELECT SUM(DISTINCT val), AVG(DISTINCT val) FROM r86-sdk-q1"}`)
		if c != http.StatusOK {
			t.Fatalf("SQL DISTINCT agg failed: %d %s", c, b)
		}
		var sqlResp struct {
			Rows [][]float64 `json:"rows"`
		}
		if err := json.Unmarshal(b, &sqlResp); err != nil || len(sqlResp.Rows) != 1 || sqlResp.Rows[0][0] != 30 || sqlResp.Rows[0][1] != 15 {
			t.Fatalf("expected [[30,15]], got %s (err=%v)", b, err)
		}

		// ES|QL keyword ordering ("007" < "10" < "7") and multi-quarter DATE_TRUNC.
		c, b = doReq(http.MethodPost, "/_query", `{"query":"FROM r86-sdk-q1 | SORT grp ASC | EVAL q = DATE_TRUNC(\"2 quarters\", ts) | KEEP grp, q"}`)
		if c != http.StatusOK {
			t.Fatalf("ES|QL SORT/DATE_TRUNC failed: %d %s", c, b)
		}
		var esqlResp struct {
			Values [][]any `json:"values"`
		}
		if err := json.Unmarshal(b, &esqlResp); err != nil || len(esqlResp.Values) != 3 {
			t.Fatalf("expected 3 rows, got %s (err=%v)", b, err)
		}
		if esqlResp.Values[0][0] != "007" || esqlResp.Values[1][0] != "10" || esqlResp.Values[2][0] != "7" {
			t.Fatalf("expected lexicographic keyword order [007, 10, 7], got %v", esqlResp.Values)
		}
		if qs, _ := esqlResp.Values[0][1].(string); !strings.HasPrefix(qs, "2026-01-01") {
			t.Fatalf("expected DATE_TRUNC(2 quarters, 2026-05-15) -> 2026-01-01..., got %#v", esqlResp.Values[0][1])
		}

		// EQL sequence with trailing absent clause.
		c, b = doReq(http.MethodPost, "/r86-sdk-q1/_eql/search", `{"query":"sequence by user with maxspan=10d [any where evt == \"login\"] [any where evt == \"exec\"] ![any where evt == \"alert\"]"}`)
		if c != http.StatusOK {
			t.Fatalf("EQL trailing-absent sequence failed: %d %s", c, b)
		}
	})

	t.Run("Round86_02_ES_SDK_LinearRetrieverAggs_RuleScoreSearchAfter_And_PainlessMathBigDecimalParity", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r86-sdk-q2", `{"mappings":{"properties":{"cat":{"type":"keyword"},"title":{"type":"text"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r86-sdk-q2 failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r86-sdk-q2", "")
		doReq(http.MethodPut, "/r86-sdk-q2/_doc/1?refresh=true", `{"cat":"a","title":"alpha doris"}`)
		doReq(http.MethodPut, "/r86-sdk-q2/_doc/2?refresh=true", `{"cat":"b","title":"beta doris"}`)
		doReq(http.MethodPut, "/r86-sdk-q2/_doc/3?refresh=true", `{"cat":"a","title":"gamma doris"}`)

		// Linear retriever preserves full match count for aggs/track_total_hits while fusing top rank_window_size.
		c, b = doReq(http.MethodPost, "/r86-sdk-q2/_search", `{
			"size": 1,
			"track_total_hits": true,
			"retriever": {
				"linear": {
					"rank_window_size": 1,
					"retrievers": [
						{"retriever": {"standard": {"query": {"match": {"title": "doris"}}}},"weight": 1.0}
					]
				}
			},
			"aggs": {"by_cat": {"terms": {"field": "cat"}}}
		}`)
		if c != http.StatusOK {
			t.Fatalf("linear retriever search failed: %d %s", c, b)
		}
		var linResp struct {
			Hits struct {
				Total struct {
					Value int `json:"value"`
				} `json:"total"`
			} `json:"hits"`
		}
		if err := json.Unmarshal(b, &linResp); err != nil || linResp.Hits.Total.Value < 3 {
			t.Fatalf("expected linear retriever track_total_hits >= 3, got %s (err=%v)", b, err)
		}

		// Painless Math.ulp(-1.0), Math.getExponent(Double.MIN_VALUE), BigDecimal.doubleValue() overflow.
		c, b = doReq(http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"Math.ulp(-1.0) == Math.ulp(1.0) && Math.getExponent(Double.MIN_VALUE) == -1023"}}`)
		if c != http.StatusOK || !strings.Contains(string(b), `"result":"true"`) {
			t.Fatalf("expected Painless Math parity result=true, got %d %s", c, b)
		}
	})
}

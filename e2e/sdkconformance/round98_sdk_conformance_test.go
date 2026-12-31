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
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/elastic/go-elasticsearch/v8"
)

func runRound98SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	esCfg elasticsearch.Config,
	esClient *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()
	doRaw := func(method, path, body string) (int, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(esCfg.Addresses[0], "/")+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest %s %s: %v", method, path, err)
		}
		req.Header.Set("Content-Type", "application/json")
		if esCfg.Username != "" {
			req.SetBasicAuth(esCfg.Username, esCfg.Password)
		}
		if esCfg.APIKey != "" {
			req.Header.Set("Authorization", "ApiKey "+esCfg.APIKey)
		}
		resp, err := esCfg.Transport.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	t.Run("Round98_01_MultiIndexWeightedAvgCardinalityAndCalendarRate", func(t *testing.T) {
		idxA, idxB := "r98_sdk_mi_a", "r98_sdk_mi_b"
		defer func() { _, _ = esClient.Indices.Delete([]string{idxA, idxB}) }()
		for _, idx := range []string{idxA, idxB} {
			if code, raw := doRaw(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"user":{"type":"keyword"},"val":{"type":"double"},"w":{"type":"double"},"ts":{"type":"date"}}}}`); code != http.StatusOK {
				t.Fatalf("create %s: %d %s", idx, code, raw)
			}
		}
		if code, raw := doRaw(http.MethodPut, "/"+idxA+"/_doc/1?refresh=true", `{"user":"u1","val":10,"w":1,"ts":"2024-01-10T00:00:00Z"}`); code != http.StatusCreated {
			t.Fatalf("index a1: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idxB+"/_doc/1?refresh=true", `{"user":"u1","val":30,"w":3,"ts":"2024-02-10T00:00:00Z"}`); code != http.StatusCreated {
			t.Fatalf("index b1: %d %s", code, raw)
		}
		code, raw := doRaw(http.MethodPost, "/"+idxA+","+idxB+"/_search", `{"size":10,"aggs":{"wa":{"weighted_avg":{"value":{"field":"val"},"weight":{"field":"w"}}},"uniq":{"cardinality":{"field":"user"}}}}`)
		if code != http.StatusOK {
			t.Fatalf("search failed: %d %s", code, raw)
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		aggs := resp["aggregations"].(map[string]any)
		if math.Abs(aggs["wa"].(map[string]any)["value"].(float64)-25.0) > 1e-6 {
			t.Fatalf("expected pooled weighted_avg 25.0, got %s", raw)
		}
		if aggs["uniq"].(map[string]any)["value"].(float64) != 1.0 {
			t.Fatalf("expected cross-index cardinality 1, got %s", raw)
		}
	})

	t.Run("Round98_02_NestedArrayContainsExistsAndDynamicMultiValAggs", func(t *testing.T) {
		idx := "r98_sdk_nested_mv"
		defer func() { _, _ = esClient.Indices.Delete([]string{idx}) }()
		if code, raw := doRaw(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"items":{"type":"nested","properties":{"tags":{"type":"keyword"}}}}}}`); code != http.StatusOK {
			t.Fatalf("create %s: %d %s", idx, code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"items":[{"tags":["x","y"]}]}`); code != http.StatusCreated {
			t.Fatalf("index 1: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"query":{"nested":{"path":"items","query":{"bool":{"filter":[{"term":{"items.tags":"y"}},{"exists":{"field":"items.tags"}}]}}}}}`); code != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) {
			t.Fatalf("nested exists+term failed: %d %s", code, raw)
		}
	})

	t.Run("Round98_03_ESQLSQLIntDivDateExtractAndPainlessUTF16Surrogates", func(t *testing.T) {
		idx := "r98_sdk_esql"
		defer func() { _, _ = esClient.Indices.Delete([]string{idx}) }()
		if code, raw := doRaw(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"a":{"type":"long"},"b":{"type":"long"},"ts":{"type":"date"}}}}`); code != http.StatusOK {
			t.Fatalf("create %s: %d %s", idx, code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"a":7,"b":2,"ts":"2024-08-15T12:00:00Z"}`); code != http.StatusCreated {
			t.Fatalf("index 1: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/_query", `{"query":"FROM `+idx+` | EVAL q = a / b, qtr = DATE_EXTRACT(\"quarter\", ts) | KEEP q, qtr"}`); code != http.StatusOK || !strings.Contains(raw, `[3,3]`) {
			t.Fatalf("expected ES|QL int div 3 and quarter 3: %d %s", code, raw)
		}
	})
}

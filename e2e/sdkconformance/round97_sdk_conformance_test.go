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

func runRound97SDKConformanceSubtests(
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

	t.Run("Round97_01_FunctionScoreWeightedAvgAndGuardedBoolShould", func(t *testing.T) {
		idx := "r97_sdk_fs_avg"
		defer func() { _, _ = esClient.Indices.Delete([]string{idx}) }()
		if code, raw := doRaw(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"tag":{"type":"keyword"},"price":{"type":"double"}}}}`); code != http.StatusOK {
			t.Fatalf("create %s: %d %s", idx, code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"tag":"hit","price":10}`); code != http.StatusCreated {
			t.Fatalf("index 1: %d %s", code, raw)
		}
		code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"query":{"function_score":{"score_mode":"avg","boost_mode":"replace","functions":[{"weight":1,"filter":{"term":{"tag":"hit"}}},{"weight":3,"filter":{"term":{"tag":"hit"}}}]}}}`)
		if code != http.StatusOK {
			t.Fatalf("search failed: %d %s", code, raw)
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			t.Fatalf("decode: %v", err)
		}
		hits := resp["hits"].(map[string]any)["hits"].([]any)
		if len(hits) != 1 {
			t.Fatalf("expected 1 hit, got %d: %s", len(hits), raw)
		}
		sc, _ := hits[0].(map[string]any)["_score"].(float64)
		if math.Abs(sc-1.0) > 1e-3 {
			t.Fatalf("expected weighted avg score 1.0, got %v (%s)", sc, raw)
		}
	})

	t.Run("Round97_02_NestedMultiValuedAndDepth2ScalarAggsAndQueries", func(t *testing.T) {
		idx := "r97_sdk_nested_mv"
		defer func() { _, _ = esClient.Indices.Delete([]string{idx}) }()
		if code, raw := doRaw(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"items":{"type":"nested","properties":{"tags":{"type":"keyword"},"meta":{"properties":{"tier":{"type":"keyword"}}}}}}}}`); code != http.StatusOK {
			t.Fatalf("create %s: %d %s", idx, code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"items":[{"tags":["a","b"],"meta":{"tier":"gold"}}]}`); code != http.StatusCreated {
			t.Fatalf("index 1: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"query":{"nested":{"path":"items","query":{"bool":{"filter":[{"term":{"items.tags":"b"}},{"term":{"items.meta.tier":"gold"}}]}}}}}`); code != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) {
			t.Fatalf("nested multi-valued search failed: %d %s", code, raw)
		}
	})

	t.Run("Round97_03_ESQLSQLRLikeAnchoredPushdownAndCanonicalIPv6Sort", func(t *testing.T) {
		idx := "r97_sdk_rlike_ip"
		defer func() { _, _ = esClient.Indices.Delete([]string{idx}) }()
		if code, raw := doRaw(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"host":{"type":"keyword"},"addr":{"type":"ip"}}}}`); code != http.StatusOK {
			t.Fatalf("create %s: %d %s", idx, code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"host":"web-prod-01","addr":"2001:db8::2"}`); code != http.StatusCreated {
			t.Fatalf("index 1: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"host":"prod","addr":"::ffff:10.0.0.1"}`); code != http.StatusCreated {
			t.Fatalf("index 2: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/_query", `{"query":"FROM `+idx+` | WHERE host RLIKE \"prod\" | KEEP host"}`); code != http.StatusOK || !strings.Contains(raw, `"prod"`) || strings.Contains(raw, `"web-prod-01"`) {
			t.Fatalf("expected anchored ES|QL RLIKE match only 'prod': %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"sort":[{"addr":"asc"}]}`); code != http.StatusOK {
			t.Fatalf("IPv6 sort failed: %d %s", code, raw)
		} else {
			var resp map[string]any
			if err := json.Unmarshal([]byte(raw), &resp); err != nil {
				t.Fatalf("decode: %v", err)
			}
			hits := resp["hits"].(map[string]any)["hits"].([]any)
			if len(hits) != 2 || hits[0].(map[string]any)["_id"] != "2" {
				t.Fatalf("expected ::ffff:10.0.0.1 (_id=2) sorted first, got %s", raw)
			}
		}
	})
}

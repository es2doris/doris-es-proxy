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
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/elastic/go-elasticsearch/v8"
)

func runRound96SDKConformanceSubtests(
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

	t.Run("Round96_01_ES_SDK_DecayFunctionScore_And_AnchoredEQLRegex", func(t *testing.T) {
		idx := "r96_sdk_decay"
		defer func() { _, _ = esClient.Indices.Delete([]string{idx}) }()
		if code, raw := doRaw(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"price":{"type":"double"},"host":{"type":"keyword"}}}}`); code != http.StatusOK {
			t.Fatalf("create %s: %d %s", idx, code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"price":100,"host":"web-prod-01"}`); code != http.StatusCreated {
			t.Fatalf("index 1: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"price":150,"host":"db-01"}`); code != http.StatusCreated {
			t.Fatalf("index 2: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"query":{"function_score":{"query":{"match_all":{}},"gauss":{"price":{"origin":100,"scale":10}}}}}`); code != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) {
			t.Fatalf("decay function_score failed: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_eql/search", `{"query":"any where regex(host, \"prod\")"}`); code != http.StatusOK || strings.Contains(raw, `"_id":"1"`) {
			t.Fatalf("expected anchored EQL regex not to match substring 'prod': %d %s", code, raw)
		}
	})

	t.Run("Round96_02_ES_SDK_ESQL_ToIntegerOverflow_And_PPL_TopHeadOrder", func(t *testing.T) {
		if code, raw := doRaw(http.MethodPost, "/_query", `{"query":"ROW a = TO_INTEGER(999999999999) | KEEP a"}`); code != http.StatusOK || !strings.Contains(raw, "null") {
			t.Fatalf("expected TO_INTEGER overflow -> null: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/_plugins/_ppl/_explain", `{"query":"source=r96_ppl | top 2 uri by host | head 3 from 1 | head 1"}`); code != http.StatusOK {
			t.Fatalf("PPL explain failed: %d %s", code, raw)
		}
	})

	t.Run("Round96_03_ES_SDK_BulkHighlight_And_MedianSort", func(t *testing.T) {
		idx := "r96_sdk_med_hl"
		defer func() { _, _ = esClient.Indices.Delete([]string{idx}) }()
		if code, raw := doRaw(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"body":{"type":"text"},"scores":{"type":"double"}}}}`); code != http.StatusOK {
			t.Fatalf("create %s: %d %s", idx, code, raw)
		}
		ndjson := strings.Join([]string{
			`{"index":{"_index":"` + idx + `","_id":"1"}}`,
			`{"body":"doris search proxy","scores":[10,50,20]}`,
			`{"index":{"_index":"` + idx + `","_id":"2"}}`,
			`{"body":"doris highlight test","scores":[1,2,3]}`,
			"",
		}, "\n")
		if code, raw := doRaw(http.MethodPost, "/_bulk?refresh=true", ndjson); code != http.StatusOK || strings.Contains(raw, `"errors":true`) {
			t.Fatalf("bulk failed: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"query":{"match":{"body":"doris"}},"sort":[{"scores":{"order":"asc","mode":"median"}}],"highlight":{"fields":{"body":{}}}}`); code != http.StatusOK || !strings.Contains(raw, "<em>doris</em>") {
			t.Fatalf("median sort + highlight failed: %d %s", code, raw)
		}
	})
}

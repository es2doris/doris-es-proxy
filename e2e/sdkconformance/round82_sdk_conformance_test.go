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

func runRound82SDKConformanceSubtests(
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
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseCfg.Addresses[0], "/")+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest %s %s: %v", method, path, err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if baseCfg.Username != "" {
			req.SetBasicAuth(baseCfg.Username, baseCfg.Password)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	t.Run("Round82_01_ES_SDK_RuleRetrieverEmptyArray_And_SourceFalseSearchAfter", func(t *testing.T) {
		idx := "sdk_r82_ret"
		if st, b := doReq(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`); st >= 400 {
			t.Fatalf("create index: %d %s", st, b)
		}
		if st, b := doReq(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"k":"a","n":1}`); st >= 400 {
			t.Fatalf("index doc: %d %s", st, b)
		}
		if st, b := doReq(http.MethodPut, "/_query_rules/sdk_r82_empty_rs", `{"rules":[{"rule_id":"r1","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["no_match"]}],"actions":{"ids":["999"]}}]}`); st >= 400 {
			t.Fatalf("create empty query ruleset: %d %s", st, b)
		}
		st, b := doReq(http.MethodPost, "/"+idx+"/_search", `{"retriever":{"rule":{"ruleset_ids":["sdk_r82_empty_rs"],"match_criteria":{"q":"x"},"retriever":{"standard":{"query":{"term":{"k":"missing"}}}}}}}`)
		if st != http.StatusOK {
			t.Fatalf("rule retriever empty failed: %d %s", st, b)
		}
		var resp map[string]any
		if err := json.Unmarshal(b, &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		hitsMap, _ := resp["hits"].(map[string]any)
		if arr, ok := hitsMap["hits"].([]any); !ok || arr == nil || len(arr) != 0 {
			t.Fatalf("expected non-nil empty hits array [], got %#v", hitsMap["hits"])
		}
		stSA, bSA := doReq(http.MethodPost, "/"+idx+"/_search", `{"_source":false,"size":1,"sort":[{"_score":"desc"},{"n":"asc"}],"query":{"match_all":{}}}`)
		if stSA != http.StatusOK {
			t.Fatalf("_source:false score sort failed: %d %s", stSA, bSA)
		}
	})

	t.Run("Round82_02_ES_SDK_EQLCustomCategory_ESQL3VL_And_PPLRegexParity", func(t *testing.T) {
		idx := "sdk_r82_eql"
		if st, b := doReq(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"kind":{"type":"keyword"},"msg":{"type":"keyword"},"n":{"type":"long"},"@timestamp":{"type":"date"}}}}`); st >= 400 {
			t.Fatalf("create index: %d %s", st, b)
		}
		if st, b := doReq(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"kind":"auth","msg":"login_ok","@timestamp":"2026-01-01T00:00:00Z"}`); st >= 400 {
			t.Fatalf("index doc 1: %d %s", st, b)
		}
		if st, b := doReq(http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"kind":"net","msg":"pkt_drop","n":5,"@timestamp":"2026-01-01T00:01:00Z"}`); st >= 400 {
			t.Fatalf("index doc 2: %d %s", st, b)
		}

		stE, bE := doReq(http.MethodPost, "/"+idx+"/_eql/search", `{"event_category_field":"kind","query":"auth where true"}`)
		if stE != http.StatusOK || !strings.Contains(string(bE), `"login_ok"`) || strings.Contains(string(bE), `"pkt_drop"`) {
			t.Fatalf("EQL custom category failed: %d %s", stE, bE)
		}

		stQ, bQ := doReq(http.MethodPost, "/_query", `{"query":"FROM sdk_r82_eql | WHERE NOT (n == 5)"}`)
		if stQ != http.StatusOK || strings.Contains(string(bQ), `"login_ok"`) {
			t.Fatalf("ES|QL 3VL NOT(NULL == 5) must exclude doc 1, got: %d %s", stQ, bQ)
		}

		stP, bP := doReq(http.MethodPost, "/_plugins/_ppl", `{"query":"source=sdk_r82_eql | where msg <> 'login_ok' and msg =~ 'pkt_.*'"}`)
		if stP != http.StatusOK || !strings.Contains(string(bP), `"pkt_drop"`) || strings.Contains(string(bP), `"login_ok"`) {
			t.Fatalf("PPL <> and =~ failed: %d %s", stP, bP)
		}
	})
}

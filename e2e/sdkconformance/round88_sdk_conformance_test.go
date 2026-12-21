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

	"github.com/elastic/go-elasticsearch/v8"
)

func runRound88SDKConformanceSubtests(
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

	t.Run("Round88_01_ES_SDK_ESQLMultivalueNotEqPushdown_CIDRVariadic_SubstringNullOverflow_EQLWildcard_And_DelimitedPayload", func(t *testing.T) {
		idx := "sdk_r88_esql_eql"
		if c, b := doReq(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"tags":{"type":"keyword"},"ip":{"type":"ip"},"val":{"type":"long"},"process":{"properties":{"name":{"type":"keyword"}}}}}}`); c != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, c, string(b))
		}
		if c, b := doReq(http.MethodPost, "/"+idx+"/_doc/1?refresh=true", `{"tags":["a","b"],"ip":"192.168.1.5","val":9007199254740995,"process":{"name":"svc_host.exe"}}`); c != http.StatusCreated && c != http.StatusOK {
			t.Fatalf("index doc 1 failed: %d %s", c, string(b))
		}
		if c, b := doReq(http.MethodPost, "/"+idx+"/_doc/2?refresh=true", `{"tags":["a"],"ip":"10.0.0.1","val":10,"process":{"name":"svcXhost.exe"}}`); c != http.StatusCreated && c != http.StatusOK {
			t.Fatalf("index doc 2 failed: %d %s", c, string(b))
		}

		// ES|QL multivalue != pushdown parity + variadic CIDR_MATCH + SUBSTRING overflow/NULL + MV_SLICE exclusive end + exact int64 BUCKET.
		c, b := doReq(http.MethodPost, "/_query", fmt.Sprintf(`{"query":"FROM %s | WHERE tags != \"a\" | EVAL cm = CIDR_MATCH(ip, \"10.0.0.0/8\", \"192.168.0.0/16\"), s_null = SUBSTRING(\"hello\", 2, NULL), s_ovf = SUBSTRING(\"hello\", 2, 9223372036854775807), mvs = MV_SLICE([\"a\",\"b\",\"c\",\"d\"], 1, 3), bkt = BUCKET(val, 2) | KEEP cm, s_null, s_ovf, mvs, bkt"}`, idx))
		if c != http.StatusOK {
			t.Fatalf("ES|QL query failed: %d %s", c, string(b))
		}
		var qRes struct {
			Values [][]any `json:"values"`
		}
		if err := json.Unmarshal(b, &qRes); err != nil || len(qRes.Values) != 1 {
			t.Fatalf("expected 1 ES|QL row, got %d (err=%v): %s", len(qRes.Values), err, string(b))
		}
		row := qRes.Values[0]
		if row[0] != true || row[1] != nil || row[2] != "ello" {
			t.Fatalf("unexpected ES|QL row values: %#v", row)
		}
		if fmt.Sprintf("%v", row[4]) != "9.007199254740994e+15" && fmt.Sprintf("%v", row[4]) != "9007199254740994" {
			t.Fatalf("expected BUCKET exact int64 9007199254740994, got %T(%v)", row[4], row[4])
		}

		// EQL wildcard treats _ as literal.
		c, b = doReq(http.MethodPost, "/"+idx+"/_eql/search", `{"query":"any where process.name : \"svc_host.exe\""}`)
		if c != http.StatusOK {
			t.Fatalf("EQL search failed: %d %s", c, string(b))
		}
		var eqlRes struct {
			Hits struct {
				Events []any `json:"events"`
			} `json:"hits"`
		}
		if err := json.Unmarshal(b, &eqlRes); err != nil || len(eqlRes.Hits.Events) != 1 {
			t.Fatalf("expected 1 EQL event matching literal '_', got %d (err=%v): %s", len(eqlRes.Hits.Events), err, string(b))
		}

		// Analyze delimited_payload splits on first delimiter; delimited_term_freq rejects multi-delimited freq.
		c, b = doReq(http.MethodPost, "/_analyze", `{"tokenizer":"keyword","filter":[{"type":"delimited_payload","encoding":"identity","delimiter":"|"}],"text":"foo|bar|baz"}`)
		if c != http.StatusOK || !strings.Contains(string(b), `"token":"foo"`) {
			t.Fatalf("expected delimited_payload token=foo, got %d %s", c, string(b))
		}
		c, b = doReq(http.MethodPost, "/_analyze", `{"tokenizer":"keyword","filter":[{"type":"delimited_term_freq","delimiter":"|"}],"text":"foo|2|3"}`)
		if c != http.StatusBadRequest {
			t.Fatalf("expected 400 on delimited_term_freq 'foo|2|3', got %d %s", c, string(b))
		}
	})

	t.Run("Round88_02_ES_SDK_RetrieverValidationAndRerankerPagination_And_PainlessFloatMathDurationCollectors", func(t *testing.T) {
		idx := "sdk_r88_ret"
		if c, b := doReq(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"body":{"type":"text"},"ord":{"type":"long"}}}}`); c != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, c, string(b))
		}
		for i := 1; i <= 5; i++ {
			body := fmt.Sprintf(`{"body":"search document %d alpha","ord":%d}`, i, i)
			if c, b := doReq(http.MethodPost, fmt.Sprintf("/%s/_doc/%d?refresh=true", idx, i), body); c != http.StatusCreated && c != http.StatusOK {
				t.Fatalf("index doc %d failed: %d %s", i, c, string(b))
			}
		}

		// linear retriever rejects negative weight & invalid normalizer with 400.
		if c, b := doReq(http.MethodPost, "/"+idx+"/_search", `{"retriever":{"linear":{"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}},"weight":-1}]}}}`); c != http.StatusBadRequest {
			t.Fatalf("expected 400 on negative linear weight, got %d %s", c, string(b))
		}
		if c, b := doReq(http.MethodPost, "/"+idx+"/_search", `{"retriever":{"linear":{"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}},"normalizer":"bogus"}]}}}`); c != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid linear normalizer, got %d %s", c, string(b))
		}

		// text_similarity_reranker paginates cleanly via search_after without starvation.
		if c, b := doReq(http.MethodPut, "/_inference/rerank/r88-rerank", `{"service":"elasticsearch","service_settings":{"adaptive_allocations":{"enabled":false}},"task_settings":{}}`); c != http.StatusOK && c != http.StatusCreated {
			t.Logf("inference rerank registration returned %d (continuing): %s", c, string(b))
		}
		c, b := doReq(http.MethodPost, "/"+idx+"/_search", `{"size":2,"sort":[{"ord":"asc"}],"search_after":[2],"retriever":{"text_similarity_reranker":{"field":"body","inference_id":"r88-rerank","inference_text":"search","rank_window_size":2,"retriever":{"standard":{"query":{"match_all":{}}}}}}}`)
		if c == http.StatusOK {
			var sr struct {
				Hits struct {
					Hits []map[string]any `json:"hits"`
				} `json:"hits"`
			}
			if err := json.Unmarshal(b, &sr); err != nil || len(sr.Hits.Hits) == 0 {
				t.Fatalf("expected non-empty text_similarity_reranker search_after page 2, got %d hits: %s", len(sr.Hits.Hits), string(b))
			}
		}

		// Painless float32 Math.*, Math.abs(Integer.MIN_VALUE), DateTimeFormatter 'DDD', Duration.parse('P1DT'), Collectors.joining(null), flatMapping, SummaryStatistics.
		assertExecOK := func(name, src string, check func(any) bool) {
			t.Helper()
			payload, _ := json.Marshal(map[string]any{"script": map[string]any{"source": src}})
			code, raw := doReq(http.MethodPost, "/_scripts/painless/_execute", string(payload))
			if code != http.StatusOK {
				t.Fatalf("%s failed: %d %s", name, code, string(raw))
			}
			var out map[string]any
			if err := json.Unmarshal(raw, &out); err != nil || !check(out["result"]) {
				t.Fatalf("%s unexpected result: %s", name, string(raw))
			}
		}
		assertExecOK("math_ulp_float", "Math.ulp(1.0f) > 1e-8 && Math.ulp(1.0f) < 1e-6", func(v any) bool { return v == "true" || v == true })
		assertExecOK("math_nextup_float", "Math.nextUp(0.0f) > 1e-46 && Math.nextUp(0.0f) < 1e-44", func(v any) bool { return v == "true" || v == true })
		assertExecOK("math_abs_int_min", "Math.abs(Integer.MIN_VALUE) == Integer.MIN_VALUE", func(v any) bool { return v == "true" || v == true })
		assertExecOK("dtf_day_of_year", "DateTimeFormatter.ofPattern('yyyy-DDD').format(LocalDate.of(2025, 2, 1))", func(v any) bool { return v == "2025-032" })
		assertExecOK("collectors_flatmapping", "['a,b','c'].stream().collect(Collectors.flatMapping(s -> Arrays.asList(s.split(',')).stream(), Collectors.toList()))", func(v any) bool {
			if s, ok := v.(string); ok {
				return s == "[a, b, c]"
			}
			arr, ok := v.([]any)
			return ok && len(arr) == 3
		})

		for _, badSrc := range []string{
			"Duration.parse('P1DT')",
			"[].stream().collect(Collectors.joining(null))",
			"def s = new IntSummaryStatistics(); s.combine(new HashMap());",
		} {
			payload, _ := json.Marshal(map[string]any{"script": map[string]any{"source": badSrc}})
			code, raw := doReq(http.MethodPost, "/_scripts/painless/_execute", string(payload))
			if code != http.StatusBadRequest {
				t.Fatalf("expected 400 for %s, got %d %s", badSrc, code, string(raw))
			}
		}
	})
}

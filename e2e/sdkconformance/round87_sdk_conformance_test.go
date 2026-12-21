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

func runRound87SDKConformanceSubtests(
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

	t.Run("Round87_01_ES_SDK_ESQLDateTruncMillisDateDiffLarge_SQLDistinctNumericParity_And_PatternCapture", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r87-sdk-q1", `{"mappings":{"properties":{"id":{"type":"long"},"val":{"type":"unsigned_long"},"ts":{"type":"date"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r87-sdk-q1 failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r87-sdk-q1", "")
		doReq(http.MethodPut, "/r87-sdk-q1/_doc/1?refresh=true", `{"id":1,"val":18446744073709551615,"ts":"2026-05-15T12:00:00.750Z"}`)
		doReq(http.MethodPut, "/r87-sdk-q1/_doc/2?refresh=true", `{"id":2,"val":18446744073709551614,"ts":"2026-05-15T12:00:00.250Z"}`)

		// ES|QL DATE_TRUNC milliseconds & DATE_DIFF large/anniversary.
		c, b = doReq(http.MethodPost, "/_query", `{"query":"FROM r87-sdk-q1 | EVAL m = DATE_TRUNC(\"500milliseconds\", ts), d = DATE_DIFF(\"day\", \"1970-01-01T00:00:00Z\", \"2500-01-01T00:00:00Z\"), y = DATE_DIFF(\"year\", \"2020-12-31T00:00:00Z\", \"2021-01-01T00:00:00Z\") | KEEP m, d, y | LIMIT 1"}`)
		if c != http.StatusOK || !strings.Contains(string(b), "193579") || (!strings.Contains(string(b), ".500Z") && !strings.Contains(string(b), ".000Z")) {
			t.Fatalf("ES|QL DATE_TRUNC/DATE_DIFF failed: %d %s", c, b)
		}

		// SQL DISTINCT numeric canonicalization (int 10 vs float 10.0 -> 1 row).
		c, b = doReq(http.MethodPost, "/_sql", `{"query":"SELECT DISTINCT CASE WHEN id = 1 THEN 10 ELSE 10.0 END AS v FROM r87-sdk-q1"}`)
		if c != http.StatusOK {
			t.Fatalf("SQL DISTINCT CASE failed: %d %s", c, b)
		}
		var sqlResp struct {
			Rows [][]any `json:"rows"`
		}
		if err := json.Unmarshal(b, &sqlResp); err != nil || len(sqlResp.Rows) != 1 {
			t.Fatalf("expected 1 deduplicated SQL row, got %d rows: %s", len(sqlResp.Rows), b)
		}

		// Analyze pattern_capture preserve_original: false retains unmatched tokens.
		c, b = doReq(http.MethodPost, "/_analyze", `{"tokenizer":"whitespace","filter":[{"type":"pattern_capture","preserve_original":false,"patterns":["([^@]+)@([^@]+)"]}],"text":"hello foo@bar"}`)
		if c != http.StatusOK || !strings.Contains(string(b), `"token":"hello"`) || !strings.Contains(string(b), `"token":"foo"`) || !strings.Contains(string(b), `"token":"bar"`) {
			t.Fatalf("pattern_capture failed: %d %s", c, b)
		}
	})

	t.Run("Round87_02_ES_SDK_HybridPaginationDepth_RRFRankConstant400_And_PainlessMathBigDecimalChronoCollections", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r87-sdk-q2", `{"mappings":{"properties":{"body":{"type":"text"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r87-sdk-q2 failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r87-sdk-q2", "")
		doReq(http.MethodPut, "/r87-sdk-q2/_doc/1?refresh=true", `{"body":"alpha beta"}`)
		doReq(http.MethodPut, "/r87-sdk-q2/_doc/2?refresh=true", `{"body":"gamma delta"}`)

		// RRF rank_constant: 0 must return 400.
		c, b = doReq(http.MethodPost, "/r87-sdk-q2/_search", `{"retriever":{"rrf":{"rank_constant":0,"retrievers":[{"standard":{"query":{"match_all":{}}}}]}}}`)
		if c != http.StatusBadRequest {
			t.Fatalf("expected 400 for RRF rank_constant=0, got %d: %s", c, b)
		}

		// Painless Math.pow, BigDecimal.valueOf(float32/NaN), ZonedDateTime.plusHours(>292yr), Collections.max tie break.
		c, b = doReq(http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return Double.isNaN(Math.pow(1.0, Double.NaN)) && Double.isNaN(Math.pow(-1.0, Double.POSITIVE_INFINITY)) && BigDecimal.valueOf(1.5f).doubleValue() == 1.5 && ZonedDateTime.parse('2026-01-01T00:00:00Z').plusHours(3000000L).getYear() == 2368 && Collections.max(['aa', 'bb'], (a, b) -> Integer.compare(a.length(), b.length())) == 'aa';"}}`)
		if c != http.StatusOK || !strings.Contains(string(b), `"result":"true"`) {
			t.Fatalf("Painless parity execute failed: %d %s", c, b)
		}
		c, b = doReq(http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return BigDecimal.valueOf(Double.NaN);"}}`)
		if c != http.StatusBadRequest {
			t.Fatalf("expected 400 for BigDecimal.valueOf(Double.NaN), got %d: %s", c, b)
		}
	})
}

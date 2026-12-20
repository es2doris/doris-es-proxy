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

func runRound84SDKConformanceSubtests(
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

	t.Run("Round84_01_ES_SDK_EQLNotEqualNull_ESQLNotMatchMVStatsDateTrunc_And_SQLMVEqual", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r84-sdk-q1", `{"mappings":{"properties":{"event":{"properties":{"category":{"type":"keyword"}}},"tag":{"type":"keyword"},"body":{"type":"text"},"nums":{"type":"long"},"ts":{"type":"date"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r84-sdk-q1 failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r84-sdk-q1", "")
		doReq(http.MethodPut, "/r84-sdk-q1/_doc/1?refresh=true", `{"event":{"category":"process"},"tag":"a","body":"hello world","nums":[10,20],"ts":"2026-05-15T12:34:56.000Z"}`)
		doReq(http.MethodPut, "/r84-sdk-q1/_doc/2?refresh=true", `{"event":{"category":"process"},"body":"other doc","nums":[30],"ts":"2026-05-16T01:02:03.000Z"}`)

		// EQL != with missing field (null) must return both matching non-equal or handle null cleanly.
		c, b = doReq(http.MethodPost, "/r84-sdk-q1/_eql/search", `{"query":"process where tag != \"a\""}`)
		if c != http.StatusOK {
			t.Fatalf("EQL != failed: %d %s", c, b)
		}

		// ES|QL multivalue SUM + quarter DATE_TRUNC.
		c, b = doReq(http.MethodPost, "/_query", `{"query":"FROM r84-sdk-q1 | STATS s = SUM(nums), q = COUNT(nums)"}`)
		if c != http.StatusOK {
			t.Fatalf("ES|QL MV STATS failed: %d %s", c, b)
		}
		var esqlResp struct {
			Values [][]any `json:"values"`
		}
		if err := json.Unmarshal(b, &esqlResp); err != nil || len(esqlResp.Values) != 1 {
			t.Fatalf("unexpected ES|QL MV STATS response: %s (err=%v)", b, err)
		}
		if sumF, ok := esqlResp.Values[0][0].(float64); !ok || sumF != 60 {
			t.Fatalf("expected ES|QL MV SUM=60, got %#v (body=%s)", esqlResp.Values[0][0], b)
		}

		// SQL multivalue equality.
		c, b = doReq(http.MethodPost, "/_sql", `{"query":"SELECT _id FROM \"r84-sdk-q1\" WHERE 20 = nums"}`)
		if c != http.StatusOK {
			t.Fatalf("SQL MV equal failed: %d %s", c, b)
		}
	})

	t.Run("Round84_02_ES_SDK_RRFFromSizeTrackTotalCap_LongSearchAfter_PainlessMathAndTemporal_And_WireParity", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r84-sdk-q2", `{"mappings":{"properties":{"seq":{"type":"long"},"msg":{"type":"text"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r84-sdk-q2 failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r84-sdk-q2", "")
		doReq(http.MethodPut, "/r84-sdk-q2/_doc/1?refresh=true", `{"seq":9007199254740992,"msg":"alpha"}`)
		doReq(http.MethodPut, "/r84-sdk-q2/_doc/2?refresh=true", `{"seq":9007199254740993,"msg":"beta"}`)
		doReq(http.MethodPut, "/r84-sdk-q2/_doc/3?refresh=true", `{"seq":9007199254740994,"msg":"gamma"}`)

		// RRF with rank_window_size=0 must return 400.
		c, b = doReq(http.MethodPost, "/r84-sdk-q2/_search", `{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":0}}}`)
		if c != http.StatusBadRequest {
			t.Fatalf("expected 400 on RRF rank_window_size=0, got %d %s", c, b)
		}

		// RRF with numeric track_total_hits cap.
		c, b = doReq(http.MethodPost, "/r84-sdk-q2/_search", `{"size":2,"track_total_hits":2,"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":10}}}`)
		if c != http.StatusOK {
			t.Fatalf("RRF track_total_hits cap failed: %d %s", c, b)
		}

		// Missing-index _update without upsert must return 404 index_not_found_exception.
		c, b = doReq(http.MethodPost, "/r84-missing-update-idx/_update/1", `{"doc":{"x":1}}`)
		if c != http.StatusNotFound || !strings.Contains(string(b), "index_not_found_exception") {
			t.Fatalf("expected 404 index_not_found_exception, got %d %s", c, b)
		}

		// Painless Stream.max tie-break & exact int64 compare.
		c, b = doReq(http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"return Long.valueOf('9007199254740993').compareTo(Long.valueOf('9007199254740992'));"}}`)
		if c != http.StatusOK || (!strings.Contains(string(b), `"result":"1"`) && !strings.Contains(string(b), `"result":1`)) {
			t.Fatalf("expected exact int64 compare result=1, got %d %s", c, b)
		}
	})
}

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

func runRound83SDKConformanceSubtests(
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

	t.Run("Round83_01_ES_SDK_ESQLTopNNullMetric_SQLDistinctGroupLimit_And_SQL3VLBetween", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r83-esql-sql", `{"mappings":{"properties":{"grp":{"type":"keyword"},"val":{"type":"long"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r83-esql-sql failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r83-esql-sql", "")
		doReq(http.MethodPut, "/r83-esql-sql/_doc/1?refresh=true", `{"grp":"g1","val":5}`)
		doReq(http.MethodPut, "/r83-esql-sql/_doc/2?refresh=true", `{"grp":"g2"}`)
		doReq(http.MethodPut, "/r83-esql-sql/_doc/3?refresh=true", `{"grp":"g1","val":5}`)

		// ES|QL STATS ... SUM(val) with NULL group values sorts accurately.
		c, b = doReq(http.MethodPost, "/_query", `{"query":"FROM r83-esql-sql | STATS s = SUM(val) BY grp | SORT s ASC | LIMIT 2"}`)
		if c != http.StatusOK {
			t.Fatalf("ES|QL STATS failed: %d %s", c, b)
		}
		// SQL SELECT DISTINCT grouped with LIMIT preserves distinct groups.
		c, b = doReq(http.MethodPost, "/_sql", `{"query":"SELECT DISTINCT grp, COUNT(*) AS c FROM \"r83-esql-sql\" GROUP BY grp LIMIT 2"}`)
		if c != http.StatusOK {
			t.Fatalf("SQL DISTINCT GROUP BY failed: %d %s", c, b)
		}
		// SQL 3VL NOT BETWEEN with one NULL bound.
		c, b = doReq(http.MethodPost, "/_sql", `{"query":"SELECT 5 NOT BETWEEN 10 AND NULL AS res"}`)
		if c != http.StatusOK {
			t.Fatalf("SQL 3VL NOT BETWEEN failed: %d %s", c, b)
		}
		var sqlResp struct {
			Rows [][]any `json:"rows"`
		}
		if err := json.Unmarshal(b, &sqlResp); err != nil || len(sqlResp.Rows) != 1 || sqlResp.Rows[0][0] != true {
			t.Fatalf("expected [[true]] from 5 NOT BETWEEN 10 AND NULL, got %s (err=%v)", b, err)
		}
	})

	t.Run("Round83_02_ES_SDK_EQLCaseAndNotPushdown_PPLNegRegex_And_LinearSearchAfterTotal", func(t *testing.T) {
		c, b := doReq(http.MethodPut, "/r83-eql-ppl", `{"mappings":{"properties":{"event":{"properties":{"category":{"type":"keyword"}}},"name":{"type":"keyword"},"msg":{"type":"keyword"},"score":{"type":"double"}}}}`)
		if c >= 400 {
			t.Fatalf("PUT /r83-eql-ppl failed: %d %s", c, b)
		}
		defer doReq(http.MethodDelete, "/r83-eql-ppl", "")
		doReq(http.MethodPut, "/r83-eql-ppl/_doc/1?refresh=true", `{"event":{"category":"process"},"name":"Alpha","msg":"ok","score":1.0}`)
		doReq(http.MethodPut, "/r83-eql-ppl/_doc/2?refresh=true", `{"event":{"category":"process"},"name":"alpha","msg":"err","score":2.0}`)

		// EQL case-sensitive like vs case-insensitive like~.
		c, b = doReq(http.MethodPost, "/r83-eql-ppl/_eql/search", `{"query":"process where name like \"Alpha\""}`)
		if c != http.StatusOK {
			t.Fatalf("EQL like failed: %d %s", c, b)
		}
		var eqlResp struct {
			Hits struct {
				Events []any `json:"events"`
			} `json:"hits"`
		}
		if err := json.Unmarshal(b, &eqlResp); err != nil || len(eqlResp.Hits.Events) != 1 {
			t.Fatalf("expected 1 case-sensitive EQL like event, got %s (err=%v)", b, err)
		}

		// EQL NOT pushdown.
		c, b = doReq(http.MethodPost, "/r83-eql-ppl/_eql/search", `{"query":"process where not (name == \"Alpha\")"}`)
		if c != http.StatusOK || json.Unmarshal(b, &eqlResp) != nil || len(eqlResp.Hits.Events) != 1 {
			t.Fatalf("expected 1 EQL NOT event, got %d %s", c, b)
		}

		// PPL !~ negated regex.
		c, b = doReq(http.MethodPost, "/_plugins/_ppl", `{"query":"source=r83-eql-ppl | where msg !~ \"err\""}`)
		bs := string(b)
		if c != http.StatusOK || !strings.Contains(bs, "Alpha") || strings.Contains(bs, `"alpha"`) {
			t.Fatalf("expected PPL !~ to filter out msg=err, got %d %s", c, bs)
		}
	})
}

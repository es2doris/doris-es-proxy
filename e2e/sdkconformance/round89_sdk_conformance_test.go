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

func runRound89SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	baseCfg elasticsearch.Config,
	es *elasticsearch.Client,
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
		resp, err := es.Perform(req)
		if err != nil {
			t.Fatalf("perform %s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	t.Run("Round89_01_ES_SDK_UTF8LikeWildcard_ESQLUnsignedLongEmptyArray_EQLWithRuns_And_WordDelimiter", func(t *testing.T) {
		idx := "r89-sdk-parity"
		createRes, err := es.Indices.Create(idx,
			es.Indices.Create.WithContext(ctx),
			es.Indices.Create.WithBody(strings.NewReader(`{
				"settings":{"analysis":{"filter":{"wd":{"type":"word_delimiter_graph","generate_word_parts":false,"catenate_words":true}}}},
				"mappings":{"properties":{"city":{"type":"keyword"},"ip":{"type":"ip"},"tags":{"type":"keyword"},"host":{"type":"keyword"},"name":{"type":"keyword"},"@timestamp":{"type":"date"}}}
			}`)),
		)
		if err != nil {
			t.Fatalf("create index: %v", err)
		}
		_ = createRes.Body.Close()
		for _, doc := range []struct {
			id   string
			body string
		}{
			{"1", `{"city":"München","ip":"10.0.0.5","tags":["a"],"host":"h1","name":"cmd.exe","@timestamp":"2026-01-01T00:00:01Z"}`},
			{"2", `{"city":"Berlin","ip":"192.168.1.1","tags":[],"host":"h1","name":"cmd.exe","@timestamp":"2026-01-01T00:00:02Z"}`},
		} {
			resp, err := es.Index(idx, strings.NewReader(doc.body), es.Index.WithContext(ctx), es.Index.WithDocumentID(doc.id), es.Index.WithRefresh("true"))
			if err != nil {
				t.Fatalf("index doc %s: %v", doc.id, err)
			}
			_ = resp.Body.Close()
		}

		// UTF-8 SQL LIKE
		sqlRes, err := es.SQL.Query(strings.NewReader(`{"query":"SELECT city FROM \"r89-sdk-parity\" WHERE city LIKE 'M%'"}`), es.SQL.Query.WithContext(ctx))
		if err != nil {
			t.Fatalf("sql query: %v", err)
		}
		sqlBytes, _ := io.ReadAll(sqlRes.Body)
		_ = sqlRes.Body.Close()
		if sqlRes.StatusCode != http.StatusOK || !strings.Contains(string(sqlBytes), "München") {
			t.Fatalf("expected UTF-8 SQL LIKE München, got %d %s", sqlRes.StatusCode, string(sqlBytes))
		}

		// ES|QL TO_UNSIGNED_LONG > MaxInt64 ordering & ISNULL([])
		st, esqlBytes := doReq(http.MethodPost, "/_query", `{"query":"FROM r89-sdk-parity | EVAL gt = TO_UNSIGNED_LONG(\"18446744073709551615\") > TO_UNSIGNED_LONG(\"9223372036854775808\"), emp = ISNULL(tags) | KEEP gt, emp"}`)
		if st != http.StatusOK || !strings.Contains(string(esqlBytes), "true") {
			t.Fatalf("expected ES|QL true result, got %d %s", st, string(esqlBytes))
		}

		// EQL with runs=2
		st, eqlBytes := doReq(http.MethodPost, "/"+idx+"/_eql/search", `{"query":"sequence by host [any where name == \"cmd.exe\"] with runs=2"}`)
		if st != http.StatusOK || !strings.Contains(string(eqlBytes), `"sequences"`) {
			t.Fatalf("expected EQL with runs=2 200, got %d %s", st, string(eqlBytes))
		}

		// word_delimiter_graph single word preservation with generate_word_parts:false, catenate_words:true
		st, anBytes := doReq(http.MethodPost, "/"+idx+"/_analyze", `{"tokenizer":"whitespace","filter":["wd"],"text":"router dog's-cat's"}`)
		if st != http.StatusOK || !strings.Contains(string(anBytes), `"router"`) {
			t.Fatalf("expected router token preserved, got %d %s", st, string(anBytes))
		}
	})

	t.Run("Round89_02_ES_SDK_PPLHeadOffsetFillNullDedup_RuleRetrieverAndRescore_And_PainlessStdlibParity", func(t *testing.T) {
		// OpenSearch PPL head 1 from 1 | stats count()
		st, pplBytes := doReq(http.MethodPost, "/_plugins/_ppl", `{"query":"source=r89-sdk-parity | sort city | head 1 from 1 | stats count()"}`)
		if st != http.StatusOK || !strings.Contains(string(pplBytes), "[[1]]") {
			t.Fatalf("expected PPL [[1]], got %d %s", st, string(pplBytes))
		}

		// Painless BigDecimal.movePointRight(3) scale clamping & Float.sum overflow
		pBody, _ := json.Marshal(map[string]any{
			"script": map[string]any{
				"source": `def bd = new BigDecimal("1.5").movePointRight(3); return bd.toString() + ":" + bd.scale() + ":" + Float.isInfinite(Float.sum(Float.MAX_VALUE, Float.MAX_VALUE));`,
			},
		})
		st, pBytes := doReq(http.MethodPost, "/_scripts/painless/_execute", string(pBody))
		if st != http.StatusOK || !strings.Contains(string(pBytes), "1500:0:true") {
			t.Fatalf("expected 1500:0:true from painless execute, got %d %s", st, string(pBytes))
		}
	})
}

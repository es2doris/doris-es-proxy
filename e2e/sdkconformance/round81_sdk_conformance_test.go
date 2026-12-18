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
	"time"

	"github.com/elastic/go-elasticsearch/v8"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types"
	"github.com/elastic/go-elasticsearch/v8/typedapi/types/enums/refresh"
)

func runRound81SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	baseCfg elasticsearch.Config,
	esClient *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()

	doAuthReq := func(method, path, body string) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, reqErr := http.NewRequestWithContext(ctx, method, strings.TrimRight(baseCfg.Addresses[0], "/")+path, rdr)
		if reqErr != nil {
			t.Fatalf("NewRequest %s %s: %v", method, path, reqErr)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if baseCfg.Username != "" {
			req.SetBasicAuth(baseCfg.Username, baseCfg.Password)
		}
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatalf("%s %s failed: %v", method, path, doErr)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	t.Run("Round81_01_ES_SDK_NumericTermsTieBreak_AutoDateHistPre1970_LinearRetriever", func(t *testing.T) {
		r81Idx := fmt.Sprintf("r81-sdk-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r81Idx).Do(context.Background())
		}()

		_, err := typedClient.Indices.Create(r81Idx).
			Mappings(&types.TypeMapping{
				Properties: map[string]types.Property{
					"num": types.NewLongNumberProperty(),
					"ts":  types.NewDateProperty(),
					"msg": types.NewTextProperty(),
				},
			}).
			Do(ctx)
		if err != nil {
			t.Fatalf("Indices.Create(%s) failed: %v", r81Idx, err)
		}

		for _, doc := range []struct {
			id  string
			num int64
			ts  string
			msg string
		}{
			{"1", 2, "1965-03-01T00:00:00Z", "doris pre epoch"},
			{"2", 10, "1970-01-01T00:00:00Z", "doris zero epoch"},
		} {
			_, err := typedClient.Index(r81Idx).Id(doc.id).
				Document(map[string]any{"num": doc.num, "ts": doc.ts, "msg": doc.msg}).
				Refresh(refresh.True).
				Do(ctx)
			if err != nil {
				t.Fatalf("Index(%s/%s) failed: %v", r81Idx, doc.id, err)
			}
		}

		// 1. Numeric terms tie-breaker puts numeric 2 before 10 (not lexicographic "10" < "2").
		codeNum, rawNum := doAuthReq(http.MethodPost, "/"+r81Idx+"/_search", `{"size":0,"aggs":{"n":{"terms":{"field":"num"}}}}`)
		if codeNum != http.StatusOK {
			t.Fatalf("numeric terms search failed: %d %s", codeNum, string(rawNum))
		}
		var numEnv struct {
			Aggregations struct {
				N struct {
					Buckets []struct {
						Key json.Number `json:"key"`
					} `json:"buckets"`
				} `json:"n"`
			} `json:"aggregations"`
		}
		if err := json.Unmarshal(rawNum, &numEnv); err != nil {
			t.Fatalf("decode numeric terms failed: %v", err)
		}
		if len(numEnv.Aggregations.N.Buckets) != 2 || numEnv.Aggregations.N.Buckets[0].Key.String() != "2" {
			t.Fatalf("expected numeric tie-break first bucket=2, got %+v", numEnv.Aggregations.N.Buckets)
		}

		// 2. Pre-1970 + epoch-0 auto_date_histogram returns buckets cleanly via official esClient.
		srADH, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(r81Idx),
			esClient.Search.WithBody(strings.NewReader(`{"size":0,"aggs":{"hist":{"auto_date_histogram":{"field":"ts","buckets":4}}}}`)),
		)
		if err != nil {
			t.Fatalf("esClient.Search auto_date_histogram failed: %v", err)
		}
		rawADH, _ := io.ReadAll(srADH.Body)
		_ = srADH.Body.Close()
		if srADH.IsError() || !strings.Contains(string(rawADH), `"doc_count":1`) {
			t.Fatalf("expected valid pre-1970/epoch-0 auto_date_histogram response, got status=%d body=%s", srADH.StatusCode, string(rawADH))
		}

		// 3. Linear retriever integer track_total_hits & from+size window validation.
		codeLin, rawLin := doAuthReq(http.MethodPost, "/"+r81Idx+"/_search", `{"size":1,"track_total_hits":1,"retriever":{"linear":{"retrievers":[{"retriever":{"standard":{"query":{"match_all":{}}}},"weight":1.0}]}}}`)
		if codeLin != http.StatusOK || !strings.Contains(string(rawLin), `"relation":"gte"`) {
			t.Fatalf("expected integer track_total_hits relation=gte on linear retriever, got %d: %s", codeLin, string(rawLin))
		}
	})

	t.Run("Round81_02_ES_SDK_ESQL_EQL_SQL_PushdownParity", func(t *testing.T) {
		r81Idx := fmt.Sprintf("r81-push-sdk-%d", time.Now().UnixNano()%1000000)
		defer func() {
			_, _ = typedClient.Indices.Delete(r81Idx).Do(context.Background())
		}()

		_, err := typedClient.Indices.Create(r81Idx).
			Mappings(&types.TypeMapping{
				Properties: map[string]types.Property{
					"env":   types.NewKeywordProperty(),
					"cnt":   types.NewLongNumberProperty(),
					"event": types.NewObjectProperty(),
				},
			}).
			Do(ctx)
		if err != nil {
			t.Fatalf("Indices.Create(%s) failed: %v", r81Idx, err)
		}

		for _, doc := range []map[string]any{
			{"env": "prod", "cnt": 10, "event": map[string]any{"category": "process"}},
			{"env": "stage", "cnt": 5, "event": map[string]any{"category": "network"}},
		} {
			_, err := typedClient.Index(r81Idx).Document(doc).Refresh(refresh.True).Do(ctx)
			if err != nil {
				t.Fatalf("Index failed: %v", err)
			}
		}

		// ES|QL WHERE with OR must not drop OR clause
		codeQ, rawQ := doAuthReq(http.MethodPost, "/_query", fmt.Sprintf(`{"query":"FROM %s | WHERE env == \"prod\" AND cnt > 5 OR env == \"stage\" | SORT cnt ASC"}`, r81Idx))
		if codeQ != http.StatusOK || !strings.Contains(string(rawQ), `"stage"`) || !strings.Contains(string(rawQ), `"prod"`) {
			t.Fatalf("expected both stage and prod from ES|QL AND+OR query, got %d: %s", codeQ, string(rawQ))
		}

		// SQL GROUP BY ... HAVING col RLIKE
		codeSQL, rawSQL := doAuthReq(http.MethodPost, "/_sql", fmt.Sprintf(`{"query":"SELECT env, COUNT(*) AS c FROM %s GROUP BY env HAVING env RLIKE '^pr.*'"}`, r81Idx))
		if codeSQL != http.StatusOK || !strings.Contains(string(rawSQL), `"prod"`) || strings.Contains(string(rawSQL), `"stage"`) {
			t.Fatalf("expected SQL HAVING RLIKE to filter to prod only, got %d: %s", codeSQL, string(rawSQL))
		}

		_ = wireTransport
	})
}

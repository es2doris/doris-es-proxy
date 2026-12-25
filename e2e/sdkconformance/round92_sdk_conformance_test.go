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
)

func runRound92SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	esCfg elasticsearch.Config,
	esClient *elasticsearch.Client,
	typedClient *elasticsearch.TypedClient,
	wireTransport *wireConformanceTransport,
) {
	t.Helper()
	_ = esCfg
	_ = typedClient
	_ = wireTransport
	ts := time.Now().UnixNano()

	doRaw := func(t *testing.T, method, path, body string) (int, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, esCfg.Addresses[0]+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest %s %s failed: %v", method, path, err)
		}
		req.Header.Set("Content-Type", "application/json")
		if esCfg.Username != "" {
			req.SetBasicAuth(esCfg.Username, esCfg.Password)
		}
		resp, err := esCfg.Transport.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	t.Run("Round92_01_ES_SDK_ExtendedStatsSingleDocNull_SpatialBoundaryContainsCartesianBBox_And_AsciiFolding", func(t *testing.T) {
		idx := fmt.Sprintf("r92-sdk-p1-%d", ts)
		_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(ctx))
		t.Cleanup(func() {
			_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(context.Background()))
		})
		if code, raw := doRaw(t, http.MethodPut, "/"+idx, `{"mappings":{"properties":{"grp":{"type":"keyword"},"val":{"type":"double"},"geo":{"type":"geo_shape"},"shp":{"type":"shape"}}}}`); code != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, code, raw)
		}
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"grp":"single","val":10,"geo":{"type":"polygon","coordinates":[[[0,0],[10,0],[10,10],[0,10],[0,0]]]},"shp":{"type":"circle","coordinates":[5,5],"radius":2}}`); code != http.StatusCreated {
			t.Fatalf("index doc1 failed: %d %s", code, raw)
		}
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"grp":"pair","val":10}`); code != http.StatusCreated {
			t.Fatalf("index doc2 failed: %d %s", code, raw)
		}
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/3?refresh=true", `{"grp":"pair","val":20}`); code != http.StatusCreated {
			t.Fatalf("index doc3 failed: %d %s", code, raw)
		}

		// extended_stats sampling metrics null when count == 1, non-null when count == 2.
		searchRes, err := esClient.Search(
			esClient.Search.WithContext(ctx),
			esClient.Search.WithIndex(idx),
			esClient.Search.WithBody(strings.NewReader(`{"size":0,"aggs":{"by_grp":{"terms":{"field":"grp"},"aggs":{"es":{"extended_stats":{"field":"val"}}}}}}`)),
		)
		if err != nil {
			t.Fatalf("Search extended_stats failed: %v", err)
		}
		searchRaw, _ := io.ReadAll(searchRes.Body)
		_ = searchRes.Body.Close()
		if searchRes.IsError() {
			t.Fatalf("Search extended_stats error %s: %s", searchRes.Status(), string(searchRaw))
		}
		var parsed map[string]any
		if err := json.Unmarshal(searchRaw, &parsed); err != nil {
			t.Fatal(err)
		}
		buckets := parsed["aggregations"].(map[string]any)["by_grp"].(map[string]any)["buckets"].([]any)
		for _, item := range buckets {
			b := item.(map[string]any)
			esObj := b["es"].(map[string]any)
			if b["key"] == "single" {
				if esObj["variance_sampling"] != nil || esObj["std_deviation_sampling"] != nil {
					t.Fatalf("expected null sampling metrics for count==1 bucket, got %+v", esObj)
				}
			} else if b["key"] == "pair" {
				if esObj["variance_sampling"] == nil || esObj["std_deviation_sampling"] == nil {
					t.Fatalf("expected non-null sampling metrics for count==2 bucket, got %+v", esObj)
				}
			}
		}

		// geo_shape CONTAINS self-equal polygon.
		if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"geo":{"shape":{"type":"polygon","coordinates":[[[0,0],[10,0],[10,10],[0,10],[0,0]]]},"relation":"contains"}}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
			t.Fatalf("expected self-equal geo_shape CONTAINS hit, got %d %s", code, raw)
		}

		// Cartesian shape circle envelope query.
		if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"shp":{"shape":{"type":"envelope","coordinates":[[6,8],[8,6]]},"relation":"intersects"}}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
			t.Fatalf("expected Cartesian circle geo_shape envelope hit, got %d %s", code, raw)
		}

		// asciifolding fullwidth ASCII + Latin NFD + preserving Japanese dakuten combining mark.
		if code, raw := doRaw(t, http.MethodPost, "/_analyze", `{"tokenizer":"standard","filter":["asciifolding"],"text":"ＡＢＣ１２３ e\u0301 か\u3099"}`); code != http.StatusOK || !strings.Contains(raw, `"ABC123"`) || !strings.Contains(raw, `"e"`) || !strings.Contains(raw, "か\u3099") {
			t.Fatalf("unexpected asciifolding output: %d %s", code, raw)
		}
		_ = types.SortCombinations(nil)
	})

	t.Run("Round92_02_ES_SDK_ESQLDateTruncBoundsEpoch_SQLCastOverflow_PPLFillNull_And_PainlessComparatorTemporal", func(t *testing.T) {
		idx := fmt.Sprintf("r92-sdk-p2-%d", ts)
		_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(ctx))
		t.Cleanup(func() {
			_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(context.Background()))
		})
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"label":null,"ts":"1970-05-15T00:00:00Z","val":1}`); code != http.StatusCreated {
			t.Fatalf("seed %s failed: %d %s", idx, code, raw)
		}

		// ES|QL DATE_TRUNC overflow/0-multiplier/epoch anchor + TO_INTEGER/TO_DOUBLE/ABS guards.
		esqlBody := fmt.Sprintf(`{"query":"FROM %s | EVAL d_ov = DATE_TRUNC(\"72057594037927936 days\", ts), d_zero = DATE_TRUNC(\"0 days\", ts), d_3y = DATE_TRUNC(\"3 years\", ts), ti = TO_INTEGER(\"NaN\"), td = TO_DOUBLE(\"Infinity\"), ab = ABS(-9223372036854775808) | KEEP d_ov, d_zero, d_3y, ti, td, ab"}`, idx)
		if code, raw := doRaw(t, http.MethodPost, "/_query", esqlBody); code != http.StatusOK || !strings.Contains(raw, "1970-01-01T00:00:00.000Z") || strings.Contains(raw, "-9223372036854775808") {
			t.Fatalf("unexpected ES|QL DATE_TRUNC/cast result: %d %s", code, raw)
		}

		// SQL CAST NaN/Infinity returning valid JSON null.
		sqlRes, err := esClient.SQL.Query(
			strings.NewReader(`{"query":"SELECT CAST('NaN' AS BIGINT) AS bi, CAST('Infinity' AS DOUBLE) AS df"}`),
			esClient.SQL.Query.WithContext(ctx),
		)
		if err != nil {
			t.Fatalf("SQL.Query failed: %v", err)
		}
		sqlRaw, _ := io.ReadAll(sqlRes.Body)
		_ = sqlRes.Body.Close()
		if sqlRes.IsError() || !strings.Contains(string(sqlRaw), "[null,null]") {
			t.Fatalf("expected [null,null] from SQL CAST NaN/Infinity, got %s %s", sqlRes.Status(), string(sqlRaw))
		}

		// PPL fillnull value=inf quoted string literal.
		if code, raw := doRaw(t, http.MethodPost, "/_plugins/_ppl", fmt.Sprintf(`{"query":"source=%s | fillnull value=inf label | fields label"}`, idx)); code != http.StatusOK || !strings.Contains(raw, `"inf"`) {
			t.Fatalf("expected \"inf\" from PPL fillnull, got %d %s", code, raw)
		}

		// Painless DateTimeFormatter xxxx + HexFormat rune slice.
		if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", `{"script_fields":{"fmt":{"script":{"source":"ZonedDateTime.parse('2024-01-15T12:30:00+05:30').format(DateTimeFormatter.ofPattern(\"yyyy-MM-dd'T'HH:mmxxxx\"))"}},"hx":{"script":{"source":"HexFormat.fromHexDigits('€ff', 1, 3)"}}}}`); code != http.StatusOK || !strings.Contains(raw, "+0530") || !strings.Contains(raw, "255") {
			t.Fatalf("unexpected Painless xxxx/HexFormat output: %d %s", code, raw)
		}
	})
}

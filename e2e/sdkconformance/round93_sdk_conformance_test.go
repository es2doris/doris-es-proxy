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
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/elastic/go-elasticsearch/v8"
)

func runRound93SDKConformanceSubtests(
	t *testing.T,
	ctx context.Context,
	esCfg elasticsearch.Config,
	esClient *elasticsearch.Client,
	_ *elasticsearch.TypedClient,
	_ *wireConformanceTransport,
) {
	t.Helper()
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

	t.Run("Round93_01_ES_SDK_SpatialEnvelopeLineStringContainsDateline_AutoDateHistogramDST_And_AnalysisMappingWordNet", func(t *testing.T) {
		idx := fmt.Sprintf("r93-sdk-p1-%d", ts)
		_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(ctx))
		t.Cleanup(func() {
			_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(context.Background()))
		})
		mapping := `{"mappings":{"properties":{"geo":{"type":"geo_shape"},"line":{"type":"geo_shape"},"dl":{"type":"geo_shape"},"shp":{"type":"shape"},"ts":{"type":"date"}}}}`
		if code, raw := doRaw(t, http.MethodPut, "/"+idx, mapping); code != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, code, raw)
		}
		doc := `{"geo":{"type":"polygon","coordinates":[[[0,0],[10,0],[10,10],[0,10],[0,0]]]},"line":{"type":"linestring","coordinates":[[0,0],[10,0]]},"dl":{"type":"envelope","coordinates":[[170,10],[-170,-10]]},"shp":{"type":"polygon","coordinates":[[[0,0],[400,0],[400,400],[0,400],[0,0]]]},"ts":"2024-03-10T05:00:00Z"}`
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/1?refresh=true", doc); code != http.StatusCreated {
			t.Fatalf("index doc1 failed: %d %s", code, raw)
		}
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"ts":"2024-03-12T05:00:00Z"}`); code != http.StatusCreated {
			t.Fatalf("index doc2 failed: %d %s", code, raw)
		}

		// Cartesian shape envelope CONTAINS, geo_shape envelope CONTAINS, polygon CONTAINS linestring, linestring CONTAINS point.
		for _, q := range []string{
			`{"query":{"geo_shape":{"shp":{"shape":{"type":"envelope","coordinates":[[200,300],[300,200]]},"relation":"contains"}}}}`,
			`{"query":{"geo_shape":{"geo":{"shape":{"type":"envelope","coordinates":[[1,2],[2,1]]},"relation":"contains"}}}}`,
			`{"query":{"geo_shape":{"geo":{"shape":{"type":"linestring","coordinates":[[1,1],[2,2]]},"relation":"contains"}}}}`,
			`{"query":{"geo_shape":{"line":{"shape":{"type":"point","coordinates":[5,0]},"relation":"contains"}}}}`,
		} {
			if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", q); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
				t.Fatalf("spatial CONTAINS query %s failed: %d %s", q, code, raw)
			}
		}

		// Mapping char_filter preserves escaped space; wordnet synonym preserves comma inside term.
		if code, raw := doRaw(t, http.MethodPost, "/_analyze", `{"tokenizer":"keyword","char_filter":[{"type":"mapping","mappings":["a\\  => b"]}],"text":"a  x"}`); code != http.StatusOK || !strings.Contains(raw, `"b x"`) {
			t.Fatalf("unexpected mapping char_filter escaped space output: %d %s", code, raw)
		}
		if code, raw := doRaw(t, http.MethodPost, "/_analyze", `{"tokenizer":"keyword","filter":[{"type":"synonym","format":"wordnet","synonyms":["s(100000001,1,'a, b',n,1,0).","s(100000001,2,'ab',n,1,0)."]}],"text":"ab"}`); code != http.StatusOK || !strings.Contains(raw, `"a, b"`) {
			t.Fatalf("unexpected wordnet comma synonym output: %d %s", code, raw)
		}
	})

	t.Run("Round93_02_ES_SDK_ESQLDateTruncOverflowFormatRoundValues_SQLArithInf_And_PainlessDTFStringBigDecimal", func(t *testing.T) {
		idx := fmt.Sprintf("r93-sdk-p2-%d", ts)
		_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(ctx))
		t.Cleanup(func() {
			_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(context.Background()))
		})
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"ts":"2024-07-15T14:30:00Z","num":1}`); code != http.StatusCreated {
			t.Fatalf("seed %s failed: %d %s", idx, code, raw)
		}

		// ES|QL DATE_TRUNC overflow, single-arg DATE_FORMAT, ROUND overflow, BUCKET underflow, float overflow.
		esqlBody := fmt.Sprintf(`{"query":"FROM %s | EVAL d_ov = DATE_TRUNC(\"2305843009213693952 seconds\", ts), df = DATE_FORMAT(ts), r_ov = ROUND(9223372036854775807, -1), b_ov = BUCKET(-9223372036854775808, 10), f_ov = 1e308 * 10 | KEEP d_ov, df, r_ov, b_ov, f_ov"}`, idx)
		if code, raw := doRaw(t, http.MethodPost, "/_query", esqlBody); code != http.StatusOK || !strings.Contains(raw, "2024-07-15T14:30:00.000Z") || strings.Contains(raw, "-9223372036854775808") {
			t.Fatalf("unexpected ES|QL Round 93 result: %d %s", code, raw)
		}

		// SQL float overflow returns valid JSON [null].
		sqlRes, err := esClient.SQL.Query(
			strings.NewReader(`{"query":"SELECT 1e308 * 10 AS ov"}`),
			esClient.SQL.Query.WithContext(ctx),
		)
		if err != nil {
			t.Fatalf("SQL.Query overflow failed: %v", err)
		}
		sqlRaw, _ := io.ReadAll(sqlRes.Body)
		_ = sqlRes.Body.Close()
		if sqlRes.IsError() || !strings.Contains(string(sqlRaw), "[null]") {
			t.Fatalf("expected [null] from SQL float overflow, got %s %s", sqlRes.Status(), string(sqlRaw))
		}

		// Painless DateTimeFormatter hh:mm a & quoted literal 'at', String indexOf/lastIndexOf, BigDecimal negative preferred scale.
		sf := `{"script_fields":{"f1":{"script":{"source":"ZonedDateTime.parse('2024-07-15T14:30:00Z').format(DateTimeFormatter.ofPattern('hh:mm a'))"}},"f2":{"script":{"source":"ZonedDateTime.parse('2024-07-15T14:30:00Z').format(DateTimeFormatter.ofPattern(\"HH:mm 'at' ss\"))"}},"i1":{"script":{"source":"'abc'.indexOf('', 10)"}},"i2":{"script":{"source":"'abc'.lastIndexOf('a', Long.MAX_VALUE)"}},"bd":{"script":{"source":"new BigDecimal('1000').divideToIntegralValue(new BigDecimal('0.1')).scale()"}}}}`
		if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", sf); code != http.StatusOK ||
			!strings.Contains(raw, "02:30 PM") ||
			!strings.Contains(raw, "14:30 at 00") ||
			!strings.Contains(raw, `"i1":[3]`) ||
			!strings.Contains(raw, `"i2":[0]`) ||
			!strings.Contains(raw, `"bd":[-1]`) {
			t.Fatalf("unexpected Painless Round 93 output: %d %s", code, raw)
		}
	})
}

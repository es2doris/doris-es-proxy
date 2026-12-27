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

func runRound95SDKConformanceSubtests(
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

	t.Run("Round95_01_ES_SDK_SpatialHoleContainment_BoxHoleIntersect_And_WKTBBoxAntimeridian", func(t *testing.T) {
		idx := "r95_sdk_spatial"
		defer func() { _, _ = esClient.Indices.Delete([]string{idx}) }()
		if code, raw := doRaw(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"loc":{"type":"geo_point"},"shape":{"type":"geo_shape"},"env":{"type":"geo_shape"}}}}`); code != http.StatusOK {
			t.Fatalf("create %s: %d %s", idx, code, raw)
		}
		polyWKT := `POLYGON ((0 0, 10 0, 10 10, 0 10, 0 0), (4 4, 6 4, 6 6, 4 6, 4 4))`
		uPolyWKT := `POLYGON ((0 0, 10 0, 10 10, 0 10, 0 0), (1 1, 9 1, 9 9, 1 9, 1 6, 4 6, 4 4, 1 4, 1 1))`
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"loc":{"lat":0,"lon":179},"shape":"`+polyWKT+`","env":{"type":"envelope","coordinates":[[-10,20],[10,-20]]}}`); code != http.StatusCreated {
			t.Fatalf("index doc 1: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"loc":{"lat":0,"lon":0},"shape":"`+uPolyWKT+`"}`); code != http.StatusCreated {
			t.Fatalf("index doc 2: %d %s", code, raw)
		}
		// Self-containment P within P.
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"shape":{"shape":"`+polyWKT+`","relation":"within"}}}}`); code != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) {
			t.Fatalf("P within P failed: %d %s", code, raw)
		}
		// U-hole peninsula intersects [2,8]x[2,8].
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"shape":{"shape":{"type":"envelope","coordinates":[[2,8],[8,2]]},"relation":"intersects"}}}}`); code != http.StatusOK || !strings.Contains(raw, `"_id":"2"`) {
			t.Fatalf("U-hole box intersect failed: %d %s", code, raw)
		}
		// Antimeridian WKT BBOX matches Fiji (0,179) and rejects (0,0).
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"loc":{"shape":"BBOX (170, -170, 10, -10)","relation":"intersects"}}}}`); code != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) || strings.Contains(raw, `"_id":"2"`) {
			t.Fatalf("antimeridian WKT BBOX failed: %d %s", code, raw)
		}
		// WKT fields formatting emits standard BBOX(minLon, maxLon, maxLat, minLat).
		if code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"query":{"ids":{"values":["1"]}},"fields":[{"field":"env","format":"wkt"}]}`); code != http.StatusOK || !strings.Contains(raw, "BBOX (-10.0, 10.0, 20.0, -20.0)") {
			t.Fatalf("WKT envelope format mismatch: %d %s", code, raw)
		}
	})

	t.Run("Round95_02_ES_SDK_ESQL_StatsDedupKeys_CheckedSumOverflow_Substring_And_PPLTopHead", func(t *testing.T) {
		idx := "r95_sdk_esql"
		defer func() { _, _ = esClient.Indices.Delete([]string{idx}) }()
		for _, doc := range []string{
			`{"a":"x|string:y","b":"z","region":"r1","status":"200","x":9223372036854775807}`,
			`{"a":"x","b":"y|string:z","region":"r1","status":"404","x":1}`,
			`{"a":"foo bar","b":"baz","region":"r2","status":"200","x":0}`,
			`{"a":"foo","b":"bar baz","region":"r2","status":"500","x":0}`,
			`{"a":"m","b":"n","region":"r3","status":"200","x":0}`,
		} {
			if code, raw := doRaw(http.MethodPost, "/"+idx+"/_doc?refresh=true", doc); code != http.StatusCreated {
				t.Fatalf("index doc: %d %s", code, raw)
			}
		}
		if code, raw := doRaw(http.MethodPost, "/_query", `{"query":"FROM `+idx+` | STATS c = COUNT(*) BY a, b"}`); code != http.StatusOK {
			t.Fatalf("ES|QL STATS BY failed: %d %s", code, raw)
		} else {
			var obj map[string]any
			_ = json.Unmarshal([]byte(raw), &obj)
			if vals, _ := obj["values"].([]any); len(vals) != 5 {
				t.Fatalf("expected 5 STATS BY buckets, got %d raw=%s", len(vals), raw)
			}
		}
		if code, raw := doRaw(http.MethodPost, "/_query", `{"query":"FROM `+idx+` | STATS s = SUM(x)"}`); code != http.StatusOK || strings.Contains(raw, "-9223372036854775808") {
			t.Fatalf("ES|QL SUM overflowed: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/_query", `{"query":"ROW s = SUBSTRING(\"abcdef\", -10, 3)"}`); code != http.StatusOK || !strings.Contains(raw, `[""]`) {
			t.Fatalf("ES|QL SUBSTRING negative start mismatch: %d %s", code, raw)
		}
		if code, raw := doRaw(http.MethodPost, "/_plugins/_ppl", `{"query":"source=`+idx+` | top 2 status by region | head 3"}`); code != http.StatusOK {
			t.Fatalf("PPL top+head failed: %d %s", code, raw)
		} else {
			var obj map[string]any
			_ = json.Unmarshal([]byte(raw), &obj)
			if rows, _ := obj["datarows"].([]any); len(rows) != 3 {
				t.Fatalf("expected 3 PPL rows, got %d raw=%s", len(rows), raw)
			}
		}
	})

	t.Run("Round95_03_ES_SDK_PainlessUTF16StringParity_DTFNanos_And_KStemUnicode", func(t *testing.T) {
		idx := "r95_sdk_painless"
		defer func() { _, _ = typedClient.Indices.Delete(idx).Do(ctx) }()
		if code, raw := doRaw(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"msg":"ok"}`); code != http.StatusCreated {
			t.Fatalf("index doc: %d %s", code, raw)
		}
		script := `def s = "a\uD83D\uDE00b"; def ldt = LocalDateTime.parse("2024-03-15 9:05:06.123", DateTimeFormatter.ofPattern("yyyy-MM-dd H:mm:ss.n")); return [s.chars().count(), s.length(), s.indexOf("b"), s.substring(0, 4), s.codePointAt(2), ldt.getHour()]`
		code, raw := doRaw(http.MethodPost, "/"+idx+"/_search", `{"script_fields":{"res":{"script":{"source":"`+strings.ReplaceAll(script, `"`, `\"`)+`"}}}}`)
		if code != http.StatusOK || !strings.Contains(raw, "56832") {
			t.Fatalf("Painless UTF-16/DTF script failed: %d %s", code, raw)
		}
		// kstem preserves non-ASCII Unicode untouched.
		aCode, aRaw := doRaw(http.MethodPost, "/_analyze", `{"tokenizer":"keyword","filter":["kstem"],"text":"人ing"}`)
		if aCode != http.StatusOK || !strings.Contains(aRaw, "人ing") {
			t.Fatalf("kstem corrupted Unicode: %d %s", aCode, aRaw)
		}
		// dictionary_decompounder still folds uppercase ASCII alongside İ.
		dCode, dRaw := doRaw(http.MethodPost, "/_analyze", `{"tokenizer":"keyword","filter":[{"type":"dictionary_decompounder","word_list":["haus"],"min_word_size":4}],"text":"İHAUS"}`)
		if dCode != http.StatusOK || !strings.Contains(dRaw, "HAUS") {
			t.Fatalf("decompounder failed on İHAUS: %d %s", dCode, dRaw)
		}
	})
}

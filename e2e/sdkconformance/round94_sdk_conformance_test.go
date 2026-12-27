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
)

func runRound94SDKConformanceSubtests(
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

	t.Run("Round94_01_ES_SDK_SpatialHoleBoundaryGeoBounds_IPRangeAgg_And_UnicodeCompoundFilter", func(t *testing.T) {
		idx := fmt.Sprintf("r94-sdk-p1-%d", ts)
		_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(ctx))
		t.Cleanup(func() {
			_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(context.Background()))
		})
		mapping := `{"mappings":{"properties":{"geo":{"type":"geo_shape"},"pt":{"type":"geo_point"},"ip":{"type":"ip"}}}}`
		if code, raw := doRaw(t, http.MethodPut, "/"+idx, mapping); code != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, code, raw)
		}
		doc1 := `{"geo":{"type":"polygon","coordinates":[[[0,0],[10,0],[10,10],[0,10],[0,0]],[[2,2],[8,2],[8,8],[2,8],[2,2]]]},"pt":{"lat":10,"lon":-170},"ip":"10.0.0.5"}`
		doc2 := `{"pt":{"lat":10,"lon":170},"ip":"192.168.1.9"}`
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/1?refresh=true", doc1); code != http.StatusCreated {
			t.Fatalf("index doc1 failed: %d %s", code, raw)
		}
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/2?refresh=true", doc2); code != http.StatusCreated {
			t.Fatalf("index doc2 failed: %d %s", code, raw)
		}

		// Point strictly inside polygon hole must not match; point ON hole boundary MUST match.
		if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"geo":{"shape":{"type":"point","coordinates":[5,5]},"relation":"intersects"}}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":0`) {
			t.Fatalf("expected point inside hole not to intersect, got %d %s", code, raw)
		}
		if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"geo":{"shape":{"type":"point","coordinates":[2,5]},"relation":"intersects"}}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
			t.Fatalf("expected point on hole boundary to intersect, got %d %s", code, raw)
		}

		// geo_bounds maximal-gap wrap across antimeridian for lon in {-170, +170}.
		if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", `{"size":0,"aggs":{"gb":{"geo_bounds":{"field":"pt","wrap_longitude":true}}}}`); code != http.StatusOK {
			t.Fatalf("unexpected geo_bounds wrap status: %d %s", code, raw)
		} else {
			var gbResp struct {
				Aggregations struct {
					GB struct {
						Bounds struct {
							TopLeft     struct{ Lon float64 } `json:"top_left"`
							BottomRight struct{ Lon float64 } `json:"bottom_right"`
						} `json:"bounds"`
					} `json:"gb"`
				} `json:"aggregations"`
			}
			if err := json.Unmarshal([]byte(raw), &gbResp); err != nil {
				t.Fatalf("unmarshal geo_bounds wrap response: %v raw=%s", err, raw)
			}
			if gbResp.Aggregations.GB.Bounds.TopLeft.Lon < 169 || gbResp.Aggregations.GB.Bounds.BottomRight.Lon > -169 {
				t.Fatalf("unexpected geo_bounds wrap result: %d %s", code, raw)
			}
		}

		// ip_range agg works cleanly over promoted/scalar IP field.
		if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", `{"size":0,"aggs":{"ips":{"ip_range":{"field":"ip","ranges":[{"mask":"10.0.0.0/24"},{"mask":"192.168.1.0/24"}]}}}}`); code != http.StatusOK || !strings.Contains(raw, "10.0.0.0/24") {
			t.Fatalf("unexpected ip_range result: %d %s", code, raw)
		}

		// Unicode case-length expanding compound filter must not panic.
		if code, raw := doRaw(t, http.MethodPost, "/_analyze", `{"tokenizer":"keyword","filter":[{"type":"dictionary_decompounder","word_list":["i","k"]}],"text":"İK"}`); code != http.StatusOK {
			t.Fatalf("dictionary_decompounder Unicode expand failed: %d %s", code, raw)
		}
	})

	t.Run("Round94_02_ES_SDK_ESQLCheckedInt64_SQLModNaN_And_PainlessZoneOffsetDTF", func(t *testing.T) {
		idx := fmt.Sprintf("r94-sdk-p2-%d", ts)
		_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(ctx))
		t.Cleanup(func() {
			_, _ = esClient.Indices.Delete([]string{idx}, esClient.Indices.Delete.WithContext(context.Background()))
		})
		if code, raw := doRaw(t, http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"n":1,"s":"hello"}`); code != http.StatusCreated {
			t.Fatalf("seed %s failed: %d %s", idx, code, raw)
		}

		// ES|QL checked int64 overflow promotes/returns null rather than wrapping silently, plus unary +.
		esqlBody := fmt.Sprintf(`{"query":"FROM %s | EVAL u = +42, ov = 9223372036854775807 + 1 | KEEP u, ov"}`, idx)
		if code, raw := doRaw(t, http.MethodPost, "/_query", esqlBody); code != http.StatusOK || !strings.Contains(raw, "42") || strings.Contains(raw, "-9223372036854775808") {
			t.Fatalf("unexpected ES|QL Round 94 result: %d %s", code, raw)
		}

		// SQL MOD by 0 returns null (valid JSON, never NaN), and SUBSTRING with negative start works safely.
		sqlRes, err := esClient.SQL.Query(
			strings.NewReader(`{"query":"SELECT MOD(1.0, 0.0) AS m, SUBSTRING('abcdef', -2, 3) AS sub"}`),
			esClient.SQL.Query.WithContext(ctx),
		)
		if err != nil {
			t.Fatalf("SQL.Query failed: %v", err)
		}
		sqlRaw, _ := io.ReadAll(sqlRes.Body)
		_ = sqlRes.Body.Close()
		if sqlRes.IsError() || !strings.Contains(string(sqlRaw), "null") {
			t.Fatalf("expected valid JSON with null MOD(1.0, 0.0), got %s %s", sqlRes.Status(), string(sqlRaw))
		}

		// Painless ZoneOffset.of, DayOfWeek.valueOf, DateTimeFormatter ZZZZZ & H, and UTF-16 .chars().
		sf := `{"script_fields":{"z":{"script":{"source":"ZoneOffset.of('+02:30').getId()"}},"dw":{"script":{"source":"DayOfWeek.valueOf('MONDAY').getValue()"}},"dt":{"script":{"source":"ZonedDateTime.parse('2024-07-15T05:06:07Z').format(DateTimeFormatter.ofPattern('H ZZZZZ'))"}},"ch":{"script":{"source":"'😀'.chars().count()"}}}}`
		if code, raw := doRaw(t, http.MethodPost, "/"+idx+"/_search", sf); code != http.StatusOK ||
			!strings.Contains(raw, `"+02:30"`) ||
			!strings.Contains(raw, `"dw":[1]`) ||
			!strings.Contains(raw, `"5 Z"`) ||
			!strings.Contains(raw, `"ch":[2]`) {
			t.Fatalf("unexpected Painless Round 94 output: %d %s", code, raw)
		}
	})
}

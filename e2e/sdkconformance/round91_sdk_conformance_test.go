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
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/elastic/go-elasticsearch/v8"
)

func runRound91SDKConformanceSubtests(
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

	mustIndex := func(idx, id, doc string) {
		t.Helper()
		resp, err := es.Index(idx, strings.NewReader(doc), es.Index.WithContext(ctx), es.Index.WithDocumentID(id), es.Index.WithRefresh("true"))
		if err != nil {
			t.Fatalf("index %s/%s: %v", idx, id, err)
		}
		if resp.StatusCode >= 300 {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			t.Fatalf("index %s/%s status %d: %s", idx, id, resp.StatusCode, string(b))
		}
		_ = resp.Body.Close()
	}

	t.Run("Round91_01_ES_SDK_MovingFnShift_LinearNestedRRF_SpatialCartesianCircle_And_KeywordMarker", func(t *testing.T) {
		idx := "r91-sdk-parity"
		createRes, err := es.Indices.Create(idx,
			es.Indices.Create.WithContext(ctx),
			es.Indices.Create.WithBody(strings.NewReader(`{
				"mappings":{"properties":{
					"@timestamp":{"type":"date"},
					"val":{"type":"double"},
					"title":{"type":"text"},
					"canvas":{"type":"shape"},
					"area":{"type":"geo_shape"}
				}}
			}`)),
		)
		if err != nil {
			t.Fatalf("create index: %v", err)
		}
		_ = createRes.Body.Close()

		mustIndex(idx, "1", `{"@timestamp":"2026-01-01T00:00:00Z","val":10,"title":"alpha doris","canvas":"LINESTRING (0 4, 10 4)","area":{"type":"circle","coordinates":[-73.985,40.748],"radius":"5km"}}`)
		mustIndex(idx, "2", `{"@timestamp":"2026-01-02T00:00:00Z","val":20,"title":"beta doris","canvas":"LINESTRING (0 20, 10 20)","area":{"type":"point","coordinates":[-75.0,41.0]}}`)
		mustIndex(idx, "3", `{"@timestamp":"2026-01-03T00:00:00Z","val":30,"title":"gamma search"}`)
		mustIndex(idx, "4", `{"@timestamp":"2026-01-04T00:00:00Z","val":40,"title":"delta search"}`)

		// 1. Centered moving_fn with shift=2, window=3 -> [15, 20, 30, 35]
		st, b := doReq(http.MethodPost, "/"+idx+"/_search", `{"size":0,"aggs":{"per_day":{"date_histogram":{"field":"@timestamp","calendar_interval":"day","min_doc_count":1},"aggs":{"total":{"sum":{"field":"val"}},"mf":{"moving_fn":{"buckets_path":"total","window":3,"shift":2,"script":"MovingFunctions.unweightedAvg(values)"}}}}}}`)
		if st != http.StatusOK {
			t.Fatalf("moving_fn shift=2 failed: %d %s", st, string(b))
		}
		var mfResp map[string]any
		if err := json.Unmarshal(b, &mfResp); err != nil {
			t.Fatalf("decode moving_fn resp: %v", err)
		}
		buckets := mfResp["aggregations"].(map[string]any)["per_day"].(map[string]any)["buckets"].([]any)
		want := []float64{15, 20, 30, 35}
		if len(buckets) != len(want) {
			t.Fatalf("expected %d buckets, got %d (%s)", len(want), len(buckets), string(b))
		}
		for i, w := range want {
			got := buckets[i].(map[string]any)["mf"].(map[string]any)["value"].(float64)
			if math.Abs(got-w) > 1e-6 {
				t.Fatalf("bucket %d moving_fn = %v, want %v", i, got, w)
			}
		}

		// 2. linear retriever wrapping nested rrf (rank_window_size=20) with aggs + track_total_hits=true
		st, b = doReq(http.MethodPost, "/"+idx+"/_search", `{"size":2,"track_total_hits":true,"retriever":{"linear":{"retrievers":[{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match":{"title":"doris"}}}},{"standard":{"query":{"match":{"title":"search"}}}}],"rank_window_size":20,"rank_constant":60}},"weight":1.0}],"rank_window_size":20}},"aggs":{"tot":{"sum":{"field":"val"}}}}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"tot"`) {
			t.Fatalf("expected 200 linear wrapping nested rrf with aggs & track_total_hits, got %d %s", st, string(b))
		}

		// 3. Spatial Cartesian circle INTERSECTS linestring edge + geo_shape circle geo_bounding_box/geo_distance
		st, b = doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"canvas":{"relation":"INTERSECTS","shape":{"type":"circle","coordinates":[5,5],"radius":2}}}}}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"_id":"1"`) || strings.Contains(string(b), `"_id":"2"`) {
			t.Fatalf("expected Cartesian circle to intersect doc 1 linestring edge only, got %d %s", st, string(b))
		}
		st, b = doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_bounding_box":{"area":{"top_left":{"lat":40.80,"lon":-74.05},"bottom_right":{"lat":40.70,"lon":-73.90}}}}}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"_id":"1"`) {
			t.Fatalf("expected geo_bounding_box to match circle doc 1, got %d %s", st, string(b))
		}
		st, b = doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_distance":{"distance":"10km","area":{"lat":40.748,"lon":-73.985}}}}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"_id":"1"`) {
			t.Fatalf("expected geo_distance to match circle doc 1, got %d %s", st, string(b))
		}

		// 4. keyword_marker unanchored keywords_pattern
		st, b = doReq(http.MethodPost, "/_analyze", `{"tokenizer":"whitespace","filter":[{"type":"keyword_marker","keywords_pattern":"^[A-Z]"},"lowercase","porter_stem"],"text":"Running running"}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"token":"running"`) || !strings.Contains(string(b), `"token":"run"`) {
			t.Fatalf("expected keyword_marker to protect 'Running' -> 'running' while stemming 'running' -> 'run', got %d %s", st, string(b))
		}
	})

	t.Run("Round91_02_ES_SDK_SQLHavingAlias_RoundNull_ESQLMVDedupe_And_PainlessComparatorTemporal", func(t *testing.T) {
		idx := "r91-sdk-sql"
		createRes, err := es.Indices.Create(idx,
			es.Indices.Create.WithContext(ctx),
			es.Indices.Create.WithBody(strings.NewReader(`{
				"mappings":{"properties":{
					"cat":{"type":"keyword"},
					"val":{"type":"double"},
					"tags":{"type":"keyword"}
				}}
			}`)),
		)
		if err != nil {
			t.Fatalf("create index: %v", err)
		}
		_ = createRes.Body.Close()

		mustIndex(idx, "1", `{"cat":"books","val":12.34,"tags":["a","b","a"]}`)
		mustIndex(idx, "2", `{"cat":"books","val":20.50,"tags":["x","x"]}`)
		mustIndex(idx, "3", `{"cat":"music","val":5.00,"tags":["z"]}`)

		// 1. ES SQL HAVING referencing SELECT alias + ROUND(val, NULL)
		sqlRes, err := es.SQL.Query(strings.NewReader(`{"query":"SELECT cat, COUNT(*) AS cnt, ROUND(MAX(val), NULL) AS rn FROM \"r91-sdk-sql\" GROUP BY cat HAVING cnt > 1"}`), es.SQL.Query.WithContext(ctx))
		if err != nil {
			t.Fatalf("sql query: %v", err)
		}
		sqlBytes, _ := io.ReadAll(sqlRes.Body)
		_ = sqlRes.Body.Close()
		if sqlRes.StatusCode != http.StatusOK || !strings.Contains(string(sqlBytes), `"books"`) || strings.Contains(string(sqlBytes), `"music"`) || !strings.Contains(string(sqlBytes), "null") {
			t.Fatalf("expected SQL HAVING cnt > 1 to return books with rn=null, got %d %s", sqlRes.StatusCode, string(sqlBytes))
		}

		// 2. ES|QL ROUND(val, NULL) + MV_DEDUPE
		st, esqlBytes := doReq(http.MethodPost, "/_query", `{"query":"FROM r91-sdk-sql | WHERE cat == \"books\" AND val < 15 | EVAL r = ROUND(val, NULL), d = MV_DEDUPE(tags) | KEEP r, d | LIMIT 1"}`)
		if st != http.StatusOK || !strings.Contains(string(esqlBytes), "null") {
			t.Fatalf("expected ES|QL ROUND(val, NULL) -> null, got %d %s", st, string(esqlBytes))
		}

		// 3. Painless Comparator.nullsFirst.reversed, ISO_LOCAL_DATE_TIME nanos, Period.between negative clamp, Boolean.parseBoolean
		st, sfBytes := doReq(http.MethodPost, "/"+idx+"/_search", `{"size":1,"query":{"ids":{"values":["1"]}},"script_fields":{
			"cmp":{"script":{"source":"List l = new ArrayList(); l.add(null); l.add('a'); l.sort(Comparator.nullsFirst(Comparator.naturalOrder()).reversed()); return l.get(1) == null;"}},
			"iso":{"script":{"source":"LocalDateTime.parse('2024-03-15T14:20:30.123', DateTimeFormatter.ISO_LOCAL_DATE_TIME).format(DateTimeFormatter.ISO_LOCAL_DATE_TIME)"}},
			"per":{"script":{"source":"Period.between(LocalDate.of(2023, 3, 30), LocalDate.of(2023, 1, 31)).toString()"}},
			"pb":{"script":{"source":"Boolean.parseBoolean(' true ')"}}
		}}`)
		if st != http.StatusOK {
			t.Fatalf("painless script_fields failed: %d %s", st, string(sfBytes))
		}
		sb := string(sfBytes)
		if !strings.Contains(sb, `"cmp":[true]`) || !strings.Contains(sb, `"2024-03-15T14:20:30.123"`) || !strings.Contains(sb, `"P-1M-28D"`) || !strings.Contains(sb, `"pb":[false]`) {
			t.Fatalf("unexpected painless script_fields output: %s", sb)
		}
	})
}

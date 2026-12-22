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
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/elastic/go-elasticsearch/v8"
)

func runRound90SDKConformanceSubtests(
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

	t.Run("Round90_01_ES_SDK_SpatialCircleCartesian_GeoJSONPointSort_And_QueryStringKeywordCase", func(t *testing.T) {
		idx := "r90-sdk-spatial"
		createRes, err := es.Indices.Create(idx,
			es.Indices.Create.WithContext(ctx),
			es.Indices.Create.WithBody(strings.NewReader(`{
				"mappings":{"properties":{
					"area":{"type":"geo_shape"},
					"canvas":{"type":"shape"},
					"loc":{"type":"geo_point"},
					"code":{"type":"keyword"},
					"title":{"type":"text","fields":{"keyword":{"type":"keyword"}}}
				}}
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
			{"1", `{"area":{"type":"point","coordinates":[-73.985,40.748]},"canvas":"POINT (500 500)","loc":{"type":"Point","coordinates":[-73.985,40.748]},"code":"ABC-1","title":"ERROR one"}`},
			{"2", `{"area":{"type":"point","coordinates":[-75.0,41.0]},"canvas":"POINT (50 50)","loc":"POINT Z (-73.90 40.70 10)","code":"abc-2","title":"error two"}`},
		} {
			resp, err := es.Index(idx, strings.NewReader(doc.body), es.Index.WithContext(ctx), es.Index.WithDocumentID(doc.id), es.Index.WithRefresh("true"))
			if err != nil {
				t.Fatalf("index doc %s: %v", doc.id, err)
			}
			if resp.StatusCode >= 300 {
				errBody, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				t.Fatalf("index doc %s failed: %d %s", doc.id, resp.StatusCode, string(errBody))
			}
			_ = resp.Body.Close()
		}

		// geo_shape circle WITHIN
		st, b := doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"area":{"relation":"WITHIN","shape":{"type":"circle","coordinates":[-73.985,40.748],"radius":"5km"}}}}}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"_id":"1"`) || strings.Contains(string(b), `"_id":"2"`) {
			t.Fatalf("expected only doc 1 in geo_shape circle WITHIN, got %d %s", st, string(b))
		}

		// Cartesian shape outside [-90,90]x[-180,180]
		st, b = doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"geo_shape":{"canvas":{"relation":"WITHIN","shape":{"type":"envelope","coordinates":[[400,600],[600,400]]}}}}}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"_id":"1"`) || strings.Contains(string(b), `"_id":"2"`) {
			t.Fatalf("expected only doc 1 in Cartesian envelope, got %d %s", st, string(b))
		}

		// _geo_distance sort with GeoJSON Point & 3D WKT POINT Z
		st, b = doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"match_all":{}},"sort":[{"_geo_distance":{"loc":{"lat":40.748,"lon":-73.985},"order":"asc","unit":"km"}}]}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"_id":"1"`) || !strings.Contains(string(b), `"_id":"2"`) {
			t.Fatalf("expected both docs sorted by _geo_distance, got %d %s", st, string(b))
		}

		// Case-sensitive query_string wildcard on keyword & .keyword
		st, b = doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"query_string":{"query":"code:ABC*"}}}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"_id":"1"`) || strings.Contains(string(b), `"_id":"2"`) {
			t.Fatalf("expected case-sensitive code:ABC* to match only doc 1, got %d %s", st, string(b))
		}
		st, b = doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"query_string":{"query":"title.keyword:ERR*"}}}`)
		if st != http.StatusOK || !strings.Contains(string(b), `"_id":"1"`) || strings.Contains(string(b), `"_id":"2"`) {
			t.Fatalf("expected case-sensitive title.keyword:ERR* to match only doc 1, got %d %s", st, string(b))
		}
	})

	t.Run("Round90_02_ES_SDK_SQLReplaceLocate_DerivativeUnitGapSkip_PainlessTemporalEnums_HighlightUTF8_And_WordDelimiter", func(t *testing.T) {
		idx := "r90-sdk-parity"
		createRes, err := es.Indices.Create(idx,
			es.Indices.Create.WithContext(ctx),
			es.Indices.Create.WithBody(strings.NewReader(`{
				"settings":{"analysis":{"filter":{"wd":{"type":"word_delimiter_graph","split_on_numerics":true,"type_table":["- => ALPHANUM"]}}}},
				"mappings":{"properties":{"@timestamp":{"type":"date"},"val":{"type":"double"},"body":{"type":"text"}}}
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
			{"1", `{"@timestamp":"2026-01-01T00:00:00Z","val":10,"body":"一二三四五六七八九十甲乙丙丁戊己庚辛壬癸子丑寅卯"}`},
			{"2", `{"@timestamp":"2026-01-03T00:00:00Z","val":30,"body":"plain"}`},
		} {
			resp, err := es.Index(idx, strings.NewReader(doc.body), es.Index.WithContext(ctx), es.Index.WithDocumentID(doc.id), es.Index.WithRefresh("true"))
			if err != nil {
				t.Fatalf("index doc %s: %v", doc.id, err)
			}
			if resp.StatusCode >= 300 {
				errBody, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				t.Fatalf("index doc %s failed: %d %s", doc.id, resp.StatusCode, string(errBody))
			}
			_ = resp.Body.Close()
		}

		// ES SQL LOCATE & literal REPLACE
		sqlRes, err := es.SQL.Query(strings.NewReader(`{"query":"SELECT LOCATE('bar', 'foobar') AS loc, REPLACE('a.b.c', '.', '_') AS rep FROM \"r90-sdk-parity\" LIMIT 1"}`), es.SQL.Query.WithContext(ctx))
		if err != nil {
			t.Fatalf("sql query: %v", err)
		}
		sqlBytes, _ := io.ReadAll(sqlRes.Body)
		_ = sqlRes.Body.Close()
		if sqlRes.StatusCode != http.StatusOK || !strings.Contains(string(sqlBytes), "4") || !strings.Contains(string(sqlBytes), "a_b_c") {
			t.Fatalf("expected SQL LOCATE=4 and REPLACE=a_b_c, got %d %s", sqlRes.StatusCode, string(sqlBytes))
		}

		// date_histogram + derivative with unit: "day" and gap_policy: "skip"
		st, aggBytes := doReq(http.MethodPost, "/"+idx+"/_search", `{"size":0,"aggs":{"per_day":{"date_histogram":{"field":"@timestamp","calendar_interval":"day","min_doc_count":1},"aggs":{"total":{"sum":{"field":"val"}},"deriv":{"derivative":{"buckets_path":"total","unit":"day","gap_policy":"skip"}}}}}}`)
		if st != http.StatusOK || !strings.Contains(string(aggBytes), `"normalized_value":10`) {
			t.Fatalf("expected derivative normalized_value=10 across skipped gap day, got %d %s", st, string(aggBytes))
		}

		// Painless TemporalAdjusters with DayOfWeekEnum and .with(MonthEnum)
		st, sfBytes := doReq(http.MethodPost, "/"+idx+"/_search", `{"size":1,"query":{"ids":{"values":["1"]}},"script_fields":{"next_dow":{"script":{"source":"doc['@timestamp'].value.with(TemporalAdjusters.next(doc['@timestamp'].value.getDayOfWeekEnum())).toString()"}},"same_month":{"script":{"source":"doc['@timestamp'].value.with(doc['@timestamp'].value.getMonth()).getMonthValue()"}}}}`)
		if st != http.StatusOK || !strings.Contains(string(sfBytes), `"same_month":[1]`) {
			t.Fatalf("expected Painless temporal enums script_fields, got %d %s", st, string(sfBytes))
		}

		// Highlight UTF-8 multibyte character window
		st, hlBytes := doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"match":{"body":"甲乙"}},"highlight":{"fields":{"body":{"fragment_size":12,"number_of_fragments":1}}}}`)
		if st != http.StatusOK || !strings.Contains(string(hlBytes), "highlight") {
			t.Fatalf("expected UTF-8 highlight response, got %d %s", st, string(hlBytes))
		}

		// word_delimiter_graph ALPHANUM type_table keeps "123-456" intact
		st, anBytes := doReq(http.MethodPost, "/"+idx+"/_analyze", `{"tokenizer":"whitespace","filter":["wd"],"text":"123-456"}`)
		if st != http.StatusOK || !strings.Contains(string(anBytes), `"123-456"`) {
			t.Fatalf("expected 123-456 kept intact, got %d %s", st, string(anBytes))
		}
	})
}

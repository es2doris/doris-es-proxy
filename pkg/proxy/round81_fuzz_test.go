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

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound81SearchHighlightAndTermExtractor(f *testing.F) {
	f.Add(`title:(doris OR "fast search") AND +msg:vector`, `{"title":"apache doris fast search","msg":"vector db"}`, `{"fields":{"title":{},"*":{}}}`)
	f.Add(`"phrase query"~2 -excluded`, `{"title":"phrase matching query test"}`, `{"fields":{"title":{"number_of_fragments":2,"fragment_size":20}}}`)
	f.Add(`body:foo* OR tag:bar?`, `{"body":"foobar","tag":"bark"}`, `{"require_field_match":false}`)

	sc := schema.CompileIndexSchema("es_db", "r81_hl_fuzz", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"msg":   {Type: "text"},
			"body":  {Type: "text"},
			"tag":   {Type: "keyword"},
		},
	})
	allowed := buildAllowedHighlightQueryFields([]string{"title", "msg", "body", "tag"}, sc)

	f.Fuzz(func(t *testing.T, queryExpr, docRaw, hlRaw string) {
		if len(queryExpr) > 512 || len(docRaw) > 2048 || len(hlRaw) > 1024 {
			return
		}
		var terms []string
		extractLuceneScopedTermsForHighlight(queryExpr, true, allowed, &terms)

		var req esast.SearchRequest
		_ = json.Unmarshal([]byte(`{"query":{"query_string":{"query":`+quoteJSONStrFuzzR81(queryExpr)+`}},"highlight":`+hlRaw+`}`), &req)
		if req.Query != nil {
			_ = collectQueryHighlightTermsWave3R63(req.Query)
			_ = compileHighlightRegexForFields(req.Query, []string{"title", "msg"}, true, sc)
		}
		if json.Valid([]byte(docRaw)) {
			_ = buildHighlightMapWithSchema(json.RawMessage(docRaw), &req, sc)
		}
	})
}

func FuzzRound81OpenSearchMLPluginAndISMPolicies(f *testing.F) {
	f.Add(http.MethodPost, "/_plugins/_ml/models/_register", `{"name":"fuzz-m","deploy":true}`)
	f.Add(http.MethodPost, "/_plugins/_ml/_predict/text_embedding/m1", `{"text_docs":["hello"]}`)
	f.Add(http.MethodPut, "/_plugins/_ism/policies/pol1", `{"policy":{"default_state":"hot","states":[{"name":"hot","actions":[],"transitions":[]}]}}`)
	f.Add(http.MethodGet, "/_plugins/_ism/policies/pol1", ``)

	f.Fuzz(func(t *testing.T, method, path, body string) {
		if len(method) > 16 || len(path) > 256 || len(body) > 4096 {
			return
		}
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead:
		default:
			method = http.MethodPost
		}
		path = sanitizeFuzzTargetPathR81(path)
		srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = srv.Close(context.Background()) }()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		segs := splitEscapedPathSegsR75(strings.Trim(path, "/"))
		if strings.HasPrefix(path, "/_plugins/_ml") {
			srv.handleOpenSearchMLPluginR80(rec, req, segs)
		} else if strings.HasPrefix(path, "/_plugins/_ism") {
			srv.handleOpenSearchISMR71(rec, req, segs)
		} else {
			srv.Handler().ServeHTTP(rec, req)
		}
	})
}

func FuzzRound81MLRestParityParsers(f *testing.F) {
	f.Add(http.MethodPut, "/_ml/anomaly_detectors/det1", `{"analysis_config":{"bucket_span":"5m","detectors":[{"function":"count"}]},"data_description":{"time_field":"@timestamp"}}`)
	f.Add(http.MethodPut, "/_ml/datafeeds/feed1", `{"indices":["logs-*"],"job_id":"det1"}`)
	f.Add(http.MethodPut, "/_ml/trained_models/tm1", `{"input":{"field_names":["msg"]}}`)
	f.Add(http.MethodPut, "/_ml/calendars/cal1", `{"description":"maint"}`)

	f.Fuzz(func(t *testing.T, method, path, body string) {
		if len(method) > 16 || len(path) > 256 || len(body) > 4096 {
			return
		}
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete:
		default:
			method = http.MethodPut
		}
		path = sanitizeFuzzTargetPathR81(path)
		srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = srv.Close(context.Background()) }()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		segs := splitEscapedPathSegsR75(strings.Trim(path, "/"))
		if len(segs) > 0 && segs[0] == "_ml" {
			srv.handleMLAPI(rec, req, segs)
		} else {
			srv.handleMLDataFrameEvaluate(rec, req)
		}
	})
}

func FuzzRound81BulkNDJSONAndAggsResponse(f *testing.F) {
	f.Add("{\"index\":{\"_index\":\"r81_fb\",\"_id\":\"1\"}}\n{\"k\":\"v\",\"n\":1}\n", `{"by_k":{"terms":{"field":"k"}},"s":{"stats":{"field":"n"}}}`, "k", int64(2))
	f.Add("{\"create\":{\"_index\":\"r81_fb\"}}\n{\"a\":1}\n{\"delete\":{\"_index\":\"r81_fb\",\"_id\":\"1\"}}\n", `{"h":{"auto_date_histogram":{"field":"@timestamp","buckets":4}}}`, "@timestamp", int64(1))
	f.Add("{\"index\":{\"_index\":\"r81_fb\",\"_id\":\"2\"}}\n{\"k\":\"a\\u001fb\",\"n\":3}\n", `{"r":{"range":{"field":"n","ranges":[{"to":5},{"from":5}]}}}`, "a\x1fb", int64(3))

	sc := schema.CompileIndexSchema("es_db", "r81_fb", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"k":          {Type: "keyword"},
			"n":          {Type: "long"},
			"@timestamp": {Type: "date"},
		},
	})

	f.Fuzz(func(t *testing.T, ndjsonBody, aggsJSON, bucketKey string, docCnt int64) {
		if len(ndjsonBody) > 4096 || len(aggsJSON) > 2048 || len(bucketKey) > 128 {
			return
		}
		srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = srv.Close(context.Background()) }()
		recIdx := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recIdx, httptest.NewRequest(http.MethodPut, "/r81_fb", strings.NewReader(`{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"@timestamp":{"type":"date"}}}}`)))
		req := httptest.NewRequest(http.MethodPost, "/_bulk?refresh=true", strings.NewReader(ndjsonBody))
		req.Header.Set("Content-Type", "application/x-ndjson")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)

		var reqAgg esast.SearchRequest
		_ = json.Unmarshal([]byte(`{"size":0,"aggs":`+aggsJSON+`}`), &reqAgg)
		if eff := reqAgg.EffectiveAggs(); len(eff) > 0 {
			rows := map[string][]AggRow{
				"by_k": {{AggName: "by_k", BucketKey: bucketKey, DocCount: docCnt, Value: float64(docCnt)}},
				"s":    {{AggName: "s", BucketKey: "_stats_count", DocCount: docCnt, Value: float64(docCnt)}},
				"r":    {{AggName: "r", BucketKey: "*-5.0", DocCount: docCnt, Value: float64(docCnt)}},
			}
			_ = buildAggsMapWithSchema("r81_fb", "", eff, rows, docCnt, nil, sc)
		}
	})
}

func FuzzRound81DorisBackendParsersAndTimeoutHint(f *testing.F) {
	f.Add("WITH `c` AS (SELECT * FROM `t`) (SELECT `_id`, `_version`, `_source`, `_routing` FROM `c`) UNION ALL (SELECT `_id`, `_version`, `_source` FROM `c`)", "Error 1105 (HY000): [E-7412] Invalid type for variant column", true, true)
	f.Add("SELECT `_id`, `_version`, '' AS `_source`, CAST(1.0 AS DOUBLE) AS `_score` FROM `es_db`.`tbl`", "Unknown column '__DORIS_DELETE_SIGN__' in 'field list'", false, true)
	f.Add("SELECT `_id` FROM `es_db`.`tbl`", "SELECT `_id`", true, false)
	f.Add("WITH `base_matched` AS (SELECT `_id`, `tags` FROM `es_db`.`tbl` WHERE `a` > 1)\n(SELECT `_id` FROM `base_matched` WHERE array_exists(_x -> _x = 'a', `tags`)) UNION ALL (SELECT `_id` FROM `base_matched`)", "", true, false)
	f.Add("SELECT `_id` FROM `es_db`.`tbl` WHERE 'array_exists(_x -> _x)' = 'x'", "", false, true)
	f.Add("ⱥFROM `a`.`b`", "", true, true)
	f.Add("WITH `c` AS (SELECT 'ﬀ') SELECT `_id` FROM `es_db`.`tbl`", "", true, true)
	f.Add("WITH `base_matched` AS (\")\nFROM `base_matched`->FROM `base_matched`", "", true, false)

	f.Fuzz(func(t *testing.T, sqlStr, errMsg string, incRaw, incRouting bool) {
		if len(sqlStr) > 2048 || len(errMsg) > 512 {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = injectDorisQueryTimeoutHintR80(ctx, sqlStr)
		_, _ = injectHitsSelectColumns(sqlStr, incRaw, incRouting)
		_, _, _ = extractDorisFromDBAndTableR73(sqlStr)
		inlined := inlineBaseMatchedCTEIfLambdaR94(sqlStr)
		const ctePrefix = "WITH `base_matched` AS ("
		if strings.HasPrefix(sqlStr, ctePrefix) {
			if nl := strings.IndexByte(sqlStr, '\n'); nl > len(ctePrefix)+1 && strings.HasSuffix(sqlStr[:nl], ")") {
				inner := sqlStr[len(ctePrefix) : nl-1]
				body := sqlStr[nl+1:]
				if !strings.ContainsAny(inner, "'\"`()") && !strings.HasPrefix(body, ctePrefix) && hasLambdaArrowOutsideLiteralsR94(body) {
					_, fromCount := replaceFromBaseMatchedOutsideLiteralsR95(body, inner)
					if fromCount >= 1 && strings.HasPrefix(inlined, ctePrefix) {
						t.Fatalf("CTE lambda not inlined: in=%q out=%q", sqlStr, inlined)
					}
				}
			}
		}
		_ = CheckStrictNereidsNormalizedSQLR94(inlined)
		e := errors.New(errMsg)
		_ = isMissingColumnSQLError(e)
		_ = isMissingDeleteSignSQLErrorR68(e)
		_ = isDorisVariantRawDocProjectionError(e)
	})
}

func quoteJSONStrFuzzR81(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func sanitizeFuzzTargetPathR81(p string) string {
	var b strings.Builder
	b.Grow(len(p) + 1)
	b.WriteByte('/')
	for i := 0; i < len(p); i++ {
		c := p[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '_' || c == '-' || c == '.' || c == '*' || c == ',' {
			if c == '/' && b.Len() == 1 {
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

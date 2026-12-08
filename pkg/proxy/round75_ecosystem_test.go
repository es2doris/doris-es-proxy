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
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func seedRound75EcosystemIndex(t *testing.T, h http.Handler, idx string) {
	t.Helper()
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/"+idx, `{
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"title":      {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"env":        {"type": "keyword"},
				"note":       {"type": "keyword"},
				"ip_addr":    {"type": "ip"},
				"ips":        {"type": "ip"},
				"dates":      {"type": "date"},
				"score":      {"type": "integer"},
				"active":     {"type": "boolean"},
				"vec":        {"type": "dense_vector", "dims": 2, "similarity": "l2_norm"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create %s failed: %d %v", idx, code, doc)
	}
	bulk := strings.Join([]string{
		`{"index":{"_index":"` + idx + `","_id":"1"}}`,
		`{"@timestamp":"2026-01-10T08:00:00Z","title":"Apache Doris Vector Search","env":"prod","note":"alpha, \"quoted\"\nline","ip_addr":"10.0.0.1","ips":["10.0.0.1","10.0.0.2"],"dates":["2026-01-10T08:00:00Z","2026-01-10T09:00:00Z"],"score":100,"active":true,"vec":[1.0,0.0]}`,
		`{"index":{"_index":"` + idx + `","_id":"2"}}`,
		`{"@timestamp":"2026-01-10T08:00:00Z","title":"Apache Doris SQL Engine","env":"prod","note":"plain","ip_addr":"10.0.0.2","score":80,"active":true,"vec":[0.9,0.2]}`,
		`{"index":{"_index":"` + idx + `","_id":"3"}}`,
		`{"@timestamp":"2026-01-10T10:30:00Z","title":"Stage Cluster Notes","env":"stage","ip_addr":"10.0.0.3","score":40,"active":false,"vec":[0.0,1.0]}`,
		`{"index":{"_index":"` + idx + `","_id":"4"}}`,
		`{"@timestamp":"2026-01-10T10:30:00Z","title":"Dev Sandbox Guide","env":"stage","score":20,"active":true,"vec":[0.2,0.9]}`,
	}, "\n") + "\n"
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("bulk %s failed: %d %v", idx, code, doc)
	}
}

func TestRound75_Wave3A_ESQL_StatsWhere_StdDev_CSV_Dissect_MVExpand_Keep_Cap(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound75EcosystemIndex(t, h, "r75_esql")

	// 1. Pushed filtered STATS ... WHERE, STD_DEV, VARIANCE, MEDIAN, PERCENTILE + unaliased WHERE with '='
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r75_esql | STATS total = COUNT(*), hi = COUNT(*) WHERE score >= 80, active_sum = SUM(score) WHERE active == true, sd = STD_DEV(score), vr = VARIANCE(score), md = MEDIAN(score), p90 = PERCENTILE(score, 90) BY env | SORT env ASC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL STATS WHERE pushdown failed: %d %v", code, doc)
	}
	vals, _ := doc["values"].([]any)
	if len(vals) != 2 {
		t.Fatalf("expected 2 groups, got %v", vals)
	}
	prodRow := vals[0].([]any)
	if int(prodRow[0].(float64)) != 2 || int(prodRow[1].(float64)) != 2 || int(prodRow[2].(float64)) != 180 {
		t.Fatalf("unexpected prod STATS WHERE row: %v", prodRow)
	}
	// prod scores [80, 100]: mean=90, pop variance=100, pop std_dev=10
	if prodRow[3].(float64) < 9.99 || prodRow[3].(float64) > 10.01 || prodRow[4].(float64) < 99.9 || prodRow[4].(float64) > 100.1 {
		t.Fatalf("unexpected STD_DEV/VARIANCE for prod: sd=%v vr=%v", prodRow[3], prodRow[4])
	}
	if prodRow[5] == nil || prodRow[6] == nil {
		t.Fatalf("expected non-nil MEDIAN and PERCENTILE: %v", prodRow)
	}

	// 2. Runtime STATS ... WHERE fallback (unpushable EVAL prior to STATS)
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r75_esql | EVAL doubled = score * 2 | STATS cnt = COUNT(*), big = COUNT(*) WHERE doubled >= 160, sd = STD_DEV(doubled), vr = VARIANCE(doubled) BY env | SORT env ASC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("runtime ES|QL STATS WHERE failed: %d %v", code, doc)
	}
	rVals, _ := doc["values"].([]any)
	if len(rVals) != 2 || int(rVals[0].([]any)[1].(float64)) != 2 || int(rVals[1].([]any)[1].(float64)) != 0 {
		t.Fatalf("unexpected runtime STATS WHERE values: %v", rVals)
	}

	// 3. Direct GROUP BY @timestamp and MIN/MAX date formatting in STATS pushdown
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r75_esql | STATS mn = MIN(@timestamp), mx = MAX(@timestamp) BY @timestamp | SORT @timestamp ASC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL STATS MIN/MAX date pushdown failed: %d %v", code, doc)
	}
	dVals, _ := doc["values"].([]any)
	if len(dVals) != 2 {
		t.Fatalf("expected 2 date buckets, got %v", dVals)
	}
	firstDateRow := dVals[0].([]any)
	if firstDateRow[0] != "2026-01-10T08:00:00.000Z" || firstDateRow[1] != "2026-01-10T08:00:00.000Z" || firstDateRow[2] != "2026-01-10T08:00:00.000Z" {
		t.Fatalf("expected ISO-8601 formatted dates on pushed MIN/MAX/GROUP BY date, got %v", firstDateRow)
	}

	// 4. SHOW FUNCTIONS lists MEDIAN, PERCENTILE, STD_DEV, VARIANCE
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{"query":"SHOW FUNCTIONS"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SHOW FUNCTIONS failed: %d %v", code, doc)
	}
	fnJSON, _ := json.Marshal(doc)
	for _, fnName := range []string{"MEDIAN", "PERCENTILE", "STD_DEV", "VARIANCE"} {
		if !strings.Contains(string(fnJSON), `"`+fnName+`"`) {
			t.Fatalf("SHOW FUNCTIONS missing %s", fnName)
		}
	}

	// 5. RFC-4180 CSV/TSV escaping in ES|QL
	reqCSV := httptest.NewRequest(http.MethodPost, "/_query?format=csv", strings.NewReader(`{"query":"FROM r75_esql | WHERE _id == \"1\" | KEEP note"}`))
	reqCSV.Header.Set("Content-Type", "application/json")
	recCSV := httptest.NewRecorder()
	h.ServeHTTP(recCSV, reqCSV)
	if recCSV.Code != http.StatusOK {
		t.Fatalf("ES|QL CSV failed: %d %s", recCSV.Code, recCSV.Body.String())
	}
	parsedCSV, err := csv.NewReader(strings.NewReader(recCSV.Body.String())).ReadAll()
	if err != nil || len(parsedCSV) != 2 || parsedCSV[1][0] != "alpha, \"quoted\"\nline" {
		t.Fatalf("expected RFC-4180 round-trip in ES|QL CSV, err=%v rows=%#v raw=%q", err, parsedCSV, recCSV.Body.String())
	}

	// 6. DISSECT 0-match column registration & MV_EXPAND type preservation
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r75_esql | WHERE _id == \"4\" | DISSECT title \"%{prefix}::%{suffix}\" | KEEP prefix, suffix"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL DISSECT 0-match failed: %d %v", code, doc)
	}
	colsBytes, _ := json.Marshal(doc["columns"])
	if !strings.Contains(string(colsBytes), `"prefix"`) || !strings.Contains(string(colsBytes), `"suffix"`) {
		t.Fatalf("expected 0-match DISSECT to register columns prefix & suffix, got %s", colsBytes)
	}

	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_query", `{
		"query": "FROM r75_esql | WHERE _id == \"1\" | MV_EXPAND ips | MV_EXPAND dates | KEEP ips, dates"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("ES|QL MV_EXPAND failed: %d %v", code, doc)
	}
	colsSlice, _ := doc["columns"].([]any)
	typeByCol := map[string]string{}
	for _, cAny := range colsSlice {
		cm, _ := cAny.(map[string]any)
		typeByCol[fmt.Sprintf("%v", cm["name"])] = fmt.Sprintf("%v", cm["type"])
	}
	if typeByCol["ips"] != "ip" || typeByCol["dates"] != "date" {
		t.Fatalf("expected MV_EXPAND to preserve ip/date types, got %v", typeByCol)
	}

	// 7. Chained KEEP pushdown guard + 10000 unpushed fetch cap
	sumR75 := inspectESQLFromTargetSchemasForReqR73(s, context.Background(), nil, "r75_esql")
	keepPlan := buildESQLSearchPushdownR72([]string{"FROM r75_esql", "KEEP env", "KEEP env, score", "SORT score DESC"}, nil, 0, sumR75, nil)
	if len(keepPlan.sort) != 0 {
		t.Fatalf("expected chained KEEP to block pushdown of SORT on dropped column score, got sort=%#v", keepPlan.sort)
	}
	evalPlan := buildESQLSearchPushdownR72([]string{"FROM r75_esql", "EVAL x = score + 1", "LIMIT 5"}, nil, 0, sumR75, nil)
	if evalPlan.size != 10000 {
		t.Fatalf("expected unpushed EVAL before LIMIT to fetch 10000 docs, got %d", evalPlan.size)
	}
	capPlan := buildESQLSearchPushdownR72([]string{"FROM r75_esql", "LIMIT 25000"}, nil, 0, sumR75, nil)
	if capPlan.size != 10000 {
		t.Fatalf("expected LIMIT 25000 clamped to 10000, got %d", capPlan.size)
	}
}

func TestRound75_Wave3A_SQL_ILike_Case_Cast_Match_Query_Distinct_AliasOrder_DateFmt(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()
	seedRound75EcosystemIndex(t, h, "r75_sql")

	// 1. ILIKE case-insensitivity in runtime, pushdown & /_sql/translate
	code, doc, _ := doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT env, title FROM r75_sql WHERE title.keyword ILIKE '%VECTOR%' ORDER BY score DESC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL ILIKE failed: %d %v", code, doc)
	}
	rows, _ := doc["rows"].([]any)
	if len(rows) != 1 || rows[0].([]any)[1] != "Apache Doris Vector Search" {
		t.Fatalf("expected 1 ILIKE match, got %v", rows)
	}

	code, trDoc, _ := doWireTestReq(t, h, http.MethodPost, "/_sql/translate", `{
		"query": "SELECT env FROM r75_sql WHERE env ILIKE 'PR%' AND MATCH(title, 'doris')"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("/_sql/translate failed: %d %v", code, trDoc)
	}
	trJSON, _ := json.Marshal(trDoc)
	if !strings.Contains(string(trJSON), `"case_insensitive":true`) || !strings.Contains(string(trJSON), `"match"`) {
		t.Fatalf("expected case_insensitive wildcard and match DSL in /_sql/translate, got %s", trJSON)
	}

	// 2. CASE (simple + searched) and CAST(expr AS type)
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT CASE WHEN score >= 80 THEN 'high' ELSE 'low' END AS tier, CASE env WHEN 'prod' THEN 1 ELSE 0 END AS is_prod, CAST(score AS DOUBLE) AS score_d, CAST(score AS VARCHAR) AS score_s FROM r75_sql ORDER BY score DESC LIMIT 2"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL CASE+CAST failed: %d %v", code, doc)
	}
	rows, _ = doc["rows"].([]any)
	if len(rows) != 2 || rows[0].([]any)[0] != "high" || int(rows[0].([]any)[1].(float64)) != 1 || rows[0].([]any)[3] != "100" {
		t.Fatalf("unexpected CASE+CAST rows: %v", rows)
	}

	// 3. WHERE MATCH(...) & WHERE QUERY(...)
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT _id FROM r75_sql WHERE MATCH(title, 'Sandbox') OR QUERY('title:Cluster') ORDER BY _id ASC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL MATCH/QUERY failed: %d %v", code, doc)
	}
	rows, _ = doc["rows"].([]any)
	if len(rows) != 2 || rows[0].([]any)[0] != "3" || rows[1].([]any)[0] != "4" {
		t.Fatalf("expected docs 3 and 4 from MATCH OR QUERY, got %v", rows)
	}

	// 4. Pushed MIN(date)/MAX(date), direct GROUP BY @timestamp ISO-8601 + datetime type, DISTINCT & aliased ORDER BY
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT @timestamp, MIN(@timestamp) AS mn, MAX(@timestamp) AS mx, COUNT(*) AS cnt FROM r75_sql GROUP BY @timestamp ORDER BY cnt DESC, mn ASC"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL GROUP BY @timestamp + MIN/MAX date failed: %d %v", code, doc)
	}
	cols, _ := doc["columns"].([]any)
	rows, _ = doc["rows"].([]any)
	if len(rows) != 2 || cols[1].(map[string]any)["type"] != "datetime" || rows[0].([]any)[1] != "2026-01-10T08:00:00.000Z" {
		t.Fatalf("expected datetime MIN/MAX date formatting, cols=%v rows=%v", cols, rows)
	}

	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_sql", `{
		"query": "SELECT DISTINCT env AS e FROM r75_sql ORDER BY e DESC LIMIT 2"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("SQL DISTINCT + aliased ORDER BY failed: %d %v", code, doc)
	}
	rows, _ = doc["rows"].([]any)
	if len(rows) != 2 || rows[0].([]any)[0] != "stage" || rows[1].([]any)[0] != "prod" {
		t.Fatalf("expected [stage, prod], got %v", rows)
	}
}

func TestRound75_Wave3B_Semantic_RadialKNN_MSearch_Retrievers_And_Hybrid(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	h := s.Handler()

	// Setup semantic inference + indices
	code, doc, _ := doWireTestReq(t, h, http.MethodPut, "/_inference/text_embedding/r75-emb", `{
		"service": "test_service",
		"service_settings": {"dimensions": 2}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create _inference failed: %d %v", code, doc)
	}
	for _, idxName := range []string{"r75_vec_a", "r75_vec_b"} {
		code, doc, _ = doWireTestReq(t, h, http.MethodPut, "/"+idxName, `{
			"mappings": {
				"properties": {
					"title": {"type": "text"},
					"cat":   {"type": "keyword"},
					"sem":   {"type": "semantic_text", "inference_id": "r75-emb"},
					"vec":   {"type": "dense_vector", "dims": 2, "similarity": "l2_norm"}
				}
			}
		}`, nil)
		if code != http.StatusOK {
			t.Fatalf("create %s failed: %d %v", idxName, code, doc)
		}
	}
	// Populate docs with colliding _id "1" across r75_vec_a and r75_vec_b + 12 radial hits in r75_vec_a
	var bulkLines []string
	bulkLines = append(bulkLines,
		`{"index":{"_index":"r75_vec_a","_id":"1"}}`,
		`{"title":"apache doris engine","cat":"a_only","sem":"apache doris engine","vec":[1.0,0.0]}`,
		`{"index":{"_index":"r75_vec_b","_id":"1"}}`,
		`{"title":"unrelated other doc","cat":"b_only","sem":"unrelated doc","vec":[0.0,1.0]}`,
		`{"index":{"_index":"r75_vec_b","_id":"2"}}`,
		`{"title":"doris search guide","cat":"b_only","sem":"doris search","vec":[0.95,0.05]}`,
	)
	for i := 2; i <= 13; i++ {
		bulkLines = append(bulkLines,
			fmt.Sprintf(`{"index":{"_index":"r75_vec_a","_id":"rad_%d"}}`, i),
			fmt.Sprintf(`{"title":"radial match %d","cat":"rad","sem":"doris radial %d","vec":[1.0,0.01]}`, i, i),
		)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_bulk?refresh=true", strings.Join(bulkLines, "\n")+"\n", map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("bulk failed: %d %v", code, doc)
	}

	// 1. semantic inside retriever.standard, aggs filter, sub_searches & rescore
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r75_vec_a/_search", `{
		"retriever": {"standard": {"query": {"semantic": {"field": "sem", "query": "apache doris"}}}},
		"aggs": {"sem_f": {"filter": {"semantic": {"field": "sem", "query": "doris"}}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("semantic in retriever/aggs failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r75_vec_a/_search", `{
		"query": {"match_all": {}},
		"rescore": [{"window_size": 5, "query": {"rescore_query": {"semantic": {"field": "sem", "query": "doris"}}}}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("semantic in rescore failed: %d %v", code, doc)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r75_vec_a/_search", `{
		"size": 5,
		"sub_searches": [{"query": {"semantic": {"field": "sem", "query": "apache doris"}}}],
		"rank": {"rrf": {"window_size": 5, "rank_constant": 60}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("semantic in sub_searches failed: %d %v", code, doc)
	}

	// 2. Radial knn/neural (min_score & max_distance without k) + mutual exclusion 400
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r75_vec_a/_search", `{
		"size": 20,
		"query": {"knn": {"vec": {"vector": [1.0, 0.0], "max_distance": 0.25}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("radial knn max_distance without k failed: %d %v", code, doc)
	}
	totVal := int(doc["hits"].(map[string]any)["total"].(map[string]any)["value"].(float64))
	if totVal < 12 {
		t.Fatalf("expected all >=12 radial hits returned without k=10 clamp, got total=%d", totVal)
	}
	code, _, _ = doWireTestReq(t, h, http.MethodPost, "/r75_vec_a/_search", `{
		"query": {"knn": {"vec": {"vector": [1.0, 0.0], "min_score": 0.5, "max_distance": 0.5}}}
	}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 when both min_score and max_distance set, got %d", code)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r75_vec_a/_search", `{
		"query": {"neural": {"vec": {"query_text": "doris", "model_id": "r75-emb", "min_score": 0.1}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("radial neural min_score without k failed: %d %v", code, doc)
	}

	// 3. _msearch per-item search_pipeline / _none precedence over URL & index default
	if c, _, _ := doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/p_trunc_1", `{
		"response_processors": [{"truncate_hits": {"target_size": 1}}]
	}`, nil); c != http.StatusOK {
		t.Fatalf("create pipeline p_trunc_1 failed: %d", c)
	}
	if c, _, _ := doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/p_trunc_2", `{
		"response_processors": [{"truncate_hits": {"target_size": 2}}]
	}`, nil); c != http.StatusOK {
		t.Fatalf("create pipeline p_trunc_2 failed: %d", c)
	}
	msearchBody := strings.Join([]string{
		`{"index":"r75_vec_a","search_pipeline":"_none"}`,
		`{"size":5,"query":{"match_all":{}}}`,
		`{"index":"r75_vec_a","search_pipeline":"p_trunc_2"}`,
		`{"size":5,"query":{"match_all":{}}}`,
	}, "\n") + "\n"
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/_msearch?search_pipeline=p_trunc_1", msearchBody, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK {
		t.Fatalf("_msearch failed: %d %v", code, doc)
	}
	msResps := doc["responses"].([]any)
	hits0 := len(msResps[0].(map[string]any)["hits"].(map[string]any)["hits"].([]any))
	hits1 := len(msResps[1].(map[string]any)["hits"].(map[string]any)["hits"].([]any))
	if hits0 != 5 || hits1 != 2 {
		t.Fatalf("expected item0 _none -> 5 hits and item1 p_trunc_2 -> 2 hits, got %d and %d", hits0, hits1)
	}

	// 4. Nested rule inside retriever.rrf preserves pinning
	code, _, _ = doWireTestReq(t, h, http.MethodPut, "/_query_rules/r75_rules", `{
		"rules": [{"rule_id":"pin1","type":"pinned","criteria":[{"type":"contains","metadata":"kw","values":["pin"]}],"actions":{"ids":["rad_12"]}}]
	}`, nil)
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("put query ruleset failed: %d", code)
	}
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r75_vec_a/_search", `{
		"retriever": {
			"rrf": {
				"retrievers": [
					{"rule": {"ruleset_id": "r75_rules", "match_criteria": {"kw": "pin"}, "retriever": {"standard": {"query": {"match_all": {}}}}}},
					{"standard": {"query": {"term": {"_id": "rad_12"}}}}
				],
				"rank_constant": 60,
				"rank_window_size": 10
			}
		},
		"size": 5
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("nested rule inside rrf failed: %d %v", code, doc)
	}
	rHits := doc["hits"].(map[string]any)["hits"].([]any)
	if len(rHits) == 0 || rHits[0].(map[string]any)["_id"] != "rad_12" {
		t.Fatalf("expected nested rule pin rad_12 preserved at top of rrf, got %v", rHits)
	}

	// 5. linear min_score isolation from aggs + multi-index colliding _id isolation + collapse/highlight
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r75_vec_a,r75_vec_b/_search", `{
		"retriever": {
			"linear": {
				"retrievers": [
					{"retriever": {"standard": {"query": {"term": {"_id": "1"}}}}, "weight": 1.0, "normalizer": "none"},
					{"retriever": {"standard": {"query": {"match": {"title": "doris"}}}}, "weight": 0.5, "normalizer": "min_max"}
				],
				"min_score": 5.0
			}
		},
		"aggs": {"by_cat": {"terms": {"field": "cat"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("linear retriever min_score+aggs failed: %d %v", code, doc)
	}
	linHits := doc["hits"].(map[string]any)["hits"].([]any)
	catBuckets := doc["aggregations"].(map[string]any)["by_cat"].(map[string]any)["buckets"].([]any)
	if len(linHits) != 0 || len(catBuckets) == 0 {
		t.Fatalf("expected linear min_score=5 to filter hits (got %d) WITHOUT emptying aggs (got %d buckets)", len(linHits), len(catBuckets))
	}

	// Colliding _id "1" between r75_vec_a (a_only) and r75_vec_b (b_only): query matching only r75_vec_a:_id=1 must NOT leak b_only into aggs!
	code, doc, _ = doWireTestReq(t, h, http.MethodPost, "/r75_vec_a,r75_vec_b/_search", `{
		"query": {
			"hybrid": {
				"queries": [
					{"match": {"title": "engine"}},
					{"term": {"cat": "a_only"}}
				]
			}
		},
		"collapse": {"field": "cat"},
		"highlight": {"fields": {"title": {}}},
		"aggs": {"by_cat": {"terms": {"field": "cat"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("multi-index hybrid collapse+highlight+aggs failed: %d %v", code, doc)
	}
	hybAggs := doc["aggregations"].(map[string]any)["by_cat"].(map[string]any)["buckets"].([]any)
	if len(hybAggs) != 1 || hybAggs[0].(map[string]any)["key"] != "a_only" {
		t.Fatalf("expected multi-index colliding _id isolated to a_only only, got %v", hybAggs)
	}
	hybHits := doc["hits"].(map[string]any)["hits"].([]any)
	if len(hybHits) != 1 || hybHits[0].(map[string]any)["highlight"] == nil || hybHits[0].(map[string]any)["fields"] == nil {
		t.Fatalf("expected fused hybrid highlight & collapse fields populated, got %v", hybHits)
	}
}

func TestRound75_Wave3C_OpenSearchSQLCursor_PPL_And_SearchPipelineProcessors(t *testing.T) {
	t.Parallel()
	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	s.SetAllowTestFixtureAuth(true)
	s.SetESDistribution("opensearch")
	s.SetTargetESVersion("2.15.0")
	h := s.Handler()
	seedRound75EcosystemIndex(t, h, "r75_os")

	// 1. OpenSearch /_plugins/_sql cursor pagination + /close
	code, page1, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_sql", `{
		"query": "SELECT _id, env FROM r75_os ORDER BY _id ASC",
		"fetch_size": 2
	}`, nil)
	if code != http.StatusOK || int(page1["size"].(float64)) != 2 {
		t.Fatalf("_plugins/_sql page1 failed: %d %v", code, page1)
	}
	curID, _ := page1["cursor"].(string)
	if curID == "" {
		t.Fatalf("expected cursor token in _plugins/_sql response, got %v", page1)
	}
	code, page2, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_sql", fmt.Sprintf(`{"cursor":%q}`, curID), nil)
	if code != http.StatusOK || int(page2["size"].(float64)) != 2 || len(page2["schema"].([]any)) == 0 {
		t.Fatalf("_plugins/_sql cursor page2 failed: %d %v", code, page2)
	}
	code, closeDoc, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_sql/close", fmt.Sprintf(`{"cursor":%q}`, curID), nil)
	if code != http.StatusOK || closeDoc["succeeded"] != true {
		t.Fatalf("_plugins/_sql/close failed: %d %v", code, closeDoc)
	}

	// 2. OpenSearch PPL span(), isnull, isnotnull, fillnull
	code, pplSpan, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl", `{
		"query": "search source=r75_os | stats count() as cnt by span(@timestamp, 1h)"
	}`, nil)
	if code != http.StatusOK || len(pplSpan["datarows"].([]any)) != 2 {
		t.Fatalf("PPL span() failed: %d %v", code, pplSpan)
	}
	code, pplNull, _ := doWireTestReq(t, h, http.MethodPost, "/_plugins/_ppl", `{
		"query": "search source=r75_os | where isnull(note) | fillnull with \"missing\" in note | fields _id, note"
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("PPL isnull + fillnull failed: %d %v", code, pplNull)
	}
	nullRows := pplNull["datarows"].([]any)
	if len(nullRows) != 2 || nullRows[0].([]any)[1] != "missing" {
		t.Fatalf("expected 2 docs filled with 'missing', got %v", nullRows)
	}

	// 3. _search/pipeline neural_query_enricher, rerank & truncate_hits
	if c, _, _ := doWireTestReq(t, h, http.MethodPut, "/_inference/text_embedding/r75-def-emb", `{"service":"test_service","service_settings":{"dimensions":2}}`, nil); c != http.StatusOK {
		t.Fatalf("put _inference failed: %d", c)
	}
	// Verify neural_query_enricher mutates query request & rerank + truncate_hits rewrite response
	enriched := applySearchPipelineRequestProcessorsR71(map[string]any{
		"request_processors": []any{
			map[string]any{
				"neural_query_enricher": map[string]any{
					"default_model_id":        "r75-def-emb",
					"neural_field_default_id": map[string]any{"vec_special": "r75-special-emb"},
				},
			},
		},
	}, []byte(`{"query":{"bool":{"must":[{"neural":{"vec":{"query_text":"doris"}}},{"neural":{"vec_special":{"query_text":"vector"}}}]}}}`))
	if !strings.Contains(string(enriched), `"r75-def-emb"`) || !strings.Contains(string(enriched), `"r75-special-emb"`) {
		t.Fatalf("expected neural_query_enricher to inject default & per-field model_id, got %s", enriched)
	}

	code, _, _ = doWireTestReq(t, h, http.MethodPut, "/_search/pipeline/r75_rerank_trunc", `{
		"response_processors": [
			{"rerank": {"context": {"document_fields": ["title"]}, "query_text": "vector search"}},
			{"truncate_hits": {"target_size": 2}}
		]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create rerank+truncate pipeline failed: %d", code)
	}
	code, rrDoc, _ := doWireTestReq(t, h, http.MethodPost, "/r75_os/_search?search_pipeline=r75_rerank_trunc", `{
		"size": 4,
		"query": {"match_all": {}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("search with rerank+truncate pipeline failed: %d %v", code, rrDoc)
	}
	rrHits := rrDoc["hits"].(map[string]any)["hits"].([]any)
	if len(rrHits) != 2 || rrHits[0].(map[string]any)["_id"] != "1" {
		t.Fatalf("expected rerank+truncate_hits to rank _id=1 top and truncate to 2, got %v", rrHits)
	}
}

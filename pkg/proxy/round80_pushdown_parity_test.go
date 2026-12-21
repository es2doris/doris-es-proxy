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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doR80WireReq(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any, string) {
	t.Helper()
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&doc)
	return rec.Code, doc, raw
}

func TestRound80_MemoryBackend_CompositeDocCountLargeIntAndSearchDSL(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	rows := []AggRow{
		{AggName: "a", BucketKey: "9007199254740993", DocCount: 2, Value: 2},
		{AggName: "a", BucketKey: "9007199254740992", DocCount: 5, Value: 5},
		{AggName: "a", BucketKey: "9007199254740994", DocCount: 2, Value: 2},
	}
	sortMemCompositeBucketsWithPrefixR87(rows, "`_doc_count` DESC, TRY_CAST(`_bucket_key` AS LARGEINT) DESC", false)
	if rows[0].BucketKey != "9007199254740992" || rows[1].BucketKey != "9007199254740994" || rows[2].BucketKey != "9007199254740993" {
		t.Fatalf("unexpected composite _doc_count+LARGEINT sort order: %+v", rows)
	}

	docRow := map[string]any{
		"_id":      "1",
		"f__title": "doris pushdown search engine",
		"f__vec":   []float64{3.0, 4.0},
	}
	if !evalWhereExpr(docRow, "SEARCH('+f__title:doris -f__title:legacy', 'f__title', 'OR')") {
		t.Fatalf("expected multi-clause SEARCH() +doris -legacy to match")
	}
	if evalWhereExpr(docRow, "SEARCH('+f__title:doris -f__title:engine', 'f__title', 'OR')") {
		t.Fatalf("expected multi-clause SEARCH() +doris -engine to reject")
	}
	if v := resolveColumnValue(docRow, "l2_distance_approximate(`f__vec`, [0, 0])"); v == nil {
		t.Fatalf("expected l2_distance_approximate evaluation in MemoryBackend")
	}
	if v := resolveColumnValue(docRow, "inner_product_approximate(`f__vec`, [1, 1])"); v == nil {
		t.Fatalf("expected inner_product_approximate evaluation in MemoryBackend")
	}
	_ = mb
}

func TestRound80_FusedRetrievers_SourceFilter_RRFParallel_And_CollapseInnerHits(t *testing.T) {
	t.Parallel()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = s.Close(context.Background()) }()
	h := s.Handler()

	if c, _, raw := doR80WireReq(t, h, http.MethodPut, "/r80_ret", `{
		"mappings":{"properties":{"grp":{"type":"keyword"},"title":{"type":"text"},"secret":{"type":"keyword"},"rankv":{"type":"integer"}}}
	}`); c != http.StatusOK {
		t.Fatalf("create index: %d %s", c, raw)
	}
	bulk := strings.Join([]string{
		`{"index":{"_id":"1"}}`, `{"grp":"g1","title":"doris search engine","secret":"s1","rankv":10}`,
		`{"index":{"_id":"2"}}`, `{"grp":"g1","title":"doris search","secret":"s2","rankv":5}`,
		`{"index":{"_id":"3"}}`, `{"grp":"g2","title":"doris vector","secret":"s3","rankv":8}`,
	}, "\n") + "\n"
	reqB := httptest.NewRequest(http.MethodPost, "/r80_ret/_bulk?refresh=true", strings.NewReader(bulk))
	reqB.Header.Set("Content-Type", "application/x-ndjson")
	recB := httptest.NewRecorder()
	h.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("bulk failed: %d %s", recB.Code, recB.Body.String())
	}

	// 1. RRF (sub_searches + rank.rrf) with _source:false + collapse.inner_hits + track_total_hits:false
	c, doc, raw := doR80WireReq(t, h, http.MethodPost, "/r80_ret/_search", `{
		"_source": false,
		"track_total_hits": false,
		"size": 5,
		"collapse": {
			"field": "grp",
			"inner_hits": {"name": "by_grp", "size": 2}
		},
		"sub_searches": [
			{"query": {"match": {"title": "doris"}}},
			{"query": {"range": {"rankv": {"gte": 5}}}}
		],
		"rank": {
			"rrf": {
				"rank_window_size": 10
			}
		}
	}`)
	if c != http.StatusOK {
		t.Fatalf("RRF search failed: %d %s", c, raw)
	}
	hitsEnv := doc["hits"].(map[string]any)
	if _, hasTotal := hitsEnv["total"]; hasTotal {
		t.Fatalf("expected track_total_hits:0 to suppress hits.total, got %v", hitsEnv)
	}
	hits := hitsEnv["hits"].([]any)
	if len(hits) != 2 {
		t.Fatalf("expected 2 collapsed RRF hits, got %d (%s)", len(hits), raw)
	}
	hit0 := hits[0].(map[string]any)
	if _, hasSrc := hit0["_source"]; hasSrc {
		t.Fatalf("expected _source:false stripped from RRF hit, got %v", hit0)
	}
	ih, _ := hit0["inner_hits"].(map[string]any)
	if ih == nil || ih["by_grp"] == nil {
		t.Fatalf("expected collapse.inner_hits['by_grp'] on RRF hit, got %v", hit0)
	}

	// 2. Hybrid query preserves _source includes/excludes without blinding collapse/highlight
	c2, doc2, raw2 := doR80WireReq(t, h, http.MethodPost, "/r80_ret/_search", `{
		"_source": {"includes": ["title"]},
		"size": 2,
		"query": {
			"hybrid": {
				"queries": [
					{"match": {"title": "doris"}},
					{"term": {"grp": "g1"}}
				]
			}
		}
	}`)
	if c2 != http.StatusOK {
		t.Fatalf("hybrid search failed: %d %s", c2, raw2)
	}
	h2 := doc2["hits"].(map[string]any)["hits"].([]any)
	if len(h2) == 0 {
		t.Fatalf("expected hybrid hits, got %s", raw2)
	}
	src2 := h2[0].(map[string]any)["_source"].(map[string]any)
	if _, hasSecret := src2["secret"]; hasSecret || src2["title"] == nil {
		t.Fatalf("expected hybrid _source includes to keep title and drop secret, got %v", src2)
	}
}

func TestRound80_SingleTargetOffset_SkipSourceColumn_And_MinScorePrecision(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r80_off", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":   {Type: "keyword"},
			"title": {Type: "text"},
		},
	})
	tr := transpiler.NewTranspiler(sc, transpiler.TranspilerOptions{SkipSourceColumn: true})
	var sr esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"_source": false,
		"from": 1,
		"size": 1,
		"query": {"function_score": {"query": {"match": {"title": "doris"}}, "min_score": 1e-5, "weight": 2}}
	}`), &sr)
	plan, err := tr.BuildSearchPlan(&sr)
	if err != nil {
		t.Fatalf("BuildSearchPlan: %v", err)
	}
	if !strings.Contains(plan.HitsSQL, "'' AS `_source`") {
		t.Fatalf("expected SkipSourceColumn SQL projection '' AS _source, got:\n%s", plan.HitsSQL)
	}
	if !strings.Contains(plan.HitsSQL, "LIMIT 1 OFFSET 1") {
		t.Fatalf("expected LIMIT 1 OFFSET 1, got:\n%s", plan.HitsSQL)
	}
	if !strings.Contains(plan.HitsSQL, "1e-05") && !strings.Contains(plan.HitsSQL, "0.00001") {
		t.Fatalf("expected full precision 1e-5 min_score in SQL, got:\n%s", plan.HitsSQL)
	}

	// Wire test: single-target OFFSET pushdown on non-match_all query + _source:false
	mb := NewMemoryBackend(false)
	s := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = s.Close(context.Background()) }()
	h := s.Handler()
	doR80WireReq(t, h, http.MethodPut, "/r80_off", `{"mappings":{"properties":{"cat":{"type":"keyword"}}}}`)
	for _, id := range []string{"a", "b", "c"} {
		doR80WireReq(t, h, http.MethodPut, "/r80_off/_doc/"+id+"?refresh=true", `{"cat":"x"}`)
	}
	c, doc, raw := doR80WireReq(t, h, http.MethodPost, "/r80_off/_search", `{"_source":false,"from":1,"size":1,"query":{"term":{"cat":"x"}},"sort":["_id"]}`)
	if c != http.StatusOK {
		t.Fatalf("single offset search failed: %d %s", c, raw)
	}
	hits := doc["hits"].(map[string]any)["hits"].([]any)
	if len(hits) != 1 || hits[0].(map[string]any)["_id"] != "b" {
		t.Fatalf("expected hit b from OFFSET 1, got %v", hits)
	}
}

func TestRound80_LuceneDoubleNot_ESQLPartialAnd_SQLTopNGroupBy_EQL_OpenSearchML(t *testing.T) {
	t.Parallel()

	s := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = s.Close(context.Background()) }()
	h := s.Handler()

	doR80WireReq(t, h, http.MethodPut, "/r80_all", `{"mappings":{"properties":{"cat":{"type":"keyword"},"msg":{"type":"text"},"@timestamp":{"type":"date"}}}}`)
	doR80WireReq(t, h, http.MethodPut, "/r80_all/_doc/1?refresh=true", `{"cat":"alpha","msg":"doris fast analytics","@timestamp":"2026-01-01T00:00:00Z"}`)
	doR80WireReq(t, h, http.MethodPut, "/r80_all/_doc/2?refresh=true", `{"cat":"alpha","msg":"doris search","@timestamp":"2026-01-01T00:00:01Z"}`)
	doR80WireReq(t, h, http.MethodPut, "/r80_all/_doc/3?refresh=true", `{"cat":"beta","msg":"legacy store","@timestamp":"2026-01-01T00:00:02Z"}`)

	// 1. Lucene NOT NOT cancels double negation, simple_query_string unary - negates properly
	cQS, docQS, rawQS := doR80WireReq(t, h, http.MethodPost, "/r80_all/_search", `{"query":{"query_string":{"query":"NOT NOT msg:doris"}}}`)
	if cQS != http.StatusOK || len(docQS["hits"].(map[string]any)["hits"].([]any)) != 2 {
		t.Fatalf("expected NOT NOT msg:doris to match 2 docs, got %d %s", cQS, rawQS)
	}
	cSQS, docSQS, rawSQS := doR80WireReq(t, h, http.MethodPost, "/r80_all/_search", `{"query":{"simple_query_string":{"query":"doris -fast","fields":["msg"]}}}`)
	if cSQS != http.StatusOK || len(docSQS["hits"].(map[string]any)["hits"].([]any)) != 1 {
		t.Fatalf("expected simple_query_string doris -fast to match 1 doc, got %d %s", cSQS, rawSQS)
	}

	// 2. ES|QL partial AND pushdown helper
	partial := extractPartialAndESQLClausesR80(`cat == "alpha" AND UNKNOWN_UDF(msg) == 1`, esqlIndexFieldSummaryRound63{
		hasMappings: true,
		colTypes:    map[string]string{"cat": "keyword", "msg": "text"},
	}, false)
	if len(partial) != 1 {
		t.Fatalf("expected 1 pushed partial AND clause, got %v", partial)
	}

	// 3. SQL Top-N GROUP BY + EQL stringContains
	cSQL, docSQL, rawSQL := doR80WireReq(t, h, http.MethodPost, "/_sql", `{"query":"SELECT cat, COUNT(*) AS cnt FROM r80_all WHERE cat IS NOT NULL GROUP BY cat ORDER BY cnt DESC LIMIT 1"}`)
	if cSQL != http.StatusOK || len(docSQL["rows"].([]any)) != 1 {
		t.Fatalf("SQL Top-N GROUP BY failed: %d %s", cSQL, rawSQL)
	}
	topRow := docSQL["rows"].([]any)[0].([]any)
	if topRow[0] != "alpha" {
		t.Fatalf("expected alpha as Top-1 group, got %v", topRow)
	}

	// 4. EQL stringContains / startsWith translation
	dslEQL, okEQL, _ := translateEQLExprToESDSLWithExactR81(&eqlFuncExpr{
		name: "startsWith",
		args: []eqlExpr{&eqlFieldExpr{name: "cat"}, &eqlLitExpr{val: "alp"}},
	}, map[string]string{"cat": "keyword"}, 0)
	if !okEQL || dslEQL == nil {
		t.Fatalf("expected EQL startsWith pushdown DSL")
	}

	// 5. OpenSearch _plugins/_ml/models CRUD + deploy + predict + undeploy + delete
	cReg, dReg, rReg := doR80WireReq(t, h, http.MethodPost, "/_plugins/_ml/models/_register", `{"name":"emb-r80","model_format":"ONNX","version":"1.0"}`)
	if cReg != http.StatusOK {
		t.Fatalf("ml register failed: %d %s", cReg, rReg)
	}
	mid, _ := dReg["model_id"].(string)
	if cDep, _, rDep := doR80WireReq(t, h, http.MethodPost, "/_plugins/_ml/models/"+mid+"/_deploy", `{}`); cDep != http.StatusOK {
		t.Fatalf("ml deploy failed: %d %s", cDep, rDep)
	}
	if cPred, dPred, rPred := doR80WireReq(t, h, http.MethodPost, "/_plugins/_ml/_predict/text_embedding/"+mid, `{"text_docs":["doris search"]}`); cPred != http.StatusOK || dPred["inference_results"] == nil {
		t.Fatalf("ml predict failed: %d %s", cPred, rPred)
	}
	if cSrch, dSrch, rSrch := doR80WireReq(t, h, http.MethodPost, "/_plugins/_ml/models/_search", `{}`); cSrch != http.StatusOK || len(dSrch["hits"].(map[string]any)["hits"].([]any)) != 1 {
		t.Fatalf("ml search failed: %d %s", cSrch, rSrch)
	}
	if cUndep, _, rUndep := doR80WireReq(t, h, http.MethodPost, "/_plugins/_ml/models/"+mid+"/_undeploy", `{}`); cUndep != http.StatusOK {
		t.Fatalf("ml undeploy failed: %d %s", cUndep, rUndep)
	}
	if cDel, _, rDel := doR80WireReq(t, h, http.MethodDelete, "/_plugins/_ml/models/"+mid, ``); cDel != http.StatusOK {
		t.Fatalf("ml delete failed: %d %s", cDel, rDel)
	}
}

type r80SkipSourceRecordingBackend struct {
	*MemoryBackend
	lastHitsSQL string
}

func (b *r80SkipSourceRecordingBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	b.lastHitsSQL = sql
	hits, err := b.MemoryBackend.QueryHits(ctx, sql)
	if err != nil {
		return nil, err
	}
	if strings.Contains(sql, "'' AS `_source`") {
		for i := range hits {
			hits[i].Source = nil
		}
	}
	return hits, nil
}

func TestRound80_SkipSourceColumn_BlankSourceWrapperRegression(t *testing.T) {
	t.Parallel()

	be := &r80SkipSourceRecordingBackend{MemoryBackend: NewMemoryBackend(false)}
	s := NewServer("es_compat", be, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = s.Close(context.Background()) }()
	h := s.Handler()

	doR80WireReq(t, h, http.MethodPut, "/r80_skip", `{
		"mappings": {
			"properties": {
				"cat": {"type": "keyword"},
				"chunks": {
					"type": "nested",
					"properties": {
						"text": {"type": "text"}
					}
				}
			}
		}
	}`)
	doR80WireReq(t, h, http.MethodPut, "/r80_skip/_doc/1?refresh=true", `{
		"cat": "alpha",
		"chunks": [
			{"text": "first nested chunk"},
			{"text": "second nested chunk"}
		]
	}`)

	// 1. _source: false + nested.inner_hits must NOT skip _source in SQL and must populate inner_hits.
	cIH, dIH, rIH := doR80WireReq(t, h, http.MethodPost, "/r80_skip/_search", `{
		"_source": false,
		"query": {
			"nested": {
				"path": "chunks",
				"inner_hits": {
					"_source": false,
					"fields": ["chunks.text"]
				},
				"query": {"match_all": {}}
			}
		}
	}`)
	if cIH != http.StatusOK {
		t.Fatalf("nested inner_hits search failed: %d %s", cIH, rIH)
	}
	if strings.Contains(be.lastHitsSQL, "'' AS `_source`") {
		t.Fatalf("nested inner_hits query must not project empty _source, got SQL:\n%s", be.lastHitsSQL)
	}
	hitsIH := dIH["hits"].(map[string]any)["hits"].([]any)
	if len(hitsIH) != 1 {
		t.Fatalf("expected 1 parent hit, got %v", hitsIH)
	}
	ihChunks := hitsIH[0].(map[string]any)["inner_hits"].(map[string]any)["chunks"].(map[string]any)["hits"].(map[string]any)
	ihTot, okTot := ihChunks["total"].(map[string]any)["value"].(json.Number)
	if !okTot || ihTot.String() != "2" {
		t.Fatalf("expected 2 nested inner_hits chunks, got total=%v body=%s", ihChunks["total"], rIH)
	}
	ihFirstHit := ihChunks["hits"].([]any)[0].(map[string]any)
	ihFirstFields, okFields := ihFirstHit["fields"].(map[string]any)
	if !okFields || len(ihFirstFields) == 0 {
		t.Fatalf("expected fields in inner_hits hit, got %v", ihFirstHit)
	}
	if chunkList, okList := ihFirstFields["chunks"].([]any); !okList || len(chunkList) != 1 {
		t.Fatalf("expected ES8 nested fields.chunks with 1 element, got %v", ihFirstFields)
	}

	// 2. _source: false + non-metadata field sort must NOT skip _source and must return sort values.
	cSort, dSort, rSort := doR80WireReq(t, h, http.MethodPost, "/r80_skip/_search", `{"_source":false,"sort":[{"cat":"asc"}]}`)
	if cSort != http.StatusOK {
		t.Fatalf("field sort search failed: %d %s", cSort, rSort)
	}
	if strings.Contains(be.lastHitsSQL, "'' AS `_source`") {
		t.Fatalf("field sort query must not project empty _source, got SQL:\n%s", be.lastHitsSQL)
	}
	sortVals := dSort["hits"].(map[string]any)["hits"].([]any)[0].(map[string]any)["sort"].([]any)
	if len(sortVals) != 1 || sortVals[0] != "alpha" {
		t.Fatalf("expected sort=[\"alpha\"], got %v", sortVals)
	}

	// 3. _source: false + explain / _name / aggs must NOT skip _source.
	for _, body := range []string{
		`{"_source":false,"explain":true,"query":{"term":{"cat":"alpha"}}}`,
		`{"_source":false,"query":{"term":{"cat":{"value":"alpha","_name":"q1"}}}}`,
		`{"_source":false,"size":1,"aggs":{"cats":{"terms":{"field":"cat"}}}}`,
	} {
		c, _, raw := doR80WireReq(t, h, http.MethodPost, "/r80_skip/_search", body)
		if c != http.StatusOK {
			t.Fatalf("search %s failed: %d %s", body, c, raw)
		}
		if strings.Contains(be.lastHitsSQL, "'' AS `_source`") {
			t.Fatalf("search %s must not project empty _source, got SQL:\n%s", body, be.lastHitsSQL)
		}
	}

	// 4. _source: false + metadata-only sort (["_id"]) DOES still project '' AS _source.
	cMeta, dMeta, rMeta := doR80WireReq(t, h, http.MethodPost, "/r80_skip/_search", `{"_source":false,"sort":["_id"]}`)
	if cMeta != http.StatusOK {
		t.Fatalf("metadata sort search failed: %d %s", cMeta, rMeta)
	}
	if !strings.Contains(be.lastHitsSQL, "'' AS `_source`") {
		t.Fatalf("expected metadata-only sort search with _source:false to project '' AS _source, got SQL:\n%s", be.lastHitsSQL)
	}
	metaHit := dMeta["hits"].(map[string]any)["hits"].([]any)[0].(map[string]any)
	if metaHit["_id"] != "1" || metaHit["sort"].([]any)[0] != "1" {
		t.Fatalf("expected hit _id=1 and sort=[\"1\"], got %v", metaHit)
	}
}

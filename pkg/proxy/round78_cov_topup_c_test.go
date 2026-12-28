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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doReqR78C(t *testing.T, srv *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func doReqHdrPrincipalR78C(t *testing.T, srv *Server, method, path, body string, hdrs map[string]string, p *securityPrincipalR67) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if body != "" && hdrs["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if p != nil {
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), p))
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func newTestServerR78C() *Server {
	return NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
}

func TestRound78TopupC_Wave3PolishAndHighlighting(t *testing.T) {
	t.Parallel()
	srv := newTestServerR78C()

	// 1. recordDynamicallyInferredFieldsWave3R63 with nested dynamic template properties (148-158)
	prevSpec := &esast.MappingSpec{
		DynamicTemplates: []map[string]any{
			{
				"nested_obj": map[string]any{
					"match_mapping_type": "object",
					"mapping": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"leaf": map[string]any{
								"type": "keyword",
								"properties": map[string]any{
									"inner": map[string]any{"type": "long"},
								},
							},
						},
					},
				},
			},
		},
	}
	inferred := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"meta": {
				Type: "object",
				Properties: map[string]esast.FieldProperty{
					"leaf": {Type: "text"},
				},
			},
		},
	}
	srv.recordDynamicallyInferredFieldsWave3R63("idx_w3", prevSpec, inferred, []json.RawMessage{
		json.RawMessage(`{"meta":{"leaf":"hello","num":3.5}}`),
	})

	// 2. buildCustomNGramAnalyzerHighlightSnippetsWave3R63 span merging (overlapping + disjoint) (899-907)
	recNG := doReqR78C(t, srv, http.MethodPut, "/idx_ngram", `{
		"settings":{"analysis":{"tokenizer":{"my_ng":{"type":"ngram","min_gram":2,"max_gram":3}},"analyzer":{"my_ng_an":{"type":"custom","tokenizer":"my_ng"}}}},
		"mappings":{"properties":{"body":{"type":"text","analyzer":"my_ng_an"}}}
	}`)
	if recNG.Code != http.StatusOK {
		t.Fatalf("PUT /idx_ngram failed: %d %s", recNG.Code, recNG.Body.String())
	}
	srv.mu.RLock()
	ngSchema := srv.indices["idx_ngram"]
	srv.mu.RUnlock()
	effQ := &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "abc"}}}
	snips, okSnip := srv.buildCustomNGramAnalyzerHighlightSnippetsWave3R63(
		"idx_ngram", ngSchema, "body", []string{"abcd abxx"}, effQ, "<em>", "</em>", false,
	)
	if !okSnip || len(snips) == 0 {
		t.Fatalf("expected custom ngram highlight snippets, got ok=%v snips=%v", okSnip, snips)
	}

	// 3. extractLuceneClausesForMatchedFieldsR66 with field:val and allowed map (1818-1824)
	var clauses []hlMatchedClauseSpecR66
	extractLuceneClausesForMatchedFieldsR66(
		"title:alpha other:beta",
		false,
		map[string]bool{"title": true},
		0,
		"standard",
		"",
		&clauses,
	)
	if len(clauses) != 1 || clauses[0].text != "alpha" {
		t.Fatalf("unexpected clauses: %+v", clauses)
	}

	// 4. buildUnifiedMatchedFieldsHighlightSnippetsR66 with noMatchSize > 0 and no hits (2019-2027)
	umSchema := &schema.IndexSchema{
		IndexName: "idx_um",
		Fields: map[string]schema.FieldBinding{
			"body":     {ESFieldPath: "body", ESType: "text", Analyzer: "standard"},
			"body.std": {ESFieldPath: "body.std", ESType: "text", Analyzer: "standard"},
		},
	}
	umQ := &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "nomatchtoken"}}}
	umSnips, okUM := srv.buildUnifiedMatchedFieldsHighlightSnippetsR66(
		"idx_um", umSchema, "body", []string{"body.std"},
		[]string{"abcdef"}, umQ, false, "<em>", "</em>", false, 100, 1, 3, -1,
	)
	if !okUM || len(umSnips) != 1 || umSnips[0] != "abc" {
		t.Fatalf("expected truncated no_match_size snippet 'abc', got ok=%v snips=%v", okUM, umSnips)
	}
}

func TestRound78TopupC_SearchFetchAndSpatial(t *testing.T) {
	t.Parallel()

	// 1. populateNestedKNNInnerHitsR61Search ancestor fallback in NestedRoots (340-344)
	knnSchema := &schema.IndexSchema{
		IndexName:   "idx_knn",
		NestedRoots: map[string]string{"items": "nested"},
		Fields: map[string]schema.FieldBinding{
			"items.vec": {
				ESFieldPath:       "items.vec",
				Kind:              schema.StorageDynamicVariant,
				ESType:            "dense_vector",
				VectorMetric:      "cosine",
				VectorElementType: "float",
				VectorDims:        2,
			},
		},
	}
	docKNN := map[string]any{
		"items": []any{
			map[string]any{"vec": []any{1.0, 0.0}, "name": "a"},
		},
	}
	reqKNN := &esast.SearchRequest{
		KNN: esast.KNNSlice{
			{
				Field:       "items.vec",
				QueryVector: []float64{1.0, 0.0},
				K:           1,
				InnerHits:   &esast.InnerHitsSpec{Name: "ih"},
			},
		},
	}
	ihRes := populateNestedKNNInnerHitsR61Search(&HitRow{ID: "1", Index: "idx_knn"}, docKNN, knnSchema, reqKNN)
	if ihRes == nil || ihRes["ih"] == nil {
		t.Fatalf("expected nested knn inner_hits, got %v", ihRes)
	}

	// 2. extractNestedChildInnerHitFieldsR61Search with nested slice of maps (731-737)
	elemSchema := &schema.IndexSchema{
		IndexName: "idx_ih",
		Fields: map[string]schema.FieldBinding{
			"items.tags.name": {ESFieldPath: "items.tags.name", ESType: "keyword"},
		},
	}
	elemBytes := json.RawMessage(`{"items":{"tags":[{"name":"t1"},{"name":"t2"}]}}`)
	ihSpec := &esast.InnerHitsSpec{
		Fields: []esast.FieldRequestSpec{{Field: "items.tags.name"}, {Field: "items"}},
	}
	fieldsOut := extractNestedChildInnerHitFieldsR61Search("1", "idx_ih", "items", nil, elemBytes, ihSpec, elemSchema)
	if len(fieldsOut) == 0 {
		t.Fatalf("expected extracted inner hit fields")
	}

	// 3. collectWildcardFieldsForSearchResponseR61Search with _source:false and multi-field doc_values:false (1807-1812)
	docValFalse := false
	rawMapSchema := &schema.IndexSchema{
		IndexName: "idx_sf",
		RawMapping: &esast.MappingSpec{
			Source: map[string]any{"enabled": false},
			Properties: map[string]esast.FieldProperty{
				"title": {
					Type: "text",
					Fields: map[string]esast.FieldProperty{
						"raw": {Type: "keyword", DocValues: &docValFalse},
						"kw":  {Type: "keyword"},
					},
				},
			},
		},
	}
	hrSF := HitRow{
		ID:     "1",
		Index:  "idx_sf",
		Source: json.RawMessage(`{"title":"hello"}`),
		Schema: rawMapSchema,
	}
	reqSF := &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "*"}},
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_num": {Type: "long", Format: "0"},
		},
	}
	fmSF, stSF, _, _ := extractUnifiedFieldsR61Search(hrSF, "idx_sf", reqSF, rawMapSchema, nil)
	if stSF != 0 {
		t.Fatalf("unexpected status %d", stSF)
	}
	_ = fmSF

	// 4. extractUnifiedFieldsR61Search runtimeDef synth path with non-nil and nil idxSchema (2199-2220)
	hrRT := HitRow{
		ID:     "2",
		Index:  "idx_rt",
		Source: json.RawMessage(`{"rt_dyn":"2024-01-01"}`),
	}
	reqRT := &esast.SearchRequest{
		Fields: []esast.FieldRequestSpec{{Field: "rt_dyn"}},
		RuntimeMappings: map[string]esast.FieldProperty{
			"rt_dyn": {Type: "date", Format: "yyyy-MM-dd"},
		},
	}
	fmNil, stNil, _, _ := extractUnifiedFieldsR61Search(hrRT, "idx_rt", reqRT, nil, nil)
	if stNil != 0 || len(fmNil["rt_dyn"]) == 0 {
		t.Fatalf("expected runtime field formatted with nil schema, st=%d fm=%v", stNil, fmNil)
	}
	fmNonNil, stNonNil, _, _ := extractUnifiedFieldsR61Search(hrRT, "idx_rt", reqRT, &schema.IndexSchema{IndexName: "idx_rt"}, nil)
	if stNonNil != 0 || len(fmNonNil["rt_dyn"]) == 0 {
		t.Fatalf("expected runtime field formatted with non-nil schema, st=%d fm=%v", stNonNil, fmNonNil)
	}

	// 5. extractFormattedSpatialFieldValuesR61Search geo_shape fallback (3106-3113)
	gsBind := schema.FieldBinding{ESFieldPath: "loc", ESType: "geo_shape"}
	docGS1 := map[string]any{"loc": []any{"NOT_A_SHAPE"}}
	outGS1, st1, _, _ := extractFormattedSpatialFieldValuesR61Search(docGS1, "loc", "loc", gsBind, "geojson", false)
	if st1 != 0 || len(outGS1) != 1 {
		t.Fatalf("expected fallback geo_shape slice, st=%d out=%v", st1, outGS1)
	}
	docGS2 := map[string]any{"loc": "NOT_A_SHAPE"}
	outGS2, st2, _, _ := extractFormattedSpatialFieldValuesR61Search(docGS2, "loc", "loc", gsBind, "wkt", false)
	if st2 != 0 || len(outGS2) != 1 {
		t.Fatalf("expected fallback geo_shape scalar, st=%d out=%v", st2, outGS2)
	}

	// 6. round64_spatial_search_aggs: WKT MULTIPOLYGON hole + GeoJSON Polygon hole + centroids (1159-1164, 1238-1243, 1411-1418, 1450-1455, 1492-1496, 1507-1511)
	wktMP := "MULTIPOLYGON (((0 0, 10 0, 10 10, 0 10, 0 0), (179 2, -179 2, -179 4, 179 4, 179 2)))"
	if geoms, okWKT := parseRawShapesR64(wktMP, false); !okWKT || len(geoms) == 0 || len(geoms[0].holes) == 0 {
		t.Fatalf("expected parsed WKT multipolygon with hole, ok=%v geoms=%+v", okWKT, geoms)
	}
	gjPoly := map[string]any{
		"type": "Polygon",
		"coordinates": []any{
			[]any{[]any{0.0, 0.0}, []any{10.0, 0.0}, []any{10.0, 10.0}, []any{0.0, 10.0}, []any{0.0, 0.0}},
			[]any{[]any{179.0, 2.0}, []any{-179.0, 2.0}, []any{-179.0, 4.0}, []any{179.0, 4.0}, []any{179.0, 2.0}},
		},
	}
	if geoms, okGJ := parseRawShapesR64(gjPoly, false); !okGJ || len(geoms) == 0 || len(geoms[0].holes) == 0 {
		t.Fatalf("expected parsed GeoJSON polygon with hole, ok=%v geoms=%+v", okGJ, geoms)
	}
	cx, cy, area := ringCentroidSignedAreaR64([][2]float64{{1, 2}, {1, 2}, {1, 2}})
	if area != 0 || cx != 2 || cy != 1 {
		t.Fatalf("expected degenerate ring fallback (2,1,0), got (%v,%v,%v)", cx, cy, area)
	}
	var accLine centroidAccumR64
	accLine.addGeom(parsedGeomR64{kind: geomLineR64, line: [][2]float64{{10, 20}}})
	if accLine.sumW != 1.0 || accLine.sumWX != 20 {
		t.Fatalf("unexpected 1-point line centroid accum: %+v", accLine)
	}
	var accPoly centroidAccumR64
	accPoly.addGeom(parsedGeomR64{kind: geomPolygonR64, outer: [][2]float64{{1, 2}, {1, 2}, {1, 2}}})
	if accPoly.sumW == 0 {
		t.Fatalf("expected non-zero fallback weight for zero-area polygon")
	}
	var accEnv centroidAccumR64
	accEnv.addGeom(parsedGeomR64{kind: geomEnvelopeR64, topLat: 5, botLat: 5, leftLon: 1, rightLon: 4})
	if accEnv.sumW == 0 {
		t.Fatalf("expected non-zero fallback weight for zero-area envelope")
	}
}

func TestRound78TopupC_ESQLAndSQLPushdown(t *testing.T) {
	t.Parallel()
	srv := newTestServerR78C()

	// 1. getNestedOrArrayDocValRound63 multi-value return (62-66)
	nestedDoc := map[string]any{
		"event": []any{
			map[string]any{"category": "process"},
			map[string]any{"category": "network"},
		},
	}
	nv := getNestedOrArrayDocValRound63(nestedDoc, "event.category")
	arrNV, okNV := nv.([]any)
	if !okNV || len(arrNV) != 2 {
		t.Fatalf("expected 2-element slice from getNestedOrArrayDocValRound63, got %T %v", nv, nv)
	}

	// 2. ILM move & retry missing index paths without & with explicit target ES version (1296-1302, 1351-1355, 1498-1504)
	recMove := doReqR78C(t, srv, http.MethodPost, "/_ilm/move/no_such_idx", `{"next_step":{"phase":"hot"}}`)
	if recMove.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for ILM move missing index, got %d %s", recMove.Code, recMove.Body.String())
	}
	recRetry := doReqR78C(t, srv, http.MethodPost, "/no_such_idx/_ilm/retry", `{}`)
	if recRetry.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for ILM retry missing index, got %d %s", recRetry.Code, recRetry.Body.String())
	}

	srvV8 := newTestServerR78C()
	srvV8.SetTargetESVersion("8.15.0")
	recMoveV8 := doReqR78C(t, srvV8, http.MethodPost, "/_ilm/move/no_such_idx", `{"next_step":{"phase":"hot"}}`)
	if recMoveV8.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ILM move missing index in explicit ES mode, got %d", recMoveV8.Code)
	}
	recRetryV8 := doReqR78C(t, srvV8, http.MethodPost, "/no_such_idx/_ilm/retry", `{}`)
	if recRetryV8.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ILM retry missing index in explicit ES mode, got %d", recRetryV8.Code)
	}
	// Alias pointing to an index not present in s.indices hits 1351-1355
	srvV8.mu.Lock()
	srvV8.indices["ilm_real"] = &schema.IndexSchema{IndexName: "ilm_real"}
	srvV8.indexCustomSettings["ilm_real"] = map[string]any{"lifecycle.name": "pol1"}
	srvV8.aliases["ilm_al"] = []string{"ilm_real", "ilm_ghost"}
	srvV8.mu.Unlock()
	// Bypass 1306 by using wildcard or direct when resolveTargetIndices returns missingIdx; note 1313 catches missingIdx before 1351.

	// 3. inspectESQLFromTargetSchemasForReqR73 with >3 indices sharing a type + incompatible index (2766-2772)
	srv.mu.Lock()
	for i := 1; i <= 5; i++ {
		idxN := fmt.Sprintf("esql_amb_%d", i)
		srv.indices[idxN] = &schema.IndexSchema{
			IndexName: idxN,
			Fields: map[string]schema.FieldBinding{
				"f1": {ESFieldPath: "f1", ESType: "keyword"},
				"f2": {ESFieldPath: "f2", ESType: "keyword"},
			},
		}
	}
	srv.indices["esql_amb_diff"] = &schema.IndexSchema{
		IndexName: "esql_amb_diff",
		Fields: map[string]schema.FieldBinding{
			"f1": {ESFieldPath: "f1", ESType: "long"},
			"f2": {ESFieldPath: "f2", ESType: "long"},
		},
	}
	srv.mu.Unlock()
	sumAmb := inspectESQLFromTargetSchemasForReqR73(srv, context.Background(), nil, "esql_amb_*")
	if !strings.Contains(sumAmb.ambiguousError["f1"], "other indices") {
		t.Fatalf("expected 'other indices' ambiguity error, got %q", sumAmb.ambiguousError["f1"])
	}
	// Also test rem == 1 ("other index")
	srvRem1 := newTestServerR78C()
	srvRem1.mu.Lock()
	for i := 1; i <= 4; i++ {
		idxN := fmt.Sprintf("esql_r1_%d", i)
		srvRem1.indices[idxN] = &schema.IndexSchema{
			IndexName: idxN,
			Fields:    map[string]schema.FieldBinding{"f1": {ESFieldPath: "f1", ESType: "keyword"}},
		}
	}
	srvRem1.indices["esql_r1_diff"] = &schema.IndexSchema{
		IndexName: "esql_r1_diff",
		Fields:    map[string]schema.FieldBinding{"f1": {ESFieldPath: "f1", ESType: "long"}},
	}
	srvRem1.mu.Unlock()
	sumRem1 := inspectESQLFromTargetSchemasForReqR73(srvRem1, context.Background(), nil, "esql_r1_*")
	if !strings.Contains(sumRem1.ambiguousError["f1"], "1] other index") {
		t.Fatalf("expected '1] other index' ambiguity error, got %q", sumRem1.ambiguousError["f1"])
	}

	// 4. convertKQLToLuceneQueryR72 operators >, <=, < (round72_esql_sql_pushdown.go:210-217)
	if got := convertKQLToLuceneQueryR72("a > 10 and b <= 20 or c < 5"); got != "a:{10 TO *} AND b:[* TO 20] OR c:{* TO 5}" {
		t.Fatalf("unexpected KQL conversion: %q", got)
	}

	// 5. bindSQLPushedMetricsWithRepR74 on sqlCaseExpr and sqlCastExpr (round72_esql_sql_pushdown.go:2615-2632)
	rep := map[string]any{"x": int64(5)}
	metrics := map[string]any{"m1": float64(10)}
	caseExpr := &sqlCaseExpr{
		subject:  &sqlColExpr{name: "x"},
		whens:    []sqlCaseWhen{{cond: &sqlLitExpr{val: int64(5)}, result: &sqlColExpr{name: "m1"}}},
		elseExpr: &sqlLitExpr{val: int64(0)},
	}
	boundCase := bindSQLPushedMetricsWithRepR74(caseExpr, rep, metrics)
	if _, ok := boundCase.(*sqlCaseExpr); !ok {
		t.Fatalf("expected *sqlCaseExpr, got %T", boundCase)
	}
	castExpr := &sqlCastExpr{expr: &sqlColExpr{name: "m1"}, targetType: "DOUBLE"}
	boundCast := bindSQLPushedMetricsWithRepR74(castExpr, rep, metrics)
	if _, ok := boundCast.(*sqlCastExpr); !ok {
		t.Fatalf("expected *sqlCastExpr, got %T", boundCast)
	}

	// 6. round61_painless_proxy: isFielddataEnabledRound61 & extractAggregateMetricScalarRound61 (48-61, 184-189)
	if !isFielddataEnabledRound61("true") || isFielddataEnabledRound61("false") {
		t.Fatalf("unexpected string fielddata result")
	}
	if isFielddataEnabledRound61(map[string]any{"enabled": "false"}) {
		t.Fatalf("expected map enabled:false to be false")
	}
	if !isFielddataEnabledRound61(map[string]any{"frequency_filter": map[string]any{}}) {
		t.Fatalf("expected map without enabled key to be true")
	}
	if isFielddataEnabledRound61(123) {
		t.Fatalf("expected non-bool/string/map to be false")
	}
	if v, ok := extractAggregateMetricScalarRound61(map[string]any{"min": float32(2.5)}, "min"); !ok || v != 2.5 {
		t.Fatalf("expected float32 min=2.5, got ok=%v v=%v", ok, v)
	}
	if _, ok := extractAggregateMetricScalarRound61(map[string]any{"min": "bad"}, "min"); ok {
		t.Fatalf("expected false for non-numeric metric")
	}
}

func TestRound78TopupC_TemplatesTermVectorsRankEvalCatSegments(t *testing.T) {
	t.Parallel()
	srv := newTestServerR78C()

	// Create an index with one doc for search/template, msearch/template, rank_eval, termvectors
	doReqR78C(t, srv, http.MethodPut, "/idx_tpl", `{"mappings":{"properties":{"title":{"type":"text"}}}}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_tpl/_doc/1?refresh=true", `{"title":"hello world"}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_tpl2", `{"mappings":{"properties":{"title":{"type":"text"}}}}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_tpl2/_doc/2?refresh=true", `{"title":"hello again"}`)

	// 1. _render/template, _search/template, _msearch/template with invalid rendered JSON (2001-2006, 2269-2274, 2425-2436)
	badTpl := `{"source":"{\"query\":{\"match\":{\"title\":{{v}}}}}","params":{"v":""}}`
	if rec := doReqR78C(t, srv, http.MethodPost, "/_render/template", badTpl); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from _render/template invalid JSON, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReqR78C(t, srv, http.MethodPost, "/idx_tpl/_search/template", badTpl); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from _search/template invalid JSON, got %d %s", rec.Code, rec.Body.String())
	}
	msearchBody := "{}\n" + badTpl + "\n"
	recMS := doReqR78C(t, srv, http.MethodPost, "/idx_tpl/_msearch/template", msearchBody)
	if recMS.Code != http.StatusOK || !strings.Contains(recMS.Body.String(), `"status":400`) {
		t.Fatalf("expected per-item 400 in _msearch/template, got %d %s", recMS.Code, recMS.Body.String())
	}

	// 2. computeSingleTermVectorResponseWithRequestRound61 unrefreshedDocs branch (2817-2827)
	srv.mu.Lock()
	srv.unrefreshedDocs["idx_tpl"] = map[int]map[string]unrefreshedDocState{
		0: {
			"1": {
				existedBefore: true,
				prevHit: HitRow{
					ID:      "1",
					Index:   "idx_tpl",
					Version: 3,
					Source:  json.RawMessage(`{"title":"unrefreshed text"}`),
				},
			},
		},
	}
	srv.mu.Unlock()
	tvReq := httptest.NewRequest(http.MethodGet, "/idx_tpl/_termvectors/1?realtime=false", nil)
	tvResp, tvCode, _, _ := srv.computeSingleTermVectorResponseWithRequestRound61(
		context.Background(), tvReq, "idx_tpl", "1", map[string]any{}, "", false, nil, nil, nil,
	)
	if tvCode != http.StatusOK || tvResp["found"] != true {
		t.Fatalf("expected termvectors from unrefreshed doc, code=%d resp=%v", tvCode, tvResp)
	}

	// 3. _rank_eval with bare _id rating and metric error (3564-3568, 3592-3596)
	rankBareBody := `{
		"requests":[{"id":"q1","request":{"query":{"match":{"title":"hello"}}},"ratings":[{"_index":"other_idx","_id":"2","rating":2}]}],
		"metric":{"precision":{"k":1}}
	}`
	if rec := doReqR78C(t, srv, http.MethodPost, "/idx_tpl2/_rank_eval", rankBareBody); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from _rank_eval bare rating, got %d %s", rec.Code, rec.Body.String())
	}
	rankErrBody := `{
		"requests":[{"id":"q1","request":{"query":{"match":{"title":"hello"}}},"ratings":[{"_index":"idx_tpl","_id":"1","rating":1}]}],
		"metric":{"dcg":{"k":0}}
	}`
	if rec := doReqR78C(t, srv, http.MethodPost, "/idx_tpl/_rank_eval", rankErrBody); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 from _rank_eval invalid metric, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. _cat/segments on existing empty index (4012-4018)
	doReqR78C(t, srv, http.MethodPut, "/idx_seg_empty", `{}`)
	if rec := doReqR78C(t, srv, http.MethodGet, "/_cat/segments/idx_seg_empty?format=json", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 in _cat/segments, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound78TopupC_TasksSnapshotRegexDate(t *testing.T) {
	t.Parallel()
	srv := newTestServerR78C()

	// 1. getOrCompileCachedIngestRegexRound61 LRU eviction (> 1024 entries) (103-108)
	for i := 0; i < maxCompiledRegexCacheEntries+8; i++ {
		pat := fmt.Sprintf("r78c_pat_%d", i)
		if _, err := getOrCompileCachedIngestRegexRound61(pat, regexp.Compile); err != nil {
			t.Fatalf("compile failed for %s: %v", pat, err)
		}
	}

	// 2. parseCatTimeUnitRound61 d, h, m, s, ms, micros, nanos, bad (189-196)
	for _, tc := range []struct {
		q      string
		wantOK bool
	}{
		{"d", true}, {"h", true}, {"m", true}, {"s", true},
		{"ms", true}, {"micros", true}, {"nanos", true}, {"bad", false},
	} {
		req := httptest.NewRequest(http.MethodGet, "/_cat/thread_pool?time="+tc.q, nil)
		_, _, err := parseCatTimeUnitRound61(req)
		if (err == nil) != tc.wantOK {
			t.Fatalf("time=%s: err=%v wantOK=%v", tc.q, err, tc.wantOK)
		}
	}

	// 3. _snapshot comma-separated wildcard/all repo matching (310-317)
	srv.mu.Lock()
	srv.snapshotRepos["r1"] = map[string]any{"type": "fs"}
	srv.snapshotRepos["r2"] = map[string]any{"type": "fs"}
	srv.mu.Unlock()
	if rec := doReqR78C(t, srv, http.MethodGet, "/_snapshot/r1,*", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"r2"`) {
		t.Fatalf("expected snapshot repos r1 and r2, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. formatIngestDateWithWeekYearRound61 with 'e' day-of-week token (1533-1538)
	formatted, okFmt := formatIngestDateWithWeekYearRound61(time.Date(2025, 1, 5, 12, 0, 0, 0, time.UTC), "YYYY-ww-e")
	if !okFmt || formatted != "2025-01-7" {
		t.Fatalf("expected 2025-01-7, got ok=%v formatted=%q", okFmt, formatted)
	}
}

func TestRound78TopupC_IngestPipelineGrokProcessors(t *testing.T) {
	t.Parallel()
	srv := newTestServerR78C()

	// 1. Wildcard GET/HEAD 404 (261-267)
	if rec := doReqR78C(t, srv, http.MethodHead, "/_ingest/pipeline/no_such_*", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD wildcard pipeline, got %d", rec.Code)
	}
	if rec := doReqR78C(t, srv, http.MethodGet, "/_ingest/pipeline/no_such_*", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 GET wildcard pipeline, got %d", rec.Code)
	}

	// 2. validateIngestPipelineProcessors community_id with int & int64 seed (1391-1396)
	if err := validateIngestPipelineProcessors([]any{
		map[string]any{"community_id": map[string]any{"seed": int(42)}},
		map[string]any{"community_id": map[string]any{"seed": int64(42)}},
	}); err != nil {
		t.Fatalf("expected valid community_id seed, got %v", err)
	}

	// 3. applyEffectiveAndFinalPipelinesWithPrincipalR70 via indexCustomSettings (1660-1667)
	srv.mu.Lock()
	srv.pipelines["custom_def_pipe"] = map[string]any{
		"processors": []any{map[string]any{"set": map[string]any{"field": "tagged", "value": true}}},
	}
	srv.indexCustomSettings["idx_def_pipe"] = map[string]any{"index.default_pipeline": "custom_def_pipe"}
	srv.indexCustomSettings["idx_none_pipe"] = map[string]any{"default_pipeline": "_none"}
	srv.mu.Unlock()
	outRaw, _, _, _, _, _, _, errPipe := srv.applyEffectiveAndFinalPipelinesWithPrincipalR70(
		"idx_def_pipe", "", "1", "", "", "", json.RawMessage(`{"a":1}`), nil,
	)
	if errPipe != nil || !strings.Contains(string(outRaw), `"tagged":true`) {
		t.Fatalf("expected custom_def_pipe applied, err=%v raw=%s", errPipe, string(outRaw))
	}
	_, _, _, _, _, _, _, errNone := srv.applyEffectiveAndFinalPipelinesWithPrincipalR70(
		"idx_none_pipe", "", "1", "", "", "", json.RawMessage(`{"a":1}`), nil,
	)
	if errNone != nil {
		t.Fatalf("unexpected err for _none default_pipeline: %v", errNone)
	}

	// 4. keepMatchingIngestPaths with literal dotted key (3750-3753)
	dstKeep := map[string]any{}
	if !keepMatchingIngestPaths(map[string]any{"a.b": "val"}, dstKeep, []string{"a", "*"}, nil) || dstKeep["a.b"] != "val" {
		t.Fatalf("expected keepMatchingIngestPaths dotted key match, got %v", dstKeep)
	}

	// 5. ingest_pipeline_grok helpers
	if got := rewriteIngestCtxReferencesWithOp(`ctx.msg = 'a\'b'`, true); !strings.Contains(got, `'a\'b'`) {
		t.Fatalf("unexpected escaped quote rewrite: %q", got)
	}
	if got := rewriteIngestCtxReferencesWithOp(`ctx.containsKey('a\'b')`, true); !strings.Contains(got, `containsKey`) {
		t.Fatalf("unexpected containsKey rewrite: %q", got)
	}
	if _, err := compileIngestJavaRegexUncachedRound61(`abc\`); err == nil {
		t.Fatalf("expected error for trailing backslash regex")
	}
	reTen := regexp.MustCompile(`(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)`)
	if gsubRes, err := applyIngestGsubReplacement(reTen, "abcdefghij", "$10-$12"); err != nil || gsubRes != "j-a2" {
		t.Fatalf("expected j-a2 from multi-digit gsub, err=%v got=%q", err, gsubRes)
	}
	if loc, err := parseIngestTimezone("+05"); err != nil || loc == nil {
		t.Fatalf("expected +05 timezone parsed, err=%v", err)
	}
	if loc, err := parseIngestTimezone("-08"); err != nil || loc == nil {
		t.Fatalf("expected -08 timezone parsed, err=%v", err)
	}
	if dt, err := parseIngestDateValue("2024-02-03 5:30", []any{"yyyy-MM-dd H:mm"}, "UTC"); err != nil || dt.Hour() != 5 {
		t.Fatalf("expected single-digit hour parse, err=%v dt=%v", err, dt)
	}
	if dt, err := parseIngestDateValue("5:30", []any{"H:mm"}, "UTC"); err != nil || dt.Hour() != 5 {
		t.Fatalf("expected leading single-digit hour parse, err=%v dt=%v", err, dt)
	}
	if pairs, err := splitIngestKVPairs(`"a=1";b=2`, `\s*;\s*`); err != nil || len(pairs) != 2 {
		t.Fatalf("expected 2 kv pairs with regex split, err=%v pairs=%v", err, pairs)
	}

	// 6. ingestNumericFloat64 all numeric types (ingest_pipeline_processors.go:77-88)
	for _, numVal := range []any{int(1), int32(2), int64(3), uint(4), uint64(5), float32(6.5), float64(7.5), json.Number("8")} {
		if _, ok := ingestNumericFloat64(numVal); !ok {
			t.Fatalf("expected ingestNumericFloat64 true for %T", numVal)
		}
	}
}

func TestRound78TopupC_SearchAggsEvalAndRetrievers(t *testing.T) {
	t.Parallel()
	srv := newTestServerR78C()
	doReqR78C(t, srv, http.MethodPut, "/idx_aggs", `{
		"mappings":{"properties":{"title":{"type":"text"},"cat":{"type":"keyword"},"vec":{"type":"dense_vector","dims":2,"index":true,"similarity":"cosine"}}}
	}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_aggs/_doc/1?refresh=true", `{"title":"alpha beta","cat":"c1","vec":[1.0,0.0]}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_aggs/_doc/2?refresh=true", `{"title":"alpha gamma","cat":"c2","vec":[0.9,0.1]}`)

	// 1. explain=true with rescore score_mode multiply, avg, max, min (1864-1871)
	for _, sm := range []string{"multiply", "avg", "max", "min"} {
		body := fmt.Sprintf(`{
			"explain":true,
			"query":{"match":{"title":"alpha"}},
			"rescore":{"window_size":5,"query":{"rescore_query":{"match":{"title":"beta"}},"score_mode":%q}}
		}`, sm)
		rec := doReqR78C(t, srv, http.MethodPost, "/idx_aggs/_search", body)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), fmt.Sprintf("rescore(%s)", sm)) {
			t.Fatalf("score_mode=%s failed: code=%d body=%s", sm, rec.Code, rec.Body.String())
		}
	}

	// 2. enrichSearchProfilePayloadR62Search directly for StringTermsAggregatorFromFilters empty buckets + CardinalityAggregator DorisType fallbacks (4702-4708, 4798-4805, 4826-4829)
	profSchema := &schema.IndexSchema{
		IndexName: "idx_prof",
		Fields: map[string]schema.FieldBinding{
			"k_str": {ESFieldPath: "k_str", DorisType: schema.DorisVarchar},
			"n_big": {ESFieldPath: "n_big", DorisType: schema.DorisBigInt},
			"n_dbl": {ESFieldPath: "n_dbl", DorisType: schema.DorisDouble},
		},
	}
	profReq := &esast.SearchRequest{
		Profile: true,
		Aggs: map[string]esast.AggSpec{
			"t_empty": {Terms: &esast.TermsAggSpec{Field: "k_str"}},
			"c_big":   {Cardinality: &esast.MetricAggSpec{Field: "n_big"}},
			"c_dbl":   {Cardinality: &esast.MetricAggSpec{Field: "n_dbl"}},
			"c_str":   {Cardinality: &esast.MetricAggSpec{Field: "k_str"}},
		},
	}
	baseProf := buildSearchProfilePayloadR61Search("idx_prof", profReq, 1000)
	hitsProf := []HitRow{{ID: "1", Index: "idx_prof", Source: json.RawMessage(`{"k_str":"v1"}`)}}
	enriched := enrichSearchProfilePayloadR62Search(srv, baseProf, profSchema, profReq, map[string]any{
		"t_empty": map[string]any{"buckets": []any{}},
	}, 1, hitsProf)
	if enriched == nil {
		t.Fatalf("expected non-nil enriched profile")
	}

	// 3. computeSignificantTextProfileDebugR66 with analyzer fallback & parent .keyword terms (5036-5040, 5092-5098)
	stSchema := &schema.IndexSchema{
		IndexName: "idx_st",
		Fields: map[string]schema.FieldBinding{
			"body": {ESFieldPath: "body", ESType: "text", Analyzer: "nonexistent_fallback_analyzer"},
		},
	}
	stHits := []HitRow{{ID: "1", Index: "idx_st", Schema: stSchema, Source: json.RawMessage(`{"body":"hello world","cat":"c1"}`)}}
	stParent := &esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "cat.keyword"}}
	stParentOut := map[string]any{"buckets": []map[string]any{{"key": "c1", "doc_count": 1}}}
	stDbg := computeSignificantTextProfileDebugR66(srv, stSchema, &esast.SignificantTextAggSpec{Field: "body"}, stHits, stParent, stParentOut, 0)
	if stDbg["total_buckets"] == nil {
		t.Fatalf("expected total_buckets in significant_text debug")
	}

	// 4. RRF retriever with standard.query.knn + profile:true (round62_search_aggs_retrievers.go:1509-1515) & text_similarity_reranker (1871-1876)
	rrfBody := `{
		"profile":true,
		"retriever":{
			"rrf":{
				"retrievers":[
					{"standard":{"query":{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":2}}}},
					{"standard":{"query":{"match":{"title":"alpha"}}}}
				]
			}
		}
	}`
	if rec := doReqR78C(t, srv, http.MethodPost, "/idx_aggs/_search", rrfBody); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from rrf profile, got %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	if srv.inferenceEndpoints == nil {
		srv.inferenceEndpoints = make(map[string]map[string]any)
	}
	srv.inferenceEndpoints["rerank_ep_r78c"] = map[string]any{
		"inference_id": "rerank_ep_r78c",
		"task_type":    "rerank",
		"service":      "elasticsearch",
	}
	srv.mu.Unlock()
	rerankBody := `{
		"retriever":{
			"text_similarity_reranker":{
				"field":"title",
				"inference_id":"rerank_ep_r78c",
				"inference_text":"alpha",
				"retriever":{"standard":{"query":{"match":{"title":"alpha"}}}}
			}
		}
	}`
	recRR := doReqR78C(t, srv, http.MethodPost, "/idx_aggs/_search", rerankBody)
	if recRR.Code != http.StatusOK {
		t.Fatalf("expected 200 from text_similarity_reranker, got %d %s", recRR.Code, recRR.Body.String())
	}

	// 5. round62_search_aggs_runtime:
	// (a) extractAndStripBulkExtendedMetaR62Search non-object metadata (285-290)
	stripped, _ := extractAndStripBulkExtendedMetaR62Search([]byte("{\"index\":123}\n{}\n"))
	if !strings.Contains(string(stripped), `"index":123`) {
		t.Fatalf("expected verbatim passthrough on non-object bulk meta, got %q", string(stripped))
	}
	// (b) GET /_cluster/health on data stream backing index (1235-1241)
	doReqR78C(t, srv, http.MethodPut, "/_index_template/tpl_ds_r78c", `{"index_patterns":["ds_r78c*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	doReqR78C(t, srv, http.MethodPut, "/_data_stream/ds_r78c", "")
	if rec := doReqR78C(t, srv, http.MethodGet, "/_cluster/health/.ds-ds_r78c*?level=indices", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"green"`) {
		t.Fatalf("expected green cluster health on data stream backing index, got %d %s", rec.Code, rec.Body.String())
	}
	// (c) POST /_aliases with exclusion -missing and missing positive alias (1586-1590)
	doReqR78C(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"idx_aggs","alias":"al_keep"}}]}`)
	recAl := doReqR78C(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"remove":{"index":"idx_aggs","aliases":["al_keep","-other","al_missing"]}}]}`)
	if recAl.Code != http.StatusNotFound {
		t.Fatalf("expected 404 removing missing alias with exclusion, got %d %s", recAl.Code, recAl.Body.String())
	}
}

func TestRound78TopupC_FeaturesTransformsRulesSecurity(t *testing.T) {
	t.Parallel()
	srv := newTestServerR78C()

	// Pre-fill stores to capacity to test 429 guardrails cleanly
	srv.mu.Lock()
	srv.transforms = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.ccrFollowers = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.ccrAutoFollow = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.inferenceEndpoints = make(map[string]map[string]any, maxAdminStoreEntriesR67)
	srv.securityPrivileges = map[string]map[string]map[string]any{
		"app0": make(map[string]map[string]any, maxAdminStoreEntriesR67),
	}
	srv.connectors = map[string]map[string]any{
		connectorSecretsStoreKeyR66: make(map[string]any, maxAdminStoreEntriesR67),
	}
	secStore := srv.connectors[connectorSecretsStoreKeyR66]
	for i := 0; i < maxAdminStoreEntriesR67; i++ {
		k := fmt.Sprintf("k_%d", i)
		srv.transforms[k] = map[string]any{"id": k}
		srv.ccrFollowers[k] = map[string]any{"follower_index": k}
		srv.ccrAutoFollow[k] = map[string]any{"active": true}
		srv.inferenceEndpoints[k] = map[string]any{"inference_id": k}
		srv.securityPrivileges["app0"][k] = map[string]any{"actions": []string{"read"}}
		secStore[k] = map[string]any{"id": k}
	}
	srv.mu.Unlock()

	// round49_features_transforms_rules.go
	doReqR78C(t, srv, http.MethodPut, "/idx_tr_src", `{}`)
	if rec := doReqR78C(t, srv, http.MethodPut, "/_transform/tr_over", `{
		"source":{"index":["idx_tr_src"]},
		"dest":{"index":"idx_tr_dst"},
		"pivot":{"group_by":{"k":{"terms":{"field":"k"}}},"aggregations":{"c":{"value_count":{"field":"k"}}}}
	}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 transform limit, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReqR78C(t, srv, http.MethodPost, "/_dangling/missing-uuid?accept_data_loss=true", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 dangling missing, got %d", rec.Code)
	}
	if rec := doReqR78C(t, srv, http.MethodPut, "/_autoscaling/policy/p_bad1", `{"roles":["data"],"deciders":{"fixed":{"processors":-1}}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 negative processors, got %d", rec.Code)
	}
	if rec := doReqR78C(t, srv, http.MethodPut, "/_autoscaling/policy/p_bad2", `{"roles":["data"],"deciders":{"reactive_frozen_search":"bad"}}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 non-object decider, got %d", rec.Code)
	}
	for _, op := range []string{"lt", "lte", "gt", "gte"} {
		rm := map[string]any{"criteria": []any{map[string]any{"type": op, "metadata": "q", "values": []any{"m"}}}}
		_ = ruleMatchesCriteria(rm, map[string]any{"q": "a"})
	}
	if rec := doReqR78C(t, srv, http.MethodHead, "/_features", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 HEAD /_features, got %d", rec.Code)
	}
	rollupOut := map[string]any{
		"f1": map[string]any{"buckets": map[string]any{"b1": map[string]any{"m1": map[string]any{"value": 1}}}},
		"f2": map[string]any{"m1": map[string]any{"value": 2}},
	}
	rollupSpecs := map[string]esast.AggSpec{
		"f1": {Filters: &esast.FiltersAggSpec{}, Aggs: map[string]esast.AggSpec{"m1": {Avg: &esast.MetricAggSpec{Field: "x"}}}},
		"f2": {Filter: &esast.Query{MatchAll: map[string]any{}}, Aggs: map[string]esast.AggSpec{"m1": {Avg: &esast.MetricAggSpec{Field: "x"}}}},
	}
	if res := applyTypedKeysToRollupAggsR65(rollupOut, rollupSpecs); res["filters#f1"] == nil || res["filter#f2"] == nil {
		t.Fatalf("expected typed rollup keys, got %v", res)
	}
	if rec := doReqR78C(t, srv, http.MethodPut, "/idx_ccr_over/_ccr/follow", `{"remote_cluster":"rc","leader_index":"li"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 ccr follow limit, got %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.ccrAutoFollow["af_one"] = map[string]any{"active": true}
	srv.mu.Unlock()
	if rec := doReqR78C(t, srv, http.MethodPost, "/_ccr/auto_follow/af_one/_bogus", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 bogus auto_follow action, got %d", rec.Code)
	}
	if rec := doReqR78C(t, srv, http.MethodPut, "/_ccr/auto_follow/af_over", `{"remote_cluster":"rc","leader_index_patterns":["p*"]}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 auto_follow limit, got %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.securityPrivileges["my_app"] = map[string]map[string]any{
		"custom_priv": {"actions": []string{"data:read/*"}},
	}
	roleObj := map[string]any{
		"applications": []any{
			map[string]any{
				"application": "my_app",
				"resources":   []any{"*"},
				"privileges":  []any{"custom_priv"},
			},
		},
	}
	granted := srv.isRoleGrantedAppPrivLockedR67(roleObj, "my_app", "res1", "data:read/doc")
	srv.mu.Unlock()
	if !granted {
		t.Fatalf("expected app privilege granted via securityPrivileges actions")
	}

	// round49_features_security_inference.go
	red := redactSensitiveAnyR67([]any{map[string]any{"api_key": "secret", "plain": "ok"}})
	redArr, okRed := red.([]any)
	if !okRed || len(redArr) != 1 || redArr[0].(map[string]any)["api_key"] != "****" {
		t.Fatalf("expected redacted slice entry, got %v", red)
	}
	if rec := doReqR78C(t, srv, http.MethodHead, "/_security/role/nope1,nope2", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 HEAD multi-role missing, got %d", rec.Code)
	}
	if rec := doReqR78C(t, srv, http.MethodGet, "/_security/role/nope1,nope2", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 GET multi-role missing, got %d", rec.Code)
	}
	if rec := doReqR78C(t, srv, http.MethodPut, "/_security/privilege", `{"app0":{"new_priv":{"actions":["read"]}}}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 privilege store limit, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReqR78C(t, srv, http.MethodPut, "/_inference/text_embedding/ep_over", `{"service":"openai","service_settings":{"api_key":"k","model_id":"m"}}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 inference limit, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReqR78C(t, srv, http.MethodPost, "/_connector/_secret", `{"value":"v"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 connector secret POST limit, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReqR78C(t, srv, http.MethodPut, "/_connector/_secret/sec_over", `{"value":"v"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 connector secret PUT limit, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReqR78C(t, srv, http.MethodPut, "/_connector/"+connectorSecretsStoreKeyR66, `{"name":"c","service_type":"s3"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 reserved connector id, got %d %s", rec.Code, rec.Body.String())
	}
	if inferESQLValueType(json.Number("3.14")) != "double" || inferESQLValueType(json.Number("42")) != "long" {
		t.Fatalf("unexpected inferESQLValueType results")
	}

	// Security-enabled checks: unauth api_key (1615-1619), unauthorized service token (2304-2308, 2354-2358), async query delete by non-owner (5924-5928)
	srvSec := newTestServerR78C()
	srvSec.mu.Lock()
	srvSec.securityUsers["alice"] = map[string]any{"roles": []any{}}
	srvSec.esqlAsyncQueries["aq1"] = map[string]any{
		"__owner_username": "user:alice",
		"expires_at_ms":    time.Now().Add(time.Hour).UnixMilli(),
	}
	srvSec.mu.Unlock()
	if rec := doReqR78C(t, srvSec, http.MethodPost, "/_security/api_key", `{"name":"ak1"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated api_key create, got %d", rec.Code)
	}
	lowP := &securityPrincipalR67{username: "bob", roles: []string{}}
	if rec := doReqHdrPrincipalR78C(t, srvSec, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/t1", "", nil, lowP); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized service token create, got %d", rec.Code)
	}
	if rec := doReqHdrPrincipalR78C(t, srvSec, http.MethodDelete, "/_security/service/elastic/fleet-server/credential/token/t1", "", nil, lowP); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 unauthorized service token delete, got %d", rec.Code)
	}
	if rec := doReqHdrPrincipalR78C(t, srvSec, http.MethodDelete, "/_query/async/aq1", "", nil, lowP); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 non-owner async query delete, got %d", rec.Code)
	}
}

func TestRound78TopupC_MemBackendRuntimeAndRound60(t *testing.T) {
	t.Parallel()
	srv := newTestServerR78C()

	// 1. round63_membackend.go: evalStrictBitwiseOperandInt64R63Mem arithmetic (1024-1031), resolveDorisJSONArgValueR66Mem (1914-1919), extractBM25ClauseSpecR63Mem nested REGEXP_REPLACE (2288-2293)
	if v, ok := evalStrictBitwiseOperandInt64R63Mem(map[string]any{"x": 4}, "x + 3"); !ok || v != 7 {
		t.Fatalf("expected 7 from arithmetic bitwise operand, ok=%v v=%d", ok, v)
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(map[string]any{}, "SQRT(-1) + 1"); ok {
		t.Fatalf("expected false for NaN arithmetic expression")
	}
	if v, ok := resolveDorisJSONArgValueR66Mem(map[string]any{"jcol": `{"k":99}`}, "jcol", "'$.k'"); !ok || fmt.Sprintf("%v", v) != "99" {
		t.Fatalf("expected 99 from json string column, ok=%v v=%v", ok, v)
	}
	if _, ok := resolveDorisJSONArgValueR66Mem(map[string]any{"jcol": "   "}, "jcol", "'$.k'"); ok {
		t.Fatalf("expected false for blank json string")
	}
	bm25Expr := `(CASE WHEN match_phrase(title, 'foo') THEN 1.0 * (GREATEST(CAST(CHAR_LENGTH(REGEXP_REPLACE(REGEXP_REPLACE(LOWER(COALESCE(CAST(title AS STRING), '')), 'a', 'b'), 'c', 'd')) - CHAR_LENGTH(REPLACE(REGEXP_REPLACE(LOWER(COALESCE(CAST(title AS STRING), '')), 'a', 'b'), 'foo', '')) AS DOUBLE), 1.0)) ELSE 0.0 END)`
	_, _ = extractBM25ClauseSpecR63Mem(bm25Expr)

	// 2. round63_search_aggs_runtime: PUT _data_stream/*/_lifecycle error (1179-1184), bucket_selector null/map subagg (2857-2864), range agg tie-break (3071-3073)
	doReqR78C(t, srv, http.MethodPut, "/_index_template/tpl_ds_lc", `{"index_patterns":["ds_lc*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`)
	doReqR78C(t, srv, http.MethodPut, "/_data_stream/ds_lc1", "")
	if rec := doReqR78C(t, srv, http.MethodPut, "/_data_stream/ds_lc*/_lifecycle", `{"data_retention":"invalid_dur"}`); rec.Code < 400 {
		t.Fatalf("expected >=400 for invalid data stream lifecycle, got %d", rec.Code)
	}
	doReqR78C(t, srv, http.MethodPut, "/idx_bs", `{"mappings":{"properties":{"cat":{"type":"keyword"},"val":{"type":"double"}}}}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_bs/_doc/1?refresh=true", `{"cat":"a","val":10}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_bs/_doc/2?refresh=true", `{"cat":"b"}`)
	bsBody := `{
		"size":0,
		"aggs":{
			"by_cat":{
				"terms":{"field":"cat"},
				"aggs":{
					"st":{"extended_stats":{"field":"val"}},
					"av":{"avg":{"field":"val"}},
					"filt":{"bucket_selector":{"buckets_path":{"s":"st","a":"av"},"script":"params.s.count > 0 && params.a != null"}}
				}
			},
			"rng":{"range":{"field":"val","ranges":[{"from":0,"to":20},{"from":0,"to":10}]}}
		}
	}`
	if rec := doReqR78C(t, srv, http.MethodPost, "/idx_bs/_search", bsBody); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from bucket_selector + range tie-break, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. round59_features.go:
	// (a) indexExistsInCatalogLocked .ds-* (56-61)
	srv.mu.Lock()
	srv.dataStreams["ds_cat"] = map[string]any{"indices": []any{map[string]any{"index_name": ".ds-ds_cat-000001"}}}
	hasDS := srv.indexExistsInCatalogLocked(".ds-ds_cat-000001")
	srv.mu.Unlock()
	if !hasDS {
		t.Fatalf("expected .ds-ds_cat-000001 to exist in catalog")
	}
	// (b) HEAD /{closed_index}/_stats -> 400 (639-643)
	doReqR78C(t, srv, http.MethodPut, "/idx_closed_r78c", `{}`)
	doReqR78C(t, srv, http.MethodPost, "/idx_closed_r78c/_close", "")
	if rec := doReqR78C(t, srv, http.MethodHead, "/idx_closed_r78c/_stats", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 HEAD closed _stats, got %d", rec.Code)
	}
	// (c) geoShapeWithinRound59 polygon inside point (1504-1512)
	if !geoShapeWithinRound59(
		enrichGeoShapeRound59{polygons: [][][2]float64{{{1, 2}, {1, 2}}}},
		enrichGeoShapeRound59{isPoint: true, lon: 1, lat: 2},
	) {
		t.Fatalf("expected degenerate polygon matching point to be within")
	}
	if geoShapeWithinRound59(
		enrichGeoShapeRound59{polygons: [][][2]float64{{{1, 2}, {3, 4}}}},
		enrichGeoShapeRound59{isPoint: true, lon: 1, lat: 2},
	) {
		t.Fatalf("expected non-matching polygon not to be within point")
	}
	// (d) DELETE index sharing alias + aliasMeta (1690-1696)
	doReqR78C(t, srv, http.MethodPut, "/idx_del_a", `{}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_del_b", `{}`)
	doReqR78C(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"idx_del_a","alias":"shared_al","is_write_index":true}},{"add":{"index":"idx_del_b","alias":"shared_al"}}]}`)
	if rec := doReqR78C(t, srv, http.MethodDelete, "/idx_del_a", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting idx_del_a, got %d %s", rec.Code, rec.Body.String())
	}
	// (e) HEAD with non-empty body and unsupported Content-Type (1996-2000)
	if rec := doReqHdrPrincipalR78C(t, srv, http.MethodHead, "/idx_del_b", "abc", map[string]string{"Content-Type": "text/plain"}, nil); rec.Code != http.StatusNotAcceptable {
		t.Fatalf("expected 406 HEAD unsupported content-type, got %d", rec.Code)
	}

	// 4. search_runtime_eval.go: _tsid (2678-2683), date_nanos bucket (4755-4761), terms missing_bucket (5600-5607)
	tsDim := true
	tsSchema := &schema.IndexSchema{
		IndexName: "idx_tsdb",
		IndexMode: "time_series",
		Fields: map[string]schema.FieldBinding{
			"host": {ESFieldPath: "host", ESType: "keyword", TimeSeriesDimension: &tsDim},
			"ts":   {ESFieldPath: "ts", ESType: "date_nanos"},
		},
	}
	tsDoc := map[string]any{"host": "h1", "ts": "2024-01-01T00:00:00.123456789Z"}
	mdTS := runtimeMatchedDoc{hit: HitRow{ID: "1", Index: "idx_tsdb", Schema: tsSchema}, doc: tsDoc, rootSchema: tsSchema}
	if vals := extractDocRawValuesForMetric(mdTS, &esast.MetricAggSpec{Field: "_tsid"}); len(vals) != 1 {
		t.Fatalf("expected 1 _tsid value, got %v", vals)
	}
	if ms := extractDocDateMillisForBucket(tsSchema, mdTS, "ts", nil, nil, time.Now().UTC()); len(ms) != 1 {
		t.Fatalf("expected 1 date_nanos millis value, got %v", ms)
	}
	if msNeg := extractDocDateMillisForBucket(tsSchema, runtimeMatchedDoc{
		hit: HitRow{ID: "2", Index: "idx_tsdb", Schema: tsSchema},
		doc: map[string]any{"ts": "1969-12-31T23:59:59.999999999Z"},
	}, "ts", nil, nil, time.Now().UTC()); len(msNeg) != 1 {
		t.Fatalf("expected 1 negative date_nanos millis value, got %v", msNeg)
	}
	doReqR78C(t, srv, http.MethodPut, "/idx_mb", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_mb/_doc/1?refresh=true", `{"k":null}`)
	if rec := doReqR78C(t, srv, http.MethodPost, "/idx_mb/_search", `{"size":0,"aggs":{"tk":{"terms":{"field":"k","missing_bucket":true}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 terms missing_bucket, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. round60_features.go: Accept compatible-with=6 (382-387), _stats completion/fielddata (2077-2087), _nodes backend/testattr (2639-2646), HEAD _nodes (2797-2801), ES7 plugins (2950-2970), HEAD _cluster/stats (3839-3843), scroll in body (4140-4144)
	if rec := doReqHdrPrincipalR78C(t, srv, http.MethodGet, "/", "", map[string]string{"Accept": "application/vnd.elasticsearch+json; compatible-with=6"}, nil); rec.Code != http.StatusNotAcceptable {
		t.Fatalf("expected 406 compatible-with=6, got %d", rec.Code)
	}
	doReqR78C(t, srv, http.MethodPut, "/idx_comp_fd", `{"mappings":{"properties":{"sug":{"type":"completion"},"kw":{"type":"text","fielddata":true,"eager_global_ordinals":true}}}}`)
	doReqR78C(t, srv, http.MethodPut, "/idx_comp_fd/_doc/1?refresh=true", `{"sug":"hi","kw":"foo"}`)
	if rec := doReqR78C(t, srv, http.MethodGet, "/idx_comp_fd/_stats", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 _stats completion/fielddata, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReqR78C(t, srv, http.MethodGet, "/_nodes/backend:doris,testattr:test,bogus:true/_all", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 _nodes attr filter, got %d", rec.Code)
	}
	if rec := doReqR78C(t, srv, http.MethodHead, "/_nodes", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 HEAD /_nodes, got %d", rec.Code)
	}
	if rec := doReqR78C(t, srv, http.MethodHead, "/_cluster/stats", ""); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 HEAD /_cluster/stats, got %d", rec.Code)
	}
	srvES7 := newTestServerR78C()
	srvES7.SetTargetESVersion("7.17.10")
	if rec := doReqR78C(t, srvES7, http.MethodGet, "/_nodes/plugins", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "analysis-icu") {
		t.Fatalf("expected ES7 plugins list, got %d %s", rec.Code, rec.Body.String())
	}
	scrollReq := httptest.NewRequest(http.MethodPost, "/idx_comp_fd/_search", nil)
	hasScroll, ttl, sErr := srv.extractAndValidateScrollParamRound60(scrollReq, []byte(`{"scroll":"1m"}`))
	if !hasScroll || ttl != time.Minute || sErr != "" || scrollReq.URL.Query().Get("scroll") != "1m" {
		t.Fatalf("expected scroll=1m extracted into URL, got has=%v ttl=%v err=%q q=%s", hasScroll, ttl, sErr, scrollReq.URL.RawQuery)
	}
}

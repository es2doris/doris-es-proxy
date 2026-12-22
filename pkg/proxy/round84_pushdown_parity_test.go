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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound84_Pushdown_EQLESQLSQLRetrieversAndWire(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// P0-2: extractSingleFieldLeafForNot3VLR79 must NOT negate analyzed match* queries.
	for _, k := range []string{"match", "match_phrase", "match_phrase_prefix", "match_bool_prefix"} {
		if _, ok := extractSingleFieldLeafForNot3VLR79(map[string]any{k: map[string]any{"body": "hi"}}); ok {
			t.Fatalf("expected %s excluded from extractSingleFieldLeafForNot3VLR79", k)
		}
	}

	// P1-3..5 & P2-20: ES|QL multivalue stats, multi-unit/quarter/pre-1970 DATE_TRUNC, LOWER/UPPER, MV IN/NOT IN.
	mvRows := []map[string]any{
		{"vals": []any{int64(10), int64(20)}},
		{"vals": []any{int64(30)}},
	}
	if sumVal, _ := computeESQLAggregate("SUM", "vals", mvRows); sumVal != int64(60) {
		t.Fatalf("expected MV SUM=60, got %#v", sumVal)
	}
	if avgVal, _ := computeESQLAggregate("AVG", "vals", mvRows); avgVal != 20.0 {
		t.Fatalf("expected MV AVG=20.0, got %#v", avgVal)
	}
	if cntVal, _ := computeESQLAggregate("COUNT", "vals", mvRows); cntVal != int64(3) {
		t.Fatalf("expected MV COUNT=3, got %#v", cntVal)
	}
	if got := evalESQLFunc("LOWER", []any{"AbC"}); got != "abc" {
		t.Fatalf("expected LOWER('AbC')='abc', got %#v", got)
	}
	if got := evalESQLFunc("UPPER", []any{"aBc"}); got != "ABC" {
		t.Fatalf("expected UPPER('aBc')='ABC', got %#v", got)
	}

	// Quarter & pre-1970 Euclidean floor DATE_TRUNC.
	if got, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"quarter", "2026-05-15T12:34:56.000Z"}); !ok || got != "2026-04-01T00:00:00.000Z" {
		t.Fatalf("expected quarter DATE_TRUNC=2026-04-01T00:00:00.000Z, got ok=%v val=%#v", ok, got)
	}
	if got, ok := evalESQLFuncRound57("DATE_TRUNC", []any{"5 minutes", "1969-12-31T23:58:10.000Z"}); !ok || got != "1969-12-31T23:55:00.000Z" {
		t.Fatalf("expected pre-1970 Euclidean-floor DATE_TRUNC=1969-12-31T23:55:00.000Z, got ok=%v val=%#v", ok, got)
	}

	// P1-6 & P2-19: Symmetric sqlValuesEqual & collision-free canonical group key.
	if !sqlValuesEqual("x", []any{"y", "x"}) {
		t.Fatal("expected symmetric sqlValuesEqual('x', ['y','x']) == true")
	}
	k1 := canonicalGroupKeyR84("a|b") + canonicalGroupKeyR84("c")
	k2 := canonicalGroupKeyR84("a") + canonicalGroupKeyR84("b|c")
	if k1 == k2 {
		t.Fatalf("expected distinct canonical composite group keys, both=%q", k1)
	}

	// P1-9: membackend tokenizeSearchDSLR81Mem handles \" escapes inside quoted phrases.
	toks := tokenizeSearchDSLR81Mem(`title:"say \"hi\""`)
	if len(toks) != 1 || toks[0] != `title:"say "hi""` {
		t.Fatalf("unexpected escaped quote tokenization: %#v", toks)
	}

	// P1-18: POST /{missing}/_update/{id} without upsert must return 404 index_not_found_exception.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/r84_missing_idx/_update/1", strings.NewReader(`{"doc":{"a":1}}`))
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "index_not_found_exception") {
		t.Fatalf("expected 404 index_not_found_exception, got %d: %s", rec.Code, rec.Body.String())
	}

	// P1-10: RRF rejects rank_window_size <= 0.
	doJSON(t, srv, http.MethodPut, "/r84_rrf", `{"mappings":{"properties":{"title":{"type":"text"}}}}`)
	doJSON(t, srv, http.MethodPut, "/r84_rrf/_doc/1?refresh=true", `{"title":"doris"}`)
	rrfRec := httptest.NewRecorder()
	rrfReq := httptest.NewRequest(http.MethodPost, "/r84_rrf/_search", strings.NewReader(`{
		"retriever": {
			"rrf": {
				"retrievers": [{"standard": {"query": {"match_all": {}}}}],
				"rank_window_size": 0
			}
		}
	}`))
	rrfReq.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rrfRec, rrfReq)
	if rrfRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for rank_window_size=0, got %d: %s", rrfRec.Code, rrfRec.Body.String())
	}

	// P1-17: OpenSearch /_plugins/_sql columnar:true transposes datarows.
	colRec := httptest.NewRecorder()
	colReq := httptest.NewRequest(http.MethodPost, "/_plugins/_sql", strings.NewReader(`{"query":"SELECT title FROM \"r84_rrf\"","columnar":true}`))
	colReq.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(colRec, colReq)
	if colRec.Code != http.StatusOK {
		t.Fatalf("OpenSearch columnar SQL: %d %s", colRec.Code, colRec.Body.String())
	}
	var colResp struct {
		Datarows [][]any `json:"datarows"`
	}
	if err := json.Unmarshal(colRec.Body.Bytes(), &colResp); err != nil || len(colResp.Datarows) != 1 || len(colResp.Datarows[0]) != 1 {
		t.Fatalf("expected transposed 1x1 columnar datarows, got %s (err=%v)", colRec.Body.String(), err)
	}

	// P2-22: queryUsesFulltextBM25ScoringR78 detects ScriptScore and SparseVector.
	if !queryUsesFulltextBM25ScoringR78(&esast.Query{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "hi"}}}}}) {
		t.Fatal("expected queryUsesFulltextBM25ScoringR78 true for ScriptScore wrapping match")
	}
	if !queryUsesFulltextBM25ScoringR78(&esast.Query{SparseVector: &esast.SparseVectorQuerySpec{Field: "s", Query: "hi"}}) {
		t.Fatal("expected queryUsesFulltextBM25ScoringR78 true for SparseVector query")
	}

	// EQL sequence `until [...] by <field>` parses and terminates only for matching key.
	t.Run("EQLUntilByKey", func(t *testing.T) {
		t.Parallel()
		toks, err := tokenizeEQL(`sequence by host [any where phase == "start"] [any where phase == "end"] until [any where phase == "abort"] by host`)
		if err != nil {
			t.Fatalf("tokenizeEQL failed: %v", err)
		}
		ast, err := (&eqlParser{toks: toks}).parseQuery()
		if err != nil {
			t.Fatalf("parseQuery with until ... by failed: %v", err)
		}
		if ast.untilStage == nil || len(ast.untilStage.byKeys) != 1 {
			t.Fatalf("expected untilStage.byKeys=[host], got %#v", ast.untilStage)
		}
		fe, ok := ast.untilStage.byKeys[0].(*eqlFieldExpr)
		if !ok || fe.name != "host" {
			t.Fatalf("expected untilStage.byKeys[0]=eqlFieldExpr{host}, got %#v", ast.untilStage.byKeys[0])
		}
		doJSON(t, srv, http.MethodPut, "/r84_eql", `{"mappings":{"properties":{"host":{"type":"keyword"},"phase":{"type":"keyword"},"@timestamp":{"type":"date"}}}}`)
		doJSON(t, srv, http.MethodPut, "/r84_eql/_doc/1?refresh=true", `{"host":"h1","phase":"start","@timestamp":"2026-01-01T00:00:01Z"}`)
		doJSON(t, srv, http.MethodPut, "/r84_eql/_doc/2?refresh=true", `{"host":"h2","phase":"abort","@timestamp":"2026-01-01T00:00:02Z"}`)
		doJSON(t, srv, http.MethodPut, "/r84_eql/_doc/3?refresh=true", `{"host":"h1","phase":"end","@timestamp":"2026-01-01T00:00:03Z"}`)
		eqlRec := httptest.NewRecorder()
		eqlReq := httptest.NewRequest(http.MethodPost, "/r84_eql/_eql/search", strings.NewReader(`{"query":"sequence by host [any where phase == \"start\"] [any where phase == \"end\"] until [any where phase == \"abort\"] by host"}`))
		eqlReq.Header.Set("Content-Type", "application/json")
		srv.Handler().ServeHTTP(eqlRec, eqlReq)
		if eqlRec.Code != http.StatusOK {
			t.Fatalf("EQL search failed: %d %s", eqlRec.Code, eqlRec.Body.String())
		}
		var eqlResp struct {
			Hits struct {
				Sequences []any `json:"sequences"`
			} `json:"hits"`
		}
		if err := json.Unmarshal(eqlRec.Body.Bytes(), &eqlResp); err != nil {
			t.Fatalf("decode EQL response: %v", err)
		}
		if len(eqlResp.Hits.Sequences) != 1 {
			t.Fatalf("expected 1 sequence (h2 abort must not terminate h1), got %d: %s", len(eqlResp.Hits.Sequences), eqlRec.Body.String())
		}
	})
}

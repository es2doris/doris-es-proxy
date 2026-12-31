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
	"net/url"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound98_ExtractHitIgnoredFieldsFastPath(t *testing.T) {
	sc := schema.CompileIndexSchema("es_db", "r98_fast_ig", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"name": {Type: "keyword"},
		},
	})
	if sc.CanProduceIgnoredFields {
		t.Fatalf("expected CanProduceIgnoredFields=false for plain keyword mapping")
	}
	hit := HitRow{ID: "1", Version: 1, Source: []byte(`{"name":"alice"}`)}
	if got := extractHitIgnoredFieldsR61Search(hit, sc); len(got) != 0 {
		t.Fatalf("expected nil ignored fields on fast path, got %v", got)
	}
	// Explicit _ignored in source still extracted.
	hitWithIg := HitRow{ID: "2", Version: 1, Source: []byte(`{"name":"bob","_ignored":["name"]}`)}
	if got := extractHitIgnoredFieldsR61Search(hitWithIg, sc); len(got) != 1 || got[0] != "name" {
		t.Fatalf("expected [name] when raw _ignored present, got %v", got)
	}
}

func TestRound98_NestedSubfieldArrayPromotionZeroDDL(t *testing.T) {
	sc := schema.CompileIndexSchema("es_db", "r98_nested_arr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"tags": {Type: "keyword"},
				},
			},
		},
	})
	// Scalar nested subfield element must NOT promote.
	scalarDocs := []map[string]any{
		{"items": []any{map[string]any{"tags": "single"}}},
	}
	if delta := detectArrayPromotionsFromDocsR71(sc, scalarDocs); delta != nil {
		t.Fatalf("expected nil delta for scalar nested subfield, got %#v", delta)
	}
	// Array nested subfield element MUST promote with zero ALTER TABLE DDL.
	arrDocs := []map[string]any{
		{"items": []any{map[string]any{"tags": []any{"a", "b"}}}},
	}
	delta := detectArrayPromotionsFromDocsR71(sc, arrDocs)
	if delta == nil {
		t.Fatalf("expected non-nil delta for nested array subfield")
	}
	merged := schema.MergeMappingSpecs(sc.RawMapping, delta)
	compiled := schema.CompileIndexSchema("es_db", "r98_nested_arr", merged)
	stmts := schema.GenerateAlterTableDDLWithOptions(sc, compiled, schema.DorisDDLOptions{})
	if len(stmts) != 0 {
		t.Fatalf("expected zero ALTER TABLE DDL for nested subfield array promotion, got %v", stmts)
	}
}

func TestRound98_BalancedLVExplodeScannerAndArrayFlatten(t *testing.T) {
	badSQL := "SELECT * FROM t LATERAL VIEW EXPLODE(ARRAY_FLATTEN(`_nel`)) e AS `_nel_2` INNER JOIN t2 ON t.id = t2.id"
	if !hasUnboundNelLateralViewBeforeInnerJoinR96(badSQL) {
		t.Fatalf("expected balanced-paren scanner to catch undefined _nel on LHS of INNER JOIN")
	}
	goodSQL := "SELECT * FROM t LATERAL VIEW EXPLODE(items) e1 AS `_nel` LATERAL VIEW EXPLODE(ARRAY_FLATTEN(`_nel`)) e2 AS `_nel_2` INNER JOIN t2 ON t.id = t2.id"
	if hasUnboundNelLateralViewBeforeInnerJoinR96(goodSQL) {
		t.Fatalf("expected balanced-paren scanner to allow _nel defined by prior LATERAL VIEW")
	}

	got := resolveColumnValue(map[string]any{
		"nested": []any{[]any{"a", "b"}, []any{"c"}},
	}, "ARRAY_FLATTEN(nested)")
	arr, ok := got.([]any)
	if !ok || len(arr) != 3 || arr[0] != "a" || arr[1] != "b" || arr[2] != "c" {
		t.Fatalf("unexpected ARRAY_FLATTEN result: %#v", got)
	}
}

func TestRound98_PurgeDeletedIndexStateHelpers(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	idx := schema.CompileIndexSchema("es_db", "r98_del", &esast.MappingSpec{})
	srv.mu.Lock()
	srv.indices["r98_del"] = idx
	srv.docRoutingOrder["r98_del"] = []string{"1"}
	srv.docVersionOrder["r98_del"] = []string{"1"}
	srv.implicitTimestampSortEligible["r98_del"] = true
	srv.lastBackfillCutoffByTbl.Store("es_db\x00"+idx.DorisTable, 123)
	srv.unmergedDeletedSources["r98_del"] = [][]byte{[]byte(`{"a":1}`)}
	delete(srv.indices, "r98_del")
	srv.purgeDeletedIndexStateLockedR98("r98_del", idx)
	srv.mu.Unlock()

	srv.seqStateMu.Lock()
	srv.dirtyIndexSeqs = map[string]int64{"r98_del": 9}
	srv.lastFlushedSeqs = map[string]int64{"r98_del": 8}
	srv.seqStateMu.Unlock()
	srv.clearDeletedIndexSeqStateR98("r98_del")

	if len(srv.docRoutingOrder["r98_del"]) != 0 || len(srv.docVersionOrder["r98_del"]) != 0 {
		t.Fatalf("expected routing/version order maps purged")
	}
	if _, ok := srv.lastBackfillCutoffByTbl.Load("es_db\x00" + idx.DorisTable); ok {
		t.Fatalf("expected lastBackfillCutoffByTbl purged")
	}
	if len(srv.dirtyIndexSeqs) != 0 || len(srv.lastFlushedSeqs) != 0 {
		t.Fatalf("expected seq state maps purged")
	}
}

func TestRound98_HighlightPlanCacheKeyIncludesQuery(t *testing.T) {
	sc := schema.CompileIndexSchema("es_db", "r98_hl", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
		},
	})
	q1 := &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "alpha"}}}
	q2 := &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "beta"}}}
	cache := newHighlightPlanCacheR96(&esast.SearchRequest{
		Highlight: &esast.HighlightSpec{Fields: map[string]any{"body": map[string]any{}}},
	})
	re1 := cache.compileRegex(q1, []string{"body"}, false, sc)
	re2 := cache.compileRegex(q2, []string{"body"}, false, sc)
	if re1 == nil || re2 == nil {
		t.Fatalf("expected non-nil highlight regexes")
	}
	if !re1.MatchString("alpha") || re1.MatchString("beta") {
		t.Fatalf("re1 matched wrong terms")
	}
	if !re2.MatchString("beta") || re2.MatchString("alpha") {
		t.Fatalf("re2 collided with re1 in highlight cache")
	}
}

func TestRound98_StreamLoadFEHelpersAndGetLoadStateRedirectScheme(t *testing.T) {
	cli := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "https://fe1.internal:8030",
		BEScheme:       "http",
	})
	if cli.FEHTTPEndpoint() != "https://fe1.internal:8030" {
		t.Fatalf("unexpected FEHTTPEndpoint: %q", cli.FEHTTPEndpoint())
	}
	u, err := cli.PrimaryFEURL()
	if err != nil || u.Scheme != "https" {
		t.Fatalf("unexpected PrimaryFEURL: %v %v", u, err)
	}
	httpDowngrade, _ := url.Parse("http://fe1.internal:8030/api/es_db/get_load_state")
	if _, err := cli.validateStreamLoadTargetHostAndSchemeWithModeR98(httpDowngrade, true); err == nil {
		t.Fatalf("expected get_load_state HTTPS->HTTP downgrade rejected")
	}
	httpsOK, _ := url.Parse("https://fe1.internal:8030/api/es_db/get_load_state")
	if _, err := cli.validateStreamLoadTargetHostAndSchemeWithModeR98(httpsOK, true); err != nil {
		t.Fatalf("expected get_load_state HTTPS redirect accepted even when BEScheme=http, got %v", err)
	}
}

func TestRound98_NestedMultiValuedTwoSidedRangeExactEval(t *testing.T) {
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	h := srv.Handler()

	doReq := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	if st, _ := doReq(http.MethodPut, "/r98_mv_range", `{
		"mappings": {
			"properties": {
				"items": {
					"type": "nested",
					"properties": {
						"scores": {"type": "long"}
					}
				}
			}
		}
	}`); st != http.StatusOK {
		t.Fatalf("create index failed: %d", st)
	}
	// Promote items.scores to multi-valued array via docs:
	// doc 1 has [5, 25] -> MUST NOT match [10, 20] (even though max=25>=10 and min=5<=20)
	// doc 2 has [5, 15, 25] -> MUST match [10, 20]
	if st, _ := doReq(http.MethodPut, "/r98_mv_range/_doc/1?refresh=true", `{"items":[{"scores":[5,25]}]}`); st != http.StatusCreated {
		t.Fatalf("index doc 1 failed: %d", st)
	}
	if st, _ := doReq(http.MethodPut, "/r98_mv_range/_doc/2?refresh=true", `{"items":[{"scores":[5,15,25]}]}`); st != http.StatusCreated {
		t.Fatalf("index doc 2 failed: %d", st)
	}
	scPromoted := srv.ensureIndexSchema(context.Background(), "r98_mv_range")
	if !scPromoted.Fields["items.scores"].IsMultiValued {
		t.Fatalf("expected items.scores promoted to IsMultiValued=true with zero ALTER TABLE DDL")
	}

	st, res := doReq(http.MethodPost, "/r98_mv_range/_search", `{
		"query": {
			"nested": {
				"path": "items",
				"query": {
					"range": {
						"items.scores": {"gte": 10, "lte": 20}
					}
				}
			}
		},
		"aggs": {
			"cnt": {"value_count": {"field": "_id"}}
		}
	}`)
	if st != http.StatusOK {
		t.Fatalf("search failed: %d %v", st, res)
	}
	hitsObj, _ := res["hits"].(map[string]any)
	totalObj, _ := hitsObj["total"].(map[string]any)
	hitsArr, _ := hitsObj["hits"].([]any)
	if len(hitsArr) != 1 || totalObj["value"] != float64(1) {
		t.Fatalf("expected exactly 1 hit (doc 2), got total=%v hits=%v", totalObj, hitsArr)
	}
	h0, _ := hitsArr[0].(map[string]any)
	if h0["_id"] != "2" {
		t.Fatalf("expected doc _id=2, got %v", h0["_id"])
	}
	aggsObj, _ := res["aggregations"].(map[string]any)
	cntObj, _ := aggsObj["cnt"].(map[string]any)
	if cntObj["value"] != float64(1) {
		t.Fatalf("expected agg value_count=1 after runtime nested range filter, got %v", cntObj)
	}
}

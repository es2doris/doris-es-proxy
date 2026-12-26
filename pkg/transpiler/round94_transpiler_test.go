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

package transpiler

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound94_IPRangeExplodeAndNestedMultiValSubAggs(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r94_ip_range", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ip_arr": {Type: "ip"},
			"status": {Type: "keyword"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"ips":    {Type: "ip"},
					"scores": {Type: "integer"},
					"tag":    {Type: "keyword"},
				},
			},
		},
	})
	if b, ok := sc.Fields["ip_arr"]; ok {
		b.Kind = schema.StoragePromotedArray
		sc.Fields["ip_arr"] = b
	}
	for _, p := range []string{"items.ips", "items.scores"} {
		if b, ok := sc.Fields[p]; ok {
			b.IsMultiValued = true
			sc.Fields[p] = b
		}
	}
	tr := NewTranspiler(sc, TranspilerOptions{})

	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 0,
		"aggs": {
			"top_ip": {
				"ip_range": {
					"field": "ip_arr",
					"ranges": [{"mask": "10.0.0.0/8"}]
				},
				"aggs": {
					"by_status": {"terms": {"field": "status"}}
				}
			},
			"nested_items": {
				"nested": {"path": "items"},
				"aggs": {
					"sub_ip": {
						"ip_range": {
							"field": "items.ips",
							"ranges": [{"mask": "192.168.0.0/16"}]
						},
						"aggs": {
							"sub_tag": {"terms": {"field": "items.tag"}}
						}
					},
					"sub_score": {
						"range": {
							"field": "items.scores",
							"ranges": [{"from": 0, "to": 100}]
						},
						"aggs": {
							"sub_tag": {"terms": {"field": "items.tag"}}
						}
					}
				}
			}
		}
	}`), &req); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	// Doris P0-1: no array_exists(_x -> ...) in ip_range AggsSQL; must use LATERAL VIEW EXPLODE + COUNT(DISTINCT ...).
	if strings.Contains(plan.AggsSQL, "array_exists(_x ->") {
		t.Fatalf("expected ip_range agg to use LATERAL VIEW EXPLODE instead of array_exists, got:\n%s", plan.AggsSQL)
	}
	if !strings.Contains(plan.AggsSQL, "LATERAL VIEW EXPLODE(") || !strings.Contains(plan.AggsSQL, "COUNT(DISTINCT `_id`)") {
		t.Fatalf("expected LATERAL VIEW EXPLODE and COUNT(DISTINCT `_id`) in AggsSQL, got:\n%s", plan.AggsSQL)
	}
	// Doris P0-3: nested multi-val range/ip_range sub-agg must keep _nel alias in child sub-agg (no _rn_dedup_ dropping _nel).
	if strings.Contains(plan.AggsSQL, "_rn_dedup_") {
		// Top-level ip_arr dedup is allowed, so verify nested child branch specifically retains _nel.
		for _, branch := range strings.Split(plan.AggsSQL, " UNION ALL ") {
			if strings.Contains(branch, "nested_items>sub_ip>sub_tag") || strings.Contains(branch, "nested_items>sub_score>sub_tag") {
				if strings.Contains(branch, "_rn_dedup_") {
					t.Fatalf("nested child sub-agg must NOT wrap with _rn_dedup_ (drops _nel alias): %s", branch)
				}
				if !strings.Contains(branch, "`_nel`") {
					t.Fatalf("nested child sub-agg must retain `_nel` alias: %s", branch)
				}
			}
		}
	}
	// Verify nested multi-val range counts distinct (doc_id, _nested_id) using MemoryBackend-compatible CONCAT.
	if !strings.Contains(plan.AggsSQL, "json_extract_string(`_nel`, '$._nested_id')") {
		t.Fatalf("expected nested multi-val range subCountExpr to include _nested_id, got:\n%s", plan.AggsSQL)
	}
}

func TestRound94_ArrayConstructorsWithUnitSeparator(t *testing.T) {
	t.Parallel()
	// Doris P1-1: unit separator 0x1f / \x1f / \x1F must use array_contains (no non-constant [...] or ARRAY(CONCAT(...)) in arrays_overlap).
	for _, elem := range []string{"'a\x1fb'", `'a\x1fb'`, `'a\x1Fb'`} {
		got := formatChunkedArraysOverlapR75("`f__tags`", []string{elem})
		if !strings.Contains(got, "array_contains(") || strings.Contains(got, "[") {
			t.Fatalf("formatChunkedArraysOverlapR75(%q) = %q, expected array_contains(...) without '['", elem, got)
		}
	}
	mixed := formatChunkedArraysOverlapR75("`f__tags`", []string{"'a\x1fb'", "'missing'"})
	if !strings.Contains(mixed, "array_contains(`f__tags`, 'a\x1fb')") || !strings.Contains(mixed, "arrays_overlap(`f__tags`, ['missing'])") {
		t.Fatalf("unexpected mixed unit-sep formatChunkedArraysOverlapR75: %q", mixed)
	}
	b := schema.FieldBinding{Kind: schema.StoragePromotedArray, DorisType: schema.DorisString}
	for _, val := range []string{"a\x1fb", `a\x1fb`, `a\x1Fb`} {
		got := typedRangeMissingArraySQLR91(b, false, val, false)
		if !strings.HasPrefix(got, "CAST(ARRAY(") {
			t.Fatalf("typedRangeMissingArraySQLR91(%q) = %q, expected CAST(ARRAY(...))", val, got)
		}
	}
}

func TestRound94_FlatTotalHitsExprShadowFix(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r94_sa", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"id_num": {Type: "integer"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 5,
		"track_total_hits": true,
		"sort": [{"id_num": "asc"}],
		"search_after": [10],
		"query": {"match_all": {}}
	}`), &req); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if plan.TotalCountSQL == "" {
		t.Fatalf("expected TotalCountSQL to be populated for search_after without _score when track_total_hits=true, HitsSQL:\n%s", plan.HitsSQL)
	}
}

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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound89CovTopup_TranspilerBranches(t *testing.T) {
	t.Parallel()

	t.Run("runtime_mapping_shadows_native_doris_score", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r89_cov_tr", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"title": {Type: "text", Fields: map[string]esast.FieldProperty{"keyword": {Type: "keyword"}}},
			},
		})
		rm := map[string]esast.FieldProperty{
			"title": {Type: "keyword", Script: map[string]any{"source": "emit('x')"}},
		}
		if isDorisNativeScoreFieldWithRTR89(sc, rm, "title.keyword", "", "foo") {
			t.Fatal("expected shadowed parent field to disable native doris score")
		}
		if isDorisNativeScoreFieldWithRTR89(sc, rm, "title", "", "foo") {
			t.Fatal("expected shadowed exact field to disable native doris score")
		}
	})

	t.Run("english_match_phrase_with_stem_tokens_and_nested_must_not", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r89_cov_eng", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body": {Type: "text", Analyzer: "english"},
				"items": {
					Type: "nested",
					Properties: map[string]esast.FieldProperty{
						"k": {Type: "keyword"},
					},
				},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})
		req := &esast.SearchRequest{
			Query: &esast.Query{
				Bool: &esast.BoolQuery{
					Must: []esast.Query{
						{MatchPhrase: map[string]esast.PhraseEntry{"body": {Query: "running the tests"}}},
						{Nested: &esast.NestedQuery{
							Path: "items",
							Query: esast.Query{
								Bool: &esast.BoolQuery{
									MustNot: []esast.Query{
										{Term: map[string]esast.TermEntry{"items.k": {Value: "bad"}}},
									},
								},
							},
						}},
					},
				},
			},
		}
		plan, err := tr.BuildSearchPlan(req)
		if err != nil || !strings.Contains(plan.HitsSQL, "SELECT") {
			t.Fatalf("unexpected plan err=%v sql=%s", err, plan.HitsSQL)
		}
	})

	t.Run("flat_nested_matching_ids_non_bool_fallback", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r89_cov_fn", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"items": {
					Type: "nested",
					Properties: map[string]esast.FieldProperty{
						"name": {Type: "keyword"},
					},
				},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{})
		expr, _ := tr.compileFlatNestedMatchingIDs("items", "`f__items`", &esast.Query{
			Term: map[string]esast.TermEntry{"items.name": {Value: "alice"}},
		})
		if expr == "" {
			t.Fatal("expected non-empty flat nested matching IDs expr")
		}
	})

	t.Run("auto_partition_double_date_term_literal", func(t *testing.T) {
		t.Parallel()
		sc := schema.CompileIndexSchema("es_db", "r89_cov_ap", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"ts": {Type: "date"},
			},
		})
		_ = schema.GenerateCreateTableDDLWithOptions(sc, schema.DorisDDLOptions{AutoPartitionInterval: "day", AutoPartitionColumn: "ts"})
		tr := NewTranspiler(sc, TranspilerOptions{})
		q := &esast.Query{Term: map[string]esast.TermEntry{"ts": {Value: "2026-01-01T00:00:00Z"}}}
		cp := tr.CompileQuery(q, false, nil)
		if cp.WhereSQL == "" {
			t.Fatal("expected non-empty WhereSQL for auto partition date term")
		}
	})
}

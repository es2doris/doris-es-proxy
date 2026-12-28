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

func TestRound96_ArrayMedianEliminated(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r96_median", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"nums": {Type: "long"},
			"locs": {Type: "geo_point"},
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"sku":   {Type: "keyword"},
					"price": {Type: "double"},
				},
			},
		},
	})
	// Mark nums and locs as promoted arrays to hit formatArraySortExpr and geo distance median.
	nb := sc.Fields["nums"]
	nb.Kind = schema.StoragePromotedArray
	sc.Fields["nums"] = nb
	lb := sc.Fields["locs"]
	lb.Kind = schema.StoragePromotedArray
	sc.Fields["locs"] = lb

	tr := NewTranspiler(sc, TranspilerOptions{})
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"size": 5,
		"sort": [
			{"nums": {"order": "asc", "mode": "median"}},
			{"items.price": {"order": "desc", "mode": "median", "nested": {"path": "items", "filter": {"term": {"items.sku": "a"}}}}},
			{"_geo_distance": {"locs": "40.7,-74.0", "mode": "median", "order": "asc"}}
		]
	}`), &req); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if strings.Contains(plan.HitsSQL, "array_median(") {
		t.Fatalf("expected no array_median( in HitsSQL, got:\n%s", plan.HitsSQL)
	}
	for _, want := range []string{
		"ARRAY_SORT(ARRAY_FILTER(_m -> _m IS NOT NULL,",
		"COALESCE(ARRAY_SIZE(",
		"ELEMENT_AT(",
		"CAST(NULL AS DOUBLE)",
	} {
		if !strings.Contains(plan.HitsSQL, want) {
			t.Fatalf("expected %q in HitsSQL, got:\n%s", want, plan.HitsSQL)
		}
	}
}

func TestRound96_NestedMultiValRangeScopeWrapper(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r96_nested_scope", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"scores": {Type: "long"},
					"tags":   {Type: "keyword"},
				},
			},
		},
	})
	sb := sc.Fields["items.scores"]
	sb.IsMultiValued = true
	sc.Fields["items.scores"] = sb
	tb := sc.Fields["items.tags"]
	tb.IsMultiValued = true
	sc.Fields["items.tags"] = tb
	tr := NewTranspiler(sc, TranspilerOptions{})

	var branches []string
	subIdx := 0
	from := int64(0)
	to := int64(100)
	outerCtx := &nestedCtx{nestedPath: "root", elemVar: "`_nel_0`"}
	innerCtx := &nestedCtx{nestedPath: "items", elemVar: "`_nel`", parent: outerCtx}
	aggs := map[string]esast.AggSpec{
		"score_ranges": {
			Range: &esast.RangeAggSpec{
				Field: "items.scores",
				Ranges: []esast.RangeAggBucket{
					{Key: "low", From: from, To: to},
				},
			},
			Aggs: map[string]esast.AggSpec{
				"by_tag": {
					Terms: &esast.TermsAggSpec{Field: "items.tags"},
				},
				"child_scores": {
					Range: &esast.RangeAggSpec{
						Field:  "items.scores",
						Ranges: []esast.RangeAggBucket{{Key: "mid", From: int64(10), To: int64(50)}},
					},
				},
			},
		},
	}
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "parent", "`_p`", "`base_matched`", "1=1", innerCtx, aggs)
	joined := strings.Join(branches, "\n---\n")
	if !strings.Contains(joined, "_rn_scope_") {
		t.Fatalf("expected derived-table _rn_scope_ wrapper for nested multi-val range sub-agg, got:\n%s", joined)
	}
	if !strings.Contains(joined, "`base_matched`.*, `_rn_dedup_") {
		t.Fatalf("expected base_matched.* projection in _rn_scope_, got:\n%s", joined)
	}
	if !strings.Contains(joined, "`_nel`") || !strings.Contains(joined, "`_nel_0`") {
		t.Fatalf("expected active elemVars preserved in _rn_scope_, got:\n%s", joined)
	}
	// Verify child LATERAL VIEW attaches directly to `_rn_scope_N` rather than before INNER JOIN on `base_matched`.
	foundChildLVOnScope := false
	for _, b := range branches {
		if strings.Contains(b, "parent.score_ranges.child_scores") {
			if !strings.Contains(b, ") `_rn_scope_") || !strings.Contains(b, "` LATERAL VIEW EXPLODE(") {
				t.Fatalf("expected child range LATERAL VIEW attached to _rn_scope_N:\n%s", b)
			}
			scopeIdx := strings.Index(b, ") `_rn_scope_")
			lvAfterScope := strings.Index(b[scopeIdx:], "LATERAL VIEW EXPLODE(")
			if lvAfterScope < 0 {
				t.Fatalf("expected child LATERAL VIEW EXPLODE after `_rn_scope_N`, got:\n%s", b)
			}
			foundChildLVOnScope = true
		}
	}
	if !foundChildLVOnScope {
		t.Fatalf("expected child_scores branch in output:\n%s", joined)
	}
}

func TestRound96_SearchNegationParenGuard(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r96_search_neg", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":  {Type: "text"},
			"status": {Type: "keyword"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	for _, raw := range []string{
		"NOT (status:open)",
		"-(status:open)",
		"NOT (title:hello)",
		"-(title:hello)",
		"title:foo AND NOT (status:closed)",
		"title:foo -(title:bar AND status:baz)",
	} {
		if rewritten, ok := tr.rewriteDoris4SearchQuery(raw); ok {
			t.Fatalf("expected rewriteDoris4SearchQuery(%q) = false, got true (%q)", raw, rewritten)
		}
		cq := tr.CompileQuery(&esast.Query{
			QueryString: &esast.QueryStringQuery{Query: raw, DefaultField: "title"},
		}, true, nil)
		if strings.Contains(cq.WhereSQL, "SEARCH(") {
			t.Fatalf("expected query_string(%q) to bypass SEARCH(), got %s", raw, cq.WhereSQL)
		}
	}
	// Positive parenthesized query on text field still rewrites cleanly.
	if rewritten, ok := tr.rewriteDoris4SearchQuery("(title:hello)"); !ok || !strings.Contains(rewritten, "f__title:hello") {
		t.Fatalf("expected positive (title:hello) rewrite to succeed, got ok=%v rewritten=%q", ok, rewritten)
	}
}

func TestRound96_UseDorisScoreParity(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r96_score", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
		},
	})
	if isDorisNativeScoreFieldWithRTR89(sc, nil, "title", "standard", "hello\x1fworld") {
		t.Fatal("expected unit separator in queryVal to reject native Doris score field")
	}
	if !isDorisNativeScoreFieldWithRTR89(sc, nil, "title", "standard", "hello world") {
		t.Fatal("expected clean standard text field/queryVal to allow native Doris score")
	}
	for _, bad := range []string{"foo-bar", "!foo", "NOT foo", "(NOT foo)", "foo NOT bar", "foo\x1fbar", `foo\x1fbar`, `foo\x1Fbar`} {
		qs := &esast.Query{QueryString: &esast.QueryStringQuery{Query: bad, DefaultField: "title"}}
		if querySupportsNativeDorisScoreForSchemaWithRTR89(qs, sc, nil) {
			t.Fatalf("expected query_string(%q) rejected for native Doris score", bad)
		}
		sqs := &esast.Query{SimpleQueryString: &esast.QueryStringQuery{Query: bad, DefaultField: "title"}}
		if querySupportsNativeDorisScoreForSchemaWithRTR89(sqs, sc, nil) {
			t.Fatalf("expected simple_query_string(%q) rejected for native Doris score", bad)
		}
	}
	// Non-standalone "cannot" / "note" remain allowed.
	okQS := &esast.Query{QueryString: &esast.QueryStringQuery{Query: "cannot note", DefaultField: "title"}}
	if !querySupportsNativeDorisScoreForSchemaWithRTR89(okQS, sc, nil) {
		t.Fatal("expected 'cannot note' without standalone NOT to stay eligible for native Doris score")
	}
}

func TestRound96_NestedScoringAndCrossFieldsTokenization(t *testing.T) {
	t.Parallel()
	nestedQ := &esast.Query{
		Nested: &esast.NestedQuery{
			Path:      "items",
			ScoreMode: "avg",
			Query:     esast.Query{MatchAll: map[string]any{}},
		},
	}
	if !queryContainsNestedScoring(&esast.Query{
		Boosting: &esast.BoostingQuery{
			Positive: esast.Query{MatchAll: map[string]any{}},
			Negative: *nestedQ,
		},
	}) {
		t.Fatal("expected queryContainsNestedScoring true for Boosting.Negative")
	}
	if !queryContainsNestedScoring(&esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			Query: &esast.Query{MatchAll: map[string]any{}},
			Functions: []esast.ScoreFunctionSpec{
				{Filter: nestedQ},
			},
		},
	}) {
		t.Fatal("expected queryContainsNestedScoring true for FunctionScore.Functions[i].Filter")
	}

	sc := schema.CompileIndexSchema("es_db", "r96_cf", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"first": {Type: "text"},
			"last":  {Type: "text"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})
	cq := tr.compileMultiMatch(&esast.MultiMatchQuery{
		Query:    "alice-bob",
		Fields:   []string{"first", "last"},
		Type:     "cross_fields",
		Operator: "and",
	}, true, nil)
	if !strings.Contains(cq.WhereSQL, "alice") || !strings.Contains(cq.WhereSQL, "bob") {
		t.Fatalf("expected cross_fields to tokenize 'alice-bob' into 'alice' and 'bob', got:\n%s", cq.WhereSQL)
	}
	// Whitespace analyzer falls back to strings.Fields (keeps hyphenated token intact).
	cqWS := tr.compileMultiMatch(&esast.MultiMatchQuery{
		Query:    "alice-bob carol",
		Fields:   []string{"first", "last"},
		Type:     "cross_fields",
		Analyzer: "whitespace",
		Operator: "and",
	}, true, nil)
	if !strings.Contains(cqWS.WhereSQL, "alice-bob") || !strings.Contains(cqWS.WhereSQL, "carol") {
		t.Fatalf("expected whitespace cross_fields fallback to preserve 'alice-bob', got:\n%s", cqWS.WhereSQL)
	}
}

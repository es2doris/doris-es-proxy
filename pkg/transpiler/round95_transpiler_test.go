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

func TestRound95_UnitSepBypassesFulltextAndDoris4Search(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r95_unitsep", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	for _, raw := range []string{"foo\x1fbar", `foo\x1fbar`, `foo\x1Fbar`} {
		cm := tr.compileMatchField("body", raw, "or", 1.0, true, nil)
		if cm.UsesFulltextMatch || strings.Contains(cm.WhereSQL, "MATCH_") {
			t.Fatalf("compileMatchField(%q) must bypass MATCH_*, got %+v", raw, cm)
		}

		cp := tr.compileMatchPhraseField("body", raw, 0, 1.0, false, true, nil)
		if cp.UsesFulltextMatch || strings.Contains(cp.WhereSQL, "MATCH_PHRASE") {
			t.Fatalf("compileMatchPhraseField(%q) must bypass MATCH_PHRASE*, got %+v", raw, cp)
		}

		cpp := tr.compileMatchPhraseField("body", raw, 0, 1.0, true, true, nil)
		if cpp.UsesFulltextMatch || strings.Contains(cpp.WhereSQL, "MATCH_PHRASE_PREFIX") {
			t.Fatalf("compileMatchPhraseField prefix(%q) must bypass MATCH_PHRASE_PREFIX, got %+v", raw, cpp)
		}

		if rewritten, ok := tr.rewriteDoris4SearchQuery(raw); ok {
			t.Fatalf("rewriteDoris4SearchQuery(%q) must return false, got %q", raw, rewritten)
		}

		q := &esast.Query{
			QueryString: &esast.QueryStringQuery{Query: raw, DefaultField: "body"},
		}
		cq := tr.CompileQuery(q, true, nil)
		if strings.Contains(cq.WhereSQL, "SEARCH(") || strings.Contains(cq.WhereSQL, "MATCH_") {
			t.Fatalf("query_string(%q) must bypass SEARCH()/MATCH_*, got %s", raw, cq.WhereSQL)
		}
	}
}

func TestRound95_SparseVectorFilterSafeWhereAndUsesFT(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r95_sv", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"vec":  {Type: "sparse_vector"},
			"body": {Type: "text"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	filterQ := &esast.Query{
		Match: map[string]esast.MatchEntry{
			"body": {Query: "doris"},
		},
	}
	sv := &esast.SparseVectorQuerySpec{
		Field:       "vec",
		QueryVector: map[string]float64{"t1": 1.5},
		Filter:      filterQ,
	}
	res := tr.compileSparseVectorQueryR71(sv, true, nil)
	if !res.UsesFulltextMatch {
		t.Fatalf("expected UsesFulltextMatch=true when sparse_vector filter uses fulltext match, got %+v", res)
	}
	if !strings.Contains(res.WhereSQL, "MATCH_") {
		t.Fatalf("expected WhereSQL to keep MATCH_ predicate, got %s", res.WhereSQL)
	}
	if strings.Contains(res.SafeWhereSQL, "MATCH_") {
		t.Fatalf("expected SafeWhereSQL to avoid MATCH_ predicate, got %s", res.SafeWhereSQL)
	}
}

func TestRound95_NestedMultiValRangeDedupPreservesElemVars(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r95_nested_rng", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"items": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"scores": {Type: "double"},
					"name":   {Type: "keyword"},
				},
			},
		},
	})
	// Mark items.scores as multi-valued nested subfield so isNestedMultiVal triggers.
	b := sc.Fields["items.scores"]
	b.IsMultiValued = true
	sc.Fields["items.scores"] = b

	tr := NewTranspiler(sc, TranspilerOptions{ES8Compat: true})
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
				"by_name": {
					Terms: &esast.TermsAggSpec{Field: "items.name"},
				},
			},
		},
	}
	tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "parent", "`_p`", "`base_matched`", "1=1", innerCtx, aggs)
	joined := strings.Join(branches, "\n---\n")
	if !strings.Contains(joined, "_rn_dedup_") {
		t.Fatalf("expected _rn_dedup_ subquery for nested multi-val range sub-agg, got:\n%s", joined)
	}
	if !strings.Contains(joined, "`_nel`") || !strings.Contains(joined, "`_nel_0`") {
		t.Fatalf("expected both active elemVars (`_nel` and `_nel_0`) preserved in dedup SELECT, got:\n%s", joined)
	}
	if strings.Contains(joined, "ANY_VALUE") {
		t.Fatalf("did not expect ANY_VALUE in dedup SQL, got:\n%s", joined)
	}
}

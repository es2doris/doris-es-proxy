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

func TestRound80Cov_TranspilerHelpersAndBranches(t *testing.T) {
	t.Parallel()

	// buildMinShouldMatchCombinationsR80 bounds and combo expansion
	if _, ok := buildMinShouldMatchCombinationsR80([]string{"a", "b"}, 0); ok {
		t.Fatalf("expected k=0 to fail")
	}
	if _, ok := buildMinShouldMatchCombinationsR80([]string{"a", "b"}, 3); ok {
		t.Fatalf("expected k>n to fail")
	}
	if _, ok := buildMinShouldMatchCombinationsR80(make([]string, 11), 2); ok {
		t.Fatalf("expected n>10 to fail")
	}
	// C(9, 4) = 126 > 64 triggers combo limit
	if _, ok := buildMinShouldMatchCombinationsR80([]string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, 4); ok {
		t.Fatalf("expected combo count > 64 to fail")
	}
	comb, ok := buildMinShouldMatchCombinationsR80([]string{"a", "b", "c"}, 2)
	if !ok || !strings.Contains(comb, "(a AND b)") || !strings.Contains(comb, "(b AND c)") {
		t.Fatalf("unexpected 2-of-3 combinations: %q (ok=%v)", comb, ok)
	}

	// buildChunkedInPredicateR80 across empty, single, and >4096 multi-chunk positive/negated
	if got := buildChunkedInPredicateR80("c", nil, false); got != "FALSE" {
		t.Fatalf("expected FALSE for empty positive IN, got %q", got)
	}
	if got := buildChunkedInPredicateR80("c", nil, true); got != "TRUE" {
		t.Fatalf("expected TRUE for empty negated IN, got %q", got)
	}
	bigVals := make([]string, 4100)
	for i := range bigVals {
		bigVals[i] = "'v'"
	}
	if got := buildChunkedInPredicateR80("c", bigVals, false); !strings.Contains(got, " OR ") {
		t.Fatalf("expected OR across positive >4096 IN chunks")
	}
	if got := buildChunkedInPredicateR80("c", bigVals, true); !strings.Contains(got, " AND ") || !strings.Contains(got, "NOT IN") {
		t.Fatalf("expected AND across negated >4096 NOT IN chunks")
	}

	// resolveSimpleTermsOrderR90 simplicity variants
	for _, tc := range []struct {
		spec *esast.TermsAggSpec
		want bool
	}{
		{nil, true},
		{&esast.TermsAggSpec{Order: map[string]any{"_term": "asc"}}, true},
		{&esast.TermsAggSpec{Order: map[string]any{"sub_metric": "desc"}}, false},
		{&esast.TermsAggSpec{Order: []map[string]any{{"_count": "desc"}, {"_key": "asc"}}}, true},
		{&esast.TermsAggSpec{Order: []any{map[string]any{"_count": "asc"}}}, true},
		{&esast.TermsAggSpec{Order: []any{"bad"}}, false},
		{&esast.TermsAggSpec{Order: "invalid"}, false},
	} {
		if _, got := resolveSimpleTermsOrderR90(tc.spec, schema.FieldBinding{}); got != tc.want {
			t.Fatalf("resolveSimpleTermsOrderR90(%+v) simple = %v, want %v", tc.spec, got, tc.want)
		}
	}

	// effectiveTermsMinDocCountSQLR80 and buildTermsHavingSQLWithMinDocR80
	var trNil *Transpiler
	if got := trNil.effectiveTermsMinDocCountSQLR80(nil); got != 1 {
		t.Fatalf("expected 1 for nil, got %d", got)
	}
	sc := schema.CompileIndexSchema("es_compat", "r80_cov_t", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":   {Type: "keyword"},
			"tags":  {Type: "keyword"},
			"title": {Type: "text"},
			"n": {
				Type: "nested",
				Properties: map[string]esast.FieldProperty{
					"k": {Type: "keyword"},
				},
			},
		},
	})
	trMulti := NewTranspiler(sc, TranspilerOptions{MultiIndex: true})
	if got := trMulti.effectiveTermsMinDocCountSQLR80(&esast.TermsAggSpec{}); got != 1 {
		t.Fatalf("expected 1 for multi-index without shard_min_doc_count, got %d", got)
	}
	if got := buildTermsHavingSQLWithMinDocR80(2, "COUNT(*)", true, []string{"'a'"}, true, []string{"'b'"}); !strings.Contains(got, "HAVING ") || !strings.Contains(got, "IN ('a')") || !strings.Contains(got, "NOT IN ('b')") {
		t.Fatalf("unexpected HAVING SQL: %q", got)
	}

	// bool minimum_should_match with nested subquery disjuncts triggers buildMinShouldMatchCombinationsR80
	var msmReq esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"minimum_should_match": 2,
				"should": [
					{"nested": {"path": "n", "query": {"term": {"n.k": "x"}}}},
					{"term": {"cat": "a"}},
					{"term": {"cat": "b"}}
				]
			}
		}
	}`), &msmReq)
	trSingle := NewTranspiler(sc, TranspilerOptions{})
	if p, err := trSingle.BuildSearchPlan(&msmReq); err != nil || !strings.Contains(p.HitsSQL, " AND ") {
		t.Fatalf("expected minimum_should_match combination plan, err=%v", err)
	}
}

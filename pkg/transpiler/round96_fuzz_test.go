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

func FuzzRound96_ArrayMedianUnitSepSearchNegAndNestedRangeScope(f *testing.F) {
	f.Add("nums", "NOT (status:open)", "hello\x1fworld", int64(0), int64(100))
	f.Add("vals", "-(title:foo)", `a\x1fb`, int64(-50), int64(50))
	f.Add("arr", "title:foo AND NOT (title:bar)", "cannot note", int64(10), int64(20))
	f.Add("scores", "-(status:closed AND title:err)", "foo-bar !baz", int64(1), int64(999))

	sc := schema.CompileIndexSchema("es_db", "r96_fuzz", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title":  {Type: "text"},
			"status": {Type: "keyword"},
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
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	f.Fuzz(func(t *testing.T, col, qsRaw, scoreRaw string, fromVal, toVal int64) {
		if len(col) > 64 || len(qsRaw) > 128 || len(scoreRaw) > 128 {
			return
		}
		medSQL := sqlArrayMedianExprR96("`" + schema.SanitizeDorisIdentifier(col) + "`")
		if strings.Contains(medSQL, "array_median(") || !strings.Contains(medSQL, "CAST(NULL AS DOUBLE)") {
			t.Fatalf("invalid sqlArrayMedianExprR96 output: %s", medSQL)
		}

		if containsUnitSepR95(scoreRaw) {
			if isDorisNativeScoreFieldWithRTR89(sc, nil, "title", "standard", scoreRaw) {
				t.Fatalf("unit-sep scoreRaw %q must not be native Doris score eligible", scoreRaw)
			}
			q := &esast.Query{QueryString: &esast.QueryStringQuery{Query: scoreRaw, DefaultField: "title"}}
			if querySupportsNativeDorisScoreForSchemaWithRTR89(q, sc, nil) {
				t.Fatalf("unit-sep query_string %q must not be native Doris score eligible", scoreRaw)
			}
		}

		if rewritten, ok := tr.rewriteDoris4SearchQuery(qsRaw); ok && strings.ContainsAny(rewritten, "\x1f") {
			t.Fatalf("rewriteDoris4SearchQuery(%q) leaked unit separator: %q", qsRaw, rewritten)
		}
		if (strings.HasPrefix(strings.TrimSpace(qsRaw), "NOT (") || strings.HasPrefix(strings.TrimSpace(qsRaw), "-(")) &&
			!strings.Contains(qsRaw, "AND") && !strings.Contains(qsRaw, "OR") {
			if _, ok := tr.rewriteDoris4SearchQuery(qsRaw); ok && strings.Contains(qsRaw, ":") {
				t.Fatalf("negated paren clause %q must reject Doris 4 SEARCH() pushdown", qsRaw)
			}
		}

		if fromVal <= toVal {
			var branches []string
			subIdx := 0
			nctx := &nestedCtx{nestedPath: "items", elemVar: "`_nel`"}
			tr.appendGroupedBucketSubAggsWithNested(&branches, &subIdx, "p", "`_p`", "`base_matched`", "1=1", nctx, map[string]esast.AggSpec{
				"r": {
					Range: &esast.RangeAggSpec{
						Field:  "items.scores",
						Ranges: []esast.RangeAggBucket{{Key: "k", From: fromVal, To: toVal}},
					},
					Aggs: map[string]esast.AggSpec{
						"sub": {Terms: &esast.TermsAggSpec{Field: "items.tags"}},
					},
				},
			})
			joined := strings.Join(branches, "\n")
			if strings.Contains(joined, "_rn_dedup_") && !strings.Contains(joined, "_rn_scope_") {
				t.Fatalf("nested multi-val range dedup must be wrapped in _rn_scope_: %s", joined)
			}
		}
	})
}

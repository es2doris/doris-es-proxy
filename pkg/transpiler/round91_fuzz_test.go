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

func FuzzRound91_SemiJoinGuardSimpleTermsOrderAndUntokenizedMatch(f *testing.F) {
	f.Add("cat", "long", "asc", true, "hello~world", "english")
	f.Add("body", "unsigned_long", "desc", false, "plain phrase", "standard")
	f.Add("sayt", "date_nanos", "asc", true, "foo bar", "")
	f.Add("eng", "double", "sideways", false, "a_b_c", "stop")

	sc := schema.CompileIndexSchema("es_db", "r91_fuzz_tr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":  {Type: "keyword"},
			"body": {Type: "text"},
			"eng":  {Type: "text", Analyzer: "english"},
			"sayt": {Type: "search_as_you_type"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})

	f.Fuzz(func(t *testing.T, field, esType, dir string, missingBucket bool, queryStr, analyzer string) {
		if len(field) > 64 || len(esType) > 32 || len(dir) > 32 || len(queryStr) > 128 || len(analyzer) > 32 {
			return
		}
		ord, isSimple := resolveSimpleTermsOrderR90(&esast.TermsAggSpec{
			Field:         field,
			MissingBucket: missingBucket,
			Order:         map[string]any{"_key": dir},
		}, schema.FieldBinding{ESType: esType})
		if ord == "" {
			t.Fatal("resolveSimpleTermsOrderR90 returned empty SQL")
		}
		if isSimple && (esType == "long" || esType == "unsigned_long" || esType == "double" || esType == "date" || esType == "date_nanos") {
			if !strings.Contains(ord, "NULLS LAST") {
				t.Fatalf("expected NULLS LAST for numeric %s order %q", esType, ord)
			}
		}

		q := &esast.Query{
			MatchPhrase:       map[string]esast.PhraseEntry{field: {Query: queryStr, Analyzer: analyzer, Slop: 1}},
			MatchPhrasePrefix: map[string]esast.PhraseEntry{field: {Query: queryStr, Analyzer: analyzer}},
		}
		if querySupportsNativeDorisScoreForSchemaWithRTR89(q, sc, nil) {
			if strings.Contains(queryStr, "~") || strings.EqualFold(strings.TrimSpace(analyzer), "english") {
				t.Fatalf("unexpected native Doris score for query=%q analyzer=%q", queryStr, analyzer)
			}
		}

		if missingBucket && (field == "cat") {
			plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
				Aggs: map[string]esast.AggSpec{
					"t": {
						Terms: &esast.TermsAggSpec{Field: "cat", MissingBucket: true},
						Aggs:  map[string]esast.AggSpec{"s": {Terms: &esast.TermsAggSpec{Field: "cat"}}},
					},
				},
			})
			if err == nil && strings.Contains(plan.AggsSQL, "IN (SELECT `_bucket_key`") {
				t.Fatalf("semi-join must be disabled when missing_bucket=true: %s", plan.AggsSQL)
			}
		}
	})
}

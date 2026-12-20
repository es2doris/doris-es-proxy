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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func FuzzRound84_TranspilerScoringVariantCompositeLucene(f *testing.F) {
	f.Add("body:hello AND host:web*", "after_k", 1.5, true)
	f.Add("title:\"foo bar\"^2", "100", 0.0, false)
	f.Add("(a OR b) AND NOT c", "", 2.0, true)
	f.Add("body:hello^2.5 host:web", "k2", 1.0, true)
	f.Fuzz(func(t *testing.T, qs, afterVal string, boost float64, useD4 bool) {
		if len(qs) > 256 {
			qs = qs[:256]
		}
		if len(afterVal) > 64 {
			afterVal = afterVal[:64]
		}
		falseVal := false
		sc := schema.CompileIndexSchema("es_fuzz", "r84_idx", &esast.MappingSpec{
			Dynamic: "true",
			Properties: map[string]esast.FieldProperty{
				"body":       {Type: "text"},
				"unindexed":  {Type: "text", Index: &falseVal},
				"host":       {Type: "keyword"},
				"seq":        {Type: "long"},
				"@timestamp": {Type: "date"},
				"ts_nanos":   {Type: "date_nanos"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: useD4})
		_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
			Query: &esast.Query{
				ConstantScore: &esast.ConstantScoreQuery{
					Filter: esast.Query{
						QueryString: &esast.QueryStringQuery{Query: qs},
					},
					Boost: &boost,
				},
			},
		})
		_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
			Query: &esast.Query{
				MatchPhrase: map[string]esast.PhraseEntry{
					"unindexed": {Query: qs},
				},
			},
			Aggs: map[string]esast.AggSpec{
				"c": {
					Composite: &esast.CompositeAggSpec{
						Size: 10,
						Sources: []map[string]esast.AggSpec{
							{"s": {Terms: &esast.TermsAggSpec{Field: "seq"}}},
							{"h": {Terms: &esast.TermsAggSpec{Field: "host"}}},
						},
						After: map[string]any{"s": afterVal, "h": afterVal},
					},
				},
			},
		})
	})
}

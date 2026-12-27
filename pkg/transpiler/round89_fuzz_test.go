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
	"math"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func hasBalancedIdentifierBackticks(sql string) bool {
	inSingle := false
	backticks := 0
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		if c == '\\' && inSingle && i+1 < len(sql) {
			i++
			continue
		}
		if c == '\'' {
			if inSingle && i+1 < len(sql) && sql[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if !inSingle && c == '`' {
			backticks++
		}
	}
	return !inSingle && backticks%2 == 0
}

func FuzzRound89_SearchParenQuotesNotDorisScoreAndPercentiles(f *testing.F) {
	f.Add("foo_bar ~2", "+title:foo -title:bar", "a(b)c", float64(99.95))
	f.Add("title:doris AND title:vector", "hello*", "plain", float64(50.0))
	f.Add(`"exact phrase"`, "NOT body:spam", "x\"y", float64(99.9999))
	f.Add("simple", "a OR b", "z", float64(0.5))

	sc := schema.CompileIndexSchema("es_db", "r89_tr_fuzz", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"body":  {Type: "text"},
			"tag":   {Type: "keyword"},
			"val":   {Type: "double"},
			"ts":    {Type: "date"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	f.Fuzz(func(t *testing.T, phrase, qs, rawVal string, pct float64) {
		if len(phrase) > 64 || len(qs) > 96 || len(rawVal) > 48 {
			return
		}
		if math.IsNaN(pct) || math.IsInf(pct, 0) || pct <= 0 || pct >= 100 {
			pct = 95.0
		}
		req := &esast.SearchRequest{
			Query: &esast.Query{
				Bool: &esast.BoolQuery{
					Must: []esast.Query{
						{MatchPhrase: map[string]esast.PhraseEntry{"title": {Query: phrase}}},
						{QueryString: &esast.QueryStringQuery{Query: qs, DefaultField: "body"}},
					},
					Filter: []esast.Query{
						{Term: map[string]esast.TermEntry{"tag": {Value: rawVal}}},
					},
				},
			},
			Aggs: map[string]esast.AggSpec{
				"p": {
					Percentiles: &esast.PercentilesAggSpec{
						Field:    "val",
						Percents: []float64{pct},
					},
				},
			},
		}
		_ = QueryCanUseNativeDorisScoreForSchemaWithRTR93(req, sc, nil)
		plan, err := tr.BuildSearchPlan(req)
		if err == nil && plan != nil {
			if strings.TrimSpace(plan.HitsSQL) == "" && strings.TrimSpace(plan.AggsSQL) == "" {
				t.Fatalf("BuildSearchPlan returned empty HitsSQL and AggsSQL with nil err for phrase=%q qs=%q", phrase, qs)
			}
			if !hasBalancedIdentifierBackticks(plan.HitsSQL) {
				t.Fatalf("unbalanced backticks/quotes in HitsSQL: %s", plan.HitsSQL)
			}
			if !hasBalancedIdentifierBackticks(plan.AggsSQL) {
				t.Fatalf("unbalanced backticks/quotes in AggsSQL: %s", plan.AggsSQL)
			}
		}
	})
}

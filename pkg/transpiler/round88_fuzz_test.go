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

func FuzzRound88_DorisScoreGatingIPPrefixAndSubAggComposite(f *testing.F) {
	f.Add("hello world", "192.168.1.0/24", "best_fields", float64(0.3))
	f.Add("NOT tag:foo", "2001:db8::/32", "most_fields", float64(0.0))
	f.Add("()", "10.0.0.1/8", "cross_fields", float64(0.5))
	f.Add("foo ) bar", "bad-cidr", "", float64(0.0))

	sc := schema.CompileIndexSchema("es_db", "r88_tr_fuzz", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
			"tag":  {Type: "keyword"},
			"ip":   {Type: "ip"},
			"num":  {Type: "long"},
			"ts":   {Type: "date"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	f.Fuzz(func(t *testing.T, queryStr, cidr, mmType string, tieBreaker float64) {
		if len(queryStr) > 96 || len(cidr) > 48 || len(mmType) > 24 {
			return
		}
		tb := tieBreaker
		req := &esast.SearchRequest{
			Query: &esast.Query{
				Bool: &esast.BoolQuery{
					Must: []esast.Query{
						{MultiMatch: &esast.MultiMatchQuery{
							Query:      queryStr,
							Fields:     []string{"body", "tag"},
							Type:       mmType,
							TieBreaker: &tb,
						}},
						{QueryString: &esast.QueryStringQuery{Query: queryStr}},
					},
					Filter: []esast.Query{
						{Term: map[string]esast.TermEntry{"ip": {Value: cidr}}},
					},
				},
			},
			Aggs: map[string]esast.AggSpec{
				"by_num": {
					Terms: &esast.TermsAggSpec{Field: "num"},
					Aggs: map[string]esast.AggSpec{
						"comp": {
							Composite: &esast.CompositeAggSpec{
								Sources: []map[string]esast.AggSpec{
									{"t": {Terms: &esast.TermsAggSpec{Field: "tag"}}},
								},
							},
						},
					},
				},
			},
		}
		_ = QueryCanUseNativeDorisScoreForSchemaWithRTR93(req, sc, nil)
		plan, err := tr.BuildSearchPlan(req)
		if err == nil && plan != nil {
			if strings.Count(strings.ToUpper(plan.AggsSQL), "LATERAL VIEW EXPLODE") > 1 {
				t.Fatalf("duplicate LATERAL VIEW EXPLODE in agg SQL: %s", plan.AggsSQL)
			}
			_ = json.Valid([]byte(`{}`))
		}
	})
}

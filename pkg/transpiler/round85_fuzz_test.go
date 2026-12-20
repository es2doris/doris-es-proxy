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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func FuzzRound85_SearchBoostAutoPartDateNanosAndCompositeTuple(f *testing.F) {
	f.Add("body:alpha^2 host:web", "k1", "k2", 2.0, true)
	f.Add("loc:foo^3", "a", "b", 0.5, false)
	f.Add("custom:bar", "", "z", 1.0, true)
	f.Fuzz(func(t *testing.T, qs, a1, a2 string, boost float64, useD4 bool) {
		if len(qs) > 256 {
			qs = qs[:256]
		}
		if len(a1) > 64 {
			a1 = a1[:64]
		}
		if len(a2) > 64 {
			a2 = a2[:64]
		}
		if math.IsNaN(boost) || math.IsInf(boost, 0) {
			boost = 1.0
		}
		sc := schema.CompileIndexSchema("es_fuzz", "r85_idx", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body":     {Type: "text"},
				"custom":   {Type: "text", Analyzer: "custom_an"},
				"host":     {Type: "keyword"},
				"region":   {Type: "keyword"},
				"ts_nanos": {Type: "date_nanos"},
			},
		})
		tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: useD4})
		_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
			Query: &esast.Query{
				QueryString: &esast.QueryStringQuery{Query: qs, Boost: &boost},
			},
			Aggs: map[string]esast.AggSpec{
				"comp": {
					Composite: &esast.CompositeAggSpec{
						Size: 10,
						Sources: []map[string]esast.AggSpec{
							{"h": {Terms: &esast.TermsAggSpec{Field: "host"}}},
							{"r": {Terms: &esast.TermsAggSpec{Field: "region"}}},
						},
						After: map[string]any{"h": a1, "r": a2},
					},
				},
			},
		})
		bNanos := sc.ResolveField("ts_nanos")
		_ = tr.autoPartitionEpochExprForBinding("ts_nanos", bNanos)
	})
}

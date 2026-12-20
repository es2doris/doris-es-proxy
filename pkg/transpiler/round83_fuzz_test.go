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

func FuzzRound83_TopNSemiJoinAutoDateHistAndVectorANN(f *testing.F) {
	f.Add("doris", 0, 5, true, 1.0)
	f.Add("hello world", 10, 12, false, 2.5)
	f.Add("", -1, 0, true, 0.5)
	f.Fuzz(func(t *testing.T, queryText string, termsSize, buckets int, useD4 bool, boost float64) {
		if len(queryText) > 128 {
			queryText = queryText[:128]
		}
		if termsSize < -5 || termsSize > 100 {
			termsSize = 0
		}
		if buckets < 0 || buckets > 50 {
			buckets = 5
		}
		sc := schema.CompileIndexSchema("es_fuzz", "events", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"body":       {Type: "text"},
				"host":       {Type: "keyword"},
				"@timestamp": {Type: "date"},
				"val":        {Type: "double"},
				"vec":        {Type: "dense_vector", Dims: 3, Similarity: "cosine"},
			},
		})
		annMode := "off"
		switch ((termsSize % 3) + 3) % 3 {
		case 0:
			annMode = "hnsw"
		case 1:
			annMode = "ivf"
		}
		tr := NewTranspiler(sc, TranspilerOptions{
			UseDoris4SearchFunc:    useD4,
			VectorANNMode:          annMode,
			AllowANNPushdown:       annMode != "off",
			AllowCosineANNPushdown: annMode != "off",
		})
		_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
			Query: &esast.Query{
				Match: map[string]esast.MatchEntry{
					"body": {Query: queryText, Boost: boost},
				},
			},
			Aggs: map[string]esast.AggSpec{
				"t": {
					Terms: &esast.TermsAggSpec{Field: "host", Size: termsSize},
					Aggs:  map[string]esast.AggSpec{"avg_v": {Avg: &esast.MetricAggSpec{Field: "val"}}},
				},
				"h": {
					AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "@timestamp", Buckets: buckets},
				},
			},
		})
		k := termsSize
		if k <= 0 {
			k = 5
		}
		_, _ = tr.BuildSearchPlan(&esast.SearchRequest{
			KNN: esast.KNNSlice{{
				Field:            "vec",
				QueryVector:      []float64{1.0, 0.0, 0.0},
				K:                k,
				HasK:             true,
				NumCandidates:    k * 2,
				HasNumCandidates: true,
			}},
		})
	})
}

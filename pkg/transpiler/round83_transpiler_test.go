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

func TestRound83_UseDorisScorePlainAndCustomWrapper(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "articles", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body": {Type: "text"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	plainPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{
			Match: map[string]esast.MatchEntry{
				"body": {Query: "apache doris"},
			},
		},
	})
	if err != nil {
		t.Fatalf("plain transpile failed: %v", err)
	}
	if !strings.Contains(plainPlan.HitsSQL, "CAST(score() AS DOUBLE) AS `_score`") {
		t.Fatalf("expected direct score() in HitsSQL, got: %s", plainPlan.HitsSQL)
	}
	if strings.Contains(plainPlan.HitsSQL, "REGEXP_REPLACE") {
		t.Fatalf("expected no REGEXP_REPLACE for plain useDorisScore match, got: %s", plainPlan.HitsSQL)
	}

	boost := 2.5
	boostedPlan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Query: &esast.Query{
			Match: map[string]esast.MatchEntry{
				"body": {Query: "apache doris", Boost: boost},
			},
		},
	})
	if err != nil {
		t.Fatalf("boosted transpile failed: %v", err)
	}
	if !strings.Contains(boostedPlan.HitsSQL, "COALESCE(score(), 1.0) * (") {
		t.Fatalf("expected multiplicative score() fallback for boosted query, got: %s", boostedPlan.HitsSQL)
	}
}

func TestRound83_TermsDefaultSizeSemiJoinAndAutoDateHistNumericOrder(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_db", "events", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"host":       {Type: "keyword"},
			"latency":    {Type: "long"},
			"@timestamp": {Type: "date"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})

	plan, err := tr.BuildSearchPlan(&esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"by_host": {
				Terms: &esast.TermsAggSpec{Field: "host"},
				Aggs: map[string]esast.AggSpec{
					"avg_lat": {Avg: &esast.MetricAggSpec{Field: "latency"}},
				},
			},
			"over_time": {
				AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "@timestamp", Buckets: 5},
			},
		},
	})
	if err != nil {
		t.Fatalf("transpile failed: %v", err)
	}
	if !strings.Contains(plan.AggsSQL, "LIMIT 10") {
		t.Fatalf("expected semi-join LIMIT 10 for default-size terms agg, got: %s", plan.AggsSQL)
	}
	if !strings.Contains(plan.AggsSQL, "ORDER BY TRY_CAST(`_bucket_key` AS BIGINT) ASC") {
		t.Fatalf("expected numeric TRY_CAST sort for auto_date_histogram fallback, got: %s", plan.AggsSQL)
	}
}

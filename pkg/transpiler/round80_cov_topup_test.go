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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/analysis"
	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound80TopUp_EnglishMatchPhraseAndGraph(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r80_top_tr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"eng": {Type: "text", Analyzer: "english", SearchAnalyzer: "english"},
			"std": {Type: "text", Analyzer: "standard"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})

	var req esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"must": [
					{"match_phrase": {"eng": {"query": "the running foxes", "slop": 2}}},
					{"match_phrase": {"": {"query": "quick brown", "slop": 1}}}
				]
			}
		}
	}`), &req)
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if plan.HitsSQL == "" {
		t.Fatalf("expected non-empty HitsSQL")
	}
	var ncEmpty nestedCtx
	if cp := tr.compileMatchPhraseField("", "quick brown", 1, 1.0, false, false, &ncEmpty); cp.WhereSQL == "" {
		t.Fatalf("expected non-empty empty-field match_phrase SQL")
	}

	// Graph with empty segment alternatives and multi-token alternatives
	graphEmpty := analysis.QueryTokenGraph{
		Segments: []analysis.QueryGraphSegment{
			{StartPosition: 0, EndPosition: 0, Alternatives: nil},
			{StartPosition: 1, EndPosition: 2, Alternatives: [][]string{{"alpha"}, {"beta", "gamma"}}},
			{StartPosition: 3, EndPosition: 3, Alternatives: [][]string{{}}},
		},
	}
	var nc nestedCtx
	if cp := tr.compileMatchGraphToSQLR64("std", sc.ResolveField("std"), "alpha", nil, graphEmpty, "and", nil, "none", nil, 0, nil, nil, 1.0, false, &nc); cp.WhereSQL == "" {
		t.Fatalf("expected non-empty graph SQL")
	}
}

func TestRound80TopUp_UnsignedLongAndDynamicDateRanges(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r80_ul_rng", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"ul": {Type: "unsigned_long"},
			"lg": {Type: "long"},
			"ts": {Type: "date"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})

	var req esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"must": [
					{"range": {"ul": {"gte": "18446744073709551615", "lte": "18446744073709551615.0"}}},
					{"range": {"ul": {"gte": "1e30"}}},
					{"range": {"lg": {"gte": "1e30", "lte": "-1e30"}}},
					{"range": {"dyn_dt": {"gte": "2026-05-01T00:00:00||/d", "lte": "2026-05-02T00:00:00", "time_zone": "+02:00"}}},
					{"range": {"ts": {"gte": "1700000000.5", "format": "epoch_second"}}}
				]
			}
		}
	}`), &req)
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil || plan.HitsSQL == "" {
		t.Fatalf("BuildSearchPlan range bounds failed: %v", err)
	}
}

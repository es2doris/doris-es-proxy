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

func FuzzRound93_Doris41ArrayRangeCopyToSearchAnalyzerAndAgglessCount(f *testing.F) {
	f.Add("body", "hello world", "1e-5", true, false)
	f.Add("ws_field", "Alpha Beta", "42", true, true)
	f.Add("copy_dst", "gamma delta", "18446744073709551615", false, false)

	sc := schema.CompileIndexSchema("es_db", "r93_fuzz_tx", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"body":     {Type: "text", CopyTo: "copy_dst"},
			"copy_dst": {Type: "text", SearchAnalyzer: "whitespace"},
			"ws_field": {Type: "text", Analyzer: "whitespace"},
			"ul_arr":   {Type: "unsigned_long"},
			"dbl_arr":  {Type: "double"},
		},
	})
	ulArrB := schema.FieldBinding{Kind: schema.StoragePromotedArray, ESType: "unsigned_long", DorisType: schema.DorisLargeIntArray}
	dblArrB := schema.FieldBinding{Kind: schema.StoragePromotedArray, ESType: "double", DorisType: schema.DorisDouble}

	f.Fuzz(func(t *testing.T, field, qText, numStr string, useDoris4, trackTotal bool) {
		if len(field) > 64 || len(qText) > 256 || len(numStr) > 64 {
			return
		}
		tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: useDoris4})
		sz := 10
		req := &esast.SearchRequest{
			Size:           &sz,
			TrackTotalHits: trackTotal,
			Query:          &esast.Query{Match: map[string]esast.MatchEntry{field: {Query: qText}}},
		}
		plan, err := tr.BuildSearchPlan(req)
		if err == nil && plan != nil {
			if plan.AggsSQL != "" && plan.TotalCountSQL != "" {
				t.Fatalf("TotalCountSQL must be empty when AggsSQL is populated")
			}
			if !trackTotal && plan.TotalCountSQL != "" {
				t.Fatalf("TotalCountSQL must be empty when track_total_hits=false")
			}
		}
		got := typedRangeMissingArraySQLR91(ulArrB, false, "42", true)
		if strings.Contains(got, "[CAST(") {
			t.Fatalf("unexpected bracket array constructor: %s", got)
		}
		_ = formatArrayElemLiteralR93(dblArrB, json.Number(numStr))
		_ = tr.compileMatchPhraseField("ws_field", qText, 0, 1.0, false, true, nil)
		_ = QueryCanUseNativeDorisScoreForSchemaWithRTR93(req, sc, map[string]esast.FieldProperty{
			"copy_dst": {Type: "keyword"},
		})
	})
}

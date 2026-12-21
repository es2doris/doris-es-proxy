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

func TestRound71_AutoPartitionEpochMillisInTermsCollapseCardinalityAndDecay(t *testing.T) {
	t.Parallel()
	spec := &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"ts_nano":    {Type: "date_nanos"},
		},
	}
	sc := schema.CompileIndexSchema("es_db", "r71_ap_ts", spec)
	sc.AutoPartitionColumn = "@timestamp"
	sc.AutoPartitionInterval = "day"

	tr := NewTranspiler(sc, TranspilerOptions{})
	var req esast.SearchRequest
	body := `{
		"query": {
			"function_score": {
				"query": {"match_all": {}},
				"gauss": {"ts_nano": {"origin": "2026-12-01T00:00:00Z", "scale": "1d"}}
			}
		},
		"collapse": {"field": "@timestamp"},
		"aggs": {
			"by_ts": {"terms": {"field": "@timestamp", "size": 5}},
			"card_ts": {"cardinality": {"field": "@timestamp"}}
		}
	}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	// Auto-partition DATETIME column uses UNIX_TIMESTAMP(...) * 1000 for epoch-millis conversion.
	if !strings.Contains(plan.HitsSQL, "TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00', DATE_TRUNC(") || !strings.Contains(plan.HitsSQL, "* 1000") {
		t.Fatalf("expected auto-partition DATETIME epoch-millis expression in HitsSQL:\n%s", plan.HitsSQL)
	}
	// date_nanos decay normalizes nanoseconds to milliseconds via / 1000000.0.
	if !strings.Contains(plan.HitsSQL, "/ 1000000.0") {
		t.Fatalf("expected date_nanos / 1000000.0 normalization in decay score SQL:\n%s", plan.HitsSQL)
	}
	if !strings.Contains(plan.AggsSQL, "TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00', DATE_TRUNC(") || !strings.Contains(plan.AggsSQL, "by_ts") || !strings.Contains(plan.AggsSQL, "card_ts") {
		t.Fatalf("expected UNIX_TIMESTAMP epoch-millis expression in consolidated AggsSQL:\n%s", plan.AggsSQL)
	}
}

func TestRound71_TypedArrayNullSingletonAndArrayExistsFallbacks(t *testing.T) {
	t.Parallel()
	sc := schema.CompileIndexSchema("es_db", "r71_arr", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tags_text": {Type: "text"},
			"nums_big":  {Type: "unsigned_long"},
			"nums_flt":  {Type: "float"},
		},
	})
	sc.Fields["tags_text"] = schema.FieldBinding{
		ESFieldPath: "tags_text",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  schema.FormatDorisColumnName("f__arr__", "tags_text", ""),
		DorisType:   schema.DorisString,
		ESType:      "text",
	}
	sc.Fields["nums_big"] = schema.FieldBinding{
		ESFieldPath: "nums_big",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  schema.FormatDorisColumnName("f__arr__", "nums_big", ""),
		DorisType:   schema.DorisLargeIntArray,
		ESType:      "unsigned_long",
	}
	sc.Fields["nums_flt"] = schema.FieldBinding{
		ESFieldPath: "nums_flt",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  schema.FormatDorisColumnName("f__arr__", "nums_flt", ""),
		DorisType:   schema.DorisFloatArray,
		ESType:      "float",
	}
	tr := NewTranspiler(sc, TranspilerOptions{})

	reqBody := `{
		"query": {
			"bool": {
				"filter": [
					{"regexp": {"nums_big": "4.*"}},
					{"regexp": {"nums_flt": "1\\..*"}}
				]
			}
		},
		"aggs": {
			"t_big": {"terms": {"field": "nums_big", "missing": 0}},
			"c_flt": {"cardinality": {"field": "nums_flt", "missing": "0"}},
			"s_txt": {"terms": {"field": "tags_text", "missing": "_none"}}
		}
	}`
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(reqBody), &req); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	plan, err := tr.BuildSearchPlan(&req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if strings.Contains(plan.HitsSQL, "[NULL]") || (strings.Contains(plan.AggsSQL, " [NULL]") || strings.Contains(plan.AggsSQL, "THEN [NULL]")) {
		t.Fatalf("unexpected bare [NULL] literal in SQL:\nhits=%s\naggs=%s", plan.HitsSQL, plan.AggsSQL)
	}
	if !strings.Contains(plan.HitsSQL, "IFNULL(") || !strings.Contains(plan.HitsSQL, "CAST([] AS ARRAY<LARGEINT>)") || !strings.Contains(plan.HitsSQL, "CAST([] AS ARRAY<FLOAT>)") {
		t.Fatalf("expected typed IFNULL CAST([] AS ARRAY<LARGEINT|FLOAT>) in HitsSQL:\n%s", plan.HitsSQL)
	}
	if !strings.Contains(plan.AggsSQL, "CAST([NULL] AS ARRAY<LARGEINT>)") || !strings.Contains(plan.AggsSQL, "CAST([NULL] AS ARRAY<FLOAT>)") || !strings.Contains(plan.AggsSQL, "CAST([NULL] AS ARRAY<STRING>)") {
		t.Fatalf("expected typed nullSingletonArraySQL in AggsSQL:\n%s", plan.AggsSQL)
	}
}

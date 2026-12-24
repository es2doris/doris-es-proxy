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

func TestRound79_TermsOrderHaving_And_CompositeDescTypedAfterPushdown(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r79_push", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"cat":   {Type: "keyword"},
			"tags":  {Type: "keyword"},
			"num":   {Type: "long"},
			"price": {Type: "double"},
			"ts":    {Type: "date"},
		},
	})
	sc.Fields["tags"] = schema.FieldBinding{
		ESFieldPath: "tags",
		ESType:      "keyword",
		Kind:        schema.StoragePromotedArray,
		ColumnName:  "a__tags",
		DorisType:   schema.DorisVarchar,
	}

	tr := NewTranspiler(sc, TranspilerOptions{})

	buildPlanFromJSON := func(raw string) *ExecutionPlan {
		t.Helper()
		var req esast.SearchRequest
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			t.Fatalf("unmarshal SearchRequest: %v\nraw=%s", err, raw)
		}
		plan, err := tr.BuildSearchPlan(&req)
		if err != nil {
			t.Fatalf("BuildSearchPlan failed: %v", err)
		}
		return plan
	}

	// 1. Scalar terms with custom order (_key desc, numeric _key, _count asc), min_doc_count > 1, include & exclude.
	termsKeyDesc := buildPlanFromJSON(`{
		"size": 0,
		"aggs": {
			"by_cat": {
				"terms": {
					"field": "cat",
					"size": 5,
					"min_doc_count": 2,
					"include": ["alpha", "beta", "gamma"],
					"exclude": ["beta"],
					"order": {"_key": "desc"}
				}
			}
		}
	}`)
	if !strings.Contains(termsKeyDesc.AggsSQL, "WHERE ((CAST(`f__cat` AS STRING) IN ('alpha', 'beta', 'gamma')) AND (CAST(`f__cat` AS STRING) NOT IN ('beta'))) AND `f__cat` IS NOT NULL GROUP BY `_bucket_key` HAVING CAST(COUNT(*) AS DOUBLE) >= 2 ORDER BY `_bucket_key` DESC LIMIT ") {
		t.Fatalf("unexpected scalar terms SQL with HAVING + _key desc:\n%s", termsKeyDesc.AggsSQL)
	}

	// Numeric integer terms order (_key desc) uses TRY_CAST(`_bucket_key` AS BIGINT) for 64-bit precision.
	termsNumOrder := buildPlanFromJSON(`{
		"size": 0,
		"aggs": {
			"by_num": {
				"terms": {
					"field": "num",
					"order": [{"_count": "asc"}, {"_key": "desc"}]
				}
			}
		}
	}`)
	if !strings.Contains(termsNumOrder.AggsSQL, "ORDER BY `_doc_count` ASC, TRY_CAST(`_bucket_key` AS BIGINT) DESC NULLS LAST, `_bucket_key` DESC LIMIT") {
		t.Fatalf("unexpected numeric terms order SQL:\n%s", termsNumOrder.AggsSQL)
	}

	// Array terms pushdown with min_doc_count + include + order.
	arrTermsPlan := buildPlanFromJSON(`{
		"size": 0,
		"aggs": {
			"by_tags": {
				"terms": {
					"field": "tags",
					"size": 4,
					"min_doc_count": 3,
					"include": ["go", "rust"],
					"order": {"_count": "asc"}
				}
			}
		}
	}`)
	if !strings.Contains(arrTermsPlan.AggsSQL, "HAVING CAST(COUNT(DISTINCT `_id`) AS DOUBLE) >= 3 AND `_bucket_key` IN ('go', 'rust') ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT ") {
		t.Fatalf("unexpected array terms SQL:\n%s", arrTermsPlan.AggsSQL)
	}

	// 2. Composite agg pushdown with desc order + numeric/date/keyword typed tuple after pagination.
	compPlan := buildPlanFromJSON(`{
		"size": 0,
		"aggs": {
			"comp": {
				"composite": {
					"size": 3,
					"sources": [
						{"k": {"terms": {"field": "cat", "order": "desc"}}},
						{"n": {"terms": {"field": "num", "order": "asc"}}},
						{"d": {"terms": {"field": "ts", "order": "desc"}}}
					],
					"after": {
						"k": "mid",
						"n": 42,
						"d": "2026-03-09T00:00:00Z"
					}
				}
			}
		}
	}`)
	for _, wantSub := range []string{
		"(`f__cat` IS NOT NULL AND `f__num` IS NOT NULL AND `f__ts` IS NOT NULL)",
		"(CAST(`f__cat` AS STRING) < 'mid')",
		"((CAST(`f__cat` AS STRING) = 'mid') AND (TRY_CAST(CAST(`f__num` AS STRING) AS BIGINT) > 42))",
		"((CAST(`f__cat` AS STRING) = 'mid') AND (TRY_CAST(CAST(`f__num` AS STRING) AS BIGINT) = 42) AND (TRY_CAST(CAST(`f__ts` AS STRING) AS BIGINT) < 1773014400000))",
		"ORDER BY MIN(CAST(`f__cat` AS STRING)) DESC, MIN(TRY_CAST(CAST(`f__num` AS STRING) AS BIGINT)) ASC, MIN(TRY_CAST(CAST(`f__ts` AS STRING) AS BIGINT)) DESC LIMIT 3",
	} {
		if !strings.Contains(compPlan.AggsSQL, wantSub) {
			t.Fatalf("expected %q in composite SQL:\n%s", wantSub, compPlan.AggsSQL)
		}
	}
}

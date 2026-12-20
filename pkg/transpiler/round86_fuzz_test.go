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

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func FuzzRound86_UseDorisScoreSearchFieldAndDateHistogramStrictCast(f *testing.F) {
	f.Add("body", "hello doris", "day", "42", true)
	f.Add("norm_kw", "alpha", "week", "18446744073709551615", false)
	f.Add("ul", "foo:bar", "10s", "3.14", true)

	sc := &schema.IndexSchema{
		IndexName:  "fuzz_r86",
		DorisDB:    "es_db",
		DorisTable: "fuzz_r86",
		Fields: map[string]schema.FieldBinding{
			"body":    {ColumnName: "f__body", Kind: schema.StoragePromotedScalar, ESType: "text", DorisType: schema.DorisString},
			"norm_kw": {ColumnName: "f__norm_kw", Kind: schema.StoragePromotedScalar, ESType: "keyword", DorisType: schema.DorisString, NormalizerName: "lc"},
			"ul":      {ColumnName: "f__ul", Kind: schema.StoragePromotedScalar, ESType: "unsigned_long", DorisType: schema.DorisLargeInt},
		},
	}
	tr := NewTranspiler(sc, TranspilerOptions{UseDoris4SearchFunc: true})

	f.Fuzz(func(t *testing.T, field, qText, interval, numStr string, useDoris4 bool) {
		if len(field) > 64 || len(qText) > 256 || len(interval) > 32 || len(numStr) > 64 {
			return
		}
		_ = tr.isDoris4SearchableField(field)
		_ = tr.sqlTypedColumnRef(field, json.Number(numStr), false, nil)
		_ = tr.buildDateHistogramBucketKeySQL(&esast.DateHistogramAggSpec{CalendarInterval: interval}, "`ts`")
		sz := 10
		req := &esast.SearchRequest{
			Size:  &sz,
			Query: &esast.Query{Match: map[string]esast.MatchEntry{field: {Query: qText}}},
		}
		if useDoris4 {
			_ = QueryCanUseNativeDorisScoreR86(req)
			_, _ = tr.BuildSearchPlan(req)
		}
	})
}

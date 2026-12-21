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

package esast

import (
	"encoding/json"
	"testing"
)

func FuzzRound84_ESASTQueryAggParsing(f *testing.F) {
	f.Add(`{"query":{"bool":{"must":[{"match":{"body":"doris"}}]}},"sort":[{"_score":"desc"}]}`)
	f.Add(`{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":10,"rank_constant":60}}}`)
	f.Add(`{"aggs":{"c":{"composite":{"sources":[{"h":{"terms":{"field":"host"}}}],"after":{"h":"a"}}}}}`)
	f.Add(`{"retriever":{"rule":{"match_criteria":{"q":"x"},"retriever":{"standard":{"query":{"match_all":{}}}}}}}`)
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 2048 {
			raw = raw[:2048]
		}
		data := []byte(raw)
		var sr SearchRequest
		if json.Unmarshal(data, &sr) == nil {
			if out, err := json.Marshal(&sr); err == nil {
				var sr2 SearchRequest
				_ = json.Unmarshal(out, &sr2)
			}
		}
		var q Query
		_ = json.Unmarshal(data, &q)
		var ag AggSpec
		_ = json.Unmarshal(data, &ag)
		var rt RetrieverSpec
		_ = json.Unmarshal(data, &rt)
		var s SortSlice
		_ = json.Unmarshal(data, &s)
	})
}

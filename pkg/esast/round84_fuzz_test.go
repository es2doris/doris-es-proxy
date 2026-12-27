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
			out, err := json.Marshal(&sr)
			if err != nil {
				t.Fatalf("SearchRequest Marshal failed after valid Unmarshal of %q: %v", raw, err)
			}
			if !json.Valid(out) {
				t.Fatalf("SearchRequest Marshal produced invalid JSON %q", string(out))
			}
			var sr2 SearchRequest
			_ = json.Unmarshal(out, &sr2)
		}
		var q Query
		if json.Unmarshal(data, &q) == nil {
			if out, err := json.Marshal(&q); err != nil {
				t.Fatalf("Query Marshal failed after valid Unmarshal of %q: %v", raw, err)
			} else if !json.Valid(out) {
				t.Fatalf("Query Marshal produced invalid JSON %q", string(out))
			}
		}
		var ag AggSpec
		if json.Unmarshal(data, &ag) == nil {
			if out, err := json.Marshal(&ag); err != nil {
				t.Fatalf("AggSpec Marshal failed after valid Unmarshal of %q: %v", raw, err)
			} else if !json.Valid(out) {
				t.Fatalf("AggSpec Marshal produced invalid JSON %q", string(out))
			}
		}
		var rt RetrieverSpec
		if json.Unmarshal(data, &rt) == nil {
			if out, err := json.Marshal(&rt); err != nil {
				t.Fatalf("RetrieverSpec Marshal failed after valid Unmarshal of %q: %v", raw, err)
			} else if !json.Valid(out) {
				t.Fatalf("RetrieverSpec Marshal produced invalid JSON %q", string(out))
			}
		}
		var s SortSlice
		if json.Unmarshal(data, &s) == nil {
			if out, err := json.Marshal(&s); err != nil {
				t.Fatalf("SortSlice Marshal failed after valid Unmarshal of %q: %v", raw, err)
			} else if !json.Valid(out) {
				t.Fatalf("SortSlice Marshal produced invalid JSON %q", string(out))
			}
		}
	})
}

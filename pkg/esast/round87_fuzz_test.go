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

func FuzzRound87_SearchRequestIntervalsCompositeAndRetrieverParse(f *testing.F) {
	f.Add(`{"query":{"intervals":{"body":{"match":{"query":"a b","max_gaps":2}}}}}`)
	f.Add(`{"query":{"span_term":{"body":{"value":"hi","boost":2.0}}}}`)
	f.Add(`{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":10,"rank_constant":1}}}`)
	f.Add(`{"retriever":{"rule":{"match_criteria":{"q":"x"},"retriever":{"standard":{"query":{"match_all":{}}}}}}}`)
	f.Add(`{"aggs":{"c":{"composite":{"size":10,"sources":[{"d":{"date_histogram":{"field":"ts","calendar_interval":"1d"}}}],"after":{"d":100}}}}}`)

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		var req SearchRequest
		_ = json.Unmarshal([]byte(raw), &req)
	})
}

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

func FuzzRound89_GeoBoundingBoxTimeZoneAndHexBitVector(f *testing.F) {
	f.Add(`{"query":{"geo_bounding_box":{"loc":{"top_left":{"lat":40,"lon":-74},"bottom_right":{"lat":39,"lon":-73}}}}}`)
	f.Add(`{"query":{"range":{"@timestamp":{"gte":"2026-01-01","time_zone":"+05:30"}}}}`)
	f.Add(`{"query":{"knn":{"field":"bv","query_vector":"deadbeef","k":5,"num_candidates":10}}}`)
	f.Add(`{"query":{"bool":{"filter":[{"geo_bounding_box":{"loc":{"top":1,"left":-1,"bottom":-1,"right":1}}}]}}}`)

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 4096 {
			return
		}
		var req SearchRequest
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			return
		}
		// Re-marshaling a successfully unmarshaled SearchRequest must always succeed and produce valid JSON.
		out, err := json.Marshal(&req)
		if err != nil {
			t.Fatalf("failed to re-marshal valid SearchRequest: %v", err)
		}
		if !json.Valid(out) {
			t.Fatalf("re-marshaled SearchRequest produced invalid JSON: %s", string(out))
		}
	})
}

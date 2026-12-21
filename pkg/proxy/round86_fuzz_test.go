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

package proxy

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound86_APIKeyDescriptorIntersectionAndTasksRBAC(f *testing.F) {
	f.Add("*", ".security-7", "read", true)
	f.Add("logs-*", "logs-2026", "write", false)
	f.Add(".security-7", ".security-7", "read", false)
	f.Add("*", ".search-applications*", "read", false)
	f.Add("app-*", ".kibana*", "manage", true)

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })

	f.Fuzz(func(t *testing.T, ownerPat, reqPat, priv string, reqAR bool) {
		if len(ownerPat) > 64 || len(reqPat) > 64 || len(priv) > 32 {
			return
		}
		ownerRM := []map[string]any{
			{
				"indices": []any{
					map[string]any{"names": []any{ownerPat}, "privileges": []any{priv}},
				},
			},
		}
		reqRD := map[string]any{
			"k": map[string]any{
				"indices": []any{
					map[string]any{"names": []any{reqPat}, "privileges": []any{priv}, "allow_restricted_indices": reqAR},
				},
			},
		}
		srv.mu.RLock()
		inter := srv.intersectRoleDescriptorsWithOwnerLockedR68(reqRD, ownerRM)
		if len(inter) > 0 {
			interMap := make(map[string]any, len(inter))
			for i, rm := range inter {
				interMap[strconv.Itoa(i)] = rm
			}
			if srv.roleDescriptorsExceedRoleMapsLockedR69(interMap, ownerRM) {
				srv.mu.RUnlock()
				t.Fatalf("intersected role descriptors exceeded owner role maps: ownerPat=%q reqPat=%q priv=%q reqAR=%v inter=%#v", ownerPat, reqPat, priv, reqAR, inter)
			}
		}
		srv.mu.RUnlock()
	})
}

func FuzzRound86_RuntimeMultiTermsAndRuleRetrieverSearchAfter(f *testing.F) {
	f.Add("007", "7", int64(9007199254740993), int64(9007199254740994), "desc")
	f.Add("alpha", "beta", int64(-10), int64(10), "")
	f.Add("", "z", int64(0), int64(0), "asc")

	f.Fuzz(func(t *testing.T, sa, sb string, ia, ib int64, order string) {
		if len(sa) > 64 || len(sb) > 64 || len(order) > 16 {
			return
		}
		// Transitivity / antisymmetry sanity on string-vs-string.
		if compareESQLValues(sa, sb) != -compareESQLValues(sb, sa) {
			t.Fatalf("antisymmetry violated for %q vs %q", sa, sb)
		}
		if compareESQLValues(ia, ib) != -compareESQLValues(ib, ia) {
			t.Fatalf("int64 antisymmetry violated for %d vs %d", ia, ib)
		}
		_ = sqlValuesEqual(sa, sb)
		_ = sqlValuesEqual(ia, ib)
		sorts := esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_score", Order: order}}}
		_ = compareRuleSortAfterR84([]any{sa}, []any{sb}, sorts)
		_ = compareRuleSortAfterR84([]any{nil}, []any{ia}, sorts)
	})
}

func FuzzRound86_BackfillCursorStreamLoadStateAndCacheGenFence(f *testing.F) {
	f.Add(`{"_id":"1","_routing":"r1"}`, "2 weeks", "a / b * c")
	f.Add(`{"_id":"1","_routing":""}`, "2 quarters", "a % b * c")
	f.Add(`not-json`, "1d", "10 / 2 * 3")
	f.Add(`{"_id":"2","_routing":"r2"}`, "500milliseconds", "CASE WHEN 'a''b' = 'x' THEN a * b ELSE c END / b")
	f.Add(`{"Status":"Label Already Exists","ExistingJobStatus":"PRECOMMITTED","Message":"dup"}`, "1h", "CASE WHEN x = 'a\\\\' THEN 2 ELSE 3 END * 4")

	f.Fuzz(func(t *testing.T, rawJSON, interval, expr string) {
		if len(rawJSON) > 256 || len(interval) > 32 || len(expr) > 128 {
			return
		}
		gotRouting := bytesHasTopLevelNonEmptyRoutingR86([]byte(rawJSON))
		var parsed map[string]any
		if json.Unmarshal([]byte(rawJSON), &parsed) == nil && parsed != nil {
			if rs, ok := parsed["_routing"].(string); ok {
				want := strings.TrimSpace(rs) != ""
				if gotRouting != want {
					t.Fatalf("bytesHasTopLevelNonEmptyRoutingR86(%q) = %v, want %v", rawJSON, gotRouting, want)
				}
			}
		}
		_, _, _ = parseBucketDateIntervalR74(interval)
		_, parts, okSplit := splitTopLevelMulDivModR86(expr)
		if okSplit && len(parts) > 0 {
			for _, p := range parts {
				if strings.Count(p, "'")%2 != 0 && !strings.Contains(expr, `\'`) && !strings.Contains(p, `\'`) {
					// Best-effort quote balance guard only for unescaped single-quote inputs.
					if strings.Count(expr, "'")%2 == 0 && !strings.Contains(expr, "\\") {
						t.Fatalf("splitTopLevelMulDivModR86 split inside quotes for %q -> %#v", expr, parts)
					}
				}
			}
		}
		_ = evalNumericExprMemoR85(map[string]any{"a": 10.0, "b": 3.0, "c": 2.0}, expr, 0, newMemExprEvalMemoR85())
		var slResp streamLoadResponse
		_ = json.Unmarshal([]byte(rawJSON), &slResp)
		cache := newBM25CorpusCacheR67()
		gen0 := cache.invalidationGen.Load()
		cache.invalidateTable("db", "tbl")
		cache.markOverRowCapWithGen("db\x00tbl\x00all", 999, time.Now(), gen0, true)
		if _, hit := cache.getOverRowCap("db\x00tbl\x00all", time.Now()); hit {
			t.Fatalf("stale invalidationGen write must be rejected")
		}
	})
}

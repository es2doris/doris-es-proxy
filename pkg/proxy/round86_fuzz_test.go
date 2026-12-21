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
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound86_APIKeyDescriptorIntersectionAndTasksRBAC(f *testing.F) {
	f.Add("*", ".security-7", "read", true)
	f.Add("logs-*", "logs-2026", "write", false)
	f.Add(".security-7", ".security-7", "read", false)
	f.Add("*", ".search-applications*", "read", false)
	f.Add("app-*", ".kibana*", "manage", true)

	f.Fuzz(func(t *testing.T, ownerPat, reqPat, priv string, reqAR bool) {
		if len(ownerPat) > 64 || len(reqPat) > 64 || len(priv) > 32 {
			return
		}
		srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
		defer func() { _ = srv.Close(context.Background()) }()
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
		_ = srv.intersectRoleDescriptorsWithOwnerLockedR68(reqRD, ownerRM)
		_ = srv.roleDescriptorsExceedRoleMapsLockedR69(reqRD, ownerRM)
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

	f.Fuzz(func(t *testing.T, rawJSON, interval, expr string) {
		if len(rawJSON) > 256 || len(interval) > 32 || len(expr) > 128 {
			return
		}
		_ = bytesHasTopLevelNonEmptyRoutingR86([]byte(rawJSON))
		_, _, _ = parseBucketDateIntervalR74(interval)
		_, _, _ = splitTopLevelMulDivModR86(expr)
		_ = evalNumericExprMemoR85(map[string]any{"a": 10.0, "b": 3.0, "c": 2.0}, expr, 0, newMemExprEvalMemoR85())
	})
}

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
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound87_IngestSplitJoinAppendAndRBACOracles(f *testing.F) {
	f.Add("a,b,c", ",", "items", ".security-7", "read")
	f.Add("x|y|z", "|", "tags", "app-*", "write")
	f.Add("", ":", "vals", "*", "all")

	f.Fuzz(func(t *testing.T, rawVal, sep, field, pattern, priv string) {
		if len(rawVal) > 128 || len(sep) > 8 || len(field) > 32 || len(pattern) > 64 || len(priv) > 32 {
			return
		}
		if field == "" {
			field = "f"
		}
		srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
		defer func() { _ = srv.Close(context.Background()) }()

		doc := map[string]any{field: rawVal}
		var trace []map[string]any
		_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(srv, doc, map[string]any{
			"split": map[string]any{"field": field, "separator": sep, "ignore_failure": true},
		}, 0, &trace, new(int))
		_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(srv, doc, map[string]any{
			"append": map[string]any{"field": field, "value": []any{rawVal}, "ignore_failure": true},
		}, 0, &trace, new(int))
		_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(srv, doc, map[string]any{
			"join": map[string]any{"field": field, "separator": sep, "ignore_failure": true},
		}, 0, &trace, new(int))

		ownerRM := []map[string]any{
			{"indices": []any{map[string]any{"names": []any{pattern}, "privileges": []any{priv}}}},
		}
		reqRD := map[string]any{
			"k": map[string]any{
				"indices": []any{map[string]any{"names": []any{pattern}, "privileges": []any{priv}}},
			},
		}
		srv.mu.RLock()
		inter := srv.intersectRoleDescriptorsWithOwnerLockedR68(reqRD, ownerRM)
		if len(inter) > 0 && srv.roleDescriptorsExceedRoleMapsLockedR69(map[string]any{"_inter": map[string]any{"indices": inter}}, ownerRM) {
			srv.mu.RUnlock()
			t.Fatalf("intersectRoleDescriptorsWithOwnerLockedR68 exceeded owner role maps for pattern=%q priv=%q", pattern, priv)
		}
		_ = srv.roleDescriptorsExceedRoleMapsLockedR69(reqRD, ownerRM)
		srv.mu.RUnlock()
	})
}

func FuzzRound87_ESQLDateTruncDateDiffAndSQLMulDiv(f *testing.F) {
	f.Add("millisecond", "1970-01-01T00:00:00Z", "2500-01-01T00:00:00Z", uint64(9007199254740993), "CASE WHEN 'a''b' = 'x' THEN a ELSE b END / c")
	f.Add("500milliseconds", "2024-02-29T12:00:00Z", "2025-02-28T12:00:00Z", uint64(math.MaxUint64), "a * b % c")
	f.Add("day", "2020-01-01T00:00:00Z", "2020-01-02T00:00:00Z", uint64(0), "a / b")

	f.Fuzz(func(t *testing.T, interval, t1, t2 string, uv uint64, expr string) {
		if len(interval) > 32 || len(t1) > 48 || len(t2) > 48 || len(expr) > 128 {
			return
		}
		_, _ = evalESQLFuncRound57("DATE_TRUNC", []any{interval, t1})
		_, _ = evalESQLFuncRound57("DATE_DIFF", []any{"day", t1, t2})
		_, _, _ = splitTopLevelMulDivModR86(expr)
		if compareESQLValues(uv, int64(0)) != -compareESQLValues(int64(0), uv) {
			t.Fatalf("uint64/int64 antisymmetry violated for %d", uv)
		}
		if compareESQLValues(math.NaN(), uv) != -compareESQLValues(uv, math.NaN()) {
			t.Fatalf("NaN/uint64 antisymmetry violated for %d", uv)
		}
	})
}

func FuzzRound87_RRFHybridAndStreamLoadStateMachine(f *testing.F) {
	f.Add(`{"query":{"hybrid":{"queries":[{"match_all":{}}],"pagination_depth":50}}}`, 0, "http://10.0.0.2:8040")
	f.Add(`{"query":{"match_all":{}}}`, -5, "http://127.0.0.1:8040")
	f.Add(`{bad`, 60, "not-a-url")

	f.Fuzz(func(t *testing.T, queryJSON string, rankConst int, beURL string) {
		if len(queryJSON) > 1024 || len(beURL) > 128 {
			return
		}
		var req esast.SearchRequest
		if json.Unmarshal([]byte(queryJSON), &req) == nil && req.Query != nil {
			_ = validateHybridQueryDepthAndFanoutR73(req.Query)
		}
		if rankConst < -100 {
			rankConst = -100
		}
		if rankConst > 1000 {
			rankConst = 1000
		}
		client := NewStreamLoadClient(StreamLoadConfig{
			FEHTTPEndpoint: "http://127.0.0.1:8030",
			Database:       "es_compat",
			User:           "root",
		})
		client.recordDiscoveredRedirectBE(beURL, map[string]struct{}{})

		srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = srv.Close(context.Background()) }()
		body, _ := json.Marshal(map[string]any{
			"retriever": map[string]any{
				"rrf": map[string]any{
					"rank_constant": rankConst,
					"retrievers": []any{
						map[string]any{"standard": map[string]any{"query": map[string]any{"match_all": map[string]any{}}}},
					},
				},
			},
		})
		r := httptest.NewRequest(http.MethodPost, "/_search", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if rankConst < 1 && w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for RRF rank_constant=%d, got %d: %s", rankConst, w.Code, w.Body.String())
		}
	})
}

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
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound92_SnapshotMountRestoreISMClusterStateHealthRBAC(f *testing.F) {
	f.Add("/_cat/recovery/secret-idx", "GET")
	f.Add("/_cat/shards/secret-missing", "GET")
	f.Add("/_plugins/_ism/retry/secret-missing", "POST")
	f.Add("/_plugins/_ism/change_policy/secret-idx", "POST")
	f.Add("/_sql/translate", "POST")
	f.Add("/_cluster/state", "GET")
	f.Add("/_cluster/health/secret-idx", "GET")
	f.Add("/_cat/aliases", "GET")

	srv := NewServer("es_r92_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.mu.Lock()
	srv.securityUsers["r92_lim"] = map[string]any{
		"username":          "r92_lim",
		"roles":             []string{"r92_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("FuzzPass92!"),
	}
	srv.securityRoles["r92_role"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"pub"}, "privileges": []any{"read"}},
		},
	}
	srv.mu.Unlock()
	h := srv.Handler()

	f.Fuzz(func(t *testing.T, path, method string) {
		if len(path) == 0 || len(path) > 256 || path[0] != '/' {
			return
		}
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete:
		default:
			method = http.MethodGet
		}
		req, err := http.NewRequest(method, "http://127.0.0.1:9200"+path, nil)
		if err != nil {
			return
		}
		req.SetBasicAuth("r92_lim", "FuzzPass92!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("unexpected HTTP %d on %s %s", rec.Code, method, path)
		}
		if strings.Contains(rec.Body.String(), ".security-7") && rec.Code == http.StatusOK {
			t.Fatalf("restricted .security-7 leaked in %s %s: %s", method, path, rec.Body.String())
		}
	})
}

func FuzzRound92_SpatialCircleHolesMovingFnAndSQLHavingAlias(f *testing.F) {
	f.Add(1.0, 2.0, 0.0, 0.0, 10.0, 0.0)
	f.Add(5.0, 5.0, 0.0, 0.0, 10.0, 10.0)
	f.Add(-3.0, 4.0, 1.0, 1.0, 1.0, 1.0)

	f.Fuzz(func(t *testing.T, px, py, ax, ay, bx, by float64) {
		for _, v := range []float64{px, py, ax, ay, bx, by} {
			if math.IsNaN(v) || math.IsInf(v, 0) || math.Abs(v) > 1e6 {
				return
			}
		}
		d1 := pointToSegmentDist2DR91(px, py, ax, ay, bx, by)
		d2 := pointToSegmentDist2DR91(px, py, bx, by, ax, ay)
		if math.IsNaN(d1) || math.IsInf(d1, 0) || d1 < 0 {
			t.Fatalf("invalid pointToSegmentDist2DR91: %v", d1)
		}
		if math.Abs(d1-d2) > 1e-6 {
			t.Fatalf("pointToSegmentDist2DR91 not symmetric: %v vs %v", d1, d2)
		}
		_ = segmentsProperlyCross2DR92(px, py, ax, ay, bx, by, px+1, py+1)
		xs := []any{px, py, px, nil, ax}
		if dedup, ok := evalESQLFuncRound57("MV_DEDUPE", []any{xs}); ok {
			if sl, isSl := dedup.([]any); isSl && len(sl) > len(xs) {
				t.Fatalf("MV_DEDUPE grew slice: %d > %d", len(sl), len(xs))
			}
		}
		_, _ = evalESQLFuncRound57("MV_SORT", []any{xs})
	})
}

func FuzzRound92_DorisRE2ReplToGoAndMemMultiExprScoreGuard(f *testing.F) {
	f.Add(`\1-$foo-\\2`, "SELECT `_id`, score() AS `_score` FROM `db`.`t` ORDER BY `_score` DESC, `_id` ASC LIMIT 5")
	f.Add(`$1\9\\`, "SELECT `_id`, score() AS `_score` FROM `db`.`t` ORDER BY `_score` DESC LIMIT 5")
	f.Add(`$$`, "SELECT `_id`, CAST(1 AS DOUBLE) AS `_score` FROM `db`.`t` ORDER BY `_score` DESC, `_id` ASC LIMIT 5")

	f.Fuzz(func(t *testing.T, repl, sqlStr string) {
		if len(repl) > 128 || len(sqlStr) > 512 {
			return
		}
		got := dorisRE2ReplToGoR91(repl)
		if strings.Contains(repl, "$") && !strings.Contains(got, "$$") {
			t.Fatalf("dorisRE2ReplToGoR91 failed to escape literal '$' in %q -> %q", repl, got)
		}
		_ = hasMultiExprOrderByWithDorisScoreR91Mem(sqlStr)
		_ = hasIfNullCaseArrayTypeMismatchR92Mem(sqlStr)
		_ = sortSpecsUseScore([]esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_script", Script: map[string]any{"source": repl}}}})
	})
}

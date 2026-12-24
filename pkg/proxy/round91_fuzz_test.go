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
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound91_UnicodeCaseSliceMemBackendPPLAndHighlightRunes(f *testing.F) {
	f.Add("ARRAY_MAP(x -> CAST(x AS INT), arr)", "u\u017f\u0131ng a = 1", "array_s\u0130ze(x) > 0", "TRY_CAST(İ AS INT)", "一二三四甲乙丙丁")
	f.Add("ARRAY_EXISTS(x -> x = 'a', arr)", "with 0 in a, b", "ARRAY_REMOVE(ARRAY_MAP(x -> IF(x > 0, x, 0), arr), 0)", "MICROSECOND(ts)", "hello world")
	f.Add("ɐɐARRAY_MAP(x -> CAST(x AS DOUBLE), a)", "ſort b", "array_size(tags)", "CONVERT_TZ(ts, 'UTC', 'UTC')", "ééé")

	f.Fuzz(func(t *testing.T, sqlStr, pplFill, arrExpr, colExpr, hlStr string) {
		if len(sqlStr) > 256 || len(pplFill) > 128 || len(arrExpr) > 128 || len(colExpr) > 128 || len(hlStr) > 128 {
			return
		}
		if len(sqlStr) > 0 {
			_, _, _ = extractEnclosingArrayMapColForCastR65Mem(sqlStr, len(sqlStr)-1)
		}
		_, _ = translatePPLFillNullStageR75(pplFill)
		_, _ = memArrayMapCastType(arrExpr)
		_, _ = evalColumnFuncR63MemMemoR85(map[string]any{"x": "a", "ts": "2024-01-01 00:00:00"}, colExpr, 0, nil)
		_ = runeIdxToByteOffsetR90(hlStr, len(hlStr)/2)
		if len(asciiUpperSQLR89(sqlStr)) != len(sqlStr) {
			t.Fatalf("asciiUpperSQLR89 altered byte length for %q", sqlStr)
		}
		if len(asciiLowerSQLR90(arrExpr)) != len(arrExpr) {
			t.Fatalf("asciiLowerSQLR90 altered byte length for %q", arrExpr)
		}
	})
}

func FuzzRound91_SnapshotCloneISMAndAPIKeyGrantRBAC(f *testing.F) {
	f.Add("secret_idx", "pol1", "low")
	f.Add(".security-7", "pol1", "low")
	f.Add("pub_idx", "pol1", "admin")

	f.Fuzz(func(t *testing.T, targetIdx, polID, user string) {
		if len(targetIdx) > 64 || len(polID) > 32 || len(user) > 32 {
			return
		}
		if targetIdx == "" || strings.ContainsAny(targetIdx, "/\\?#\x00 \r\n\"") {
			return
		}
		srv := NewServer("es_fuzz_r91", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = srv.Close(context.Background()) }()
		srv.mu.Lock()
		srv.securityUsers["low"] = map[string]any{"username": "low", "roles": []string{"low_role"}, "enabled": true, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("pw")}
		srv.securityRoles["low_role"] = map[string]any{
			"cluster": []any{"manage_ilm", "manage_snapshot"},
			"indices": []any{map[string]any{"names": []any{"pub_*"}, "privileges": []any{"read", "manage"}}},
		}
		srv.indices["pub_idx"] = schema.CompileIndexSchema("es_fuzz_r91", "pub_idx", nil)
		srv.indices["secret_idx"] = schema.CompileIndexSchema("es_fuzz_r91", "secret_idx", nil)
		srv.ismPolicies["pol1"] = map[string]any{"policy": map[string]any{"policy_id": "pol1"}}
		srv.mu.Unlock()
		h := srv.Handler()

		req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1/_plugins/_ism/add/"+targetIdx, bytes.NewReader([]byte(`{"policy_id":"pol1"}`)))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth("low", "pw")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if (targetIdx == "secret_idx" || targetIdx == ".security-7") && rec.Code == http.StatusOK {
			t.Fatalf("expected ISM add on %q to be denied for low user, got 200", targetIdx)
		}
	})
}

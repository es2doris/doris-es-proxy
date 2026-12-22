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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound90_UnicodeCaseSliceSQLAndESQLParsers(f *testing.F) {
	f.Add("İİİillegal_argument_exception: bad", "ΐΐ AS b", "SELECT 'ΐΐ', CONV(1,10,2) & 1", "x de\u017fc", "ﬁelds a | ſort b")
	f.Add("security_exception: denied", "a AS b", "ARRAY_MAP(x -> x + 1, arr)", "ts DESC NULLS FIRST", "WHERE a == 1 | FIELDS a, b")
	f.Add("İ", "ΐΐTO_LONG(x)", "JSON_TYPE(x)", "a ASC", "SORT -ts")

	f.Fuzz(func(t *testing.T, errMsg, esqlSpec, sqlStr, orderSpec, ppl string) {
		if len(errMsg) > 256 || len(esqlSpec) > 256 || len(sqlStr) > 512 || len(orderSpec) > 128 || len(ppl) > 256 {
			return
		}
		_, _ = classifyInnerScriptExceptionRound60(errMsg)
		_ = esqlStripConversionWrappersR64(esqlSpec)
		_ = checkStrictNereidsSQLTypesR63Mem(sqlStr)
		_ = hasNestedLambdaExprR66Mem(sqlStr)
		_, _, _ = parseOrderSpec(orderSpec)
		_, _, _ = translateOpenSearchPPLToESQLWithOffsetR88(ppl)
		// Verify ASCII-only upper/lower preserve byte length strictly.
		if len(asciiUpperSQLR89(sqlStr)) != len(sqlStr) {
			t.Fatalf("asciiUpperSQLR89 changed byte length for %q", sqlStr)
		}
		if len(asciiLowerSQLR90(errMsg)) != len(errMsg) {
			t.Fatalf("asciiLowerSQLR90 changed byte length for %q", errMsg)
		}
	})
}

func FuzzRound90_IngestBoundedMarshalAndSnapshotSLMTransformRBAC(f *testing.F) {
	f.Add(`{"a":1,"b":"hello"}`, "pub_idx", "sec_idx", "snap_clone")
	f.Add(`{"nested":{"k":[1,2,3]}}`, ".security-7", "logs-1", "s2")
	f.Add(`{}`, "*", "logs-1", "s3")

	f.Fuzz(func(t *testing.T, docJSON, reqIdx, otherIdx, targetSnap string) {
		if len(docJSON) > 2048 || len(reqIdx) > 64 || len(otherIdx) > 64 || len(targetSnap) > 64 {
			return
		}
		var doc map[string]any
		if json.Unmarshal([]byte(docJSON), &doc) == nil && doc != nil {
			if cloned, ok := deepCloneAnyCycleSafeR89(doc, map[uintptr]bool{}, 0).(map[string]any); ok {
				b, err := marshalIngestDocBoundedR89(cloned)
				if err == nil && len(b) > maxIngestSerializedDocBytesR89 {
					t.Fatalf("marshalIngestDocBoundedR89 exceeded cap: %d > %d", len(b), maxIngestSerializedDocBytesR89)
				}
			}
		}
		if targetSnap == "" || strings.ContainsAny(targetSnap, "/\\?#\x00 \r\n") {
			return
		}
		if strings.ContainsAny(reqIdx, "/\\?#\x00 \r\n\"") || strings.ContainsAny(otherIdx, "/\\?#\x00 \r\n\"") {
			return
		}
		srv := NewServer("es_fuzz_r90", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = srv.Close(context.Background()) }()
		srv.mu.Lock()
		srv.securityUsers["r90u"] = map[string]any{"username": "r90u", "roles": []string{"snap_limited"}, "enabled": true, "__password_pbkdf2": hashSecuritySecretPBKDF2R67("pw")}
		srv.securityRoles["snap_limited"] = map[string]any{
			"cluster": []any{"manage_snapshot"},
			"indices": []any{map[string]any{"names": []any{"pub_*"}, "privileges": []any{"read", "manage"}}},
		}
		srv.snapshotRepos["r1"] = map[string]any{"type": "fs", "settings": map[string]any{"location": "/tmp/r90"}}
		srv.snapshots["r1"] = map[string]map[string]any{
			"src": {
				"snapshot": "src",
				"indices":  []string{"pub_idx", ".security-7"},
				"__docs":   map[string]any{"pub_idx": []any{}, ".security-7": []any{map[string]any{"secret": "x"}}},
			},
		}
		srv.mu.Unlock()
		h := srv.Handler()
		body := []byte(`{"indices":` + quoteJSONStrFuzzR81(reqIdx) + `}`)
		req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1/_snapshot/r1/src/_clone/"+targetSnap, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.SetBasicAuth("r90u", "pw")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if (reqIdx == ".security-7" || reqIdx == "*") && rec.Code == http.StatusOK {
			t.Fatalf("expected snapshot _clone of restricted/wildcard index %q to be denied, got 200", reqIdx)
		}
	})
}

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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func FuzzRound74DecompressionZstdDeflate(f *testing.F) {
	f.Add("zstd", []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00})
	f.Add("deflate", []byte{0x78, 0x9c, 0xab, 0xae, 0x05, 0x00})
	f.Add("gzip", []byte{0x1f, 0x8b, 0x08, 0x00})
	f.Fuzz(func(t *testing.T, enc string, payload []byte) {
		switch enc {
		case "zstd", "deflate", "gzip":
		default:
			enc = "zstd"
		}
		if len(payload) > 128<<10 {
			payload = payload[:128<<10]
		}
		req := httptest.NewRequest(http.MethodPost, "/_search", bytes.NewReader(payload))
		req.Header.Set("Content-Encoding", enc)
		rec := httptest.NewRecorder()
		cleanup, ok := decompressRequestBodyR63Wire(rec, req, 1<<20)
		if cleanup != nil {
			defer cleanup()
		}
		if ok && req.Body != nil {
			n, _ := io.Copy(io.Discard, io.LimitReader(req.Body, (1<<20)+2))
			if n > (1 << 20) {
				t.Fatalf("decompressed body exceeded 1MiB cap: %d", n)
			}
		}
	})
}

func FuzzRound74SQLAndESQLParserDepth(f *testing.F) {
	f.Add(strings.Repeat("(", 80) + "a = 1" + strings.Repeat(")", 80))
	f.Add(strings.Repeat("NOT ", 80) + "true")
	f.Fuzz(func(t *testing.T, expr string) {
		if len(expr) > 8192 {
			expr = expr[:8192]
		}
		if toks, tErr := tokenizeRound57SQL("SELECT a FROM t WHERE " + expr); tErr == nil {
			sp := &sqlParser{toks: toks}
			if stmt, err := sp.parseSelect(); err == nil && stmt != nil {
				_ = evalSQLExprOnRow(stmt.where, map[string]any{"a": int64(1)}, nil)
				_, _ = translateSQLExprToESDSLR72(stmt.where, map[string]string{"a": "long"})
			}
		}
		_ = evalESQLExpr(expr, map[string]any{"a": int64(1)})
	})
}

func FuzzRound74PPLSourceAndStageBounds(f *testing.F) {
	f.Add("source=logs | where a=1 | fields a")
	f.Add("source=METADATA | head 5")
	f.Add("source=logs | parse msg '(?<k>\\w+)' | dedup k | eval x=a+1 | stats count() by k | sort -k | head 5 from 2")
	f.Add("source=logs | rare 3 k | top 5 a")
	f.Add("source=logs" + strings.Repeat(" | fields a", maxPPLStagesR74+5))
	f.Fuzz(func(t *testing.T, ppl string) {
		if len(ppl) > 8192 {
			ppl = ppl[:8192]
		}
		esql, _, err := translateOpenSearchPPLToESQLWithOffsetR88(ppl)
		if err == nil && strings.TrimSpace(esql) == "" {
			t.Fatalf("empty ES|QL output for accepted PPL %q", ppl)
		}
		if err == nil && len(splitESQLStages(strings.TrimSpace(ppl))) > maxPPLStagesR74 {
			t.Fatalf("PPL exceeding maxPPLStagesR74 (%d) was accepted", maxPPLStagesR74)
		}
	})
}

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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound77IngestPipelineProcessors(f *testing.F) {
	f.Add(`{"set":{"field":"env","value":"prod"}}`, `{"msg":"  Hello, World!  ","k":"a=1 b=2","tags":["x","y"]}`, uint8(0))
	f.Add(`{"grok":{"field":"msg","patterns":["%{WORD:w} %{INT:n}"]}}`, `{"msg":"alpha 42"}`, uint8(1))
	f.Add(`{"dissect":{"field":"msg","pattern":"%{ts} %{lvl} %{body}"}}`, `{"msg":"2026-01-01 INFO started"}`, uint8(2))
	f.Add(`{"script":{"lang":"painless","source":"ctx.seen = true"}}`, `{"a":1,"b":"c"}`, uint8(3))
	f.Add(`{"foreach":{"field":"tags","processor":{"uppercase":{"field":"_ingest._value"}}}}`, `{"tags":["one","two"]}`, uint8(4))

	srv := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })
	procs := []string{
		"set", "rename", "convert", "gsub", "split", "lowercase", "uppercase",
		"trim", "script", "grok", "dissect", "date", "json", "foreach",
		"remove", "dot_expander", "kv", "urldecode", "html_strip", "fingerprint",
	}

	f.Fuzz(func(t *testing.T, procJSON, docJSON string, mode uint8) {
		if len(procJSON) > 4096 || len(docJSON) > 4096 {
			return
		}
		var doc map[string]any
		if json.Unmarshal([]byte(docJSON), &doc) != nil || doc == nil {
			doc = map[string]any{"msg": procJSON, "a": 1, "tags": []any{"x", "y"}}
		}
		var pMap map[string]any
		if json.Unmarshal([]byte(procJSON), &pMap) != nil || pMap == nil {
			pname := procs[int(mode)%len(procs)]
			pMap = map[string]any{pname: map[string]any{"field": "msg", "target_field": "out", "ignore_missing": true}}
		}
		var trace []map[string]any
		_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(srv, doc, pMap, 0, &trace, new(int))
		if rawDoc, err := json.Marshal(doc); err == nil {
			_, _, _, _ = srv.applyWritePipelinesFullWithPrincipalR70("fuzz_idx", "_doc", "1", "", "", "", rawDoc, false, nil)
		}
	})
}

func FuzzRound77ESQLQueryEngine(f *testing.F) {
	f.Add(`FROM esql_fuzz | WHERE a > 1 AND msg RLIKE 'al.*' | EVAL twice = a * 2 | KEEP msg, twice | SORT twice DESC | LIMIT 10`)
	f.Add(`FROM esql_fuzz | STATS cnt = COUNT(*), s = STD_DEV(a) BY env | DROP env`)
	f.Add(`FROM esql_fuzz | DISSECT msg "%{k} %{v}" | GROK msg "%{WORD:w}" | KEEP k, w | LIMIT 5`)
	f.Add(`FROM esql_fuzz | WHERE env IN ("prod", "dev") AND (msg IS NOT NULL) | EVAL tag = TO_LOWER(env)`)

	srv := NewServer("es_compat", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	f.Cleanup(func() { _ = srv.Close(context.Background()) })
	h := srv.Handler()
	for _, setup := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/esql_fuzz", `{"mappings":{"properties":{"a":{"type":"long"},"msg":{"type":"keyword"},"env":{"type":"keyword"}}}}`},
		{http.MethodPut, "/esql_fuzz/_doc/1?refresh=true", `{"a":5,"msg":"alpha 10","env":"prod"}`},
		{http.MethodPut, "/esql_fuzz/_doc/2?refresh=true", `{"a":2,"msg":"beta 20","env":"dev"}`},
	} {
		req := httptest.NewRequest(setup.method, setup.path, strings.NewReader(setup.body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}

	f.Fuzz(func(t *testing.T, queryText string) {
		if len(queryText) > 2048 {
			return
		}
		reqBody, _ := json.Marshal(map[string]any{"query": queryText})
		req := httptest.NewRequest(http.MethodPost, "/_query", strings.NewReader(string(reqBody)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	})
}

func FuzzRound77StreamLoadResponseAndClassify(f *testing.F) {
	f.Add("Success", "OK", "", "", http.StatusOK)
	f.Add("Publish Timeout", "publish timeout wait", "", "http://127.0.0.1:8040/api/_load_error/1", http.StatusOK)
	f.Add("Label Already Exists", "label exists", "PREPARE", "http://169.254.169.254/latest", http.StatusOK)
	f.Add("Label Already Exists", "aborted", "ABORTED", "", http.StatusOK)
	f.Add("Fail", "TOO_MANY_VERSIONS -235 TXN_NOT_EXISTS UNKNOWN", "VISIBLE", "<html><script>bad</script></html>", http.StatusInternalServerError)
	f.Add("Fail", "bad url", "", "169.254.169.2540", http.StatusOK)
	f.Add("Fail", "cred in query", "", "http://127.0.0.1:8040/api?x=a@b", http.StatusOK)
	f.Add("Fail", "imds in path", "", "http://127.0.0.1:8040/api/169.254.169.254", http.StatusOK)
	f.Add("Fail", "userinfo frag", "", "http://admin:pw@127.0.0.1:8040/api/_load_error/1#frag", http.StatusOK)

	f.Fuzz(func(t *testing.T, statusStr, msgStr, existingStatus, errURL string, codeRaw int) {
		if len(statusStr) > 256 || len(msgStr) > 512 || len(existingStatus) > 128 || len(errURL) > 512 {
			return
		}
		_ = isTransientStreamLoadError(statusStr, msgStr)
		sanDetail := sanitizeStreamLoadErrorDetail(msgStr)
		if len(sanDetail) > 4096 {
			t.Fatalf("sanitizeStreamLoadErrorDetail exceeded cap: %d", len(sanDetail))
		}
		for i := 0; i < len(sanDetail); i++ {
			if sanDetail[i] < 0x20 && sanDetail[i] != '\n' && sanDetail[i] != '\t' && sanDetail[i] != '\r' {
				t.Fatalf("sanitizeStreamLoadErrorDetail leaked control byte 0x%02x", sanDetail[i])
			}
		}
		sanURL := sanitizeStreamLoadErrorURLR74(errURL)
		for i := 0; i < len(sanURL); i++ {
			if sanURL[i] < 0x20 || sanURL[i] == 0x7f {
				t.Fatalf("sanitizeStreamLoadErrorURLR74 leaked control byte 0x%02x", sanURL[i])
			}
		}
		if strings.Contains(sanURL, "@") {
			t.Fatalf("sanitizeStreamLoadErrorURLR74 leaked credentials: %q", sanURL)
		}
		if strings.Contains(strings.ToLower(sanURL), "169.254.169.254") {
			t.Fatalf("sanitizeStreamLoadErrorURLR74 leaked metadata host: %q", sanURL)
		}

		codes := []int{http.StatusOK, http.StatusBadRequest, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable}
		httpCode := codes[uint(codeRaw)%uint(len(codes))]

		payload, _ := json.Marshal(map[string]any{
			"Status":            statusStr,
			"Message":           msgStr,
			"ExistingJobStatus": existingStatus,
			"ErrorURL":          errURL,
		})

		sl := NewStreamLoadClient(StreamLoadConfig{
			FEHTTPEndpoint: "http://127.0.0.1:8030",
			User:           "root",
			Password:       "pw",
			Database:       "es_compat",
			Timeout:        2 * time.Second,
			MaxBatchBytes:  4096,
			MaxRetries:     0,
			BaseBackoff:    time.Millisecond,
		})
		if sl != nil {
			sl.httpClient = &http.Client{
				Timeout:       2 * time.Second,
				CheckRedirect: sl.checkStreamLoadRedirect,
				Transport: fuzzRoundTripFuncR80(func(req *http.Request) (*http.Response, error) {
					if strings.Contains(req.URL.Path, "get_load_state") {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"status":"OK","state":"ABORTED"}`)),
							Request:    req,
						}, nil
					}
					return &http.Response{
						StatusCode: httpCode,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(string(payload))),
						Request:    req,
					}, nil
				}),
			}
			_ = sl.LoadNDJSON(context.Background(), "fuzz_tbl", []byte(`{"id":"1","v":1}`+"\n"), (codeRaw&1) == 0)
		}
	})
}

type fuzzRoundTripFuncR80 func(*http.Request) (*http.Response, error)

func (fn fuzzRoundTripFuncR80) RoundTrip(r *http.Request) (*http.Response, error) {
	return fn(r)
}

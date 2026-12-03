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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func BenchmarkBulkIngest_1000Docs_50Fields(b *testing.B) {
	srv := NewServer("bench_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = srv.Close(context.Background()) }()
	h := srv.Handler()

	props := make([]string, 0, 50)
	docFields := make([]string, 0, 50)
	for i := 0; i < 50; i++ {
		name := fmt.Sprintf("f%02d", i)
		if i%2 == 0 {
			props = append(props, fmt.Sprintf(`"%s":{"type":"keyword"}`, name))
			docFields = append(docFields, fmt.Sprintf(`"%s":"val_%d"`, name, i))
		} else {
			props = append(props, fmt.Sprintf(`"%s":{"type":"long"}`, name))
			docFields = append(docFields, fmt.Sprintf(`"%s":%d`, name, i*10))
		}
	}
	createReq := httptest.NewRequest(http.MethodPut, "/bench_50", strings.NewReader(`{"mappings":{"properties":{`+strings.Join(props, ",")+`}}}`))
	createReq.Header.Set("Content-Type", "application/json")
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusOK {
		b.Fatalf("create index failed: %d %s", createRec.Code, createRec.Body.String())
	}

	var ndjson bytes.Buffer
	docLine := "{" + strings.Join(docFields, ",") + "}"
	for i := 0; i < 1000; i++ {
		_, _ = fmt.Fprintf(&ndjson, `{"index":{"_index":"bench_50","_id":"%d"}}`+"\n%s\n", i, docLine)
	}
	payload := ndjson.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/_bulk", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/x-ndjson")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("bulk failed: %d", rec.Code)
		}
	}
}

func BenchmarkBulkIngest_TextArray(b *testing.B) {
	srv := NewServer("bench_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = srv.Close(context.Background()) }()
	h := srv.Handler()

	createReq := httptest.NewRequest(http.MethodPut, "/bench_txt_arr", strings.NewReader(`{"mappings":{"properties":{"labels":{"type":"keyword"},"title":{"type":"text"}}}}`))
	createReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), createReq)

	var ndjson bytes.Buffer
	for i := 0; i < 200; i++ {
		_, _ = fmt.Fprintf(&ndjson, `{"index":{"_index":"bench_txt_arr","_id":"%d"}}`+"\n"+`{"title":"benchmark doc %d","labels":["a","b","c","d"]}`+"\n", i, i)
	}
	payload := ndjson.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/_bulk", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/x-ndjson")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("bulk failed: %d", rec.Code)
		}
	}
}

func BenchmarkCoalescerSubmit_5000Rows(b *testing.B) {
	c := newStreamLoadCoalescer(func(context.Context, string, []byte, bool) error {
		return nil
	})
	c.Configure(2*time.Millisecond, 1<<20)
	defer func() { _ = c.Close(context.Background()) }()

	row := []byte(`{"_id":"id1","msg":"hello"}` + "\n")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.RunParallel(func(pb *testing.PB) {
			n := 0
			for pb.Next() {
				_ = c.SubmitWithDocIDs(context.Background(), "bench_tbl", row, []string{fmt.Sprintf("d_%d", n%5000)}, false)
				n++
			}
		})
	}
}

func BenchmarkShardRequestCache_ConcurrentHits(b *testing.B) {
	srv := NewServer("bench_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = srv.Close(context.Background()) }()
	h := srv.Handler()

	cReq := httptest.NewRequest(http.MethodPut, "/bench_cache", strings.NewReader(`{"mappings":{"properties":{"k":{"type":"keyword"}}}}`))
	cReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), cReq)

	pReq := httptest.NewRequest(http.MethodPut, "/bench_cache/_doc/1?refresh=true", strings.NewReader(`{"k":"v"}`))
	pReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), pReq)

	body := []byte(`{"query":{"term":{"k":"v"}}}`)
	// Prime cache
	wReq := httptest.NewRequest(http.MethodPost, "/bench_cache/_search?request_cache=true", bytes.NewReader(body))
	wReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(httptest.NewRecorder(), wReq)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodPost, "/bench_cache/_search?request_cache=true", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("search cache hit failed: %d", rec.Code)
			}
		}
	})
}

func BenchmarkWireMiddleware_MetricsAndReqID(b *testing.B) {
	srv := NewServer("bench_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	defer func() { _ = srv.Close(context.Background()) }()
	h := srv.Handler()

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				b.Fatalf("healthz failed: %d", rec.Code)
			}
		}
	})
}

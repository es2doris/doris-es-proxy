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
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound95_Doris41_StrictNormalizedSQLGateAndFulltextConcat(t *testing.T) {
	t.Parallel()
	if err := CheckStrictNereidsNormalizedSQLR94("SELECT * FROM t WHERE `f__title` MATCH_ANY CONCAT('a', CHAR(31), 'b')"); err == nil {
		t.Fatalf("expected MATCH_ANY CONCAT(...) to be rejected")
	}
	if err := CheckStrictNereidsNormalizedSQLR94("SELECT * FROM t WHERE SEARCH(CONCAT('a', CHAR(31), 'b'), 'f__title', 'OR')"); err == nil {
		t.Fatalf("expected SEARCH(CONCAT(...)) to be rejected")
	}
	// Literal text inside quotes must NOT trigger false positive.
	if err := CheckStrictNereidsNormalizedSQLR94("SELECT * FROM t WHERE `f__msg` = 'MATCH_ANY CONCAT(x)'"); err != nil {
		t.Fatalf("expected quoted string literal to pass strict Nereids check, got %v", err)
	}
	// MemoryBackend must enforce normalized SQL check on unit-sep fulltext & sparse_vector filter.
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true, UseDoris4SearchFunc: true})
	defer func() { _ = srv.Close(context.Background()) }()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := do(http.MethodPut, "/r95_ft", `{"mappings":{"properties":{"title":{"type":"text"},"tags":{"type":"keyword"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT /r95_ft: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPut, "/r95_ft/_doc/1?refresh=true", `{"title":"foo\u001fbar","tags":["a"]}`); rec.Code != http.StatusCreated {
		t.Fatalf("PUT doc: %d %s", rec.Code, rec.Body.String())
	}
	for _, q := range []string{
		`{"query":{"match":{"title":"foo\u001fbar"}}}`,
		`{"query":{"match_phrase":{"title":"foo\u001fbar"}}}`,
		`{"query":{"query_string":{"query":"foo\u001fbar"}}}`,
	} {
		rec := do(http.MethodPost, "/r95_ft/_search", q)
		if rec.Code != http.StatusOK {
			t.Fatalf("query %s failed: %d %s", q, rec.Code, rec.Body.String())
		}
	}
}

func TestRound95_Doris41_PrecomputedFieldsPartialFailureAlignment(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := do(http.MethodPut, "/r95_a", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r95_a: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPut, "/r95_b", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`); rec.Code != http.StatusOK {
		t.Fatalf("create r95_b: %d %s", rec.Code, rec.Body.String())
	}
	// Index docs where n=0 triggers divide-by-zero in r95_a script_field while r95_b succeeds.
	if rec := do(http.MethodPut, "/r95_a/_doc/1?refresh=true", `{"tag":"from-a","n":0}`); rec.Code != http.StatusCreated {
		t.Fatalf("index a: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPut, "/r95_b/_doc/2?refresh=true", `{"tag":"from-b","n":2}`); rec.Code != http.StatusCreated {
		t.Fatalf("index b: %d %s", rec.Code, rec.Body.String())
	}
	rec := do(http.MethodPost, "/r95_a,r95_b/_search?allow_partial_search_results=true", `{"fields":["tag"],"script_fields":{"inv":{"script":{"source":"10 / doc['n'].value"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("multi-index search failed: %d %s", rec.Code, rec.Body.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	hitsEnv, _ := parsed["hits"].(map[string]any)
	hits, _ := hitsEnv["hits"].([]any)
	if len(hits) != 1 {
		t.Fatalf("expected 1 surviving hit from r95_b, got %d body=%s", len(hits), rec.Body.String())
	}
	hm, _ := hits[0].(map[string]any)
	fields, _ := hm["fields"].(map[string]any)
	tagArr, _ := fields["tag"].([]any)
	if len(tagArr) != 1 || tagArr[0] != "from-b" {
		t.Fatalf("precomputedFields misaligned! expected tag=[from-b], got %v (hit=%v)", tagArr, hm)
	}
}

func TestRound95_Doris41_StreamLoadTransientCodesAndEmptyExistingStatus(t *testing.T) {
	t.Parallel()
	for _, code := range []string{"TXN_NOT_EXISTS", "TRANSACTION_NOT_EXISTS", "MEMORY_LIMIT_EXCEEDED", "WAIT_LOCK_TIMEOUT", "LOCK_TIMEOUT", "TOO_MANY_TASKS", "OVERLOADED", "E-215", "E-235"} {
		if !isTransientStreamLoadError("Fail", code) {
			t.Fatalf("expected %q to be classified as transient", code)
		}
	}

	var calls atomic.Int32
	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://127.0.0.1:8030",
		User:           "root",
		Database:       "es_compat",
		Timeout:        2 * time.Second,
		MaxRetries:     2,
		BaseBackoff:    time.Millisecond,
	})
	sl.httpClient = &http.Client{
		Timeout: 2 * time.Second,
		Transport: fuzzRoundTripFuncR80(func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Path, "get_load_state") {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"status":"OK","state":"VISIBLE"}`)),
					Request:    req,
				}, nil
			}
			n := calls.Add(1)
			if n == 1 {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"Status":"Fail","Message":"TXN_NOT_EXISTS"}`)),
					Request:    req,
				}, nil
			}
			// Attempt 2: Label Already Exists with empty ExistingJobStatus resolves via get_load_state -> VISIBLE.
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"Status":"Label Already Exists","ExistingJobStatus":"","Message":"exists"}`)),
				Request:    req,
			}, nil
		}),
	}
	if err := sl.LoadNDJSON(context.Background(), "t", []byte(`{"id":"1"}`+"\n"), true); err != nil {
		t.Fatalf("expected retry + empty ExistingJobStatus poll to succeed, got %v", err)
	}
}

func TestRound95_Doris41_NestedMultiValRangeSubAggDedup(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}
	mapping := `{
		"mappings": {
			"properties": {
				"items": {
					"type": "nested",
					"properties": {
						"kind": {"type": "keyword"},
						"prices": {"type": "long"},
						"alt_price": {"type": "long", "copy_to": "items.prices"},
						"qty": {"type": "long"}
					}
				}
			}
		}
	}`
	if rec := do(http.MethodPut, "/r95_nmv", mapping); rec.Code != http.StatusOK {
		t.Fatalf("PUT /r95_nmv failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPut, "/r95_nmv/_doc/1?refresh=true", `{"items":[{"kind":"paper","prices":[5,10],"qty":3}]}`); rec.Code != http.StatusCreated {
		t.Fatalf("PUT doc 1 failed: %d %s", rec.Code, rec.Body.String())
	}
	nestedAgg := `{"size":0,"aggs":{"items":{"nested":{"path":"items"},"aggs":{"p":{"range":{"field":"items.prices","ranges":[{"to":20},{"from":20}]},"aggs":{"qsum":{"sum":{"field":"items.qty"}},"by_kind":{"terms":{"field":"items.kind"}}}}}}}}`
	rec := do(http.MethodPost, "/r95_nmv/_search", nestedAgg)
	if rec.Code != http.StatusOK {
		t.Fatalf("nested multi-val range sub-agg failed: %d %s", rec.Code, rec.Body.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal nested agg: %v raw=%s", err, rec.Body.String())
	}
	aggs, _ := parsed["aggregations"].(map[string]any)
	items, _ := aggs["items"].(map[string]any)
	pAgg, _ := items["p"].(map[string]any)
	buckets, _ := pAgg["buckets"].([]any)
	if len(buckets) == 0 {
		t.Fatalf("expected range buckets, raw=%s", rec.Body.String())
	}
	b0, _ := buckets[0].(map[string]any)
	if dc, _ := b0["doc_count"].(float64); dc != 1 {
		t.Fatalf("expected doc_count=1, got %v raw=%s", dc, rec.Body.String())
	}
	qsum, _ := b0["qsum"].(map[string]any)
	if qv, _ := qsum["value"].(float64); qv != 3 {
		t.Fatalf("expected sum(items.qty)=3 (no double-count), got %v raw=%s", qv, rec.Body.String())
	}
	byKind, _ := b0["by_kind"].(map[string]any)
	kBuckets, _ := byKind["buckets"].([]any)
	if len(kBuckets) != 1 {
		t.Fatalf("expected 1 kind bucket, got %d raw=%s", len(kBuckets), rec.Body.String())
	}
	kb0, _ := kBuckets[0].(map[string]any)
	if kdc, _ := kb0["doc_count"].(float64); kdc != 1 {
		t.Fatalf("expected kind doc_count=1 (no double-count), got %v raw=%s", kdc, rec.Body.String())
	}
}

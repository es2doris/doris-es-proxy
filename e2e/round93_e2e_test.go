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

package e2e_test

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func setupLiveR93Proxy(t *testing.T) (*httptest.Server, *proxy.Server, func(string, string, string) (int, string)) {
	t.Helper()
	dsn := os.Getenv("DORIS_E2E_DSN")
	httpEP := os.Getenv("DORIS_E2E_HTTP")
	if dsn == "" || httpEP == "" {
		t.Skip("Skipping live Apache Doris E2E test: DORIS_E2E_DSN and DORIS_E2E_HTTP must be set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)

	db, err := sql.Open("mysql", proxy.ApplyDSNAuth(dsn, "", ""))
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	dbName := fmt.Sprintf("es_e2e_r93_%d", time.Now().UnixNano()%1000000)
	if _, err := db.ExecContext(ctx, "CREATE DATABASE IF NOT EXISTS `"+dbName+"`"); err != nil {
		t.Fatalf("CREATE DATABASE failed: %v", err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(context.Background(), "DROP DATABASE IF EXISTS `"+dbName+"`") })

	slClient := proxy.NewStreamLoadClient(proxy.StreamLoadConfig{
		FEHTTPEndpoint: httpEP,
		User:           "root",
		Password:       "",
		Database:       dbName,
		Timeout:        30 * time.Second,
	})
	backend := proxy.NewDorisSQLBackend(db, slClient)
	srv := proxy.NewServer(dbName, backend, transpiler.TranspilerOptions{
		ES8Compat:           true,
		UseDoris4SearchFunc: true,
	})
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{ReplicationNum: 1})
	srv.SetAllowTestFixtureAuth(true)
	if err := srv.BootstrapCatalog(ctx); err != nil {
		t.Fatalf("BootstrapCatalog failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	doReq := func(method, path, body string) (int, string) {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = bytes.NewBufferString(body)
		}
		req, err := http.NewRequestWithContext(context.Background(), method, ts.URL+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest %s %s: %v", method, path, err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	return ts, srv, doReq
}

func TestLiveApacheDoris_Round93_NereidsArrayConstructorsAndPromotedFloats_E2E(t *testing.T) {
	_, _, doReq := setupLiveR93Proxy(t)

	mapping := `{
		"mappings": {
			"properties": {
				"uid": {"type": "unsigned_long", "copy_to": "all_uids"},
				"all_uids": {"type": "unsigned_long"},
				"ratios": {"type": "double"},
				"tag": {"type": "keyword"},
				"loc": {"type": "geo_point"}
			}
		}
	}`
	if code, raw := doReq(http.MethodPut, "/r93_arr", mapping); code != http.StatusOK {
		t.Fatalf("PUT /r93_arr failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r93_arr/_doc/1?refresh=true", `{"uid":42,"ratios":[1.5,1000000.5],"tag":"alpha","rt_tag":"alpha","loc":{"lat":40.7,"lon":-74.0}}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 1 failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r93_arr/_doc/2?refresh=true", `{"ratios":[2.5],"tag":"beta"}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 2 failed: %d %s", code, raw)
	}

	// 1. range agg with missing:0 on ARRAY<LARGEINT> (ARRAY(CAST(...))).
	if code, raw := doReq(http.MethodPost, "/r93_arr/_search", `{"size":0,"aggs":{"u":{"range":{"field":"all_uids","missing":0,"ranges":[{"to":10},{"from":10}]}}}}`); code != http.StatusOK {
		t.Fatalf("range agg missing on ARRAY<LARGEINT> failed: %d %s", code, raw)
	}
	// 2. term/terms with 1.50 and "1000000.5" on promoted double array.
	if code, raw := doReq(http.MethodPost, "/r93_arr/_search", `{"query":{"term":{"ratios":1.50}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
		t.Fatalf("promoted double array term 1.50 failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPost, "/r93_arr/_search", `{"query":{"terms":{"ratios":["1000000.5"]}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
		t.Fatalf("promoted double array terms 1000000.5 failed: %d %s", code, raw)
	}
	// 3. Scriptless runtime_mappings keyword terms & geo_bounding_box shadowing promoted geo_point.
	rtQuery := `{"runtime_mappings":{"rt_tag":{"type":"keyword"},"loc":{"type":"geo_point"}},"query":{"bool":{"filter":[{"terms":{"rt_tag":["alpha"]}},{"geo_bounding_box":{"loc":{"top_left":{"lat":41,"lon":-75},"bottom_right":{"lat":40,"lon":-73}}}}]}}}`
	if code, raw := doReq(http.MethodPost, "/r93_arr/_search", rtQuery); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
		t.Fatalf("scriptless runtime_mappings ARRAY(...) failed: %d %s", code, raw)
	}
}

func TestLiveApacheDoris_Round93_NestedBM25PreScanAndWhitespacePhrase_E2E(t *testing.T) {
	_, _, doReq := setupLiveR93Proxy(t)

	mapping := `{
		"mappings": {
			"properties": {
				"title": {"type": "text"},
				"code": {"type": "text", "analyzer": "whitespace"},
				"comments": {
					"type": "nested",
					"properties": {
						"body": {"type": "text"}
					}
				}
			}
		}
	}`
	if code, raw := doReq(http.MethodPut, "/r93_bm25", mapping); code != http.StatusOK {
		t.Fatalf("PUT /r93_bm25 failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r93_bm25/_doc/1?refresh=true", `{"title":"latency alert","code":"Foo-Bar baz","comments":[{"body":"database timeout error"}]}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 1 failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r93_bm25/_doc/2?refresh=true", `{"title":"healthy node","code":"foo-bar ok","comments":[{"body":"all checks green"}]}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 2 failed: %d %s", code, raw)
	}

	// Standalone nested match + bool must [match, nested(match)] must not emit Unknown column '_el' BM25 scan error.
	if code, raw := doReq(http.MethodPost, "/r93_bm25/_search", `{"query":{"bool":{"must":[{"match":{"title":"latency"}},{"nested":{"path":"comments","query":{"match":{"comments.body":"timeout"}}}}]}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
		t.Fatalf("nested BM25 bool query failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodGet, "/metrics", ""); code != http.StatusOK {
		t.Fatalf("GET /metrics failed: %d %s", code, raw)
	} else {
		for _, line := range strings.Split(raw, "\n") {
			if strings.HasPrefix(line, `doris_es_proxy_bm25_corpus_scans_total{outcome="error"}`) && !strings.HasSuffix(strings.TrimSpace(line), " 0") {
				t.Fatalf("expected 0 bm25 scan errors on nested fulltext, got %s", line)
			}
		}
	}

	// Whitespace match_phrase & match_phrase_prefix must stay case-sensitive and punctuation-exact.
	if code, raw := doReq(http.MethodPost, "/r93_bm25/_search", `{"query":{"match_phrase":{"code":"Foo-Bar"}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
		t.Fatalf("expected exact Foo-Bar whitespace match_phrase hit, got %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPost, "/r93_bm25/_search", `{"query":{"match_phrase":{"code":"Foo"}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":0`) {
		t.Fatalf("expected 0 hits for partial token Foo on whitespace field, got %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPost, "/r93_bm25/_search", `{"query":{"match_phrase_prefix":{"code":"Foo-B"}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
		t.Fatalf("expected 1 hit for Foo-B whitespace match_phrase_prefix, got %d %s", code, raw)
	}
}

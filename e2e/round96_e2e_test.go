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
	"encoding/json"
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

func setupLiveR96Proxy(t *testing.T) (*httptest.Server, *proxy.Server, *sql.DB, string, func(string, string, string) (int, string)) {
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

	dbName := fmt.Sprintf("es_e2e_r96_%d", time.Now().UnixNano()%1000000)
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
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	return ts, srv, db, dbName, doReq
}

func TestLiveApacheDoris_Round96_ArrayMedianSortAndChainedNestedMultiValRange_E2E(t *testing.T) {
	_, _, _, _, doReq := setupLiveR96Proxy(t)
	idx := "r96_med_nested"
	if st, raw := doReq(http.MethodPut, "/"+idx, `{
		"mappings":{"properties":{
			"scores":{"type":"double"},
			"items":{"type":"nested","properties":{"qty":{"type":"integer"},"tag":{"type":"keyword"}}}
		}}
	}`); st != http.StatusOK {
		t.Fatalf("create %s: %d %s", idx, st, raw)
	}
	docs := []string{
		`{"scores":[10,50,20],"items":[{"qty":5,"tag":"a"},{"qty":15,"tag":"b"}]}`,
		`{"scores":[1,2,3,100],"items":[{"qty":2,"tag":"a"},{"qty":3,"tag":"a"}]}`,
	}
	for i, d := range docs {
		if st, raw := doReq(http.MethodPut, fmt.Sprintf("/%s/_doc/%d?refresh=true", idx, i+1), d); st != http.StatusCreated {
			t.Fatalf("index doc %d: %d %s", i+1, st, raw)
		}
	}
	st, raw := doReq(http.MethodPost, "/"+idx+"/_search", `{"sort":[{"scores":{"order":"asc","mode":"median"}}]}`)
	if st != http.StatusOK {
		t.Fatalf("median sort failed: %d %s", st, raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("decode search: %v", err)
	}
	hits := parsed["hits"].(map[string]any)["hits"].([]any)
	if len(hits) != 2 {
		t.Fatalf("expected 2 hits, got %d (%s)", len(hits), raw)
	}
	firstID := hits[0].(map[string]any)["_id"].(string)
	if firstID != "2" {
		t.Fatalf("expected doc 2 (median 2.5) before doc 1 (median 20), got %s", firstID)
	}
}

func TestLiveApacheDoris_Round96_UnicodeDLSBM25AndSearchNegation_E2E(t *testing.T) {
	_, _, _, _, doReq := setupLiveR96Proxy(t)
	idx := "r96_unicode_bm25"
	if st, raw := doReq(http.MethodPut, "/"+idx, `{
		"mappings":{"properties":{"msg":{"type":"text"},"region":{"type":"keyword"}}}
	}`); st != http.StatusOK {
		t.Fatalf("create %s: %d %s", idx, st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"msg":"alpha beta İıß","region":"eu"}`); st != http.StatusCreated {
		t.Fatalf("index 1: %d %s", st, raw)
	}
	if st, raw := doReq(http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"msg":"gamma delta","region":"us"}`); st != http.StatusCreated {
		t.Fatalf("index 2: %d %s", st, raw)
	}
	st, raw := doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"bool":{"must":[{"match":{"msg":"alpha"}}],"must_not":[{"term":{"region":"us"}}]}}}`)
	if st != http.StatusOK || !strings.Contains(raw, `"_id":"1"`) || strings.Contains(raw, `"_id":"2"`) {
		t.Fatalf("unicode/negation search failed: %d %s", st, raw)
	}
}

func TestLiveApacheDoris_Round96_UnsignedLongArrayCoerceFalseAndBulkHighlight_E2E(t *testing.T) {
	_, _, _, _, doReq := setupLiveR96Proxy(t)
	idx := "r96_bulk_hl"
	if st, raw := doReq(http.MethodPut, "/"+idx, `{
		"mappings":{"properties":{"body":{"type":"text"},"uvals":{"type":"unsigned_long","coerce":false}}}
	}`); st != http.StatusOK {
		t.Fatalf("create %s: %d %s", idx, st, raw)
	}
	ndjson := strings.Join([]string{
		`{"index":{"_index":"` + idx + `","_id":"1"}}`,
		`{"body":"hello doris search engine","uvals":[1,2,3]}`,
		`{"index":{"_index":"` + idx + `","_id":"2"}}`,
		`{"body":"doris bulk highlight path","uvals":[4,5]}`,
		"",
	}, "\n")
	if st, raw := doReq(http.MethodPost, "/_bulk?refresh=true", ndjson); st != http.StatusOK || strings.Contains(raw, `"errors":true`) {
		t.Fatalf("bulk failed: %d %s", st, raw)
	}
	st, raw := doReq(http.MethodPost, "/"+idx+"/_search", `{"query":{"match":{"body":"doris"}},"highlight":{"fields":{"body":{}}}}`)
	if st != http.StatusOK || !strings.Contains(raw, "<em>doris</em>") {
		t.Fatalf("bulk highlight failed: %d %s", st, raw)
	}
}

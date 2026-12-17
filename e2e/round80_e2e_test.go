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

func TestLiveApacheDoris_Round80_Doris41Hardening_E2E(t *testing.T) {
	dsn := os.Getenv("DORIS_E2E_DSN")
	feHTTP := os.Getenv("DORIS_E2E_HTTP")
	if dsn == "" || feHTTP == "" {
		t.Skip("Skipping live Apache Doris container E2E test (set DORIS_E2E_DSN and DORIS_E2E_HTTP to run)")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	db, err := sql.Open("mysql", proxy.ApplyDSNAuth(dsn, "", ""))
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	defer func() { _ = db.Close() }()

	dorisDB := fmt.Sprintf("es_compat_r80_%d", time.Now().UnixNano()%1000000)
	if _, err := db.ExecContext(ctx, "CREATE DATABASE IF NOT EXISTS `"+dorisDB+"`"); err != nil {
		t.Fatalf("CREATE DATABASE failed: %v", err)
	}
	defer func() { _, _ = db.ExecContext(context.Background(), "DROP DATABASE IF EXISTS `"+dorisDB+"`") }()

	slClient := proxy.NewStreamLoadClient(proxy.StreamLoadConfig{
		FEHTTPEndpoint: feHTTP,
		User:           "root",
		Password:       "",
		Database:       dorisDB,
		Timeout:        30 * time.Second,
	})
	backend := proxy.NewDorisSQLBackend(db, slClient)
	srv := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{ES8Compat: true})
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{ReplicationNum: 1})
	srv.SetAllowTestFixtureAuth(true)
	if err := srv.BootstrapCatalog(ctx); err != nil {
		t.Fatalf("BootstrapCatalog failed: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		var rBody io.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, rBody)
		if err != nil {
			t.Fatalf("NewRequestWithContext: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		if resp.StatusCode >= 300 {
			t.Fatalf("%s %s status=%d body=%s", method, path, resp.StatusCode, string(raw))
		}
		return resp.StatusCode, out
	}

	// Multi-index terms min_doc_count across two indices (2 docs per index -> 4 total >= 3).
	for _, idx := range []string{"r80_mi_a", "r80_mi_b"} {
		doReq(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"cat":{"type":"keyword"},"ts":{"type":"date_nanos"}}}}`)
		doReq(http.MethodPut, "/"+idx+"/_doc/1?refresh=true", `{"cat":"alpha","ts":1000}`)
		doReq(http.MethodPut, "/"+idx+"/_doc/2?refresh=true", `{"cat":"alpha","ts":2000}`)
	}
	_, miRes := doReq(http.MethodPost, "/r80_mi_a,r80_mi_b/_search", `{"size":0,"aggs":{"by_cat":{"terms":{"field":"cat","min_doc_count":3}}}}`)
	aggs, _ := miRes["aggregations"].(map[string]any)
	byCat, _ := aggs["by_cat"].(map[string]any)
	buckets, _ := byCat["buckets"].([]any)
	if len(buckets) != 1 {
		t.Fatalf("expected 1 bucket across multi-index terms min_doc_count=3, got %+v", miRes)
	}
	b0, _ := buckets[0].(map[string]any)
	if cnt, _ := b0["doc_count"].(float64); int(cnt) != 4 {
		t.Fatalf("expected merged doc_count=4, got %+v", b0)
	}
}

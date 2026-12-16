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

func TestLiveApacheDoris_Round79_Doris41AndThreeVL_E2E(t *testing.T) {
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

	dorisDB := fmt.Sprintf("es_compat_r79_%d", time.Now().UnixNano()%1000000)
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
	ts := httptest.NewServer(srv.Handler())
	defer func() {
		ts.Close()
		_ = srv.Close(context.Background())
	}()

	client := &http.Client{Timeout: 20 * time.Second}
	doReq := func(method, path, body string) (int, map[string]any, string) {
		req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, strings.NewReader(body))
		if body != "" {
			if strings.Contains(path, "_bulk") {
				req.Header.Set("Content-Type", "application/x-ndjson")
			} else {
				req.Header.Set("Content-Type", "application/json")
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return resp.StatusCode, m, string(b)
	}

	if code, _, raw := doReq(http.MethodPut, "/r79_dates_3vl", `{
		"mappings":{"properties":{"ts":{"type":"date"},"name":{"type":"keyword"},"age":{"type":"integer"},"score":{"type":"integer"}}}
	}`); code != http.StatusOK {
		t.Fatalf("PUT index failed: %d %s", code, raw)
	}

	bulk := strings.Join([]string{
		`{"index":{"_index":"r79_dates_3vl","_id":"1"}}`, `{"ts":"1895-05-01T00:00:00Z","name":"alice","age":10,"score":100}`,
		`{"index":{"_index":"r79_dates_3vl","_id":"2"}}`, `{"ts":"2045-06-15T00:00:00Z","name":"bob","score":200}`,
		`{"index":{"_index":"r79_dates_3vl","_id":"3"}}`, `{"ts":"2026-02-01T00:00:00Z","name":"carol","age":20,"score":300}`,
	}, "\n") + "\n"
	if code, _, raw := doReq(http.MethodPost, "/_bulk?refresh=true", bulk); code != http.StatusOK {
		t.Fatalf("bulk failed: %d %s", code, raw)
	}

	// 1. Date histogram spanning < 1901 and > 2038 must not overflow 32-bit INT.
	if code, doc, raw := doReq(http.MethodPost, "/r79_dates_3vl/_search", `{"size":0,"aggs":{"by_yr":{"date_histogram":{"field":"ts","calendar_interval":"year","time_zone":"America/New_York","min_doc_count":1}}}}`); code != http.StatusOK {
		t.Fatalf("live pre-1901/post-2038 date_histogram failed: %d %s", code, raw)
	} else if buckets, _ := doc["aggregations"].(map[string]any)["by_yr"].(map[string]any)["buckets"].([]any); len(buckets) != 3 {
		t.Fatalf("expected 3 non-empty yearly buckets (1895, 2026, 2045), got %d (%s)", len(buckets), raw)
	}

	// 2. 3VL WHERE NOT (age == 10) excludes NULL age doc.
	if code, doc, raw := doReq(http.MethodPost, "/_query", `{"query":"FROM r79_dates_3vl | WHERE NOT (age == 10) | KEEP name | SORT name ASC"}`); code != http.StatusOK {
		t.Fatalf("live ES|QL 3VL NOT failed: %d %s", code, raw)
	} else if vals, _ := doc["values"].([]any); len(vals) != 1 || vals[0].([]any)[0] != "carol" {
		t.Fatalf("expected [carol], got %s", raw)
	}
}

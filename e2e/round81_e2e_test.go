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

func TestLiveApacheDoris_Round81_Doris41Hardening_E2E(t *testing.T) {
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

	dorisDB := fmt.Sprintf("es_compat_r81_%d", time.Now().UnixNano()%1000000)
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
	srv := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{
		ES8Compat:           true,
		UseDoris4SearchFunc: true,
	})
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{ReplicationNum: 1})
	srv.SetBM25Mode(proxy.BM25ModeDorisScore)
	srv.SetAllowTestFixtureAuth(true)
	if err := srv.BootstrapCatalog(ctx); err != nil {
		t.Fatalf("BootstrapCatalog failed: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer func() {
		ts.Close()
		_ = srv.Close(context.Background())
	}()

	doReq := func(method, path, body string) (int, string) {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, rdr)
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

	// 1. Live Doris 4.1 score() search with default track_total_hits=true (COUNT(*) OVER() must not trigger error).
	if code, raw := doReq(http.MethodPut, "/r81_live", `{"mappings":{"properties":{"title":{"type":"text"},"grp":{"type":"keyword"}}}}`); code != http.StatusOK {
		t.Fatalf("PUT index failed: %d %s", code, raw)
	}
	for i, title := range []string{"apache doris engine", "apache doris search", "other"} {
		if code, raw := doReq(http.MethodPut, fmt.Sprintf("/r81_live/_doc/%d?routing=r%d&refresh=true", i+1, i%2), fmt.Sprintf(`{"title":%q,"grp":"g%d"}`, title, i%2)); code != http.StatusCreated {
			t.Fatalf("PUT doc %d failed: %d %s", i+1, code, raw)
		}
	}
	if code, raw := doReq(http.MethodPost, "/r81_live/_search", `{"size":1,"query":{"match":{"title":"doris"}}}`); code != http.StatusOK || !strings.Contains(raw, `"value":2`) {
		t.Fatalf("live doris-score search failed or wrong total: code=%d body=%s", code, raw)
	}

	// 2. Collapse on _routing must not hit Doris ERROR 1060 Duplicate column name '_routing'.
	if code, raw := doReq(http.MethodPost, "/r81_live/_search", `{"query":{"match_all":{}},"collapse":{"field":"_routing"}}`); code != http.StatusOK {
		t.Fatalf("collapse on _routing failed: code=%d body=%s", code, raw)
	}
}

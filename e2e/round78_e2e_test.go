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

func TestLiveApacheDoris_Round78_PushdownAndParity_E2E(t *testing.T) {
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

	dorisDB := fmt.Sprintf("es_compat_r78_%d", time.Now().UnixNano()%1000000)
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

	if code, _, raw := doReq(http.MethodPut, "/r78_live", `{
		"mappings":{"properties":{"@timestamp":{"type":"date"},"grp":{"type":"keyword"},"title":{"type":"text"},"score":{"type":"integer"}}}
	}`); code != http.StatusOK {
		t.Fatalf("PUT index failed: %d %s", code, raw)
	}

	bulk := strings.Join([]string{
		`{"index":{"_index":"r78_live","_id":"1"}}`, `{"@timestamp":"2026-02-01T00:00:00Z","grp":"core","title":"doris search engine","score":10}`,
		`{"index":{"_index":"r78_live","_id":"2"}}`, `{"@timestamp":"2026-02-02T00:00:00Z","grp":"core","title":"doris storage","score":20}`,
		`{"index":{"_index":"r78_live","_id":"3"}}`, `{"@timestamp":"2026-02-03T00:00:00Z","grp":"edge","title":"other engine","score":30}`,
		`{"index":{"_index":"r78_live","_id":"4"}}`, `{"@timestamp":"2026-02-04T00:00:00Z","grp":"edge","title":"doris fast query","score":40}`,
	}, "\n") + "\n"
	if code, _, raw := doReq(http.MethodPost, "/_bulk?refresh=true", bulk); code != http.StatusOK {
		t.Fatalf("bulk failed: %d %s", code, raw)
	}

	// 1. 2-phase auto_date_histogram
	if code, doc, raw := doReq(http.MethodPost, "/r78_live/_search", `{"size":0,"aggs":{"adh":{"auto_date_histogram":{"field":"@timestamp","buckets":4}}}}`); code != http.StatusOK {
		t.Fatalf("live auto_date_histogram failed: %d %s", code, raw)
	} else if adh, _ := doc["aggregations"].(map[string]any)["adh"].(map[string]any); adh["interval"] == "" || len(adh["buckets"].([]any)) == 0 {
		t.Fatalf("unexpected live auto_date_histogram result: %s", raw)
	}

	// 2. req.Slice partition in Doris SQL
	totalSliced := 0
	for i := 0; i < 2; i++ {
		if code, doc, raw := doReq(http.MethodPost, "/r78_live/_search", fmt.Sprintf(`{"size":10,"slice":{"id":%d,"max":2}}`, i)); code != http.StatusOK {
			t.Fatalf("live slice %d failed: %d %s", i, code, raw)
		} else {
			totalSliced += len(doc["hits"].(map[string]any)["hits"].([]any))
		}
	}
	if totalSliced != 4 {
		t.Fatalf("expected union of slices across live Doris == 4, got %d", totalSliced)
	}

	// 3. Flat search_after with track_total_hits=true
	if code, doc, raw := doReq(http.MethodPost, "/r78_live/_search", `{"size":2,"track_total_hits":true,"sort":[{"_id":"asc"}],"search_after":["1"]}`); code != http.StatusOK {
		t.Fatalf("live search_after failed: %d %s", code, raw)
	} else if tot := int(doc["hits"].(map[string]any)["total"].(map[string]any)["value"].(float64)); tot != 4 {
		t.Fatalf("expected search_after total=4, got %d (%s)", tot, raw)
	}

	// 4. SQL OFFSET + NOT BETWEEN
	if code, doc, raw := doReq(http.MethodPost, "/_sql", `{"query":"SELECT score FROM r78_live WHERE score NOT BETWEEN 15 AND 25 ORDER BY score ASC LIMIT 2 OFFSET 1"}`); code != http.StatusOK {
		t.Fatalf("live SQL OFFSET/NOT BETWEEN failed: %d %s", code, raw)
	} else if rows := doc["rows"].([]any); len(rows) != 2 || int(rows[0].([]any)[0].(float64)) != 30 {
		t.Fatalf("unexpected live SQL rows: %s", raw)
	}

	// 5. ES|QL Top-N STATS pushdown
	if code, _, raw := doReq(http.MethodPost, "/_query", `{"query":"FROM r78_live | STATS cnt = COUNT(*) BY grp | SORT cnt DESC | LIMIT 1"}`); code != http.StatusOK || !strings.Contains(raw, `"values"`) {
		t.Fatalf("live ES|QL Top-N failed: %d %s", code, raw)
	}

	// 6. Painless String.encodeBase64 / decodeBase64 / Groovy collection
	if code, _, raw := doReq(http.MethodPost, "/r78_live/_update/1?refresh=true", `{"script":{"source":"ctx._source.b64 = ctx._source.grp.encodeBase64(); ctx._source.ev = [1,2,3,4].findAll(x -> x % 2 == 0).sum();"}}`); code != http.StatusOK {
		t.Fatalf("live Painless update failed: %d %s", code, raw)
	}
}

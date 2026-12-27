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

func setupLiveR94Proxy(t *testing.T) (*httptest.Server, *proxy.Server, *sql.DB, string, func(string, string, string) (int, string)) {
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

	dbName := fmt.Sprintf("es_e2e_r94_%d", time.Now().UnixNano()%1000000)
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
	return ts, srv, db, dbName, doReq
}

func TestLiveApacheDoris_Round94_CTELambdaAndIPRangeAggs_E2E(t *testing.T) {
	_, _, _, _, doReq := setupLiveR94Proxy(t)

	mapping := `{
		"mappings": {
			"properties": {
				"src_ip": {"type": "ip", "copy_to": "all_ips"},
				"all_ips": {"type": "ip"},
				"tag": {"type": "keyword"},
				"score": {"type": "long"}
			}
		}
	}`
	if code, raw := doReq(http.MethodPut, "/r94_ip", mapping); code != http.StatusOK {
		t.Fatalf("PUT /r94_ip failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r94_ip/_doc/1?refresh=true", `{"src_ip":"10.0.0.5","tag":"alpha","score":10}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 1 failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r94_ip/_doc/2?refresh=true", `{"src_ip":"192.168.1.20","tag":"alpha","score":20}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 2 failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r94_ip/_doc/3?refresh=true", `{"src_ip":"10.0.0.9","tag":"beta","score":5}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 3 failed: %d %s", code, raw)
	}

	// Top-level ip_range on promoted ARRAY<VARCHAR> (copy_to target) must execute without Doris 4.1.3 CTE lambda crash.
	topAgg := `{"size":0,"query":{"term":{"tag":"alpha"}},"aggs":{"ips":{"ip_range":{"field":"all_ips","ranges":[{"mask":"10.0.0.0/24"},{"mask":"192.168.1.0/24"}]}}}}`
	code, raw := doReq(http.MethodPost, "/r94_ip/_search", topAgg)
	if code != http.StatusOK {
		t.Fatalf("top-level ip_range agg failed: %d %s", code, raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal ip_range response: %v raw=%s", err, raw)
	}
	aggs, _ := parsed["aggregations"].(map[string]any)
	ips, _ := aggs["ips"].(map[string]any)
	buckets, _ := ips["buckets"].([]any)
	if len(buckets) != 2 {
		t.Fatalf("expected 2 ip_range buckets, got %d raw=%s", len(buckets), raw)
	}

	// Sub-agg ip_range inside terms agg over filtered query.
	subAgg := `{"size":0,"query":{"range":{"score":{"gte":5}}},"aggs":{"by_tag":{"terms":{"field":"tag"},"aggs":{"ips":{"ip_range":{"field":"all_ips","ranges":[{"mask":"10.0.0.0/24"},{"mask":"192.168.1.0/24"}]}}}}}}`
	if code, raw := doReq(http.MethodPost, "/r94_ip/_search", subAgg); code != http.StatusOK || !strings.Contains(raw, "10.0.0.0/24") {
		t.Fatalf("sub-agg ip_range failed: %d %s", code, raw)
	}
}

func TestLiveApacheDoris_Round94_NestedMultiValRangeSubAggAndUnitSepTerms_E2E(t *testing.T) {
	_, _, db, dbName, doReq := setupLiveR94Proxy(t)

	mapping := `{
		"mappings": {
			"properties": {
				"category": {"type": "keyword"},
				"items": {
					"type": "nested",
					"properties": {
						"kind": {"type": "keyword"},
						"prices": {"type": "long"}
					}
				},
				"tags": {"type": "keyword"}
			}
		}
	}`
	if code, raw := doReq(http.MethodPut, "/r94_nested", mapping); code != http.StatusOK {
		t.Fatalf("PUT /r94_nested failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r94_nested/_doc/1?refresh=true", `{"category":"books","tags":["a\u001fb","c"],"items":[{"kind":"paper","prices":[5,50]},{"kind":"ebook","prices":[15]}]}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 1 failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r94_nested/_doc/2?refresh=true", `{"category":"music","tags":["x"],"items":[{"kind":"vinyl","prices":[25]}]}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 2 failed: %d %s", code, raw)
	}

	// Nested multi-val range sub-agg must not fail with Unknown column '_nel' or wrong counts.
	nestedAgg := `{"size":0,"aggs":{"items":{"nested":{"path":"items"},"aggs":{"by_kind":{"terms":{"field":"items.kind"},"aggs":{"p":{"range":{"field":"items.prices","ranges":[{"to":20},{"from":20}]}}}}}}}}`
	if code, raw := doReq(http.MethodPost, "/r94_nested/_search", nestedAgg); code != http.StatusOK || !strings.Contains(raw, `"paper"`) {
		t.Fatalf("nested multi-val range sub-agg failed: %d %s", code, raw)
	}

	// Apache Doris 4.1.3 Stream Load Format:json strips the backslash from \u001f inside
	// ARRAY<STRING> elements (storing "au001fb" instead of 0x1f), so seed the exact 0x1f
	// byte directly via Doris SQL to verify unit-separator terms transpilation end-to-end.
	if _, err := db.ExecContext(context.Background(), "UPDATE `"+dbName+"`.`r94_nested` SET `f__arr__tags` = ARRAY(CONCAT('a', CHAR(31), 'b'), 'c') WHERE `_id` = '1'"); err != nil {
		t.Fatalf("seed literal 0x1f element via Doris SQL failed: %v", err)
	}

	// Terms query containing \x1f unit-separator character must compile and match accurately.
	unitSepQuery := `{"query":{"terms":{"tags":["a\u001fb","missing"]}}}`
	if code, raw := doReq(http.MethodPost, "/r94_nested/_search", unitSepQuery); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
		var createTbl string
		if err := db.QueryRowContext(context.Background(), "SHOW CREATE TABLE `"+dbName+"`.`r94_nested`").Scan(&createTbl, &createTbl); err != nil {
			t.Logf("diag SHOW CREATE TABLE error: %v", err)
		} else {
			t.Logf("diag SHOW CREATE TABLE:\n%s", createTbl)
		}
		rows, qErr := db.QueryContext(context.Background(), "SELECT `_id`, `f__arr__tags`, HEX(ELEMENT_AT(`f__arr__tags`, 1)), HEX(CONCAT('a', CHAR(31), 'b')), arrays_overlap(`f__arr__tags`, ARRAY(CONCAT('a', CHAR(31), 'b'), 'missing')), array_contains(`f__arr__tags`, CONCAT('a', CHAR(31), 'b')) FROM `"+dbName+"`.`r94_nested` ORDER BY `_id`")
		if qErr != nil {
			t.Logf("diag SELECT error: %v", qErr)
		} else {
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var id string
				var arr, hexEl, hexLit sql.NullString
				var ov, ct sql.NullBool
				if scanErr := rows.Scan(&id, &arr, &hexEl, &hexLit, &ov, &ct); scanErr != nil {
					t.Logf("diag scan error: %v", scanErr)
					continue
				}
				t.Logf("diag row id=%s arr=%q hexEl=%s hexLit=%s overlap=%v contains=%v", id, arr.String, hexEl.String, hexLit.String, ov, ct)
			}
		}
		t.Fatalf("unit-sep terms query failed: %d %s", code, raw)
	}
}

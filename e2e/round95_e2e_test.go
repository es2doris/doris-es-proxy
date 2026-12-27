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

func setupLiveR95Proxy(t *testing.T) (*httptest.Server, *proxy.Server, *sql.DB, string, func(string, string, string) (int, string)) {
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

	dbName := fmt.Sprintf("es_e2e_r95_%d", time.Now().UnixNano()%1000000)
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

func TestLiveApacheDoris_Round95_MultilineCTELambdaAndUnitSepFulltext_E2E(t *testing.T) {
	_, _, _, _, doReq := setupLiveR95Proxy(t)

	mapping := `{"mappings":{"properties":{"msg":{"type":"keyword"},"tags":{"type":"keyword"},"title":{"type":"text"}}}}`
	if code, raw := doReq(http.MethodPut, "/r95_ml", mapping); code != http.StatusOK {
		t.Fatalf("PUT /r95_ml failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r95_ml/_doc/1?refresh=true", `{"msg":"foo\nbar","tags":["alpha","beta"],"title":"hello world"}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 1 failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r95_ml/_doc/2?refresh=true", `{"msg":"foo)\nbar","tags":["gamma"],"title":"goodbye world"}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 2 failed: %d %s", code, raw)
	}

	for _, msg := range []string{`foo\nbar`, `foo)\nbar`} {
		q := fmt.Sprintf(`{"size":0,"query":{"term":{"msg":"%s"}},"aggs":{"a":{"filter":{"prefix":{"tags":"a"}}},"b":{"filter":{"prefix":{"tags":"g"}}}}}`, msg)
		if code, raw := doReq(http.MethodPost, "/r95_ml/_search", q); code != http.StatusOK {
			t.Fatalf("multiline CTE lambda query %q failed: %d %s", msg, code, raw)
		}
	}

	for _, q := range []string{
		`{"query":{"match":{"title":"foo\u001fbar"}}}`,
		`{"query":{"match_phrase":{"title":"foo\u001fbar"}}}`,
		`{"query":{"match_phrase_prefix":{"title":"foo\u001fbar"}}}`,
		`{"query":{"query_string":{"query":"foo\u001fbar"}}}`,
	} {
		if code, raw := doReq(http.MethodPost, "/r95_ml/_search", q); code != http.StatusOK {
			t.Fatalf("unit-sep fulltext query %s failed: %d %s", q, code, raw)
		}
	}
}

func TestLiveApacheDoris_Round95_SparseVectorFulltextFilterAndNestedMultiValSubAgg_E2E(t *testing.T) {
	_, _, _, _, doReq := setupLiveR95Proxy(t)

	mapping := `{
		"mappings": {
			"properties": {
				"ml_tokens": {"type": "rank_features"},
				"title": {"type": "text"},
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
	if code, raw := doReq(http.MethodPut, "/r95_sv", mapping); code != http.StatusOK {
		t.Fatalf("PUT /r95_sv failed: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r95_sv/_doc/1?refresh=true", `{"ml_tokens":{"cat":1.5},"title":"hello kitty","items":[{"kind":"paper","prices":[5,10],"qty":3}]}`); code != http.StatusCreated {
		t.Fatalf("PUT doc 1 failed: %d %s", code, raw)
	}

	svQuery := `{"query":{"constant_score":{"filter":{"sparse_vector":{"field":"ml_tokens","query_vector":{"cat":1.0},"filter":{"match":{"title":"hello"}}}}}}}`
	if code, raw := doReq(http.MethodPost, "/r95_sv/_search", svQuery); code != http.StatusOK || !strings.Contains(raw, `"value":1`) {
		t.Fatalf("sparse_vector fulltext filter search failed: %d %s", code, raw)
	}
	svAgg := `{"size":0,"aggs":{"f":{"filter":{"sparse_vector":{"field":"ml_tokens","query_vector":{"cat":1.0},"filter":{"match":{"title":"hello"}}}}}}}`
	if code, raw := doReq(http.MethodPost, "/r95_sv/_search", svAgg); code != http.StatusOK || !strings.Contains(raw, `"doc_count":1`) {
		t.Fatalf("sparse_vector fulltext filter agg failed: %d %s", code, raw)
	}

	// Nested multi-val range sub-agg must NOT double-count sum(items.qty) or terms(items.kind).
	nestedAgg := `{"size":0,"aggs":{"items":{"nested":{"path":"items"},"aggs":{"p":{"range":{"field":"items.prices","ranges":[{"to":20},{"from":20}]},"aggs":{"qsum":{"sum":{"field":"items.qty"}},"by_kind":{"terms":{"field":"items.kind"}}}}}}}}`
	code, raw := doReq(http.MethodPost, "/r95_sv/_search", nestedAgg)
	if code != http.StatusOK {
		t.Fatalf("nested multi-val range sub-agg failed: %d %s", code, raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal nested agg: %v raw=%s", err, raw)
	}
	aggs, _ := parsed["aggregations"].(map[string]any)
	items, _ := aggs["items"].(map[string]any)
	pAgg, _ := items["p"].(map[string]any)
	buckets, _ := pAgg["buckets"].([]any)
	if len(buckets) == 0 {
		t.Fatalf("expected range buckets, raw=%s", raw)
	}
	b0, _ := buckets[0].(map[string]any)
	if dc, _ := b0["doc_count"].(float64); dc != 1 {
		t.Fatalf("expected doc_count=1, got %v raw=%s", dc, raw)
	}
	qsum, _ := b0["qsum"].(map[string]any)
	if qv, _ := qsum["value"].(float64); qv != 3 {
		t.Fatalf("expected sum(items.qty)=3 (no double-count), got %v raw=%s", qv, raw)
	}
	byKind, _ := b0["by_kind"].(map[string]any)
	kBuckets, _ := byKind["buckets"].([]any)
	if len(kBuckets) != 1 {
		t.Fatalf("expected 1 kind bucket, got %d raw=%s", len(kBuckets), raw)
	}
	kb0, _ := kBuckets[0].(map[string]any)
	if kdc, _ := kb0["doc_count"].(float64); kdc != 1 {
		t.Fatalf("expected kind doc_count=1 (no double-count), got %v raw=%s", kdc, raw)
	}
}

func TestLiveApacheDoris_Round95_PrecomputedFieldsPartialFailureAndNormalizedGate_E2E(t *testing.T) {
	_, _, _, _, doReq := setupLiveR95Proxy(t)

	for _, idx := range []string{"r95_ok", "r95_fail"} {
		if code, raw := doReq(http.MethodPut, "/"+idx, `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`); code != http.StatusOK {
			t.Fatalf("PUT /%s failed: %d %s", idx, code, raw)
		}
	}
	if code, raw := doReq(http.MethodPut, "/r95_fail/_doc/1?refresh=true", `{"tag":"wrong-fail","n":0}`); code != http.StatusCreated {
		t.Fatalf("PUT r95_fail doc: %d %s", code, raw)
	}
	if code, raw := doReq(http.MethodPut, "/r95_ok/_doc/2?refresh=true", `{"tag":"right-ok","n":2}`); code != http.StatusCreated {
		t.Fatalf("PUT r95_ok doc: %d %s", code, raw)
	}

	code, raw := doReq(http.MethodPost, "/r95_fail,r95_ok/_search?allow_partial_search_results=true", `{"fields":["tag"],"script_fields":{"inv":{"script":{"source":"10 / doc['n'].value"}}}}`)
	if code != http.StatusOK {
		t.Fatalf("multi-index search failed: %d %s", code, raw)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	hitsEnv, _ := parsed["hits"].(map[string]any)
	hits, _ := hitsEnv["hits"].([]any)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit from r95_ok, got %d raw=%s", len(hits), raw)
	}
	hm, _ := hits[0].(map[string]any)
	fields, _ := hm["fields"].(map[string]any)
	tagArr, _ := fields["tag"].([]any)
	if len(tagArr) != 1 || tagArr[0] != "right-ok" {
		t.Fatalf("expected fields.tag=[right-ok], got %v raw=%s", tagArr, raw)
	}
}

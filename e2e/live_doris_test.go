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
	"compress/gzip"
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

	"github.com/es2doris/doris-es-proxy/pkg/compliance"
	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

// TestLiveApacheDoris_E2E executes the full OpenMetadata DDL + Stream Load + Search + Aggregation +
// Painless Update + Soft-Delete + Dynamic Auto-Mapping + Stateless _es_catalog Rehydration
// workflow against a live Apache Doris FE/BE cluster when `DORIS_E2E_DSN` and `DORIS_E2E_HTTP` are set.
func TestLiveApacheDoris_E2E(t *testing.T) {
	dsn := os.Getenv("DORIS_E2E_DSN")
	feHTTP := os.Getenv("DORIS_E2E_HTTP")
	if dsn == "" || feHTTP == "" {
		t.Skip("Skipping live Apache Doris container E2E test (set DORIS_E2E_DSN and DORIS_E2E_HTTP to run)")
	}

	db, err := sql.Open("mysql", proxy.ApplyDSNAuth(dsn, "", ""))
	if err != nil {
		t.Fatalf("failed to open Doris MySQL connection: %v", err)
	}
	defer func() { _ = db.Close() }()

	dorisDB := fmt.Sprintf("es_e2e_%d", time.Now().Unix())
	if _, err := db.Exec(fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", dorisDB)); err != nil {
		t.Fatalf("failed to create test Doris database %s: %v", dorisDB, err)
	}
	defer func() {
		_, _ = db.Exec(fmt.Sprintf("DROP DATABASE IF EXISTS `%s` FORCE", dorisDB))
	}()

	slClient := proxy.NewStreamLoadClient(proxy.StreamLoadConfig{
		FEHTTPEndpoint: feHTTP,
		User:           "root",
		Password:       "",
		Database:       dorisDB,
		Timeout:        30 * time.Second,
	})
	backend := proxy.NewDorisSQLBackend(db, slClient)
	backend.SetLogSQL(true)
	srv := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{})
	srv.SetAllowTestFixtureAuth(true)
	if err := srv.BootstrapCatalog(context.Background()); err != nil {
		t.Logf("initial BootstrapCatalog note: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Explicit Mapping Creation (VARIANT + Promoted Scalar/Array + Dense Vector + Correlated Nested Array + USING INVERTED)
	createJSON := `{
		"mappings": {
			"properties": {
				"name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
				"serviceType": {"type": "keyword"},
				"deleted": {"type": "boolean"},
				"embedding": {"type": "dense_vector", "dims": 3, "similarity": "cosine"},
				"tags": {"properties": {"tagFQN": {"type": "keyword"}}},
				"columns": {
					"type": "nested",
					"properties": {
						"name": {"type": "keyword"},
						"dataType": {"type": "keyword"}
					}
				}
			}
		}
	}`
	var createBody []byte
	var createStatus int
	retryTicker := time.NewTicker(3 * time.Second)
	defer retryTicker.Stop()
	for attempt := 1; attempt <= 15; attempt++ {
		req, _ := http.NewRequest(http.MethodPut, ts.URL+"/live_table_index", strings.NewReader(createJSON))
		resp, reqErr := http.DefaultClient.Do(req)
		if reqErr != nil {
			t.Fatalf("PUT /live_table_index transport error: %v", reqErr)
		}
		createBody, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		createStatus = resp.StatusCode
		if createStatus == http.StatusOK {
			break
		}
		if strings.Contains(string(createBody), "Failed to find enough backend") && attempt < 15 {
			t.Logf("Waiting for Doris BE disk report before tablet creation (attempt %d/15)...", attempt)
			<-retryTicker.C
			continue
		}
		break
	}
	if createStatus != http.StatusOK {
		t.Fatalf("PUT /live_table_index on live Doris failed: status=%d body=%s", createStatus, string(createBody))
	}

	// 2. Bulk Indexing (2 docs via HTTP Stream Load :8030 -> :8040 redirect)
	bulkPayload := strings.Join([]string{
		`{"index":{"_index":"live_table_index","_id":"live-1"}}`,
		`{"name":"customer_orders","serviceType":"BigQuery","deleted":false,"embedding":[0.9,0.1,0.0],"tags":[{"tagFQN":"PII.Sensitive"}],"columns":[{"name":"user_id","dataType":"INT"}]}`,
		`{"index":{"_index":"live_table_index","_id":"live-2"}}`,
		`{"name":"ephemeral_staging","serviceType":"Snowflake","deleted":false,"embedding":[0.1,0.9,0.0],"tags":[],"columns":[{"name":"temp_id","dataType":"VARCHAR"}]}`,
		"",
	}, "\n")
	resp, err := http.Post(ts.URL+"/_bulk?refresh=true", "application/x-ndjson", strings.NewReader(bulkPayload))
	if err != nil {
		t.Fatalf("POST /_bulk transport error: %v", err)
	}
	bulkBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_bulk on live Doris failed: status=%d body=%s", resp.StatusCode, string(bulkBody))
	}
	var bulkRes map[string]any
	_ = json.Unmarshal(bulkBody, &bulkRes)
	if bulkRes["errors"] == true {
		t.Fatalf("POST /_bulk returned item errors: %s", string(bulkBody))
	}

	// 3. Full-Text Match + Correlated Nested Filter + Terms Aggregation
	searchPayload := `{
		"size": 10,
		"query": {
			"bool": {
				"must": [
					{"match": {"name": "customer_orders"}},
					{
						"nested": {
							"path": "columns",
							"query": {
								"bool": {
									"must": [
										{"term": {"columns.name": "user_id"}},
										{"term": {"columns.dataType": "INT"}}
									]
								}
							}
						}
					}
				]
			}
		},
		"aggs": {"serviceType": {"terms": {"field": "serviceType", "size": 10}}}
	}`
	resp, err = http.Post(ts.URL+"/live_table_index/_search", "application/json", strings.NewReader(searchPayload))
	if err != nil {
		t.Fatalf("POST /_search transport error: %v", err)
	}
	searchBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_search on live Doris failed: status=%d body=%s", resp.StatusCode, string(searchBody))
	}
	var searchRes map[string]any
	_ = json.Unmarshal(searchBody, &searchRes)

	hits := searchRes["hits"].(map[string]any)["hits"].([]any)
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit from live Doris, got %d: %s", len(hits), string(searchBody))
	}

	// 3b. Vector / kNN Search Pushdown (COSINE_DISTANCE on ARRAY<FLOAT>) on live Doris 4.x
	knnPayload := `{
		"knn": {
			"field": "embedding",
			"query_vector": [0.95, 0.05, 0.0],
			"k": 1,
			"num_candidates": 10
		}
	}`
	knnResp, err := http.Post(ts.URL+"/live_table_index/_search", "application/json", strings.NewReader(knnPayload))
	if err != nil {
		t.Fatalf("POST /_search (knn) transport error: %v", err)
	}
	knnBody, _ := io.ReadAll(knnResp.Body)
	_ = knnResp.Body.Close()
	if knnResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_search (knn) on live Doris failed: status=%d body=%s", knnResp.StatusCode, string(knnBody))
	}
	var knnRes map[string]any
	_ = json.Unmarshal(knnBody, &knnRes)
	knnHits := knnRes["hits"].(map[string]any)["hits"].([]any)
	if len(knnHits) != 1 || knnHits[0].(map[string]any)["_id"] != "live-1" {
		t.Fatalf("expected top-1 kNN hit to be live-1 on live Doris, got: %s", string(knnBody))
	}

	// 4. Painless Partial Update + Point Lookup (GET /_doc/live-1)
	updatePayload := `{"doc":{"serviceType":"Databricks"}}`
	resp, err = http.Post(ts.URL+"/live_table_index/_update/live-1?refresh=true", "application/json", strings.NewReader(updatePayload))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_update/live-1 failed: status=%v err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	resp, err = http.Get(ts.URL + "/live_table_index/_doc/live-1")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /_doc/live-1 failed: status=%v err=%v", resp.StatusCode, err)
	}
	var getRes map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&getRes)
	_ = resp.Body.Close()
	if getRes["found"] != true || getRes["_source"].(map[string]any)["serviceType"] != "Databricks" {
		t.Fatalf("expected updated serviceType=Databricks on live Doris, got: %+v", getRes)
	}

	// 5. Soft-Delete via __DORIS_DELETE_SIGN__ = 1 (DELETE /_doc/live-2)
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/live_table_index/_doc/live-2?refresh=true", nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /_doc/live-2 failed: status=%v err=%v", delResp.StatusCode, err)
	}
	_ = delResp.Body.Close()

	resp, err = http.Get(ts.URL + "/live_table_index/_doc/live-2")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE /_doc/live-2 on live Doris, got status=%v err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// 6. Dynamic Auto-Mapping on First Bulk Write (no prior PUT /live_auto_index)
	autoBulk := strings.Join([]string{
		`{"index":{"_index":"live_auto_index","_id":"auto-1"}}`,
		`{"service":"checkout-api","latency_ms":42,"ok":true}`,
		"",
	}, "\n")
	resp, err = http.Post(ts.URL+"/_bulk?refresh=true", "application/x-ndjson", strings.NewReader(autoBulk))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_bulk on auto-created index failed: status=%v err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// 6b. Live Doris Field Promotion + Backfill, Lucene [min TO max] + _exists_:, and Ingest Pipeline
	promoteResp, err := http.Post(ts.URL+"/live_auto_index/_doris/promote", "application/json",
		strings.NewReader(`{"field":"service","type":"keyword"}`))
	if err != nil || promoteResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_doris/promote failed: status=%v err=%v", promoteResp.StatusCode, err)
	}
	_ = promoteResp.Body.Close()

	luceneResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json",
		strings.NewReader(`{"query":{"query_string":{"query":"latency_ms:[10 TO 100] AND _exists_:service AND service:checkout-api"}}}`))
	if err != nil || luceneResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search after promote failed: status=%v err=%v", luceneResp.StatusCode, err)
	}
	var luceneRes map[string]any
	_ = json.NewDecoder(luceneResp.Body).Decode(&luceneRes)
	_ = luceneResp.Body.Close()
	if luceneRes["hits"].(map[string]any)["total"].(map[string]any)["value"] != float64(1) {
		t.Fatalf("expected 1 hit after live Doris field promotion + Lucene range/_exists_ query, got: %+v", luceneRes)
	}

	pipePutReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/_ingest/pipeline/live-pipe",
		strings.NewReader(`{"processors":[{"set":{"field":"env","value":"prod"}}]}`))
	pipePutReq.Header.Set("Content-Type", "application/json")
	pipePutResp, err := http.DefaultClient.Do(pipePutReq)
	if err != nil || pipePutResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /_ingest/pipeline/live-pipe failed: status=%v err=%v", pipePutResp.StatusCode, err)
	}
	_ = pipePutResp.Body.Close()

	pipeDocReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/live_auto_index/_doc/auto-2?pipeline=live-pipe&refresh=true",
		strings.NewReader(`{"service":"billing-api","latency_ms":15}`))
	pipeDocReq.Header.Set("Content-Type", "application/json")
	pipeDocResp, err := http.DefaultClient.Do(pipeDocReq)
	if err != nil || (pipeDocResp.StatusCode != http.StatusOK && pipeDocResp.StatusCode != http.StatusCreated) {
		t.Fatalf("PUT /live_auto_index/_doc/auto-2?pipeline=live-pipe failed: status=%v err=%v", pipeDocResp.StatusCode, err)
	}
	_ = pipeDocResp.Body.Close()

	getAuto2Resp, err := http.Get(ts.URL + "/live_auto_index/_doc/auto-2")
	if err != nil || getAuto2Resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /live_auto_index/_doc/auto-2 failed: status=%v err=%v", getAuto2Resp.StatusCode, err)
	}
	var auto2Doc map[string]any
	_ = json.NewDecoder(getAuto2Resp.Body).Decode(&auto2Doc)
	_ = getAuto2Resp.Body.Close()
	if auto2Doc["_source"].(map[string]any)["env"] != "prod" {
		t.Fatalf("expected ingest pipeline to set env=prod on live Doris, got: %+v", auto2Doc)
	}

	// 6c. Round-5 & Round-6 Advanced DSL + Aggregations + Pipeline Aggs + filter_path + _field_caps on Live Doris 4.x
	advSearchPayload := `{
		"size": 10,
		"query": {
			"bool": {
				"must": [
					{"match_bool_prefix": {"service": "checkout"}},
					{"terms_set": {
						"service": {
							"terms": ["checkout-api", "billing-api"],
							"minimum_should_match_script": {"source": "Math.min(params.num_terms, 1)"}
						}
					}}
				]
			}
		},
		"aggs": {
			"sig_services": {
				"significant_terms": {"field": "service", "size": 5}
			},
			"comp_hist": {
				"composite": {
					"size": 1,
					"sources": [
						{"lat_bucket": {"histogram": {"field": "latency_ms", "interval": 20}}}
					]
				}
			},
			"lat_hist": {
				"histogram": {"field": "latency_ms", "interval": 20},
				"aggs": {
					"avg_lat": {"avg": {"field": "latency_ms"}},
					"cum_lat": {"cumulative_sum": {"buckets_path": "avg_lat"}},
					"deriv_lat": {"derivative": {"buckets_path": "avg_lat"}},
					"double_lat": {"bucket_script": {"buckets_path": {"v": "avg_lat"}, "script": "params.v * 2"}}
				}
			},
			"overall_lat_stats": {
				"stats_bucket": {"buckets_path": "lat_hist>avg_lat"}
			}
		}
	}`
	advResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(advSearchPayload))
	if err != nil || advResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(advResp.Body)
		t.Fatalf("POST /live_auto_index/_search (advanced DSL + aggs) failed: status=%v err=%v body=%s", advResp.StatusCode, err, string(b))
	}
	var advRes map[string]any
	_ = json.NewDecoder(advResp.Body).Decode(&advRes)
	_ = advResp.Body.Close()
	if advRes["hits"].(map[string]any)["total"].(map[string]any)["value"] != float64(1) {
		t.Fatalf("expected 1 hit for match_bool_prefix + terms_set on live Doris, got: %+v", advRes)
	}
	aggsMap, _ := advRes["aggregations"].(map[string]any)
	compHist, _ := aggsMap["comp_hist"].(map[string]any)
	afterKey, _ := compHist["after_key"].(map[string]any)
	if afterKey == nil || afterKey["lat_bucket"] == nil {
		t.Fatalf("expected composite after_key.lat_bucket on live Doris, got: %+v", compHist)
	}
	// Verify composite `after` pagination works with numeric histogram key on live Doris
	afterSearch := fmt.Sprintf(`{"size":0,"aggs":{"comp_hist":{"composite":{"size":5,"after":{"lat_bucket":%v},"sources":[{"lat_bucket":{"histogram":{"field":"latency_ms","interval":20}}}]}}}}`, afterKey["lat_bucket"])
	afterResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(afterSearch))
	if err != nil || afterResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(afterResp.Body)
		t.Fatalf("POST /live_auto_index/_search (composite after) failed: status=%v err=%v body=%s", afterResp.StatusCode, err, string(b))
	}
	_ = afterResp.Body.Close()

	// Verify ?filter_path=hits.hits._id and _field_caps on live Doris
	fpResp, err := http.Post(ts.URL+"/live_auto_index/_search?filter_path=hits.hits._id", "application/json", strings.NewReader(`{"query":{"match_all":{}}}`))
	if err != nil || fpResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search?filter_path failed: status=%v err=%v", fpResp.StatusCode, err)
	}
	var fpRes map[string]any
	_ = json.NewDecoder(fpResp.Body).Decode(&fpRes)
	_ = fpResp.Body.Close()
	if _, hasTook := fpRes["took"]; hasTook || fpRes["hits"] == nil {
		t.Fatalf("expected filter_path=hits.hits._id to strip took and retain hits, got: %+v", fpRes)
	}

	fcResp, err := http.Get(ts.URL + "/live_table_index/_field_caps?fields=*")
	if err != nil || fcResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /live_table_index/_field_caps failed: status=%v err=%v", fcResp.StatusCode, err)
	}
	_ = fcResp.Body.Close()

	// Verify /readyz, /metrics, and /_doris/slowlog against live Doris
	for _, ep := range []string{"/readyz", "/metrics", "/_doris/slowlog"} {
		epResp, err := http.Get(ts.URL + ep)
		if err != nil || epResp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s on live Doris failed: status=%v err=%v", ep, epResp.StatusCode, err)
		}
		_ = epResp.Body.Close()
	}

	// 7. Stateless _es_catalog Rehydration across a fresh Server instance
	srv2 := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{})
	srv2.SetAllowTestFixtureAuth(true)
	if err := srv2.BootstrapCatalog(context.Background()); err != nil {
		t.Fatalf("srv2.BootstrapCatalog failed: %v", err)
	}
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	resp, err = http.Get(ts2.URL + "/live_auto_index/_mapping")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /live_auto_index/_mapping on rehydrated server failed: status=%v err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// 8. Round-8 Live Doris Verification: extended_stats, string_stats, boxplot, percentile_ranks,
	// top_metrics, global, sampler, anonymous filters + other_bucket, moving_avg, serial_diff,
	// extended_stats_bucket, percentiles_bucket, and filtered write-alias rehydration
	r8AliasReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/_aliases", strings.NewReader(`{
		"actions": [
			{
				"add": {
					"index": "live_auto_index",
					"alias": "live_checkout_alias",
					"is_write_index": true,
					"filter": {"term": {"service": "checkout-api"}}
				}
			}
		]
	}`))
	r8AliasReq.Header.Set("Content-Type", "application/json")
	r8AliasResp, err := http.DefaultClient.Do(r8AliasReq)
	if err != nil || r8AliasResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_aliases (filtered alias) on live Doris failed: status=%v err=%v", r8AliasResp.StatusCode, err)
	}
	_ = r8AliasResp.Body.Close()

	// Index a second checkout-api document through the filtered write alias (total 3 docs in live_auto_index, 2 matching live_checkout_alias)
	aliasWriteReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/live_checkout_alias/_doc/auto-3?refresh=true",
		strings.NewReader(`{"service":"checkout-api","latency_ms":85,"ok":true}`))
	aliasWriteReq.Header.Set("Content-Type", "application/json")
	aliasWriteResp, err := http.DefaultClient.Do(aliasWriteReq)
	if err != nil || (aliasWriteResp.StatusCode != http.StatusOK && aliasWriteResp.StatusCode != http.StatusCreated) {
		t.Fatalf("PUT /live_checkout_alias/_doc/auto-3 via write alias failed: status=%v err=%v", aliasWriteResp.StatusCode, err)
	}
	_ = aliasWriteResp.Body.Close()

	// Verify filtered alias single-doc GET enforces the alias filter on live Doris (auto-2 is payment-api -> 404; auto-3 is checkout-api -> 200)
	filteredMissResp, err := http.Get(ts.URL + "/live_checkout_alias/_doc/auto-2")
	if err != nil || filteredMissResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected GET /live_checkout_alias/_doc/auto-2 (payment-api) to return 404, got status=%v err=%v", filteredMissResp.StatusCode, err)
	}
	_ = filteredMissResp.Body.Close()
	filteredHitResp, err := http.Get(ts.URL + "/live_checkout_alias/_doc/auto-3")
	if err != nil || filteredHitResp.StatusCode != http.StatusOK {
		t.Fatalf("expected GET /live_checkout_alias/_doc/auto-3 (checkout-api) to return 200, got status=%v err=%v", filteredHitResp.StatusCode, err)
	}
	_ = filteredHitResp.Body.Close()

	r8SearchBody := `{
		"size": 0,
		"query": {"term": {"latency_ms": 42}},
		"aggs": {
			"all_global": {
				"global": {},
				"aggs": {
					"ext_lat": {"extended_stats": {"field": "latency_ms", "sigma": 2.0}}
				}
			},
			"str_svc": {"string_stats": {"field": "service"}},
			"lat_box": {"boxplot": {"field": "latency_ms"}},
			"lat_ranks": {"percentile_ranks": {"field": "latency_ms", "values": [25, 100]}},
			"latest_lat": {
				"top_metrics": {
					"metrics": {"field": "latency_ms"},
					"sort": [{"latency_ms": "desc"}],
					"size": 1
				}
			},
			"anon_filters": {
				"filters": {
					"other_bucket": true,
					"filters": [
						{"term": {"service": "checkout-api"}}
					]
				}
			},
			"by_lat": {
				"histogram": {"field": "latency_ms", "interval": 20},
				"aggs": {
					"sum_lat": {"sum": {"field": "latency_ms"}},
					"sub_box": {"boxplot": {"field": "latency_ms"}},
					"sub_ranks": {"percentile_ranks": {"field": "latency_ms", "values": [50]}},
					"sub_str": {"string_stats": {"field": "service"}},
					"mov_lat": {"moving_avg": {"buckets_path": "sum_lat", "window": 2}},
					"mov_max": {"moving_fn": {"buckets_path": "sum_lat", "window": 2, "script": "MovingFunctions.max(values)"}},
					"diff_lat": {"serial_diff": {"buckets_path": "sum_lat", "lag": 1}},
					"norm_lat": {"normalize": {"buckets_path": "sum_lat", "method": "percent_of_sum"}},
					"sub_range": {
						"range": {
							"field": "latency_ms",
							"ranges": [{"key": "fast", "to": 50}, {"key": "slow", "from": 50}]
						}
					}
				}
			},
			"ext_bucket": {"extended_stats_bucket": {"buckets_path": "by_lat>sum_lat"}},
			"pct_bucket": {"percentiles_bucket": {"buckets_path": "by_lat>sum_lat", "percents": [50, 95]}}
		}
	}`
	r8Resp, err := http.Post(ts.URL+"/live_checkout_alias/_search", "application/json", strings.NewReader(r8SearchBody))
	if err != nil || r8Resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(r8Resp.Body)
		t.Fatalf("POST /live_checkout_alias/_search (Round-8/9/10 aggs) failed: status=%v err=%v body=%s", r8Resp.StatusCode, err, string(b))
	}
	var r8Res map[string]any
	_ = json.NewDecoder(r8Resp.Body).Decode(&r8Res)
	_ = r8Resp.Body.Close()

	if r8Res["hits"].(map[string]any)["total"].(map[string]any)["value"] != float64(1) {
		t.Fatalf("expected filtered alias live_checkout_alias with latency_ms=42 query to match 1 doc on live Doris, got: %+v", r8Res["hits"])
	}
	r8Aggs := r8Res["aggregations"].(map[string]any)
	allGlobal := r8Aggs["all_global"].(map[string]any)
	if allGlobal["doc_count"] != float64(2) {
		t.Fatalf("expected global agg on live_checkout_alias to escape query (1->2) while respecting alias filter (excluding payment-api doc), got: %+v", allGlobal)
	}
	extLat := allGlobal["ext_lat"].(map[string]any)
	if extLat["sum_of_squares"] == nil || extLat["sum_of_squares"].(float64) <= 0 {
		t.Fatalf("expected extended_stats sum_of_squares > 0 on live Doris, got: %+v", extLat)
	}
	if r8Aggs["str_svc"] == nil || r8Aggs["lat_box"] == nil || r8Aggs["lat_ranks"] == nil || r8Aggs["latest_lat"] == nil || r8Aggs["ext_bucket"] == nil || r8Aggs["pct_bucket"] == nil {
		t.Fatalf("missing Round-8/9/10 aggregations in live Doris response: %+v", r8Aggs)
	}

	// 12. Verify Round-10 & Round-11 DELETE /{alias} guards (single, comma-separated, wildcard -> 400),
	// _terms_enum (including case_insensitive=true), _explain, _ingest/pipeline/_simulate, and composite order="desc" on live Doris
	for _, aliasTarget := range []string{"live_checkout_alias", "live_checkout_alias,live_checkout_alias", "live_checkout_*"} {
		delAliasReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/"+aliasTarget, nil)
		delAliasResp, err := http.DefaultClient.Do(delAliasReq)
		if err != nil || delAliasResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected DELETE /%s to return 400 Bad Request, got status=%v err=%v", aliasTarget, delAliasResp.StatusCode, err)
		}
		_ = delAliasResp.Body.Close()
	}

	teResp, err := http.Post(ts.URL+"/live_checkout_alias/_terms_enum", "application/json", strings.NewReader(`{"field":"service","string":"CHECK","case_insensitive":true}`))
	if err != nil || teResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_checkout_alias/_terms_enum failed: status=%v err=%v", teResp.StatusCode, err)
	}
	_ = teResp.Body.Close()

	explDocResp, err := http.Post(ts.URL+"/live_checkout_alias/_explain/auto-3", "application/json", strings.NewReader(`{"query":{"term":{"service":"checkout-api"}}}`))
	if err != nil || explDocResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_checkout_alias/_explain/auto-3 failed: status=%v err=%v", explDocResp.StatusCode, err)
	}
	_ = explDocResp.Body.Close()

	simResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {"processors": [{"set": {"field": "env", "value": "prod"}}]},
		"docs": [{"_index": "live_auto_index", "_id": "sim-1", "_source": {"service": "checkout-api"}}]
	}`))
	if err != nil || simResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate failed: status=%v err=%v", simResp.StatusCode, err)
	}
	_ = simResp.Body.Close()

	compDescResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"size": 0,
		"aggs": {
			"comp_desc": {
				"composite": {
					"size": 1,
					"sources": [
						{"svc": {"terms": {"field": "service", "order": "desc"}}}
					]
				}
			}
		}
	}`))
	if err != nil || compDescResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (composite desc) failed: status=%v err=%v", compDescResp.StatusCode, err)
	}
	var compDescRes map[string]any
	_ = json.NewDecoder(compDescResp.Body).Decode(&compDescRes)
	_ = compDescResp.Body.Close()
	compDescAgg := compDescRes["aggregations"].(map[string]any)["comp_desc"].(map[string]any)
	compBuckets := compDescAgg["buckets"].([]any)
	if len(compBuckets) != 1 || compBuckets[0].(map[string]any)["key"].(map[string]any)["svc"] != "checkout-api" {
		t.Fatalf("expected first descending composite bucket on live Doris to be checkout-api (checkout-api > billing-api), got: %+v", compBuckets)
	}
	compPage2Resp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"size": 0,
		"aggs": {
			"comp_desc": {
				"composite": {
					"size": 1,
					"after": {"svc": "checkout-api"},
					"sources": [
						{"svc": {"terms": {"field": "service", "order": "desc"}}}
					]
				}
			}
		}
	}`))
	if err != nil || compPage2Resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (composite desc page 2) failed: status=%v err=%v", compPage2Resp.StatusCode, err)
	}
	var compPage2Res map[string]any
	_ = json.NewDecoder(compPage2Resp.Body).Decode(&compPage2Res)
	_ = compPage2Resp.Body.Close()
	compPage2Buckets := compPage2Res["aggregations"].(map[string]any)["comp_desc"].(map[string]any)["buckets"].([]any)
	if len(compPage2Buckets) != 1 || compPage2Buckets[0].(map[string]any)["key"].(map[string]any)["svc"] != "billing-api" {
		t.Fatalf("expected second descending composite bucket on live Doris to be billing-api, got: %+v", compPage2Buckets)
	}

	// 13. Verify Round-12 self-exclusion search (`live_auto_index,-live_auto_index` -> 0 hits),
	// ingest `drop` processor (`"result": "noop"`), extended ingest processors (`kv`, `urldecode`, `bytes`, `html_strip`, `dot_expander`),
	// and composite metric + pipeline sub-aggregations on live Doris.
	selfExclResp, err := http.Post(ts.URL+"/live_auto_index,-live_auto_index/_search", "application/json", strings.NewReader(`{"query":{"match_all":{}}}`))
	if err != nil || selfExclResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index,-live_auto_index/_search failed: status=%v err=%v", selfExclResp.StatusCode, err)
	}
	var selfExclRes map[string]any
	_ = json.NewDecoder(selfExclResp.Body).Decode(&selfExclRes)
	_ = selfExclResp.Body.Close()
	if selfExclRes["hits"].(map[string]any)["total"].(map[string]any)["value"] != float64(0) {
		t.Fatalf("expected 0 hits for self-excluded live_auto_index,-live_auto_index on live Doris, got: %+v", selfExclRes["hits"])
	}

	putDropPipeReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/_ingest/pipeline/live_drop_pipe", strings.NewReader(`{
		"processors": [
			{"drop": {"if": "ctx.service == 'drop-me'"}}
		]
	}`))
	putDropPipeReq.Header.Set("Content-Type", "application/json")
	putDropPipeResp, err := http.DefaultClient.Do(putDropPipeReq)
	if err != nil || putDropPipeResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /_ingest/pipeline/live_drop_pipe failed: status=%v err=%v", putDropPipeResp.StatusCode, err)
	}
	_ = putDropPipeResp.Body.Close()

	putDroppedDocReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/live_auto_index/_doc/dropped-99?pipeline=live_drop_pipe&refresh=true", strings.NewReader(`{"service":"drop-me","latency_ms":999}`))
	putDroppedDocReq.Header.Set("Content-Type", "application/json")
	putDroppedDocResp, err := http.DefaultClient.Do(putDroppedDocReq)
	if err != nil || putDroppedDocResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT dropped doc failed: status=%v err=%v", putDroppedDocResp.StatusCode, err)
	}
	var droppedDocRes map[string]any
	_ = json.NewDecoder(putDroppedDocResp.Body).Decode(&droppedDocRes)
	_ = putDroppedDocResp.Body.Close()
	if droppedDocRes["result"] != "noop" {
		t.Fatalf("expected dropped doc result=noop on live Doris, got: %+v", droppedDocRes)
	}

	simR12Resp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{"kv": {"field": "qs", "field_split": "&", "value_split": "=", "target_field": "parsed"}},
				{"urldecode": {"field": "parsed.msg"}},
				{"html_strip": {"field": "parsed.msg"}},
				{"bytes": {"field": "parsed.mem", "target_field": "mem_bytes"}}
			]
		},
		"docs": [{"_index": "live_auto_index", "_id": "sim-r12", "_source": {"qs": "msg=%3Cb%3Eok%3C%2Fb%3E&mem=1kb"}}]
	}`))
	if err != nil || simR12Resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R12 processors) failed: status=%v err=%v", simR12Resp.StatusCode, err)
	}
	_ = simR12Resp.Body.Close()

	// 14. Verify Round-13 features on live Doris:
	//   - `collapse.inner_hits` + `collapse.fields`
	//   - `dissect` ingest processor + `_simulate?verbose=true`
	//   - zero-downtime scalar-to-array promotion (`f__arr__<name>`) in live Doris
	collapseR13Resp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"sort": [{"latency_ms": "desc"}],
		"collapse": {
			"field": "service",
			"inner_hits": {
				"name": "by_svc",
				"size": 3,
				"sort": [{"latency_ms": "asc"}]
			}
		}
	}`))
	if err != nil || collapseR13Resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (collapse inner_hits) failed: status=%v err=%v", collapseR13Resp.StatusCode, err)
	}
	var collapseR13Res map[string]any
	_ = json.NewDecoder(collapseR13Resp.Body).Decode(&collapseR13Res)
	_ = collapseR13Resp.Body.Close()
	cHits := collapseR13Res["hits"].(map[string]any)["hits"].([]any)
	if len(cHits) == 0 {
		t.Fatalf("expected collapsed hits on live_auto_index, got 0")
	}
	firstCollapsed := cHits[0].(map[string]any)
	if _, hasFields := firstCollapsed["fields"].(map[string]any); !hasFields {
		t.Fatalf("expected collapse hit on live Doris to include fields map, got: %+v", firstCollapsed)
	}
	if _, hasIH := firstCollapsed["inner_hits"].(map[string]any); !hasIH {
		t.Fatalf("expected collapse hit on live Doris to include inner_hits, got: %+v", firstCollapsed)
	}

	simR13Resp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate?verbose=true", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{"dissect": {"field": "raw", "pattern": "%{ip} %{method} %{path}"}}
			]
		},
		"docs": [{"_index": "live_auto_index", "_id": "sim-r13", "_source": {"raw": "10.0.0.1 GET /health"}}]
	}`))
	if err != nil || simR13Resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate?verbose=true (R13 dissect) failed: status=%v err=%v", simR13Resp.StatusCode, err)
	}
	var simR13Res map[string]any
	_ = json.NewDecoder(simR13Resp.Body).Decode(&simR13Res)
	_ = simR13Resp.Body.Close()
	simR13Docs := simR13Res["docs"].([]any)
	if _, hasProcResults := simR13Docs[0].(map[string]any)["processor_results"].([]any); !hasProcResults {
		t.Fatalf("expected processor_results in verbose _simulate response, got: %+v", simR13Docs[0])
	}

	// 15. Verify Round-14 features on live Doris:
	//   - `collapse` + `search_after` keyset pagination on outer `_collapsed` subquery
	//   - `dissect` `/N` append ordering & reference-only keys (`%{*r1}=%{&r1}`) + array `convert`/`gsub`
	collapsePage2Resp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"size": 1,
		"sort": [{"service": "asc"}, {"latency_ms": "desc"}],
		"search_after": ["billing-api", 0],
		"collapse": {
			"field": "service",
			"inner_hits": {
				"name": "by_svc",
				"size": 3,
				"sort": [{"latency_ms": "asc"}]
			}
		}
	}`))
	if err != nil || collapsePage2Resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (collapse + search_after) failed: status=%v err=%v", collapsePage2Resp.StatusCode, err)
	}
	var collapsePage2Res map[string]any
	_ = json.NewDecoder(collapsePage2Resp.Body).Decode(&collapsePage2Res)
	_ = collapsePage2Resp.Body.Close()
	if len(collapsePage2Res["hits"].(map[string]any)["hits"].([]any)) == 0 {
		t.Fatalf("expected collapsed hits with search_after on live_auto_index, got 0")
	}

	simR14Resp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{"dissect": {"field": "raw", "pattern": "%{*k}=%{&k} %{+name/2} %{+name/1}", "append_separator": " "}},
				{"convert": {"field": "nums", "type": "integer"}}
			]
		},
		"docs": [{"_index": "live_auto_index", "_id": "sim-r14", "_source": {"raw": "env=prod Doe Jane", "nums": ["1", "2"]}}]
	}`))
	if err != nil || simR14Resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R14 dissect+array convert) failed: status=%v err=%v", simR14Resp.StatusCode, err)
	}
	_ = simR14Resp.Body.Close()

	// 16. Verify Round-15 features on live Doris:
	//   - `script_fields` + `_script` sort + `search_after` with `track_total_hits: true`
	//   - `composite` agg with `order: "desc"`
	//   - New ingest processors (`grok`, `csv`, `uri_parts`, `registered_domain`, `fingerprint`, `redact`)
	r15SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"size": 1,
		"track_total_hits": true,
		"script_fields": {
			"double_lat": {
				"script": {"source": "doc['latency_ms'].value * 2"}
			}
		},
		"sort": [{"latency_ms": {"order": "desc", "missing": "_last"}}],
		"search_after": [999999],
		"aggs": {
			"comp_svc_desc": {
				"composite": {
					"size": 5,
					"sources": [
						{"svc": {"terms": {"field": "service", "order": "desc"}}}
					]
				}
			}
		}
	}`))
	if err != nil || r15SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R15 script_fields + search_after + composite desc) failed: status=%v err=%v", r15SearchResp.StatusCode, err)
	}
	var r15SearchRes map[string]any
	_ = json.NewDecoder(r15SearchResp.Body).Decode(&r15SearchRes)
	_ = r15SearchResp.Body.Close()
	if len(r15SearchRes["hits"].(map[string]any)["hits"].([]any)) == 0 {
		t.Fatalf("expected R15 hits on live_auto_index, got 0")
	}

	simR15Resp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{"grok": {"field": "log", "patterns": ["%{IP:client_ip} %{WORD:method} %{URIPATHPARAM:uri}"]}},
				{"csv": {"field": "csv_row", "target_fields": ["col_a", "col_b"]}},
				{"uri_parts": {"field": "full_url", "target_field": "url_parsed"}},
				{"registered_domain": {"field": "fqdn", "target_field": "reg_dom"}},
				{"redact": {"field": "msg", "patterns": ["%{EMAILADDRESS:EMAIL}"]}},
				{"fingerprint": {"fields": ["client_ip", "method"], "target_field": "fp"}}
			]
		},
		"docs": [{
			"_index": "live_auto_index",
			"_id": "sim-r15",
			"_source": {
				"log": "10.0.0.1 GET /api/v1/items?limit=10",
				"csv_row": "alpha,beta",
				"full_url": "https://sub.example.co.uk:8443/path?x=1#frag",
				"fqdn": "api.sub.example.co.uk",
				"msg": "contact ops@example.com now"
			}
		}]
	}`))
	if err != nil || simR15Resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R15 processors) failed: status=%v err=%v", simR15Resp.StatusCode, err)
	}
	_ = simR15Resp.Body.Close()

	// 17. Verify Round-16 features on live Doris:
	//   - `script_score` with `boost` & `min_score`, Painless `while` loop + `Math.*` in `script_fields`, and `sum.script` SQL pushdown
	//   - `COMBINEDAPACHELOG` grok, per-group `redact` tokens, `csv` `trim: true`, and `bytes` IEC `mib`
	r16SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"query": {
			"script_score": {
				"query": {"match_all": {}},
				"script": {"source": "doc['latency_ms'].value * 2"},
				"min_score": 10,
				"boost": 1.5
			}
		},
		"script_fields": {
			"loop_check": {
				"script": "def i = 1; def acc = 0; while (i <= 3) { acc += i; i++; } return acc + Math.abs(-4);"
			}
		},
		"aggs": {
			"floor_lat_sum": {
				"sum": {
					"script": {"source": "Math.floor(doc['latency_ms'].value)"}
				}
			}
		}
	}`))
	if err != nil || r16SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R16 script_score + while + sum.script) failed: status=%v err=%v", r16SearchResp.StatusCode, err)
	}
	var r16SearchRes map[string]any
	_ = json.NewDecoder(r16SearchResp.Body).Decode(&r16SearchRes)
	_ = r16SearchResp.Body.Close()
	if len(r16SearchRes["hits"].(map[string]any)["hits"].([]any)) == 0 {
		t.Fatalf("expected R16 hits on live_auto_index, got 0")
	}

	simR16Resp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{"grok": {"field": "apache_log", "patterns": ["%{COMBINEDAPACHELOG}"]}},
				{"redact": {"field": "pii", "patterns": ["%{EMAILADDRESS:EMAIL}", "%{IPV4:IP}"]}},
				{"csv": {"field": "csv_line", "target_fields": ["c1", "c2"], "trim": true}},
				{"bytes": {"field": "mem", "target_field": "mem_b"}}
			]
		},
		"docs": [{
			"_index": "live_auto_index",
			"_id": "sim-r16",
			"_source": {
				"apache_log": "127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] \"GET /apache_pb.gif HTTP/1.0\" 200 2326 \"http://www.example.com/start.html\" \"Mozilla/4.08\"",
				"pii": "user bob@example.com from 192.168.1.10",
				"csv_line": "  hello , \"world\" ",
				"mem": "4mib"
			}
		}]
	}`))
	if err != nil || simR16Resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R16 processors) failed: status=%v err=%v", simR16Resp.StatusCode, err)
	}
	_ = simR16Resp.Body.Close()

	// 18. Round-17: Top-level min_score + runtime metric script aggs + /_explain parity + Painless casts/regex
	r17SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"min_score": 1.0,
		"query": {
			"script_score": {
				"query": {"match_all": {}},
				"script": {
					"source": "doc['latency_ms'].value * 2.0"
				}
			}
		},
		"aggs": {
			"complex_avg": {
				"avg": {
					"script": {
						"source": "int base = (int) doc['latency_ms'].value; return base * 2;"
					}
				}
			}
		}
	}`))
	if err != nil || r17SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R17 min_score + runtime avg script) failed: status=%v err=%v", r17SearchResp.StatusCode, err)
	}
	var r17SearchRes map[string]any
	_ = json.NewDecoder(r17SearchResp.Body).Decode(&r17SearchRes)
	_ = r17SearchResp.Body.Close()
	if len(r17SearchRes["hits"].(map[string]any)["hits"].([]any)) == 0 {
		t.Fatalf("expected R17 hits on live_auto_index, got 0")
	}

	// 19. Round-18: Polymorphic script cardinality/value_count + histogram.script + _update detect_noop & _source retrieval
	r18SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"size": 0,
		"aggs": {
			"svc_card": {
				"cardinality": {
					"script": "doc['service'].value"
				}
			},
			"lat_hist_script": {
				"histogram": {
					"script": "doc['latency_ms'].value * 2",
					"interval": 20
				}
			}
		}
	}`))
	if err != nil || r18SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R18 polymorphic script cardinality + histogram.script) failed: status=%v err=%v", r18SearchResp.StatusCode, err)
	}
	var r18SearchRes map[string]any
	_ = json.NewDecoder(r18SearchResp.Body).Decode(&r18SearchRes)
	_ = r18SearchResp.Body.Close()
	r18Aggs, _ := r18SearchRes["aggregations"].(map[string]any)
	if r18Aggs == nil || r18Aggs["svc_card"].(map[string]any)["value"] == float64(0) {
		t.Fatalf("expected non-zero R18 svc_card on live_auto_index, got %+v", r18Aggs)
	}

	r18UpdResp, err := http.Post(ts.URL+"/live_auto_index/_update/auto-1?refresh=true&_source=true", "application/json", strings.NewReader(`{
		"doc": {"service": "checkout"}
	}`))
	if err != nil || r18UpdResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_update/auto-1 (R18 detect_noop + _source) failed: status=%v err=%v", r18UpdResp.StatusCode, err)
	}
	var r18UpdRes map[string]any
	_ = json.NewDecoder(r18UpdResp.Body).Decode(&r18UpdRes)
	_ = r18UpdResp.Body.Close()
	if r18UpdRes["get"] == nil {
		t.Fatalf("expected R18 _update?_source=true to include get._source, got %+v", r18UpdRes)
	}

	// 20. Round-19: Polymorphic string script pushdown (.toLowerCase/.trim/CONCAT), _script sort search_after & missing, and terminate_after
	r19SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search?terminate_after=2", "application/json", strings.NewReader(`{
		"size": 1,
		"sort": [
			{"_script": {"type": "number", "script": "doc['latency_ms'].value * 2", "order": "asc", "missing": -1}},
			{"_id": "asc"}
		],
		"aggs": {
			"svc_norm": {
				"terms": {
					"script": "doc['service'].value.trim().toLowerCase()"
				}
			}
		}
	}`))
	if err != nil || r19SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R19 string script pushdown + _script sort + terminate_after) failed: status=%v err=%v", r19SearchResp.StatusCode, err)
	}
	var r19SearchRes map[string]any
	_ = json.NewDecoder(r19SearchResp.Body).Decode(&r19SearchRes)
	_ = r19SearchResp.Body.Close()
	r19Aggs, _ := r19SearchRes["aggregations"].(map[string]any)
	if r19Aggs == nil || len(r19Aggs["svc_norm"].(map[string]any)["buckets"].([]any)) == 0 {
		t.Fatalf("expected non-empty R19 svc_norm buckets on live_auto_index, got %+v", r19Aggs)
	}

	// 21. Round-20: _script sort SQL pushdown, track_scores: true, unary +/-/! query_string with boost, and top-level anonymous filters agg
	r20SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"track_scores": true,
		"query": {
			"query_string": {
				"query": "+service:checkout -service:nonexistent",
				"boost": 2.5
			}
		},
		"sort": [
			{"_script": {"type": "number", "script": "doc['latency_ms'].value * 3", "order": "desc"}}
		],
		"aggs": {
			"anon_f": {
				"filters": {
					"filters": [
						{"term": {"service": "checkout"}},
						{"term": {"service": "missing"}}
					]
				}
			}
		}
	}`))
	if err != nil || r20SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R20 track_scores + query_string + anonymous filters) failed: status=%v err=%v", r20SearchResp.StatusCode, err)
	}
	var r20SearchRes map[string]any
	_ = json.NewDecoder(r20SearchResp.Body).Decode(&r20SearchRes)
	_ = r20SearchResp.Body.Close()
	r20Hits := r20SearchRes["hits"].(map[string]any)["hits"].([]any)
	if len(r20Hits) == 0 || r20Hits[0].(map[string]any)["_score"] == nil {
		t.Fatalf("expected non-empty R20 hits with non-null _score when track_scores=true, got %+v", r20Hits)
	}
	r20Aggs, _ := r20SearchRes["aggregations"].(map[string]any)
	if r20Aggs == nil {
		t.Fatalf("expected R20 aggregations, got nil")
	}
	if _, ok := r20Aggs["anon_f"].(map[string]any)["buckets"].([]any); !ok {
		t.Fatalf("expected R20 anon_f.buckets array, got %T %+v", r20Aggs["anon_f"], r20Aggs["anon_f"])
	}

	// 22. Round-21: rescore, post_filter aggregation isolation, cumulative_cardinality, and GET _seq_no/_primary_term
	r21SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"query": {"match_all": {}},
		"post_filter": {"term": {"service": "checkout"}},
		"rescore": {
			"window_size": 10,
			"query": {
				"rescore_query": {"term": {"service": "checkout"}},
				"query_weight": 1.0,
				"rescore_query_weight": 3.0,
				"score_mode": "total"
			}
		},
		"aggs": {
			"by_lat": {
				"histogram": {"field": "latency_ms", "interval": 50},
				"aggs": {
					"svc_card": {"cardinality": {"field": "service"}},
					"cum_svc": {"cumulative_cardinality": {"buckets_path": "svc_card"}}
				}
			}
		}
	}`))
	if err != nil || r21SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R21 rescore + post_filter + cumulative_cardinality) failed: status=%v err=%v", r21SearchResp.StatusCode, err)
	}
	var r21SearchRes map[string]any
	_ = json.NewDecoder(r21SearchResp.Body).Decode(&r21SearchRes)
	_ = r21SearchResp.Body.Close()
	r21Hits := r21SearchRes["hits"].(map[string]any)["hits"].([]any)
	if len(r21Hits) == 0 || r21Hits[0].(map[string]any)["_score"].(float64) <= 1.0 {
		t.Fatalf("expected R21 rescored hits with _score > 1.0, got %+v", r21Hits)
	}
	r21GetResp, err := http.Get(ts.URL + "/live_auto_index/_doc/auto-1")
	if err != nil || r21GetResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /live_auto_index/_doc/auto-1 failed: status=%v err=%v", r21GetResp.StatusCode, err)
	}
	var r21GetRes map[string]any
	_ = json.NewDecoder(r21GetResp.Body).Decode(&r21GetRes)
	_ = r21GetResp.Body.Close()
	if r21GetRes["_seq_no"] == nil || r21GetRes["_primary_term"] != float64(1) {
		t.Fatalf("expected R21 GET response to include _seq_no and _primary_term=1, got %+v", r21GetRes)
	}

	// 23. Round-22: simple_query_string colon & unspaced operator handling, rescore before collapse, and pipeline agg over keyed filters
	r22SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"query": {
			"simple_query_string": {
				"fields": ["service"],
				"query": "checkout|payments"
			}
		},
		"collapse": {"field": "service"},
		"rescore": {
			"window_size": 10,
			"query": {
				"rescore_query": {"term": {"service": "checkout"}},
				"query_weight": 1.0,
				"rescore_query_weight": 2.0
			}
		},
		"aggs": {
			"by_svc_filters": {
				"filters": {
					"filters": {
						"co": {"term": {"service": "checkout"}}
					}
				},
				"aggs": {
					"lat_stats": {"stats": {"field": "latency_ms"}}
				}
			},
			"max_filter_lat": {
				"max_bucket": {"buckets_path": "by_svc_filters>lat_stats.max"}
			}
		}
	}`))
	if err != nil || r22SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R22 simple_query_string + rescore+collapse + keyed filters pipeline agg) failed: status=%v err=%v", r22SearchResp.StatusCode, err)
	}
	var r22SearchRes map[string]any
	_ = json.NewDecoder(r22SearchResp.Body).Decode(&r22SearchRes)
	_ = r22SearchResp.Body.Close()
	r22Hits := r22SearchRes["hits"].(map[string]any)["hits"].([]any)
	if len(r22Hits) == 0 {
		t.Fatalf("expected R22 collapsed hits on live_auto_index, got 0")
	}
	r22Aggs, _ := r22SearchRes["aggregations"].(map[string]any)
	if r22Aggs == nil || r22Aggs["max_filter_lat"] == nil {
		t.Fatalf("expected R22 max_filter_lat pipeline agg result, got %+v", r22Aggs)
	}

	// 24. Round-23: simple_query_string AND+OR+negation, Painless bitwise/Java11 script_fields, UTF-8 highlight, and statement-block bucket_script
	r23SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"query": {
			"simple_query_string": {
				"fields": ["service"],
				"query": "checkout | payments -forbidden",
				"default_operator": "AND"
			}
		},
		"highlight": {
			"number_of_fragments": 1,
			"fields": {
				"service": {}
			}
		},
		"script_fields": {
			"bw_shift": {"script": "64 >> 2 >> 1"},
			"j11_str":  {"script": "'  ok  '.strip().repeat(2)"}
		},
		"aggs": {
			"by_svc": {
				"terms": {"field": "service"},
				"aggs": {
					"lat_sum": {"sum": {"field": "latency_ms"}},
					"lat_sqrt": {
						"bucket_script": {
							"buckets_path": {"s": "lat_sum"},
							"script": "double v = params.s; return Math.round(Math.sqrt(v));"
						}
					}
				}
			}
		}
	}`))
	if err != nil || r23SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R23 simple_query_string + script_fields + highlight + bucket_script) failed: status=%v err=%v", r23SearchResp.StatusCode, err)
	}
	var r23SearchRes map[string]any
	_ = json.NewDecoder(r23SearchResp.Body).Decode(&r23SearchRes)
	_ = r23SearchResp.Body.Close()
	r23Hits := r23SearchRes["hits"].(map[string]any)["hits"].([]any)
	if len(r23Hits) == 0 {
		t.Fatalf("expected R23 hits on live_auto_index, got 0")
	}
	r23Fields, _ := r23Hits[0].(map[string]any)["fields"].(map[string]any)
	if r23Fields == nil || r23Fields["bw_shift"].([]any)[0] != float64(8) || r23Fields["j11_str"].([]any)[0] != "okok" {
		t.Fatalf("unexpected R23 script_fields on live_auto_index: %+v", r23Fields)
	}

	// 25. Round-24 through Round-28: enrich policy lifecycle, fuzzy edit-distance search, scripted_metric, and Painless Instant/Comparator/live _score
	r28UsersPutReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/live_users_r28/_doc/u1?refresh=true", strings.NewReader(`{"email":"alice@example.com","tier":"enterprise","region":"us-east"}`))
	r28UsersPutReq.Header.Set("Content-Type", "application/json")
	r28UsersPutResp, err := http.DefaultClient.Do(r28UsersPutReq)
	if err != nil || (r28UsersPutResp.StatusCode != http.StatusCreated && r28UsersPutResp.StatusCode != http.StatusOK) {
		t.Fatalf("PUT /live_users_r28/_doc/u1 failed: status=%v err=%v", r28UsersPutResp.StatusCode, err)
	}
	_ = r28UsersPutResp.Body.Close()

	r28PolPutReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/_enrich/policy/r28-users-pol", strings.NewReader(`{
		"match": {
			"indices": "live_users_r28",
			"match_field": "email",
			"enrich_fields": ["tier"]
		}
	}`))
	r28PolPutReq.Header.Set("Content-Type", "application/json")
	r28PolPutResp, err := http.DefaultClient.Do(r28PolPutReq)
	if err != nil || r28PolPutResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /_enrich/policy/r28-users-pol failed: status=%v err=%v", r28PolPutResp.StatusCode, err)
	}
	_ = r28PolPutResp.Body.Close()

	r28PolExecResp, err := http.Post(ts.URL+"/_enrich/policy/r28-users-pol/_execute", "application/json", strings.NewReader(`{}`))
	if err != nil || r28PolExecResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_enrich/policy/r28-users-pol/_execute failed: status=%v err=%v", r28PolExecResp.StatusCode, err)
	}
	_ = r28PolExecResp.Body.Close()

	r28SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{
					"enrich": {
						"policy_name": "r28-users-pol",
						"field": "user_email",
						"target_field": "account"
					}
				},
				{
					"community_id": {
						"source_ip": "10.0.0.1",
						"destination_ip": "10.0.0.2",
						"source_port": "443",
						"destination_port": "51234",
						"transport": "tcp",
						"target_field": "net.cid"
					}
				}
			]
		},
		"docs": [
			{"_index": "live_auto_index", "_id": "sim-1", "_source": {"user_email": "alice@example.com", "10.0.0.1": "10.0.0.1", "10.0.0.2": "10.0.0.2", "443": 443, "51234": 51234, "tcp": "tcp"}}
		]
	}`))
	if err != nil || r28SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R28 enrich + community_id) failed: status=%v err=%v", r28SimResp.StatusCode, err)
	}
	var r28SimRes map[string]any
	_ = json.NewDecoder(r28SimResp.Body).Decode(&r28SimRes)
	_ = r28SimResp.Body.Close()
	r28SimDoc := r28SimRes["docs"].([]any)[0].(map[string]any)["doc"].(map[string]any)["_source"].(map[string]any)
	r28Acc, _ := r28SimDoc["account"].(map[string]any)
	if r28Acc == nil || r28Acc["tier"] != "enterprise" || r28Acc["region"] != nil {
		t.Fatalf("expected R28 enrich account.tier=enterprise without unrequested region, got %+v", r28Acc)
	}

	r28SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"query": {
			"fuzzy": {
				"service": {
					"value": "checkouX",
					"fuzziness": 1
				}
			}
		},
		"script_fields": {
			"live_score": {"script": "_score * 2"},
			"epoch_sec":  {"script": "Instant.ofEpochMilli(1700000000000L).getEpochSecond()"},
			"sorted_arr": {"script": "def a = [3, 1, 2]; a.sort(Comparator.naturalOrder()); return a;"}
		},
		"aggs": {
			"custom_sm": {
				"scripted_metric": {
					"init_script": "state.sum = 0; state.cnt = 0;",
					"map_script": "state.sum += doc['latency_ms'].value; state.cnt += 1;",
					"combine_script": "return ['sum': state.sum, 'cnt': state.cnt];",
					"reduce_script": "double s = 0; int c = 0; for (st in states) { s += st.sum; c += st.cnt; } return ['total': s, 'count': c];"
				}
			}
		}
	}`))
	if err != nil || r28SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R24-R28 fuzzy + scripted_metric + Painless) failed: status=%v err=%v", r28SearchResp.StatusCode, err)
	}
	var r28SearchRes map[string]any
	_ = json.NewDecoder(r28SearchResp.Body).Decode(&r28SearchRes)
	_ = r28SearchResp.Body.Close()
	r28Hits := r28SearchRes["hits"].(map[string]any)["hits"].([]any)
	if len(r28Hits) == 0 {
		t.Fatalf("expected R28 fuzzy search hits on live_auto_index, got 0")
	}
	r28Fields, _ := r28Hits[0].(map[string]any)["fields"].(map[string]any)
	if r28Fields == nil || r28Fields["epoch_sec"].([]any)[0] != float64(1700000000) {
		t.Fatalf("unexpected R28 script_fields on live_auto_index: %+v", r28Fields)
	}
	r28SmVal, _ := r28SearchRes["aggregations"].(map[string]any)["custom_sm"].(map[string]any)["value"].(map[string]any)
	if r28SmVal == nil || r28SmVal["count"].(float64) < 1 {
		t.Fatalf("unexpected R28 scripted_metric value: %+v", r28SmVal)
	}

	// 26. Round-29: Lucene field:[* TO *] / *:* exists, ids boost, date_histogram -> terms -> cumulative_sum + bucket_sort, foreach+script ingest, and Painless generic types / shift compound assignments
	r29SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{
					"foreach": {
						"field": "tags",
						"processor": {
							"script": {
								"source": "ctx._ingest._value.processed = true;"
							}
						}
					}
				}
			]
		},
		"docs": [
			{"_index": "live_auto_index", "_id": "r29-1", "_source": {"tags": [{"k": "a"}, {"k": "b"}]}}
		]
	}`))
	if err != nil || r29SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R29 foreach+script) failed: status=%v err=%v", r29SimResp.StatusCode, err)
	}
	var r29SimRes map[string]any
	_ = json.NewDecoder(r29SimResp.Body).Decode(&r29SimRes)
	_ = r29SimResp.Body.Close()
	r29Tags := r29SimRes["docs"].([]any)[0].(map[string]any)["doc"].(map[string]any)["_source"].(map[string]any)["tags"].([]any)
	if r29Tags[0].(map[string]any)["processed"] != true || r29Tags[1].(map[string]any)["processed"] != true {
		t.Fatalf("expected R29 foreach+script in-place mutation on tags, got %+v", r29Tags)
	}

	r29SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"query": {
			"bool": {
				"must": [
					{"query_string": {"query": "latency_ms:[* TO *] AND *:*"}},
					{"ids": {"values": ["auto-1", "auto-2", "auto-3"], "boost": 2.5}}
				]
			}
		},
		"script_fields": {
			"shift_and_generic": {
				"script": "List<String> items = ['x', 'y']; int x = 3; x <<= 2; String label; label = items.get(0) + ':' + x; return label;"
			}
		},
		"aggs": {
			"by_day": {
				"date_histogram": {
					"field": "created_at",
					"calendar_interval": "1d"
				},
				"aggs": {
					"by_svc": {
						"terms": {
							"field": "service",
							"order": {"_key": "asc"}
						},
						"aggs": {
							"sum_lat": {"sum": {"field": "latency_ms"}},
							"cum_lat": {"cumulative_sum": {"buckets_path": "sum_lat"}},
							"page": {"bucket_sort": {"from": 0, "size": 5}}
						}
					}
				}
			}
		}
	}`))
	if err != nil || r29SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R29) failed: status=%v err=%v", r29SearchResp.StatusCode, err)
	}
	var r29SearchRes map[string]any
	_ = json.NewDecoder(r29SearchResp.Body).Decode(&r29SearchRes)
	_ = r29SearchResp.Body.Close()
	r29Hits := r29SearchRes["hits"].(map[string]any)["hits"].([]any)
	if len(r29Hits) == 0 {
		t.Fatalf("expected R29 search hits on live_auto_index, got 0")
	}
	r29Fields, _ := r29Hits[0].(map[string]any)["fields"].(map[string]any)
	if r29Fields == nil || r29Fields["shift_and_generic"].([]any)[0] != "x:12" {
		t.Fatalf("expected R29 script_fields shift_and_generic='x:12', got %+v", r29Fields)
	}

	// 27. Round-30 E2E: top_hits _score when size:0, Painless ! precedence & $ identifiers, and _clone endpoint
	r30SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate?verbose=true", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{
					"script": {
						"source": "def list = ['r30']; ctx._source.tags = list; list.add('ok'); ctx._source.$schema = 'v1'; if (!ctx._source.flag == true) { ctx._source.verified = true; }"
					}
				}
			]
		},
		"docs": [
			{"_index": "live_auto_index", "_id": "r30-1", "_source": {"flag": false}}
		]
	}`))
	if err != nil || r30SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R30) failed: status=%v err=%v", r30SimResp.StatusCode, err)
	}
	var r30SimRes map[string]any
	_ = json.NewDecoder(r30SimResp.Body).Decode(&r30SimRes)
	_ = r30SimResp.Body.Close()
	r30ProcRes := r30SimRes["docs"].([]any)[0].(map[string]any)["processor_results"].([]any)[0].(map[string]any)
	r30Doc := r30ProcRes["doc"].(map[string]any)["_source"].(map[string]any)
	if r30Doc["verified"] != true || r30Doc["$schema"] != "v1" || len(r30Doc["tags"].([]any)) != 2 {
		t.Fatalf("unexpected R30 simulated doc: %+v", r30Doc)
	}

	r30THResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"size": 0,
		"query": {
			"bool": {
				"should": [
					{"ids": {"values": ["auto-1"], "boost": 4.0}},
					{"ids": {"values": ["auto-2"], "boost": 1.0}}
				]
			}
		},
		"aggs": {
			"top_1": {
				"top_hits": {"size": 1}
			}
		}
	}`))
	if err != nil || r30THResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R30 top_hits size:0) failed: status=%v err=%v", r30THResp.StatusCode, err)
	}
	var r30THRes map[string]any
	_ = json.NewDecoder(r30THResp.Body).Decode(&r30THRes)
	_ = r30THResp.Body.Close()
	r30TopHitsEnv := r30THRes["aggregations"].(map[string]any)["top_1"].(map[string]any)["hits"].(map[string]any)
	r30TopHit := r30TopHitsEnv["hits"].([]any)[0].(map[string]any)
	if r30TopHitsEnv["max_score"] != 4.0 || r30TopHit["_id"] != "auto-1" || r30TopHit["_score"] != 4.0 {
		t.Fatalf("expected R30 top_hits size:0 max_score=4.0 hit[0] _id='auto-1' _score=4.0, got env=%+v hit=%+v", r30TopHitsEnv, r30TopHit)
	}

	r30CloneResp, err := http.Post(ts.URL+"/live_auto_index/_clone/live_auto_index_cloned", "application/json", strings.NewReader(`{}`))
	if err != nil || r30CloneResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_clone/live_auto_index_cloned failed: status=%v err=%v", r30CloneResp.StatusCode, err)
	}
	_ = r30CloneResp.Body.Close()

	// =========================================================================
	// Round-31 Live Doris E2E Verification:
	// 1. typed_keys=true & rest_total_hits_as_int=true on _search
	// 2. _explain with script_score & boost/min_score
	// 3. _validate/query rejecting invalid pipeline agg buckets_path
	// 4. Ingest _simulate preserving ctx.op field & merging dissect target_field
	// =========================================================================
	r31SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search?typed_keys=true&rest_total_hits_as_int=true", "application/json", strings.NewReader(`{
		"size": 0,
		"aggs": {
			"by_cat": {"terms": {"field": "category.keyword"}}
		}
	}`))
	if err != nil || r31SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search?typed_keys=true&rest_total_hits_as_int=true failed: status=%v err=%v", r31SearchResp.StatusCode, err)
	}
	var r31SearchRes map[string]any
	_ = json.NewDecoder(r31SearchResp.Body).Decode(&r31SearchRes)
	_ = r31SearchResp.Body.Close()
	if _, isFloat := r31SearchRes["hits"].(map[string]any)["total"].(float64); !isFloat {
		t.Fatalf("expected integer total hits when rest_total_hits_as_int=true, got %T (%v)", r31SearchRes["hits"].(map[string]any)["total"], r31SearchRes["hits"].(map[string]any)["total"])
	}
	if _, ok := r31SearchRes["aggregations"].(map[string]any)["sterms#by_cat"]; !ok {
		t.Fatalf("expected typed_keys sterms#by_cat key in aggregations: %+v", r31SearchRes["aggregations"])
	}

	r31ValResp, err := http.Post(ts.URL+"/live_auto_index/_validate/query?explain=true", "application/json", strings.NewReader(`{
		"aggs": {
			"bad_deriv": {"derivative": {"buckets_path": "nonexistent_hist>count"}}
		}
	}`))
	if err != nil || r31ValResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_validate/query failed: status=%v err=%v", r31ValResp.StatusCode, err)
	}
	var r31ValRes map[string]any
	_ = json.NewDecoder(r31ValResp.Body).Decode(&r31ValRes)
	_ = r31ValResp.Body.Close()
	if r31ValRes["valid"] != false {
		t.Fatalf("expected valid:false for invalid pipeline agg in _validate/query, got %+v", r31ValRes)
	}

	r31SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{"script": {"source": "if (ctx.op == 'custom_op') { ctx.op = 'index'; } ctx.r31_ok = ('x' == 'y') ? 'no' : 'yes'"}},
				{"set": {"field": "parsed.existing", "value": "keep"}},
				{"dissect": {"field": "line", "pattern": "%{a}-%{b}", "target_field": "parsed"}}
			]
		},
		"docs": [
			{"_index": "live_auto_index", "_id": "r31-sim-1", "_source": {"op": "custom_op", "line": "foo-bar"}}
		]
	}`))
	if err != nil || r31SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R31) failed: status=%v err=%v", r31SimResp.StatusCode, err)
	}
	var r31SimRes map[string]any
	_ = json.NewDecoder(r31SimResp.Body).Decode(&r31SimRes)
	_ = r31SimResp.Body.Close()
	r31SimDoc := r31SimRes["docs"].([]any)[0].(map[string]any)["doc"].(map[string]any)["_source"].(map[string]any)
	r31Parsed, _ := r31SimDoc["parsed"].(map[string]any)
	if r31SimDoc["op"] != "index" || r31SimDoc["r31_ok"] != "yes" || r31Parsed["existing"] != "keep" || r31Parsed["a"] != "foo" {
		t.Fatalf("unexpected R31 simulated doc: %+v", r31SimDoc)
	}

	// =========================================================================
	// Round-32 Live Doris E2E Verification:
	// 1. sampler & diversified_sampler aggregations
	// 2. Painless try/catch, .stream() pipeline, List.replaceAll, and hex/binary literals in _ingest/pipeline/_simulate
	// 3. _update validation of empty {} and noop detection on {"doc": {}}
	// =========================================================================
	r32SampResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"size": 0,
		"aggs": {
			"samp": {
				"sampler": {"shard_size": 1},
				"aggs": {
					"top_c": {"terms": {"field": "category.keyword"}}
				}
			}
		}
	}`))
	if err != nil || r32SampResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R32 sampler) failed: status=%v err=%v", r32SampResp.StatusCode, err)
	}
	var r32SampRes map[string]any
	_ = json.NewDecoder(r32SampResp.Body).Decode(&r32SampRes)
	_ = r32SampResp.Body.Close()
	if r32SampRes["aggregations"].(map[string]any)["samp"].(map[string]any)["doc_count"] != float64(1) {
		t.Fatalf("expected sampler shard_size:1 doc_count=1, got %+v", r32SampRes["aggregations"])
	}

	r32SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{
					"script": {
						"source": "int a = 0x10, b = 0b101; try { Integer.parseInt('bad'); } catch (Exception e) { ctx.caught = true; } ctx.tags.replaceAll(x -> x.toUpperCase()); ctx.sum = ctx.nums.stream().filter(n -> n > 1).map(n -> n * 2).sum() + a + b;"
					}
				}
			]
		},
		"docs": [
			{"_index": "live_auto_index", "_id": "r32-sim-1", "_source": {"tags": ["x", "y"], "nums": [1, 2, 3]}}
		]
	}`))
	if err != nil || r32SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R32) failed: status=%v err=%v", r32SimResp.StatusCode, err)
	}
	var r32SimRes map[string]any
	_ = json.NewDecoder(r32SimResp.Body).Decode(&r32SimRes)
	_ = r32SimResp.Body.Close()
	r32SimDoc := r32SimRes["docs"].([]any)[0].(map[string]any)["doc"].(map[string]any)["_source"].(map[string]any)
	if r32SimDoc["caught"] != true || r32SimDoc["sum"] != float64(31) {
		t.Fatalf("unexpected R32 simulated doc: %+v", r32SimDoc)
	}

	// =========================================================================
	// Round-33 Live Doris E2E Verification:
	// 1. Search suggest API (term, phrase, completion) and track_scores: true
	// 2. Painless Elvis (?:), regex (=~ / ==~), Collectors.joining, and ingest sort/redact/fingerprint in _simulate
	// =========================================================================
	r33SugResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"size": 1,
		"track_scores": true,
		"sort": [{"latency_ms": "desc"}],
		"suggest": {
			"text": "electrnics",
			"cat_sug": {
				"term": {"field": "category"}
			}
		}
	}`))
	if err != nil || r33SugResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R33 suggest) failed: status=%v err=%v", r33SugResp.StatusCode, err)
	}
	var r33SugRes map[string]any
	_ = json.NewDecoder(r33SugResp.Body).Decode(&r33SugRes)
	_ = r33SugResp.Body.Close()
	if r33SugRes["suggest"] == nil {
		t.Fatalf("expected suggest block in R33 search response, got %+v", r33SugRes)
	}

	r33SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{
					"script": {
						"source": "ctx.fallback = ctx.missing ?: 'ok'; ctx.re_ok = (ctx.code ==~ /^[A-Z]+-\\d+$/); ctx.joined = ctx.tags.stream().collect(Collectors.joining(','));"
					}
				},
				{"sort": {"field": "tags", "order": "desc"}},
				{"redact": {"field": "secret", "patterns": ["\\d{4}"]}},
				{"fingerprint": {"fields": ["code"], "target_field": "fp"}}
			]
		},
		"docs": [
			{"_index": "live_auto_index", "_id": "r33-sim-1", "_source": {"code": "ORD-99", "tags": ["a", "b"], "secret": "pin 1234"}}
		]
	}`))
	if err != nil || r33SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R33) failed: status=%v err=%v", r33SimResp.StatusCode, err)
	}
	var r33SimRes map[string]any
	_ = json.NewDecoder(r33SimResp.Body).Decode(&r33SimRes)
	_ = r33SimResp.Body.Close()
	r33SimDoc := r33SimRes["docs"].([]any)[0].(map[string]any)["doc"].(map[string]any)["_source"].(map[string]any)
	if r33SimDoc["fallback"] != "ok" || r33SimDoc["re_ok"] != true || r33SimDoc["joined"] != "a,b" || r33SimDoc["secret"] != "pin <REDACTED>" || r33SimDoc["fp"] == nil {
		t.Fatalf("unexpected R33 simulated doc: %+v", r33SimDoc)
	}

	// =========================================================================
	// Round-34 Live Doris E2E Verification:
	// 1. typed_keys on significant_text, diversified_sampler, histogram + case_insensitive terms query
	// 2. Painless boolean bitwise (&, |, ^), flatMap, fingerprint MD5, array redact, and uri_parts/kv in _simulate
	// =========================================================================
	r34AggResp, err := http.Post(ts.URL+"/live_auto_index/_search?typed_keys=true", "application/json", strings.NewReader(`{
		"size": 0,
		"query": {
			"terms": {
				"service": ["CHECKOUT-API", "BILLING-API"],
				"case_insensitive": true
			}
		},
		"aggs": {
			"sig_srv": {
				"significant_text": {
					"field": "service",
					"min_doc_count": 1
				}
			},
			"dsamp": {
				"diversified_sampler": {
					"shard_size": 2,
					"field": "service"
				}
			},
			"lat_h": {
				"histogram": {
					"field": "latency_ms",
					"interval": 20
				}
			}
		}
	}`))
	if err != nil || r34AggResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search?typed_keys=true (R34) failed: status=%v err=%v", r34AggResp.StatusCode, err)
	}
	var r34AggRes map[string]any
	_ = json.NewDecoder(r34AggResp.Body).Decode(&r34AggRes)
	_ = r34AggResp.Body.Close()
	r34Aggs, _ := r34AggRes["aggregations"].(map[string]any)
	if r34Aggs["significant_text#sig_srv"] == nil || r34Aggs["diversified_sampler#dsamp"] == nil || r34Aggs["histogram#lat_h"] == nil {
		t.Fatalf("expected significant_text#sig_srv, diversified_sampler#dsamp, and histogram#lat_h in R34 typed_keys response, got %+v", r34Aggs)
	}

	r34SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{
					"script": {
						"source": "ctx.bw_ok = (ctx.a == 1 & ctx.b == 2) & !(false & false); ctx.flat = [[1, 2], [3]].stream().flatMap(x -> x.stream()).collect(Collectors.toList());"
					}
				},
				{"fingerprint": {"fields": ["raw"], "target_field": "fp_md5", "method": "MD5"}},
				{"redact": {"field": "notes", "patterns": ["%{EMAILADDRESS:EMAIL}"]}},
				{"uri_parts": {"field": "url", "target_field": "parsed_url"}},
				{"kv": {"field": "kv_raw", "field_split": "&", "value_split": "=", "exclude_keys": ["secret"], "prefix": "q_"}}
			]
		},
		"docs": [
			{"_index": "live_auto_index", "_id": "r34-sim-1", "_source": {"a": 1, "b": 2, "raw": "item123", "notes": ["mail ops@example.com"], "url": "https://example.com:8443/app/index.html?x=1#top", "kv_raw": "a=1&secret=xyz"}}
		]
	}`))
	if err != nil || r34SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R34) failed: status=%v err=%v", r34SimResp.StatusCode, err)
	}
	var r34SimRes map[string]any
	_ = json.NewDecoder(r34SimResp.Body).Decode(&r34SimRes)
	_ = r34SimResp.Body.Close()
	r34SimDoc := r34SimRes["docs"].([]any)[0].(map[string]any)["doc"].(map[string]any)["_source"].(map[string]any)
	if r34SimDoc["bw_ok"] != true || len(r34SimDoc["fp_md5"].(string)) != 32 || r34SimDoc["q_a"] != "1" || r34SimDoc["q_secret"] != nil {
		t.Fatalf("unexpected R34 simulated doc: %+v", r34SimDoc)
	}

	// =========================================================================
	// Round-35 Live Doris E2E Verification:
	// 1. Named/boosted queries + function_score.random_score + string case_insensitive
	// 2. Painless Map.replace / Map.replaceAll, block lambdas, forEach early return, and _simulate _ingest.timestamp preservation
	// =========================================================================
	r35SearchResp, err := http.Post(ts.URL+"/live_auto_index/_search", "application/json", strings.NewReader(`{
		"query": {
			"function_score": {
				"query": {
					"term": {
						"service": {
							"value": "CHECKOUT-API",
							"case_insensitive": "true",
							"_name": "ci_service"
						},
						"_name": "outer_term",
						"boost": 1.5
					}
				},
				"random_score": {
					"seed": 42,
					"field": "_seq_no"
				}
			}
		}
	}`))
	if err != nil || r35SearchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /live_auto_index/_search (R35) failed: status=%v err=%v", r35SearchResp.StatusCode, err)
	}
	var r35SearchRes map[string]any
	_ = json.NewDecoder(r35SearchResp.Body).Decode(&r35SearchRes)
	_ = r35SearchResp.Body.Close()
	r35Hits := r35SearchRes["hits"].(map[string]any)["hits"].([]any)
	if len(r35Hits) == 0 {
		t.Fatalf("expected non-empty hits in R35 random_score + case_insensitive search")
	}

	r35SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate?verbose=true", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{
					"script": {
						"source": "if (ctx.op == null) { ctx.scores.replace('a', 15); ctx.scores.replaceAll((k, v) -> v * 2); } def s = 0; ctx.nums.forEach(n -> { if (n == 2) { return; } s += n; }); ctx.sum = s; ctx.nums.removeIf(n -> { def ev = n % 2 == 0; return ev; });"
					}
				},
				{
					"set": {
						"field": "copied_ts",
						"value": "{{_ingest.timestamp}}"
					}
				}
			]
		},
		"docs": [
			{
				"_index": "live_auto_index",
				"_id": "r35-sim-1",
				"_ingest": {"timestamp": "2025-05-05T00:00:00Z"},
				"_source": {"scores": {"a": 10, "b": 5}, "nums": [1, 2, 3]}
			}
		]
	}`))
	if err != nil || r35SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R35) failed: status=%v err=%v", r35SimResp.StatusCode, err)
	}
	var r35SimRes map[string]any
	_ = json.NewDecoder(r35SimResp.Body).Decode(&r35SimRes)
	_ = r35SimResp.Body.Close()
	r35Procs := r35SimRes["docs"].([]any)[0].(map[string]any)["processor_results"].([]any)
	r35SimDoc := r35Procs[len(r35Procs)-1].(map[string]any)["doc"].(map[string]any)["_source"].(map[string]any)
	if r35SimDoc["copied_ts"] != "2025-05-05T00:00:00Z" || r35SimDoc["sum"].(float64) != 4 || len(r35SimDoc["nums"].([]any)) != 2 {
		t.Fatalf("unexpected R35 simulated doc: %+v", r35SimDoc)
	}

	// Step 29: Round-36 Red-Team & Coverage Hardening E2E Checks
	r36SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{"split": {"field": "arr_lines", "separator": ","}},
				{"kv": {"field": "kv_arr", "field_split": " ", "value_split": "=", "target_field": "kv_out"}},
				{"grok": {"field": "pair_msg", "patterns": ["%{WORD:tok}-%{WORD:tok}"]}},
				{"script": {"source": "def sub = ctx.kv_out; sub.extra = +.5 + -.5 + 1; if (ctx.missing_flag ?: true) { ctx.elvis_ok = true; }"}}
			]
		},
		"docs": [
			{
				"_index": "live_auto_index",
				"_id": "r36-sim-1",
				"_source": {
					"arr_lines": ["x,y", "z"],
					"kv_arr": ["a=1 b=2", "a=3"],
					"kv_out": "overwrite_me",
					"pair_msg": "foo-bar"
				}
			}
		]
	}`))
	if err != nil || r36SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R36) failed: status=%v err=%v", r36SimResp.StatusCode, err)
	}
	var r36SimRes map[string]any
	_ = json.NewDecoder(r36SimResp.Body).Decode(&r36SimRes)
	_ = r36SimResp.Body.Close()
	r36SimDoc := r36SimRes["docs"].([]any)[0].(map[string]any)["doc"].(map[string]any)["_source"].(map[string]any)
	if len(r36SimDoc["arr_lines"].([]any)) != 3 || len(r36SimDoc["tok"].([]any)) != 2 || r36SimDoc["elvis_ok"] != true {
		t.Fatalf("unexpected R36 simulated doc: %+v", r36SimDoc)
	}

	// Step 30: Round-37 Red-Team & Coverage Hardening E2E Checks
	r37SimResp, err := http.Post(ts.URL+"/_ingest/pipeline/_simulate", "application/json", strings.NewReader(`{
		"pipeline": {
			"processors": [
				{"dedup": {"field": "tags", "target_field": "unique_tags"}},
				{"compact": {"field": "meta"}},
				{"script": {"source": "int bump(int v) { return v + 10; } ctx.bumped = bump(5); def p = /^([a-z]+)-(\\d+)$/; def m = p.matcher(ctx.code); if (m.matches()) { ctx.prefix = m.group(1); } ctx.has_now = (ctx._now != null);"}}
			]
		},
		"docs": [
			{
				"_index": "live_auto_index",
				"_id": "r37-sim-1",
				"_source": {
					"tags": ["a", "b", "a"],
					"meta": {"keep": "ok", "drop_null": null, "drop_empty": ""},
					"code": "ord-99"
				}
			}
		]
	}`))
	if err != nil || r37SimResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /_ingest/pipeline/_simulate (R37) failed: status=%v err=%v", r37SimResp.StatusCode, err)
	}
	var r37SimRes map[string]any
	_ = json.NewDecoder(r37SimResp.Body).Decode(&r37SimRes)
	_ = r37SimResp.Body.Close()
	r37SimDoc := r37SimRes["docs"].([]any)[0].(map[string]any)["doc"].(map[string]any)["_source"].(map[string]any)
	if len(r37SimDoc["unique_tags"].([]any)) != 2 || r37SimDoc["bumped"].(float64) != 15 || r37SimDoc["prefix"] != "ord" || r37SimDoc["has_now"] != true {
		t.Fatalf("unexpected R37 simulated doc: %+v", r37SimDoc)
	}

	// Step 31: Round-62 Live Doris 4.1.3 Dialect & Nereids Parity Subtests (F10)
	doR62Req := func(st *testing.T, method, path, body string) (int, []byte) {
		st.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, reqErr := http.NewRequest(method, ts.URL+path, rdr)
		if reqErr != nil {
			st.Fatalf("%s %s request build error: %v", method, path, reqErr)
		}
		if body != "" {
			if strings.Contains(path, "/_bulk") {
				req.Header.Set("Content-Type", "application/x-ndjson")
			} else {
				req.Header.Set("Content-Type", "application/json")
			}
		}
		res, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			st.Fatalf("%s %s transport error: %v", method, path, doErr)
		}
		raw, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		return res.StatusCode, raw
	}

	t.Run("Round62_GroupedExactQuantiles_Percentiles_Boxplot_MAD", func(st *testing.T) {
		code, raw := doR62Req(st, http.MethodPut, "/r62_quantiles", `{
			"mappings": {
				"properties": {
					"grp": {"type": "keyword"},
					"latency": {"type": "double"}
				}
			}
		}`)
		if code != http.StatusOK {
			st.Fatalf("PUT /r62_quantiles failed: status=%d body=%s", code, string(raw))
		}
		bulk := strings.Join([]string{
			`{"index":{"_index":"r62_quantiles","_id":"1"}}`,
			`{"grp":"alpha","latency":10.0}`,
			`{"index":{"_index":"r62_quantiles","_id":"2"}}`,
			`{"grp":"alpha","latency":20.0}`,
			`{"index":{"_index":"r62_quantiles","_id":"3"}}`,
			`{"grp":"alpha","latency":30.0}`,
			`{"index":{"_index":"r62_quantiles","_id":"4"}}`,
			`{"grp":"beta","latency":100.0}`,
			"",
		}, "\n")
		if bCode, bRaw := doR62Req(st, http.MethodPost, "/_bulk?refresh=true", bulk); bCode != http.StatusOK {
			st.Fatalf("POST /_bulk r62_quantiles failed: status=%d body=%s", bCode, string(bRaw))
		}
		sCode, sRaw := doR62Req(st, http.MethodPost, "/r62_quantiles/_search", `{
			"size": 0,
			"aggs": {
				"by_grp": {
					"terms": {"field": "grp"},
					"aggs": {
						"p_lat": {"percentiles": {"field": "latency", "percents": [50, 95]}},
						"box_lat": {"boxplot": {"field": "latency"}},
						"mad_lat": {"median_absolute_deviation": {"field": "latency"}}
					}
				}
			}
		}`)
		if sCode != http.StatusOK {
			st.Fatalf("grouped quantiles _search failed: status=%d body=%s", sCode, string(sRaw))
		}
		var sRes map[string]any
		if err := json.Unmarshal(sRaw, &sRes); err != nil {
			st.Fatalf("unmarshal grouped quantiles response: %v", err)
		}
		buckets := sRes["aggregations"].(map[string]any)["by_grp"].(map[string]any)["buckets"].([]any)
		if len(buckets) != 2 {
			st.Fatalf("expected 2 group buckets, got %d: %s", len(buckets), string(sRaw))
		}
		b0 := buckets[0].(map[string]any)
		if b0["box_lat"].(map[string]any)["q2"].(float64) != 20.0 || b0["mad_lat"].(map[string]any)["value"] == nil {
			st.Fatalf("unexpected alpha boxplot/mad values: %s", string(sRaw))
		}
	})

	t.Run("Round62_NestedKNN_Float_HexByte_Bit", func(st *testing.T) {
		code, raw := doR62Req(st, http.MethodPut, "/r62_nested_knn", `{
			"mappings": {
				"properties": {
					"title": {"type": "keyword"},
					"passages": {
						"type": "nested",
						"properties": {
							"fvec": {"type": "dense_vector", "dims": 2, "similarity": "cosine"},
							"bvec": {"type": "dense_vector", "dims": 2, "element_type": "byte", "similarity": "l2_norm"},
							"bitvec": {"type": "dense_vector", "dims": 8, "element_type": "bit", "similarity": "l2_norm"}
						}
					}
				}
			}
		}`)
		if code != http.StatusOK {
			st.Fatalf("PUT /r62_nested_knn failed: status=%d body=%s", code, string(raw))
		}
		bulk := strings.Join([]string{
			`{"index":{"_index":"r62_nested_knn","_id":"d1"}}`,
			`{"title":"doc1","passages":[{"fvec":[1.0,0.0],"bvec":"7f00","bitvec":"f0"}]}`,
			`{"index":{"_index":"r62_nested_knn","_id":"d2"}}`,
			`{"title":"doc2","passages":[{"fvec":[0.0,1.0],"bvec":"007f","bitvec":"0f"}]}`,
			"",
		}, "\n")
		if bCode, bRaw := doR62Req(st, http.MethodPost, "/_bulk?refresh=true", bulk); bCode != http.StatusOK {
			st.Fatalf("POST /_bulk r62_nested_knn failed: status=%d body=%s", bCode, string(bRaw))
		}
		for _, knnQuery := range []string{
			`{"knn": {"field": "passages.fvec", "query_vector": [1.0, 0.0], "k": 1, "num_candidates": 4, "boost": 0.00001}}`,
			`{"knn": {"field": "passages.bvec", "query_vector": "7f00", "k": 1, "num_candidates": 4}}`,
			`{"knn": {"field": "passages.bitvec", "query_vector": "f0", "k": 1, "num_candidates": 4}}`,
		} {
			kCode, kRaw := doR62Req(st, http.MethodPost, "/r62_nested_knn/_search", knnQuery)
			if kCode != http.StatusOK {
				st.Fatalf("nested knn failed for %s: status=%d body=%s", knnQuery, kCode, string(kRaw))
			}
			var kRes map[string]any
			_ = json.Unmarshal(kRaw, &kRes)
			hits := kRes["hits"].(map[string]any)["hits"].([]any)
			if len(hits) != 1 || hits[0].(map[string]any)["_id"] != "d1" {
				st.Fatalf("expected top hit d1 for %s, got %s", knnQuery, string(kRaw))
			}
		}
	})

	t.Run("Round66_SparseVectorExists_And_NestedTextMustNotExists", func(st *testing.T) {
		srvR66 := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{})
		srvR66.SetBulkCoalesce(0, 0)
		srvR66.SetQueryCacheTTL(0, 0)
		srvR66.SetTargetESVersion("8.15.5")
		tsR66 := httptest.NewServer(srvR66.Handler())
		defer tsR66.Close()
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = srvR66.Close(closeCtx)
		}()

		doR66Req := func(tSub *testing.T, method, path, body string) (int, []byte) {
			tSub.Helper()
			var rdr io.Reader
			if body != "" {
				rdr = strings.NewReader(body)
			}
			req, reqErr := http.NewRequest(method, tsR66.URL+path, rdr)
			if reqErr != nil {
				tSub.Fatalf("%s %s request build error: %v", method, path, reqErr)
			}
			if body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			res, doErr := http.DefaultClient.Do(req)
			if doErr != nil {
				tSub.Fatalf("%s %s transport error: %v", method, path, doErr)
			}
			raw, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			return res.StatusCode, raw
		}

		// Sub-case A: 90_sparse_vector.yml multi-value exists with empty array [] vs empty object {}.
		if code, raw := doR66Req(st, http.MethodPut, "/r66_sparse_exists", `{
			"mappings": {
				"properties": {
					"text": {"type": "text"},
					"ml.tokens": {"type": "sparse_vector"},
					"embeddings": {"type": "sparse_vector"}
				}
			}
		}`); code != http.StatusOK {
			st.Fatalf("PUT /r66_sparse_exists failed: status=%d body=%s", code, string(raw))
		}
		sparseDocs := []struct {
			id, body string
		}{
			{"1", `{"text":"running is good for you","ml":{"tokens":[{"running":2.4,"good":2.1},{"race":1.4}]}}`},
			{"2", `{"text":"walking is a healthy exercise","ml":{"tokens":{"walking":2.4,"exercise":2.0}}}`},
			{"3", `{"text":"empty array with no values","ml":{"tokens":[]}}`},
			{"4", `{"text":"empty object should match exists","ml":{"tokens":{}}}`},
			{"5", `{"text":"other embeddings available only","embeddings":{"aardvark":0.5}}`},
		}
		for _, d := range sparseDocs {
			if code, raw := doR66Req(st, http.MethodPut, "/r66_sparse_exists/_doc/"+d.id, d.body); code >= 300 {
				st.Fatalf("PUT /r66_sparse_exists/_doc/%s failed: status=%d body=%s", d.id, code, string(raw))
			}
		}
		if code, raw := doR66Req(st, http.MethodPost, "/r66_sparse_exists/_refresh", ""); code != http.StatusOK {
			st.Fatalf("POST /r66_sparse_exists/_refresh failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR66Req(st, http.MethodPost, "/r66_sparse_exists/_search?rest_total_hits_as_int=true", `{"query":{"exists":{"field":"ml.tokens"}}}`); code != http.StatusOK {
			st.Fatalf("sparse exists search failed: status=%d body=%s", code, string(raw))
		} else {
			var sr struct {
				Hits struct {
					Total int `json:"total"`
					Hits  []struct {
						ID string `json:"_id"`
					} `json:"hits"`
				} `json:"hits"`
			}
			_ = json.Unmarshal(raw, &sr)
			if sr.Hits.Total != 3 || len(sr.Hits.Hits) != 3 {
				st.Fatalf("expected 3 hits for sparse exists (docs 1,2,4; not []), got: %s", string(raw))
			}
		}

		// Sub-case B: 100_knn_nested_search.yml & 130_knn_query_nested_search.yml Section 7 (nested_text).
		if code, raw := doR66Req(st, http.MethodPut, "/r66_nested_text", `{
			"mappings": {
				"properties": {
					"range": {"type": "long"},
					"other_nested_thing": {
						"type": "nested",
						"properties": {
							"text": {"type": "text"}
						}
					},
					"paragraphs": {
						"type": "nested",
						"properties": {
							"other_nested_thing": {
								"type": "nested",
								"properties": {
									"text": {"type": "text"},
									"vector": {"type": "dense_vector", "dims": 2, "index": true, "similarity": "cosine"}
								}
							},
							"vector": {"type": "dense_vector", "dims": 2, "index": true, "similarity": "cosine"}
						}
					}
				}
			}
		}`); code != http.StatusOK {
			st.Fatalf("PUT /r66_nested_text failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR66Req(st, http.MethodPut, "/r66_nested_text/_doc/1", `{
			"publish_date": "1",
			"paragraphs": [
				{"vector": [1, 1], "text": "some text"},
				{"vector": [1, 2], "text": "some text", "other_nested_thing": [{"text": "some text", "vector": [1, 2]}]}
			]
		}`); code >= 300 {
			st.Fatalf("PUT /r66_nested_text/_doc/1 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR66Req(st, http.MethodPut, "/r66_nested_text/_doc/2", `{
			"paragraphs": [
				{"vector": [2, 1], "text": "some text"},
				{"vector": [2, 2], "text": "some text", "other_nested_thing": [{"text": "some text", "vector": [1, 2]}]}
			]
		}`); code >= 300 {
			st.Fatalf("PUT /r66_nested_text/_doc/2 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR66Req(st, http.MethodPost, "/r66_nested_text/_refresh", ""); code != http.StatusOK {
			st.Fatalf("POST /r66_nested_text/_refresh failed: status=%d body=%s", code, string(raw))
		}

		logLiveNestedTextDiagnostics := func() {
			var tblName, createDDL string
			if err := db.QueryRow(fmt.Sprintf("SHOW CREATE TABLE `%s`.`r66_nested_text`", dorisDB)).Scan(&tblName, &createDDL); err != nil {
				st.Logf("SHOW CREATE TABLE failed: %v", err)
			} else {
				st.Logf("LIVE CREATE TABLE %s:\n%s", tblName, createDDL)
			}
			rows, qErr := db.Query(fmt.Sprintf("SELECT `_id`, `f__publish_date`, `n__paragraphs` FROM `%s`.`r66_nested_text` ORDER BY `_id`", dorisDB))
			if qErr != nil {
				st.Logf("SELECT diagnostic rows failed: %v", qErr)
				return
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var id string
				var pubDate, paragraphs sql.NullString
				if sErr := rows.Scan(&id, &pubDate, &paragraphs); sErr != nil {
					st.Logf("diagnostic scan failed: %v", sErr)
					continue
				}
				st.Logf("LIVE ROW _id=%q f__publish_date=(valid=%v val=%q) n__paragraphs=(valid=%v val=%q)",
					id, pubDate.Valid, pubDate.String, paragraphs.Valid, paragraphs.String)
			}
		}

		for _, tc := range []struct {
			name string
			body string
		}{
			{
				name: "100_top_level_knn",
				body: `{
					"knn": {
						"field": "paragraphs.vector",
						"query_vector": [1, 2],
						"num_candidates": 10,
						"k": 10,
						"filter": {
							"bool": {
								"must_not": {
									"exists": {"field": "publish_date"}
								}
							}
						}
					}
				}`,
			},
			{
				name: "130_nested_query_knn",
				body: `{
					"query": {
						"nested": {
							"path": "paragraphs",
							"query": {
								"knn": {
									"field": "paragraphs.vector",
									"query_vector": [1, 2],
									"num_candidates": 10,
									"filter": {
										"bool": {
											"must_not": {
												"exists": {"field": "publish_date"}
											}
										}
									}
								}
							}
						}
					}
				}`,
			},
		} {
			code, raw := doR66Req(st, http.MethodPost, "/r66_nested_text/_search", tc.body)
			if code != http.StatusOK {
				logLiveNestedTextDiagnostics()
				st.Fatalf("%s failed: status=%d body=%s", tc.name, code, string(raw))
			}
			var sr struct {
				Hits struct {
					Total struct {
						Value int `json:"value"`
					} `json:"total"`
					Hits []struct {
						ID string `json:"_id"`
					} `json:"hits"`
				} `json:"hits"`
			}
			_ = json.Unmarshal(raw, &sr)
			if sr.Hits.Total.Value != 1 || len(sr.Hits.Hits) != 1 || sr.Hits.Hits[0].ID != "2" {
				logLiveNestedTextDiagnostics()
				st.Fatalf("%s expected 1 hit with _id=2, got: %s", tc.name, string(raw))
			}
		}
	})

	t.Run("Round62_SubSecond100ms_And_HalfOpen_DateRange_DateHistogram", func(st *testing.T) {
		code, raw := doR62Req(st, http.MethodPut, "/r62_date_range", `{
			"mappings": {
				"properties": {
					"win": {"type": "date_range"},
					"val": {"type": "double"}
				}
			}
		}`)
		if code != http.StatusOK {
			st.Fatalf("PUT /r62_date_range failed: status=%d body=%s", code, string(raw))
		}
		bulk := strings.Join([]string{
			`{"index":{"_index":"r62_date_range","_id":"r1"}}`,
			`{"win":{"gte":"2026-06-01T12:00:00.000Z","lte":"2026-06-01T12:00:00.250Z"},"val":10}`,
			`{"index":{"_index":"r62_date_range","_id":"r2"}}`,
			`{"win":{"gte":"2026-06-01T12:00:00.200Z"},"val":30}`,
			"",
		}, "\n")
		if bCode, bRaw := doR62Req(st, http.MethodPost, "/_bulk?refresh=true", bulk); bCode != http.StatusOK {
			st.Fatalf("POST /_bulk r62_date_range failed: status=%d body=%s", bCode, string(bRaw))
		}
		sCode, sRaw := doR62Req(st, http.MethodPost, "/r62_date_range/_search", `{
			"size": 0,
			"aggs": {
				"subsec": {
					"date_histogram": {
						"field": "win",
						"fixed_interval": "100ms",
						"hard_bounds": {"min": "2026-06-01T12:00:00.000Z", "max": "2026-06-01T12:00:00.400Z"}
					},
					"aggs": {
						"sum_v": {"sum": {"field": "val"}}
					}
				}
			}
		}`)
		if sCode != http.StatusOK {
			st.Fatalf("100ms date_range date_histogram failed: status=%d body=%s", sCode, string(sRaw))
		}
		var sRes map[string]any
		_ = json.Unmarshal(sRaw, &sRes)
		buckets := sRes["aggregations"].(map[string]any)["subsec"].(map[string]any)["buckets"].([]any)
		if len(buckets) < 3 {
			st.Fatalf("expected >= 3 100ms buckets on 2026 date_range, got %d: %s", len(buckets), string(sRaw))
		}
	})

	t.Run("Round62_CatSegments", func(st *testing.T) {
		txtCode, txtRaw := doR62Req(st, http.MethodGet, "/_cat/segments?v=true", "")
		if txtCode != http.StatusOK || !strings.Contains(string(txtRaw), "segment") {
			st.Fatalf("GET /_cat/segments?v=true failed: status=%d body=%s", txtCode, string(txtRaw))
		}
		jsCode, jsRaw := doR62Req(st, http.MethodGet, "/_cat/segments/r62_quantiles?format=json", "")
		if jsCode != http.StatusOK {
			st.Fatalf("GET /_cat/segments/r62_quantiles?format=json failed: status=%d body=%s", jsCode, string(jsRaw))
		}
		var segs []map[string]any
		if err := json.Unmarshal(jsRaw, &segs); err != nil || len(segs) == 0 {
			st.Fatalf("expected non-empty JSON segment list for r62_quantiles, err=%v body=%s", err, string(jsRaw))
		}
	})

	t.Run("Round67_InternalEndpoints_BM25Auto_And_CatalogSync", func(st *testing.T) {
		ctx := context.Background()
		srvR67 := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{})
		srvR67.SetAllowTestFixtureAuth(true)
		srvR67.SetTargetESVersion("8.15.5")
		srvR67.SetBM25Mode(proxy.BM25ModeAuto)
		srvR67.SetBM25MaxRows(10000)
		if err := srvR67.BootstrapCatalog(ctx); err != nil {
			st.Fatalf("srvR67.BootstrapCatalog failed: %v", err)
		}
		defer func() { _ = srvR67.Close(context.Background()) }()

		if srvR67.BM25Mode() != proxy.BM25ModeAuto {
			st.Fatalf("BM25Mode() = %q, want %q", srvR67.BM25Mode(), proxy.BM25ModeAuto)
		}
		if srvR67.BM25MaxRows() != 10000 {
			st.Fatalf("BM25MaxRows() = %d, want 10000", srvR67.BM25MaxRows())
		}

		tsR67 := httptest.NewServer(srvR67.Handler())
		defer tsR67.Close()

		doR67Req := func(tSub *testing.T, base, method, reqPath, body string) (int, []byte) {
			tSub.Helper()
			var rdr io.Reader
			if body != "" {
				rdr = strings.NewReader(body)
			}
			req, reqErr := http.NewRequest(method, base+reqPath, rdr)
			if reqErr != nil {
				tSub.Fatalf("%s %s NewRequest failed: %v", method, reqPath, reqErr)
			}
			if body != "" {
				if strings.Contains(reqPath, "/_bulk") {
					req.Header.Set("Content-Type", "application/x-ndjson")
				} else {
					req.Header.Set("Content-Type", "application/json")
				}
			}
			res, doErr := http.DefaultClient.Do(req)
			if doErr != nil {
				tSub.Fatalf("%s %s Do failed: %v", method, reqPath, doErr)
			}
			raw, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			return res.StatusCode, raw
		}

		// 1. _internal/* cluster management endpoints
		if code, raw := doR67Req(st, tsR67.URL, http.MethodGet, "/_internal/desired_balance", ""); code != http.StatusOK {
			st.Fatalf("GET /_internal/desired_balance failed: status=%d body=%s", code, string(raw))
		} else {
			var bal map[string]any
			if err := json.Unmarshal(raw, &bal); err != nil || bal["stats"] == nil || bal["routing_table"] == nil {
				st.Fatalf("unexpected desired_balance payload: err=%v body=%s", err, string(raw))
			}
		}
		if code, raw := doR67Req(st, tsR67.URL, http.MethodDelete, "/_internal/desired_balance", ""); code != http.StatusOK {
			st.Fatalf("DELETE /_internal/desired_balance failed: status=%d body=%s", code, string(raw))
		}

		if code, raw := doR67Req(st, tsR67.URL, http.MethodGet, "/_internal/desired_nodes/_latest", ""); code != http.StatusNotFound {
			st.Fatalf("expected 404 before desired_nodes created, got %d body=%s", code, string(raw))
		}
		dryPayload := `{"nodes":[{"settings":{"node.name":"instance-r67-1"},"processors":8.5,"memory":"64gb","storage":"128gb"}]}`
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPut, "/_internal/desired_nodes/r67_hist/1?dry_run=true", dryPayload); code != http.StatusOK {
			st.Fatalf("dry_run PUT desired_nodes failed: status=%d body=%s", code, string(raw))
		} else {
			var res map[string]any
			_ = json.Unmarshal(raw, &res)
			if res["dry_run"] != true || res["replaced_existing_history_id"] != false {
				st.Fatalf("unexpected dry_run response: %s", string(raw))
			}
		}
		if code, _ := doR67Req(st, tsR67.URL, http.MethodGet, "/_internal/desired_nodes/_latest", ""); code != http.StatusNotFound {
			st.Fatalf("dry_run must not persist desired_nodes, got status=%d", code)
		}
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPut, "/_internal/desired_nodes/r67_hist/1", dryPayload); code != http.StatusOK {
			st.Fatalf("PUT desired_nodes v1 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR67Req(st, tsR67.URL, http.MethodGet, "/_internal/desired_nodes/_latest", ""); code != http.StatusOK {
			st.Fatalf("GET /_internal/desired_nodes/_latest v1 failed: status=%d body=%s", code, string(raw))
		} else if !strings.Contains(string(raw), `"history_id":"r67_hist"`) || !strings.Contains(string(raw), `"version":1`) {
			st.Fatalf("unexpected desired_nodes v1 body: %s", string(raw))
		}
		v2Payload := `{"nodes":[{"settings":{"node.name":"instance-r67-1"},"processors":8.5,"memory":"64gb","storage":"128gb"},{"settings":{"node.name":"instance-r67-2"},"processors":16.0,"memory":"128gb","storage":"1tb"}]}`
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPut, "/_internal/desired_nodes/r67_hist/2", v2Payload); code != http.StatusOK {
			st.Fatalf("PUT desired_nodes v2 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR67Req(st, tsR67.URL, http.MethodGet, "/_internal/desired_nodes/_latest", ""); code != http.StatusOK || !strings.Contains(string(raw), `"version":2`) {
			st.Fatalf("GET /_internal/desired_nodes/_latest v2 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR67Req(st, tsR67.URL, http.MethodDelete, "/_internal/desired_nodes", ""); code != http.StatusOK {
			st.Fatalf("DELETE /_internal/desired_nodes failed: status=%d body=%s", code, string(raw))
		}
		if code, _ := doR67Req(st, tsR67.URL, http.MethodGet, "/_internal/desired_nodes/_latest", ""); code != http.StatusNotFound {
			st.Fatalf("expected 404 after DELETE /_internal/desired_nodes, got %d", code)
		}

		if code, raw := doR67Req(st, tsR67.URL, http.MethodPost, "/_internal/prevalidate_node_removal?ids=doris-fe-1", ""); code != http.StatusOK || !strings.Contains(string(raw), `"is_safe":true`) {
			st.Fatalf("prevalidate_node_removal failed: status=%d body=%s", code, string(raw))
		}
		if code, _ := doR67Req(st, tsR67.URL, http.MethodPost, "/_internal/prevalidate_node_removal?external_ids=non-existent-r67", ""); code != http.StatusNotFound {
			st.Fatalf("expected 404 for missing external_id in prevalidate_node_removal, got %d", code)
		}
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPost, "/_internal/prevalidate_node_removal", ""); code != http.StatusBadRequest || !strings.Contains(string(raw), "action_request_validation_exception") {
			st.Fatalf("expected 400 action_request_validation_exception for empty prevalidate_node_removal, got %d %s", code, string(raw))
		}

		// 2. --bm25-mode=auto + BM25 cache invalidation on write against live Doris
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPut, "/r67_bm25_idx", `{
			"mappings": {"properties": {"title": {"type": "text"}}}
		}`); code != http.StatusOK {
			st.Fatalf("PUT /r67_bm25_idx failed: status=%d body=%s", code, string(raw))
		}
		bulkDocs := strings.Join([]string{
			`{"index":{"_index":"r67_bm25_idx","_id":"1"}}`,
			`{"title":"doris bm25 alpha"}`,
			`{"index":{"_index":"r67_bm25_idx","_id":"2"}}`,
			`{"title":"doris search beta"}`,
			`{"index":{"_index":"r67_bm25_idx","_id":"3"}}`,
			`{"title":"gamma delta epsilon"}`,
		}, "\n") + "\n"
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPost, "/_bulk?refresh=true", bulkDocs); code != http.StatusOK {
			st.Fatalf("bulk index r67_bm25_idx failed: status=%d body=%s", code, string(raw))
		}
		alphaQuery := `{"query":{"match":{"title":"alpha"}}}`
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPost, "/r67_bm25_idx/_search?rest_total_hits_as_int=true", alphaQuery); code != http.StatusOK {
			st.Fatalf("BM25 initial search failed: status=%d body=%s", code, string(raw))
		} else if !strings.Contains(string(raw), `"total":1`) {
			st.Fatalf("expected 1 hit for alpha before write, got %s", string(raw))
		}
		// Second identical query exercises BM25 cache_hit path.
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPost, "/r67_bm25_idx/_search?rest_total_hits_as_int=true", alphaQuery); code != http.StatusOK {
			st.Fatalf("BM25 cached search failed: status=%d body=%s", code, string(raw))
		}
		// Write new doc with higher TF -> invalidates BM25 cache for r67_bm25_idx and updates scores.
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPut, "/r67_bm25_idx/_doc/4?refresh=true", `{"title":"alpha rare alpha"}`); code != http.StatusCreated && code != http.StatusOK {
			st.Fatalf("PUT /r67_bm25_idx/_doc/4 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPost, "/r67_bm25_idx/_search?rest_total_hits_as_int=true", alphaQuery); code != http.StatusOK {
			st.Fatalf("BM25 post-write search failed: status=%d body=%s", code, string(raw))
		} else {
			var sr struct {
				Hits struct {
					Total int `json:"total"`
					Hits  []struct {
						ID string `json:"_id"`
					} `json:"hits"`
				} `json:"hits"`
			}
			_ = json.Unmarshal(raw, &sr)
			if sr.Hits.Total != 2 || len(sr.Hits.Hits) != 2 || sr.Hits.Hits[0].ID != "4" {
				st.Fatalf("expected 2 hits ranked with doc 4 first after BM25 cache invalidation, got %s", string(raw))
			}
		}
		// Trigger auto over_row_cap bypass on a fresh term when totalRows (4) > maxRows (1).
		srvR67.SetBM25MaxRows(1)
		if code, raw := doR67Req(st, tsR67.URL, http.MethodPost, "/r67_bm25_idx/_search?rest_total_hits_as_int=true", `{"query":{"match":{"title":"beta"}}}`); code != http.StatusOK || !strings.Contains(string(raw), `"total":1`) {
			st.Fatalf("BM25 over_row_cap search failed: status=%d body=%s", code, string(raw))
		}
		srvR67.SetBM25MaxRows(10000)

		if code, mRaw := doR67Req(st, tsR67.URL, http.MethodGet, "/metrics", ""); code != http.StatusOK ||
			!strings.Contains(string(mRaw), `doris_es_proxy_bm25_corpus_scans_total{outcome="scanned"}`) ||
			!strings.Contains(string(mRaw), `doris_es_proxy_bm25_corpus_scans_total{outcome="cache_hit"}`) ||
			!strings.Contains(string(mRaw), `doris_es_proxy_bm25_corpus_scans_total{outcome="over_row_cap"}`) {
			st.Fatalf("expected BM25 scanned/cache_hit/over_row_cap metrics, got status=%d body=%s", code, string(mRaw))
		}

		// 3. Health/version probing (SHOW BACKENDS, ProbeDorisVersion, /readyz) + CatalogSyncer incremental sync via _es_catalog
		ver, err := backend.ProbeDorisVersion(ctx)
		if err != nil || ver == "" {
			st.Fatalf("ProbeDorisVersion failed: ver=%q err=%v", ver, err)
		}
		aliveBEs, feHTTPOK, err := backend.CheckClusterHealth(ctx)
		if err != nil || aliveBEs < 1 || !feHTTPOK {
			st.Fatalf("CheckClusterHealth unhealthy: aliveBEs=%d feHTTPOK=%v err=%v", aliveBEs, feHTTPOK, err)
		}
		beNodes, err := backend.ShowBackendsTelemetry(ctx)
		if err != nil || len(beNodes) < 1 || !beNodes[0].Alive {
			st.Fatalf("ShowBackendsTelemetry invalid: nodes=%+v err=%v", beNodes, err)
		}
		if code, rRaw := doR67Req(st, tsR67.URL, http.MethodGet, "/readyz", ""); code != http.StatusOK {
			st.Fatalf("GET /readyz failed: status=%d body=%s", code, string(rRaw))
		} else if !strings.Contains(string(rRaw), `"status":"ready"`) || !strings.Contains(string(rRaw), `"fe_http_ok":true`) {
			st.Fatalf("unexpected /readyz response: %s", string(rRaw))
		}

		entries, err := backend.LoadCatalogEntries(ctx, dorisDB)
		if err != nil || len(entries) == 0 {
			st.Fatalf("LoadCatalogEntries failed: len=%d err=%v", len(entries), err)
		}
		sinceEntries, err := backend.LoadCatalogEntriesSince(ctx, dorisDB, entries[len(entries)-1].UpdatedEpochMs)
		if err != nil || len(sinceEntries) == 0 {
			st.Fatalf("LoadCatalogEntriesSince failed: len=%d err=%v", len(sinceEntries), err)
		}

		srvSync2 := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{})
		srvSync2.SetAllowTestFixtureAuth(true)
		if err := srvSync2.BootstrapCatalog(ctx); err != nil {
			st.Fatalf("srvSync2.BootstrapCatalog failed: %v", err)
		}
		srvSync2.SetCatalogSyncInterval(150 * time.Millisecond)
		defer func() { _ = srvSync2.Close(context.Background()) }()
		tsSync2 := httptest.NewServer(srvSync2.Handler())
		defer tsSync2.Close()

		if code, raw := doR67Req(st, tsR67.URL, http.MethodPut, "/r67_sync_idx", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`); code != http.StatusOK {
			st.Fatalf("PUT /r67_sync_idx failed: status=%d body=%s", code, string(raw))
		}
		synced := false
		deadline := time.Now().Add(5 * time.Second)
		syncTicker := time.NewTicker(100 * time.Millisecond)
		defer syncTicker.Stop()
	syncLoop:
		for time.Now().Before(deadline) {
			if code, _ := doR67Req(st, tsSync2.URL, http.MethodGet, "/r67_sync_idx/_mapping", ""); code == http.StatusOK {
				synced = true
				break
			}
			select {
			case <-ctx.Done():
				break syncLoop
			case <-syncTicker.C:
			}
		}
		if !synced {
			st.Fatalf("srvSync2 failed to incrementally sync r67_sync_idx via _es_catalog within 5s")
		}
		if code, mRaw := doR67Req(st, tsSync2.URL, http.MethodGet, "/metrics", ""); code != http.StatusOK || !strings.Contains(string(mRaw), "doris_es_proxy_catalog_syncs_total") {
			st.Fatalf("expected catalog_syncs_total metric on srvSync2, got status=%d body=%s", code, string(mRaw))
		}
	})

	t.Run("Round69_LiveDoris413Features", func(st *testing.T) {
		ctx := context.Background()
		origDDLOpts := backend.DDLOptions()
		st.Cleanup(func() {
			backend.SetDDLOptions(origDDLOpts)
			backend.SetConditionalRawDocProjection(false)
		})

		srvDup := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{
			VectorANNMode:          "hnsw",
			AllowANNPushdown:       true,
			AllowCosineANNPushdown: true,
		})
		srvDup.SetDorisDDLOptions(schema.DorisDDLOptions{
			ReplicationNum:        1,
			BucketsAuto:           true,
			TableKeyModel:         "duplicate",
			VectorANNMode:         "hnsw",
			AutoPartitionInterval: "day",
		})
		srvDup.SetAllowTestFixtureAuth(true)
		srvDup.SetTargetESVersion("8.15.5")
		srvDup.SetSeqStateFlushInterval(50 * time.Millisecond)
		if err := srvDup.BootstrapCatalog(ctx); err != nil {
			st.Fatalf("srvDup.BootstrapCatalog failed: %v", err)
		}
		tsDup := httptest.NewServer(srvDup.Handler())
		// Register close cleanups before DELETE cleanup so LIFO deletes indices before shutting down tsDup/srvDup.
		st.Cleanup(func() {
			tsDup.Close()
			_ = srvDup.Close(context.Background())
		})

		doR69Req := func(tSub *testing.T, base, method, reqPath, body string) (int, []byte) {
			tSub.Helper()
			var rdr io.Reader
			if body != "" {
				rdr = strings.NewReader(body)
			}
			req, reqErr := http.NewRequest(method, base+reqPath, rdr)
			if reqErr != nil {
				tSub.Fatalf("%s %s NewRequest failed: %v", method, reqPath, reqErr)
			}
			if body != "" {
				if strings.Contains(reqPath, "/_bulk") {
					req.Header.Set("Content-Type", "application/x-ndjson")
				} else {
					req.Header.Set("Content-Type", "application/json")
				}
			}
			res, doErr := http.DefaultClient.Do(req)
			if doErr != nil {
				tSub.Fatalf("%s %s Do failed: %v", method, reqPath, doErr)
			}
			raw, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			return res.StatusCode, raw
		}
		st.Cleanup(func() {
			for _, idxName := range []string{"r69_dup_events", "r69_ann_hnsw", "r69_ann_ivf", "r69_sync_seq"} {
				_, _ = doR69Req(st, tsDup.URL, http.MethodDelete, "/"+idxName, "")
			}
		})

		// 1. DUPLICATE KEY + AUTO PARTITION BY RANGE + BUCKETS AUTO + store_row_column=false + copy_to + overwrite/update/delete
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPut, "/r69_dup_events", `{
			"mappings": {
				"properties": {
					"@timestamp": {"type": "date"},
					"title": {"type": "text", "copy_to": "full_text"},
					"tag": {"type": "keyword"},
					"full_text": {"type": "text"}
				}
			}
		}`); code != http.StatusOK {
			st.Fatalf("PUT /r69_dup_events failed: status=%d body=%s", code, string(raw))
		}

		// Verify Doris table DDL properties on live Doris (DUPLICATE KEY, AUTO PARTITION, BUCKETS AUTO, store_row_column=false).
		var tblNameDDL, createTableSQL string
		if ddlErr := db.QueryRowContext(ctx, fmt.Sprintf("SHOW CREATE TABLE `%s`.`r69_dup_events`", dorisDB)).Scan(&tblNameDDL, &createTableSQL); ddlErr != nil {
			st.Fatalf("SHOW CREATE TABLE r69_dup_events failed: %v", ddlErr)
		}
		if !strings.Contains(createTableSQL, "DUPLICATE KEY") ||
			!strings.Contains(createTableSQL, "AUTO PARTITION BY RANGE") ||
			!strings.Contains(createTableSQL, "DISTRIBUTED BY HASH(`_id`) BUCKETS AUTO") ||
			strings.Contains(createTableSQL, `"store_row_column" = "true"`) {
			st.Fatalf("unexpected r69_dup_events live Doris DDL:\n%s", createTableSQL)
		}

		if code, raw := doR69Req(st, tsDup.URL, http.MethodPut, "/r69_dup_events/_doc/1?refresh=true",
			`{"@timestamp":"2026-11-29T10:00:00Z","title":"alpha first","tag":"v1"}`); code != http.StatusCreated && code != http.StatusOK {
			st.Fatalf("index doc 1 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPut, "/r69_dup_events/_doc/2?refresh=true",
			`{"@timestamp":"2026-11-29T11:00:00Z","title":"beta second","tag":"v1"}`); code != http.StatusCreated && code != http.StatusOK {
			st.Fatalf("index doc 2 failed: status=%d body=%s", code, string(raw))
		}
		// Overwrite doc 1 on DUPLICATE KEY -> must physically replace old row cleanly.
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPut, "/r69_dup_events/_doc/1?refresh=true",
			`{"@timestamp":"2026-11-29T10:05:00Z","title":"alpha overwritten","tag":"v2"}`); code != http.StatusOK && code != http.StatusCreated {
			st.Fatalf("overwrite doc 1 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodGet, "/r69_dup_events/_count", ""); code != http.StatusOK || !strings.Contains(string(raw), `"count":2`) {
			st.Fatalf("expected _count==2 after DUPLICATE KEY overwrite, got status=%d body=%s", code, string(raw))
		}
		// Partial update doc 1.
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPost, "/r69_dup_events/_update/1?refresh=true",
			`{"doc":{"tag":"v3"}}`); code != http.StatusOK {
			st.Fatalf("partial update doc 1 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodGet, "/r69_dup_events/_doc/1", ""); code != http.StatusOK ||
			!strings.Contains(string(raw), `"title":"alpha overwritten"`) || !strings.Contains(string(raw), `"tag":"v3"`) {
			st.Fatalf("unexpected doc 1 after partial update: status=%d body=%s", code, string(raw))
		}
		// Delete doc 2.
		if code, raw := doR69Req(st, tsDup.URL, http.MethodDelete, "/r69_dup_events/_doc/2?refresh=true", ""); code != http.StatusOK {
			st.Fatalf("delete doc 2 failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodGet, "/r69_dup_events/_count", ""); code != http.StatusOK || !strings.Contains(string(raw), `"count":1`) {
			st.Fatalf("expected _count==1 after delete doc 2, got status=%d body=%s", code, string(raw))
		}
		if code, _ := doR69Req(st, tsDup.URL, http.MethodGet, "/r69_dup_events/_doc/2", ""); code != http.StatusNotFound {
			st.Fatalf("expected 404 for deleted doc 2, got %d", code)
		}

		// Conditional _raw_doc skip + copy_to derived field search parity.
		backend.SetConditionalRawDocProjection(true)
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPost, "/r69_dup_events/_search?rest_total_hits_as_int=true",
			`{"query":{"match":{"full_text":"overwritten"}}}`); code != http.StatusOK ||
			!strings.Contains(string(raw), `"total":1`) || !strings.Contains(string(raw), `"_id":"1"`) {
			st.Fatalf("copy_to search with conditional _raw_doc skip failed: status=%d body=%s", code, string(raw))
		}
		backend.SetConditionalRawDocProjection(false)

		// 2. Native USING ANN (hnsw cosine + zero-vector fallback, and ivf nlist).
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPut, "/r69_ann_hnsw", `{
			"mappings": {
				"properties": {
					"label": {"type": "keyword"},
					"emb": {"type": "dense_vector", "dims": 4, "similarity": "cosine"}
				}
			}
		}`); code != http.StatusOK {
			st.Fatalf("PUT /r69_ann_hnsw failed: status=%d body=%s", code, string(raw))
		}
		var hnswTbl, hnswDDL string
		if ddlErr := db.QueryRowContext(ctx, fmt.Sprintf("SHOW CREATE TABLE `%s`.`r69_ann_hnsw`", dorisDB)).Scan(&hnswTbl, &hnswDDL); ddlErr != nil {
			st.Fatalf("SHOW CREATE TABLE r69_ann_hnsw failed: %v", ddlErr)
		}
		if !strings.Contains(hnswDDL, "USING ANN") || !strings.Contains(hnswDDL, `"index_type" = "hnsw"`) {
			st.Fatalf("expected hnsw USING ANN index in live Doris DDL:\n%s", hnswDDL)
		}
		annBulk := strings.Join([]string{
			`{"index":{"_index":"r69_ann_hnsw","_id":"v1"}}`,
			`{"label":"north","emb":[1.0,0.0,0.0,0.0]}`,
			`{"index":{"_index":"r69_ann_hnsw","_id":"v2"}}`,
			`{"label":"east","emb":[0.0,1.0,0.0,0.0]}`,
			`{"index":{"_index":"r69_ann_hnsw","_id":"v_novec"}}`,
			`{"label":"missing_vec"}`,
		}, "\n") + "\n"
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPost, "/_bulk?refresh=true", annBulk); code != http.StatusOK || strings.Contains(string(raw), `"errors":true`) {
			st.Fatalf("bulk index r69_ann_hnsw (including zero-vector fallback doc) failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPost, "/r69_ann_hnsw/_search",
			`{"knn":{"field":"emb","query_vector":[0.99,0.01,0.0,0.0],"k":2,"num_candidates":10}}`); code != http.StatusOK {
			st.Fatalf("hnsw knn search failed: status=%d body=%s", code, string(raw))
		} else {
			var kRes struct {
				Hits struct {
					Hits []struct {
						ID string `json:"_id"`
					} `json:"hits"`
				} `json:"hits"`
			}
			_ = json.Unmarshal(raw, &kRes)
			if len(kRes.Hits.Hits) == 0 || kRes.Hits.Hits[0].ID != "v1" {
				st.Fatalf("expected hnsw top hit v1, got %s", string(raw))
			}
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodDelete, "/r69_ann_hnsw/_doc/v2?refresh=true", ""); code != http.StatusOK {
			st.Fatalf("delete v2 on r69_ann_hnsw failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodGet, "/r69_ann_hnsw/_count", ""); code != http.StatusOK || !strings.Contains(string(raw), `"count":2`) {
			st.Fatalf("expected _count==2 on r69_ann_hnsw after delete, got status=%d body=%s", code, string(raw))
		}

		// IVF mode with explicit nlist.
		srvDup.SetDorisDDLOptions(schema.DorisDDLOptions{
			ReplicationNum: 1,
			BucketsAuto:    true,
			TableKeyModel:  "duplicate",
			VectorANNMode:  "ivf",
			VectorANNNList: 2,
		})
		srvDup.SetTranspilerANNOptionsR69("ivf", true, true)
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPut, "/r69_ann_ivf", `{
			"mappings": {
				"properties": {
					"label": {"type": "keyword"},
					"emb": {"type": "dense_vector", "dims": 4, "similarity": "l2_norm"}
				}
			}
		}`); code != http.StatusOK {
			st.Fatalf("PUT /r69_ann_ivf failed: status=%d body=%s", code, string(raw))
		}
		var ivfTbl, ivfDDL string
		if ddlErr := db.QueryRowContext(ctx, fmt.Sprintf("SHOW CREATE TABLE `%s`.`r69_ann_ivf`", dorisDB)).Scan(&ivfTbl, &ivfDDL); ddlErr != nil {
			st.Fatalf("SHOW CREATE TABLE r69_ann_ivf failed: %v", ddlErr)
		}
		if !strings.Contains(ivfDDL, `"index_type" = "ivf"`) || !strings.Contains(ivfDDL, `"nlist" = "2"`) {
			st.Fatalf("expected ivf USING ANN with nlist=2 in live Doris DDL:\n%s", ivfDDL)
		}
		ivfBulk := strings.Join([]string{
			`{"index":{"_index":"r69_ann_ivf","_id":"ivf-1"}}`,
			`{"label":"one","emb":[1.0,0.0,0.0,0.0]}`,
			`{"index":{"_index":"r69_ann_ivf","_id":"ivf-2"}}`,
			`{"label":"two","emb":[0.0,1.0,0.0,0.0]}`,
		}, "\n") + "\n"
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPost, "/_bulk?refresh=true", ivfBulk); code != http.StatusOK || strings.Contains(string(raw), `"errors":true`) {
			st.Fatalf("bulk index r69_ann_ivf failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPost, "/r69_ann_ivf/_search",
			`{"knn":{"field":"emb","query_vector":[1.0,0.0,0.0,0.0],"k":1,"num_candidates":10}}`); code != http.StatusOK || !strings.Contains(string(raw), `"_id":"ivf-1"`) {
			st.Fatalf("ivf knn search failed: status=%d body=%s", code, string(raw))
		}

		// 3. 2-replica CatalogSyncer + debounced SetSeqStateFlushInterval + _refresh flush consistency.
		srvDup.SetDorisDDLOptions(origDDLOpts)
		srvReplica2 := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{})
		srvReplica2.SetAllowTestFixtureAuth(true)
		if err := srvReplica2.BootstrapCatalog(ctx); err != nil {
			st.Fatalf("srvReplica2.BootstrapCatalog failed: %v", err)
		}
		srvReplica2.SetCatalogSyncInterval(100 * time.Millisecond)
		defer func() { _ = srvReplica2.Close(context.Background()) }()
		tsReplica2 := httptest.NewServer(srvReplica2.Handler())
		defer tsReplica2.Close()

		if code, raw := doR69Req(st, tsDup.URL, http.MethodPut, "/r69_sync_seq", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`); code != http.StatusOK {
			st.Fatalf("PUT /r69_sync_seq failed: status=%d body=%s", code, string(raw))
		}
		syncBulk := strings.Join([]string{
			`{"index":{"_index":"r69_sync_seq","_id":"s1"}}`,
			`{"msg":"m1"}`,
			`{"index":{"_index":"r69_sync_seq","_id":"s2"}}`,
			`{"msg":"m2"}`,
		}, "\n") + "\n"
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPost, "/_bulk", syncBulk); code != http.StatusOK {
			st.Fatalf("bulk index r69_sync_seq failed: status=%d body=%s", code, string(raw))
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodPost, "/r69_sync_seq/_refresh", ""); code != http.StatusOK {
			st.Fatalf("POST /r69_sync_seq/_refresh failed: status=%d body=%s", code, string(raw))
		}
		syncedCount := false
		deadline := time.Now().Add(5 * time.Second)
		syncTicker := time.NewTicker(100 * time.Millisecond)
		defer syncTicker.Stop()
	syncCountLoop:
		for time.Now().Before(deadline) {
			if mCode, _ := doR69Req(st, tsReplica2.URL, http.MethodGet, "/r69_sync_seq/_mapping", ""); mCode == http.StatusOK {
				if cCode, cRaw := doR69Req(st, tsReplica2.URL, http.MethodGet, "/r69_sync_seq/_count", ""); cCode == http.StatusOK && strings.Contains(string(cRaw), `"count":2`) {
					syncedCount = true
					break
				}
			}
			select {
			case <-ctx.Done():
				break syncCountLoop
			case <-syncTicker.C:
			}
		}
		if !syncedCount {
			st.Fatalf("srvReplica2 did not sync r69_sync_seq with count=2 within 5s")
		}
		if code, raw := doR69Req(st, tsDup.URL, http.MethodDelete, "/r69_sync_seq", ""); code != http.StatusOK {
			st.Fatalf("DELETE /r69_sync_seq failed: status=%d body=%s", code, string(raw))
		}
		deletedSynced := false
		delDeadline := time.Now().Add(5 * time.Second)
		delTicker := time.NewTicker(100 * time.Millisecond)
		defer delTicker.Stop()
	delSyncLoop:
		for time.Now().Before(delDeadline) {
			if mCode, _ := doR69Req(st, tsReplica2.URL, http.MethodGet, "/r69_sync_seq/_mapping", ""); mCode == http.StatusNotFound {
				deletedSynced = true
				break
			}
			select {
			case <-ctx.Done():
				break delSyncLoop
			case <-delTicker.C:
			}
		}
		if !deletedSynced {
			st.Fatalf("srvReplica2 did not propagate delete of r69_sync_seq within 5s")
		}
	})

	// Step 32: Upstream Elasticsearch / OpenSearch rest-api-spec YAML Compliance Test Suite
	compliance.RunEmbeddedSuite(t, ts.URL)
}

// TestLiveApacheDoris_Round70_AutoPartitionDupKeyAndANNAlter_E2E verifies against live Apache Doris
// that AUTO PARTITION DATETIMEV2(3) queries prune partitions while guarding omitted epoch-0 sentinels,
// DUPLICATE KEY mutations (_bulk/_update_by_query/_reindex) leave exact row counts, and dynamic
// ALTER TABLE ADD COLUMN on dense_vector falls back safely without NOT NULL / USING ANN errors.
func TestLiveApacheDoris_Round70_AutoPartitionDupKeyAndANNAlter_E2E(t *testing.T) {
	dsn := os.Getenv("DORIS_E2E_DSN")
	feHTTP := os.Getenv("DORIS_E2E_HTTP")
	if dsn == "" || feHTTP == "" {
		t.Skip("Skipping live Apache Doris Round 70 E2E test (set DORIS_E2E_DSN and DORIS_E2E_HTTP to run)")
	}
	ctx := context.Background()
	db, err := sql.Open("mysql", proxy.ApplyDSNAuth(dsn, "", ""))
	if err != nil {
		t.Fatalf("failed to open Doris MySQL connection: %v", err)
	}
	defer func() { _ = db.Close() }()

	dorisDB := fmt.Sprintf("es_e2e_r70_%d", time.Now().Unix())
	if _, err := db.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", dorisDB)); err != nil {
		t.Fatalf("CREATE DATABASE failed: %v", err)
	}
	defer func() {
		_, _ = db.ExecContext(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS `%s` FORCE", dorisDB))
	}()

	slClient := proxy.NewStreamLoadClient(proxy.StreamLoadConfig{
		FEHTTPEndpoint: feHTTP,
		User:           "root",
		Database:       dorisDB,
		Timeout:        60 * time.Second,
	})
	backend := proxy.NewDorisSQLBackend(db, slClient)
	srv := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{
		ES8Compat:        true,
		VectorANNMode:    "hnsw",
		AllowANNPushdown: true,
	})
	srv.SetAllowTestFixtureAuth(true)
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{
		ReplicationNum:        1,
		TableKeyModel:         "duplicate",
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
		VectorANNMode:         "hnsw",
	})
	if err := srv.BootstrapCatalog(ctx); err != nil {
		t.Fatalf("BootstrapCatalog failed: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	defer func() { _ = srv.Close(context.Background()) }()

	doReq := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, reqErr := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if reqErr != nil {
			t.Fatalf("%s %s failed: %v", method, path, reqErr)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, body := doReq(http.MethodPut, "/r70_live_ap", `{
		"mappings":{"properties":{"@timestamp":{"type":"date"},"msg":{"type":"keyword"},"vec1":{"type":"dense_vector","dims":3,"similarity":"l2_norm"}}}
	}`); code != http.StatusOK {
		t.Fatalf("PUT /r70_live_ap failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPut, "/r70_live_ap/_doc/d1?refresh=true", `{"@timestamp":"2026-11-27T12:00:00Z","msg":"one","vec1":[1,0,0]}`); code != http.StatusCreated {
		t.Fatalf("index d1 failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPut, "/r70_live_ap/_doc/d_notime?refresh=true", `{"msg":"missing_ts"}`); code != http.StatusCreated {
		t.Fatalf("index d_notime failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/r70_live_ap/_search", `{"query":{"range":{"@timestamp":{"lte":"2026-12-01T00:00:00Z"}}}}`); code != http.StatusOK || !strings.Contains(body, `"d1"`) || strings.Contains(body, `"d_notime"`) {
		t.Fatalf("auto-partition open range check failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/r70_live_ap/_update_by_query?refresh=true", `{"query":{"term":{"msg":"one"}},"script":{"source":"ctx._source.msg='updated'"}}`); code != http.StatusOK {
		t.Fatalf("_update_by_query failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodGet, "/r70_live_ap/_count", ""); code != http.StatusOK || !strings.Contains(body, `"count":2`) {
		t.Fatalf("expected count=2 after DUPLICATE KEY _update_by_query, got %d %s", code, body)
	}
	if code, body := doReq(http.MethodPut, "/r70_live_ap/_mapping", `{"properties":{"vec2":{"type":"dense_vector","dims":3,"similarity":"l2_norm"}}}`); code != http.StatusOK {
		t.Fatalf("ALTER mapping vec2 failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPut, "/r70_live_ap/_doc/d2?refresh=true", `{"@timestamp":"2026-11-28T00:00:00Z","msg":"v2","vec2":[0,1,0]}`); code != http.StatusCreated {
		t.Fatalf("index d2 with vec2 failed: %d %s", code, body)
	}
	if code, body := doReq(http.MethodPost, "/r70_live_ap/_search", `{"knn":{"field":"vec2","query_vector":[0,1,0],"k":1,"num_candidates":5}}`); code != http.StatusOK || !strings.Contains(body, `"d2"`) {
		t.Fatalf("expected exact fallback kNN on ALTER-added vec2 to return d2, got %d %s", code, body)
	}
}

func TestLiveApacheDoris_Round71_AutoPartitionArraysAndPointLookup(t *testing.T) {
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

	dorisDB := fmt.Sprintf("es_e2e_r71_%d", time.Now().Unix())
	if _, err := db.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", dorisDB)); err != nil {
		t.Fatalf("CREATE DATABASE failed: %v", err)
	}
	defer func() {
		_, _ = db.ExecContext(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS `%s` FORCE", dorisDB))
	}()

	slClient := proxy.NewStreamLoadClient(proxy.StreamLoadConfig{
		FEHTTPEndpoint: feHTTP,
		User:           "root",
		Database:       dorisDB,
		Timeout:        60 * time.Second,
	})
	backend := proxy.NewDorisSQLBackend(db, slClient)
	srvA := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{ES8Compat: true})
	srvA.SetAllowTestFixtureAuth(true)
	srvA.SetDorisDDLOptions(schema.DorisDDLOptions{
		ReplicationNum:        1,
		TableKeyModel:         "duplicate",
		AutoPartitionInterval: "day",
		AutoPartitionColumn:   "@timestamp",
	})
	if err := srvA.BootstrapCatalog(ctx); err != nil {
		t.Fatalf("BootstrapCatalog replica A failed: %v", err)
	}
	tsA := httptest.NewServer(srvA.Handler())
	defer tsA.Close()
	defer func() { _ = srvA.Close(context.Background()) }()

	doHTTP := func(baseURL, method, path, body string) (int, string) {
		req, _ := http.NewRequestWithContext(ctx, method, baseURL+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, reqErr := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if reqErr != nil {
			t.Fatalf("%s %s failed: %v", method, path, reqErr)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// 1. Auto-partitioned index + array promotion + point lookup + missing agg on typed array.
	if code, body := doHTTP(tsA.URL, http.MethodPut, "/r71_live_idx", `{
		"mappings":{"properties":{"@timestamp":{"type":"date"},"tags":{"type":"keyword"},"nums_big":{"type":"unsigned_long"},"nums_flt":{"type":"float"}}}
	}`); code != http.StatusOK {
		t.Fatalf("PUT index failed: %d %s", code, body)
	}
	if code, body := doHTTP(tsA.URL, http.MethodPost, "/_bulk?refresh=true", strings.Join([]string{
		`{"index":{"_index":"r71_live_idx","_id":"1"}}`,
		`{"@timestamp":"2026-12-01T10:00:00Z","tags":["a","b"],"nums_big":[10,20],"nums_flt":[1.5,2.5]}`,
		`{"index":{"_index":"r71_live_idx","_id":"2"}}`,
		`{"@timestamp":"2026-12-01T11:00:00Z"}`,
	}, "\n")+"\n"); code != http.StatusOK {
		t.Fatalf("bulk index failed: %d %s", code, body)
	}
	if code, body := doHTTP(tsA.URL, http.MethodGet, "/r71_live_idx/_doc/1", ""); code != http.StatusOK || !strings.Contains(body, `"nums_big":[10,20]`) {
		t.Fatalf("point lookup failed: %d %s", code, body)
	}
	if code, body := doHTTP(tsA.URL, http.MethodPost, "/r71_live_idx/_search", `{
		"query":{"regexp":{"nums_flt":"1\\..*"}},
		"aggs":{"t":{"terms":{"field":"tags","missing":"_none"}}}
	}`); code != http.StatusOK || !strings.Contains(body, `"_id":"1"`) {
		t.Fatalf("typed array regexp + missing agg search failed: %d %s", code, body)
	}

	// 2. Replica B with empty global AutoPartition opts rehydrates catalog + security/settings from Doris.
	if code, body := doHTTP(tsA.URL, http.MethodPut, "/_cluster/settings", `{"persistent":{"indices.breaker.total.limit":"80%"}}`); code != http.StatusOK {
		t.Fatalf("cluster settings failed: %d %s", code, body)
	}
	srvB := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{ES8Compat: true})
	srvB.SetAllowTestFixtureAuth(true)
	if err := srvB.BootstrapCatalog(ctx); err != nil {
		t.Fatalf("BootstrapCatalog replica B failed: %v", err)
	}
	tsB := httptest.NewServer(srvB.Handler())
	defer tsB.Close()
	defer func() { _ = srvB.Close(context.Background()) }()

	if code, body := doHTTP(tsB.URL, http.MethodGet, "/_cluster/settings", ""); code != http.StatusOK || !strings.Contains(body, `"80%"`) {
		t.Fatalf("replica B cluster settings rehydration failed: %d %s", code, body)
	}
	if code, body := doHTTP(tsB.URL, http.MethodPost, "/r71_live_idx/_search", `{"query":{"range":{"@timestamp":{"gte":"2026-12-01T00:00:00Z"}}}}`); code != http.StatusOK || !strings.Contains(body, `"_id":"1"`) {
		t.Fatalf("replica B search on rehydrated auto-partitioned index failed: %d %s", code, body)
	}
}

func TestLiveApacheDoris_EcosystemWorkflows_E2E(t *testing.T) {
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

	dorisDB := fmt.Sprintf("es_e2e_r71_eco_%d", time.Now().Unix())
	if _, err := db.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s`", dorisDB)); err != nil {
		t.Fatalf("CREATE DATABASE failed: %v", err)
	}
	defer func() {
		_, _ = db.ExecContext(context.Background(), fmt.Sprintf("DROP DATABASE IF EXISTS `%s` FORCE", dorisDB))
	}()

	slClient := proxy.NewStreamLoadClient(proxy.StreamLoadConfig{
		FEHTTPEndpoint: feHTTP,
		User:           "root",
		Database:       dorisDB,
		Timeout:        60 * time.Second,
	})
	backend := proxy.NewDorisSQLBackend(db, slClient)
	srv := proxy.NewServer(dorisDB, backend, transpiler.TranspilerOptions{ES8Compat: true})
	srv.SetAllowTestFixtureAuth(true)
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{
		ReplicationNum: 1,
		TableKeyModel:  "duplicate",
	})
	if err := srv.BootstrapCatalog(ctx); err != nil {
		t.Fatalf("BootstrapCatalog failed: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	defer func() { _ = srv.Close(context.Background()) }()

	doHTTP := func(method, path, body string, hdrs map[string]string) (int, string, http.Header) {
		req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, strings.NewReader(body))
		if body != "" && hdrs["Content-Type"] == "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, reqErr := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if reqErr != nil {
			t.Fatalf("%s %s failed: %v", method, path, reqErr)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}

	// 1. Grafana + Vector gzip bulk into live Doris
	if code, body, _ := doHTTP(http.MethodPut, "/eco_metrics", `{
		"mappings":{"properties":{"@timestamp":{"type":"date"},"service":{"type":"keyword"},"latency_ms":{"type":"double"}}}
	}`, nil); code != http.StatusOK {
		t.Fatalf("PUT /eco_metrics failed: %d %s", code, body)
	}
	ndjson := strings.Join([]string{
		`{"index":{"_index":"eco_metrics","_id":"e1"}}`,
		`{"@timestamp":"2026-12-01T10:15:00Z","service":"api","latency_ms":10.0}`,
		`{"index":{"_index":"eco_metrics","_id":"e2"}}`,
		`{"@timestamp":"2026-12-01T10:45:00Z","service":"api","latency_ms":30.0}`,
		"",
	}, "\n")
	var gzBuf bytes.Buffer
	gzW := gzip.NewWriter(&gzBuf)
	if _, err := gzW.Write([]byte(ndjson)); err != nil {
		t.Fatalf("gzip write failed: %v", err)
	}
	if err := gzW.Close(); err != nil {
		t.Fatalf("gzip close failed: %v", err)
	}
	reqGZ, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/_bulk?refresh=true", &gzBuf)
	reqGZ.Header.Set("Content-Encoding", "gzip")
	reqGZ.Header.Set("Content-Type", "application/x-ndjson")
	respGZ, err := (&http.Client{Timeout: 30 * time.Second}).Do(reqGZ)
	if err != nil {
		t.Fatalf("live gzip bulk failed: %v", err)
	}
	_ = respGZ.Body.Close()
	if respGZ.StatusCode != http.StatusOK {
		t.Fatalf("live gzip bulk status=%d", respGZ.StatusCode)
	}

	if code, body, _ := doHTTP(http.MethodPost, "/eco_metrics/_search", `{
		"size":0,
		"aggs":{"hourly":{"date_histogram":{"field":"@timestamp","fixed_interval":"1h"},"aggs":{"avg_lat":{"avg":{"field":"latency_ms"}},"st":{"extended_stats":{"field":"latency_ms"}}}}}
	}`, nil); code != http.StatusOK || !strings.Contains(body, `"avg_lat"`) {
		t.Fatalf("live Grafana time-series agg failed: %d %s", code, body)
	}

	// 2. OpenSearch mode alias swap + _plugins/_sql on live Doris
	srv.SetESDistribution("opensearch")
	srv.SetTargetESVersion("2.15.0")
	if code, body, hdr := doHTTP(http.MethodGet, "/", "", nil); code != http.StatusOK || !strings.Contains(body, `"opensearch"`) || hdr.Get("X-Elastic-Product") != "" {
		t.Fatalf("live OpenSearch handshake failed: %d hdr=%v %s", code, hdr, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"eco_metrics","alias":"eco_metrics_live"}}]}`, nil); code != http.StatusOK {
		t.Fatalf("live alias add failed: %d %s", code, body)
	}
	if code, body, hdr := doHTTP(http.MethodPost, "/_plugins/_sql", `{"query":"SELECT service, latency_ms FROM eco_metrics_live ORDER BY latency_ms DESC"}`, nil); code != http.StatusOK || !strings.Contains(body, `"datarows"`) || hdr.Get("X-Elastic-Product") != "" {
		t.Fatalf("live OpenSearch _plugins/_sql failed: %d hdr=%v %s", code, hdr, body)
	}

	// 3. Round 73 Wave 3: ES|QL STATS pushdown, SQL GROUP BY pushdown, hybrid search & Doris 4.1 SHOW DATA telemetry
	srv.SetESDistribution("elasticsearch")
	srv.SetTargetESVersion("8.15.5")
	if code, body, _ := doHTTP(http.MethodPost, "/_query", `{
		"query": "FROM eco_metrics | STATS cnt = COUNT(*), avg_lat = AVG(latency_ms) BY service | SORT cnt DESC"
	}`, nil); code != http.StatusOK || !strings.Contains(body, `"avg_lat"`) {
		t.Fatalf("live ES|QL STATS pushdown failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/_sql", `{
		"query": "SELECT service, COUNT(*) AS cnt, SUM(latency_ms) AS sum_lat FROM eco_metrics GROUP BY service HAVING COUNT(*) >= 1"
	}`, nil); code != http.StatusOK || !strings.Contains(body, `"sum_lat"`) {
		t.Fatalf("live SQL GROUP BY pushdown failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/eco_metrics/_search", `{
		"query": {
			"hybrid": {
				"queries": [
					{"term": {"service": "api"}},
					{"range": {"latency_ms": {"gte": 5.0}}}
				]
			}
		}
	}`, nil); code != http.StatusOK || !strings.Contains(body, `"_id":"e1"`) {
		t.Fatalf("live hybrid search failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodGet, "/_cat/indices?v", "", nil); code != http.StatusOK || !strings.Contains(body, "eco_metrics") {
		t.Fatalf("live _cat/indices SHOW DATA telemetry failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodGet, "/eco_metrics/_stats", "", nil); code != http.StatusOK || !strings.Contains(body, `"store"`) {
		t.Fatalf("live _stats SHOW DATA telemetry failed: %d %s", code, body)
	}

	// 4. Round 74 Wave 3: ES|QL BUCKET pushdown, SQL HISTOGRAM/OFFSET/FETCH FIRST/CSV, hybrid bool.should & OpenSearch plugins/PPL
	if code, body, _ := doHTTP(http.MethodPost, "/_query", `{
		"query": "FROM eco_metrics | STATS cnt = COUNT(*) BY h = BUCKET(@timestamp, 1 hour) | SORT h ASC"
	}`, nil); code != http.StatusOK || !strings.Contains(body, "2026-12-01T10:00:00.000Z") {
		t.Fatalf("live ES|QL BUCKET pushdown failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/_sql", `{
		"query": "SELECT HISTOGRAM(latency_ms, 20) AS lat_b, COUNT(*) AS cnt FROM eco_metrics GROUP BY lat_b ORDER BY lat_b ASC OFFSET 0 ROWS FETCH FIRST 2 ROWS ONLY"
	}`, nil); code != http.StatusOK || !strings.Contains(body, `"lat_b"`) {
		t.Fatalf("live SQL HISTOGRAM + OFFSET/FETCH FIRST failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/_sql?format=csv", `{
		"query": "SELECT service, latency_ms FROM eco_metrics ORDER BY latency_ms ASC"
	}`, nil); code != http.StatusOK || !strings.Contains(body, "service,latency_ms") {
		t.Fatalf("live SQL CSV failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/eco_metrics/_search", `{
		"query": {
			"bool": {
				"should": [{"hybrid": {"queries": [{"term": {"service": "api"}}, {"range": {"latency_ms": {"gte": 20.0}}}]}}],
				"minimum_should_match": 1
			}
		}
	}`, nil); code != http.StatusOK || !strings.Contains(body, `"_id":"e1"`) {
		t.Fatalf("live hybrid bool.should failed: %d %s", code, body)
	}
	srv.SetESDistribution("opensearch")
	srv.SetTargetESVersion("2.15.0")
	if code, body, _ := doHTTP(http.MethodGet, "/_plugins/_security/dashboardsinfo", "", nil); code != http.StatusOK || !strings.Contains(body, "multitenancy_enabled") {
		t.Fatalf("live dashboardsinfo failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/_plugins/_ppl", `{"query":"search source=eco_metrics | dedup service | stats dc(service) as svcs"}`, nil); code != http.StatusOK || !strings.Contains(body, `"svcs"`) {
		t.Fatalf("live PPL dedup + dc failed: %d %s", code, body)
	}

	// 5. Round 75 Wave 2/3: ES|QL STATS ... WHERE & STD_DEV + CSV, SQL ILIKE/CASE/CAST, OpenSearch cursor + PPL span/fillnull, DROP INDEX mapping update
	srv.SetESDistribution("elasticsearch")
	srv.SetTargetESVersion("8.15.5")
	if code, body, _ := doHTTP(http.MethodPost, "/_query", `{
		"query": "FROM eco_metrics | STATS total = COUNT(*), fast = COUNT(*) WHERE latency_ms <= 20, sd = STD_DEV(latency_ms) BY service | SORT service ASC"
	}`, nil); code != http.StatusOK || !strings.Contains(body, `"fast"`) || !strings.Contains(body, `"sd"`) {
		t.Fatalf("live Round 75 ES|QL STATS WHERE + STD_DEV failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/_query?format=csv", `{
		"query": "FROM eco_metrics | KEEP service, latency_ms | SORT latency_ms ASC"
	}`, nil); code != http.StatusOK || !strings.Contains(body, "service,latency_ms") {
		t.Fatalf("live Round 75 ES|QL CSV failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/_sql", `{
		"query": "SELECT service, CASE WHEN latency_ms > 20 THEN 'slow' ELSE 'fast' END AS tier, CAST(latency_ms AS BIGINT) AS lat_i FROM eco_metrics WHERE service ILIKE 'AP%' ORDER BY lat_i ASC"
	}`, nil); code != http.StatusOK || !strings.Contains(body, `"fast"`) {
		t.Fatalf("live Round 75 SQL ILIKE/CASE/CAST failed: %d %s", code, body)
	}
	srv.SetESDistribution("opensearch")
	srv.SetTargetESVersion("2.15.0")
	if code, body, _ := doHTTP(http.MethodPost, "/_plugins/_sql", `{"query":"SELECT service FROM eco_metrics ORDER BY service ASC","fetch_size":1}`, nil); code != http.StatusOK || !strings.Contains(body, `"cursor"`) {
		t.Fatalf("live Round 75 OpenSearch _plugins/_sql cursor failed: %d %s", code, body)
	}
	if code, body, _ := doHTTP(http.MethodPost, "/_plugins/_ppl", `{"query":"search source=eco_metrics | fillnull with \"default\" in service | stats count() as cnt by span(latency_ms, 50)"}`, nil); code != http.StatusOK || !strings.Contains(body, `"cnt"`) {
		t.Fatalf("live Round 75 PPL fillnull+span failed: %d %s", code, body)
	}
}

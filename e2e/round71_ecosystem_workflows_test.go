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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR71EcosystemServer(t *testing.T, opensearchMode bool) (*proxy.Server, *httptest.Server) {
	t.Helper()
	srv := proxy.NewServer("es_compat", proxy.NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: !opensearchMode})
	srv.SetAllowTestFixtureAuth(true)
	if opensearchMode {
		srv.SetESDistribution("opensearch")
		srv.SetTargetESVersion("2.15.0")
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Close(context.Background())
	})
	return srv, ts
}

func doR71EcoHTTP(t *testing.T, client *http.Client, baseURL, method, path, body string, hdrs map[string]string) (int, map[string]any, http.Header, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequestWithContext %s %s failed: %v", method, path, err)
	}
	if body != "" && hdrs["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	rawBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response %s %s failed: %v", method, path, err)
	}
	raw := string(rawBytes)
	var parsed map[string]any
	if strings.HasPrefix(strings.TrimSpace(raw), "{") {
		_ = json.Unmarshal(rawBytes, &parsed)
	}
	return resp.StatusCode, parsed, resp.Header, raw
}

func TestRound71EcosystemWorkflows(t *testing.T) {
	t.Parallel()
	client := &http.Client{Timeout: 15 * time.Second}

	t.Run("Grafana_TimeSeries_Discovery_Aggs_And_MSearch", func(t *testing.T) {
		t.Parallel()
		_, ts := newR71EcosystemServer(t, false)
		code, _, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/metrics-grafana", `{
			"mappings": {
				"properties": {
					"@timestamp": {"type": "date"},
					"service":    {"type": "keyword"},
					"region":     {"type": "keyword"},
					"latency_ms": {"type": "double"},
					"status":     {"type": "integer"}
				}
			}
		}`, nil)
		if code != http.StatusOK {
			t.Fatalf("PUT /metrics-grafana failed: %d %s", code, raw)
		}

		bulkNDJSON := strings.Join([]string{
			`{"index":{"_index":"metrics-grafana","_id":"m1"}}`,
			`{"@timestamp":"2026-12-01T10:15:00Z","service":"api","region":"us-east","latency_ms":12.5,"status":200}`,
			`{"index":{"_index":"metrics-grafana","_id":"m2"}}`,
			`{"@timestamp":"2026-12-01T10:45:00Z","service":"api","region":"us-east","latency_ms":48.0,"status":503}`,
			`{"index":{"_index":"metrics-grafana","_id":"m3"}}`,
			`{"@timestamp":"2026-12-01T11:10:00Z","service":"api","region":"us-west","latency_ms":20.0,"status":200}`,
			`{"index":{"_index":"metrics-grafana","_id":"m4"}}`,
			`{"@timestamp":"2026-12-01T11:40:00Z","service":"auth","region":"us-west","latency_ms":35.0,"status":200}`,
			`{"index":{"_index":"metrics-grafana","_id":"m5"}}`,
			`{"@timestamp":"2026-12-01T12:05:00Z","service":"api","region":"us-east","latency_ms":90.0,"status":500}`,
			`{"index":{"_index":"metrics-grafana","_id":"m6"}}`,
			`{"@timestamp":"2026-12-01T12:30:00Z","service":"auth","region":"us-east","latency_ms":15.0,"status":200}`,
			"",
		}, "\n")
		code, bulkDoc, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_bulk?refresh=true", bulkNDJSON, map[string]string{
			"Content-Type": "application/x-ndjson",
		})
		if code != http.StatusOK || bulkDoc["errors"] != false {
			t.Fatalf("Grafana seed bulk failed: %d %s", code, raw)
		}

		// Discovery via _mapping + _field_caps
		if c, mapDoc, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodGet, "/metrics-grafana/_mapping", "", nil); c != http.StatusOK || mapDoc["metrics-grafana"] == nil {
			t.Fatalf("_mapping failed: %d %s", c, r)
		}
		if c, fcDoc, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/metrics-grafana/_field_caps?fields=*", `{}`, nil); c != http.StatusOK || fcDoc["fields"] == nil {
			t.Fatalf("_field_caps failed: %d %s", c, r)
		}

		// Time-series date_histogram + avg + percentiles + extended_stats + filters + moving_fn
		code, aggDoc, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/metrics-grafana/_search", `{
			"size": 0,
			"aggs": {
				"over_time": {
					"date_histogram": {
						"field": "@timestamp",
						"fixed_interval": "1h"
					},
					"aggs": {
						"avg_latency": {"avg": {"field": "latency_ms"}},
						"pct_latency": {"percentiles": {"field": "latency_ms", "percents": [50, 95, 99]}},
						"lat_stats":   {"extended_stats": {"field": "latency_ms"}},
						"errors":      {"filters": {"filters": {"err_5xx": {"range": {"status": {"gte": 500}}}}}},
						"ma_latency":  {"moving_fn": {"buckets_path": "avg_latency", "window": 2, "script": "MovingFunctions.unweightedAvg(values)"}}
					}
				}
			}
		}`, nil)
		if code != http.StatusOK {
			t.Fatalf("Grafana time-series query failed: %d %s", code, raw)
		}
		aggs, _ := aggDoc["aggregations"].(map[string]any)
		ot, _ := aggs["over_time"].(map[string]any)
		buckets, _ := ot["buckets"].([]any)
		if len(buckets) != 3 {
			t.Fatalf("expected 3 hourly Grafana buckets, got %d (%s)", len(buckets), raw)
		}
		b0, _ := buckets[0].(map[string]any)
		if b0["avg_latency"] == nil || b0["pct_latency"] == nil || b0["lat_stats"] == nil || b0["errors"] == nil {
			t.Fatalf("expected Grafana sub-aggs on bucket 0, got %#v", b0)
		}

		// Grafana dashboard multi-panel _msearch
		msearchBody := strings.Join([]string{
			`{"index":"metrics-grafana"}`,
			`{"size":0,"query":{"term":{"service":"api"}}}`,
			`{"index":"metrics-grafana"}`,
			`{"size":0,"query":{"range":{"status":{"gte":500}}}}`,
			"",
		}, "\n")
		code, msDoc, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/metrics-grafana/_msearch", msearchBody, map[string]string{
			"Content-Type": "application/x-ndjson",
		})
		resps, _ := msDoc["responses"].([]any)
		if code != http.StatusOK || len(resps) != 2 {
			t.Fatalf("Grafana _msearch expected 2 responses, got %d %s", code, raw)
		}
	})

	t.Run("Vector_Gzip_Bulk_DataStream_And_ES8_ES9_Negotiation", func(t *testing.T) {
		t.Parallel()
		_, ts := newR71EcosystemServer(t, false)

		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/_index_template/vector_logs_tpl", `{
			"index_patterns": ["logs-vector-*"],
			"data_stream": {},
			"priority": 200,
			"template": {
				"mappings": {
					"properties": {
						"@timestamp":  {"type": "date"},
						"service":     {"type": "keyword"},
						"message":     {"type": "text"},
						"bytes":       {"type": "long"},
						"ingested_by": {"type": "keyword"}
					}
				}
			}
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT template failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/_ingest/pipeline/vector_enrich", `{
			"description": "Tag Vector events",
			"processors": [{"set": {"field": "ingested_by", "value": "vector"}}]
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT ingest pipeline failed: %d %s", c, r)
		}

		// Compress NDJSON bulk payload with gzip and negotiate ES 9 wire compat
		ndjson := strings.Join([]string{
			`{"create":{"_index":"logs-vector-prod"}}`,
			`{"@timestamp":"2026-12-01T10:00:00Z","service":"edge","message":"request handled","bytes":512}`,
			`{"create":{"_index":"logs-vector-prod"}}`,
			`{"@timestamp":"2026-12-01T10:01:00Z","service":"worker","message":"job finished","bytes":1024}`,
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

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/_bulk?pipeline=vector_enrich&refresh=true", &gzBuf)
		if err != nil {
			t.Fatalf("NewRequestWithContext failed: %v", err)
		}
		req.Header.Set("Content-Encoding", "gzip")
		req.Header.Set("Content-Type", "application/vnd.elasticsearch+x-ndjson; compatible-with=9")
		req.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=9")
		req.Header.Set("X-Elastic-Client-Meta", "es=9.0.0")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("Vector gzip bulk failed: %v", err)
		}
		rawBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "compatible-with=9") {
			t.Fatalf("Vector bulk unexpected status/ct: %d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), string(rawBytes))
		}
		var bulkRes map[string]any
		if err := json.Unmarshal(rawBytes, &bulkRes); err != nil || bulkRes["errors"] != false {
			t.Fatalf("Vector bulk errors: %v %s", err, string(rawBytes))
		}

		// ES 8 handshake + search verifying pipeline enrichment
		code, hsDoc, hdr8, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodGet, "/", "", map[string]string{
			"Accept": "application/vnd.elasticsearch+json; compatible-with=8",
		})
		if code != http.StatusOK || !strings.Contains(hdr8.Get("Content-Type"), "compatible-with=8") {
			t.Fatalf("ES 8 handshake failed: %d ct=%q %s", code, hdr8.Get("Content-Type"), raw)
		}
		if ver, _ := hsDoc["version"].(map[string]any); !strings.HasPrefix(fmt.Sprint(ver["number"]), "8.") {
			t.Fatalf("expected 8.x handshake, got %#v", ver)
		}

		code, searchDoc, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/logs-vector-prod/_search", `{
			"query": {"term": {"ingested_by": "vector"}}
		}`, nil)
		if code != http.StatusOK {
			t.Fatalf("Vector search failed: %d %s", code, raw)
		}
		hitsWrap, _ := searchDoc["hits"].(map[string]any)
		hitsList, _ := hitsWrap["hits"].([]any)
		if len(hitsList) != 2 {
			t.Fatalf("expected 2 Vector docs enriched with ingested_by=vector, got %d (%s)", len(hitsList), raw)
		}
	})

	t.Run("Kibana_SavedObjects_OptimisticConcurrency_AsyncSearch_PIT_And_Privileges", func(t *testing.T) {
		t.Parallel()
		_, ts := newR71EcosystemServer(t, false)
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/.kibana", `{
			"mappings": {"properties": {"type": {"type": "keyword"}, "title": {"type": "text"}, "order": {"type": "integer"}}}
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT /.kibana failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/.kibana/_doc/dashboard:dash-1?refresh=true", `{"type":"dashboard","title":"Overview","order":1}`, nil); c != http.StatusCreated && c != http.StatusOK {
			t.Fatalf("PUT dash-1 failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/.kibana/_doc/dashboard:dash-2?refresh=true", `{"type":"dashboard","title":"Latency","order":2}`, nil); c != http.StatusCreated && c != http.StatusOK {
			t.Fatalf("PUT dash-2 failed: %d %s", c, r)
		}

		code, getDoc, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodGet, "/.kibana/_doc/dashboard:dash-1", "", nil)
		if code != http.StatusOK {
			t.Fatalf("GET dash-1 failed: %d %s", code, raw)
		}
		seqNo := int64(getDoc["_seq_no"].(float64))
		primTerm := int64(getDoc["_primary_term"].(float64))

		// Stale CAS fails with 409
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/.kibana/_doc/dashboard:dash-1?if_seq_no=9999&if_primary_term=1", `{"type":"dashboard","title":"Stale","order":1}`, nil); c != http.StatusConflict {
			t.Fatalf("expected 409 on stale CAS saved object update, got %d %s", c, r)
		}
		// Matching CAS succeeds
		casURL := fmt.Sprintf("/.kibana/_doc/dashboard:dash-1?if_seq_no=%d&if_primary_term=%d&refresh=true", seqNo, primTerm)
		if c, updDoc, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, casURL, `{"type":"dashboard","title":"Overview v2","order":1}`, nil); c != http.StatusOK || updDoc["_version"] != float64(2) {
			t.Fatalf("expected 200 _version=2 on valid CAS update, got %d %s", c, r)
		}

		// _async_search
		code, asyncDoc, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/.kibana/_async_search", `{"query":{"term":{"type":"dashboard"}}}`, nil)
		if code != http.StatusOK || asyncDoc["is_partial"] != false || asyncDoc["response"] == nil {
			t.Fatalf("_async_search failed: %d %s", code, raw)
		}

		// PIT + search_after pagination + DELETE /_pit
		code, pitDoc, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/.kibana/_pit?keep_alive=1m", "", nil)
		pitID, _ := pitDoc["id"].(string)
		if code != http.StatusOK || pitID == "" {
			t.Fatalf("open PIT failed: %d %s", code, raw)
		}
		code, page1, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_search", fmt.Sprintf(`{
			"size": 1,
			"pit": {"id": %q},
			"sort": [{"order": "asc"}]
		}`, pitID), nil)
		if code != http.StatusOK {
			t.Fatalf("PIT page1 failed: %d %s", code, raw)
		}
		p1Hits := page1["hits"].(map[string]any)["hits"].([]any)
		if len(p1Hits) != 1 {
			t.Fatalf("expected 1 hit on PIT page1, got %d", len(p1Hits))
		}
		cursor := p1Hits[0].(map[string]any)["sort"]
		cursorJSON, _ := json.Marshal(cursor)
		code, page2, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_search", fmt.Sprintf(`{
			"size": 1,
			"pit": {"id": %q},
			"search_after": %s,
			"sort": [{"order": "asc"}]
		}`, pitID, string(cursorJSON)), nil)
		if code != http.StatusOK || len(page2["hits"].(map[string]any)["hits"].([]any)) != 1 {
			t.Fatalf("PIT page2 failed: %d %s", code, raw)
		}
		if c, delPit, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodDelete, "/_pit", fmt.Sprintf(`{"id":%q}`, pitID), nil); c != http.StatusOK || delPit["succeeded"] != true {
			t.Fatalf("DELETE /_pit failed: %d %s", c, r)
		}

		// _has_privileges
		if c, privDoc, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_security/user/_has_privileges", `{
			"cluster": ["monitor"],
			"index": [{"names": [".kibana"], "privileges": ["read","write"]}]
		}`, nil); c != http.StatusOK || privDoc["has_all_requested"] != true {
			t.Fatalf("_has_privileges failed: %d %s", c, r)
		}
	})

	t.Run("Logstash_Filebeat_Components_ILM_Rollover_And_Ingest", func(t *testing.T) {
		t.Parallel()
		_, ts := newR71EcosystemServer(t, false)
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/_component_template/beat_common_comp", `{
			"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword"}, "msg": {"type": "text"}}}}
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT component template failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/_ilm/policy/filebeat_ilm", `{
			"policy": {"phases": {"hot": {"actions": {"rollover": {"max_age": "1d"}}}}}
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT ILM policy failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/_index_template/filebeat_tpl", `{
			"index_patterns": ["filebeat-8.*"],
			"composed_of": ["beat_common_comp"],
			"data_stream": {},
			"priority": 250,
			"template": {"settings": {"index.lifecycle.name": "filebeat_ilm"}}
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT index_template failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/_ingest/pipeline/filebeat_pipe", `{
			"processors": [{"set": {"field": "collector", "value": "filebeat"}}]
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT ingest pipeline failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/_data_stream/filebeat-8.15.5", "", nil); c != http.StatusOK {
			t.Fatalf("PUT data_stream failed: %d %s", c, r)
		}
		if c, b1, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_bulk?pipeline=filebeat_pipe&refresh=true", strings.Join([]string{
			`{"create":{"_index":"filebeat-8.15.5"}}`,
			`{"@timestamp":"2026-12-01T08:00:00Z","host":"node-1","msg":"gen1 event"}`,
			"",
		}, "\n"), map[string]string{"Content-Type": "application/x-ndjson"}); c != http.StatusOK || b1["errors"] != false {
			t.Fatalf("gen1 bulk failed: %d %s", c, r)
		}
		if c, roDoc, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/filebeat-8.15.5/_rollover", `{}`, nil); c != http.StatusOK || roDoc["rolled_over"] != true {
			t.Fatalf("data_stream rollover failed: %d %s", c, r)
		}
		if c, b2, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_bulk?pipeline=filebeat_pipe", strings.Join([]string{
			`{"create":{"_index":"filebeat-8.15.5"}}`,
			`{"@timestamp":"2026-12-01T09:00:00Z","host":"node-2","msg":"gen2 event"}`,
			"",
		}, "\n"), map[string]string{"Content-Type": "application/x-ndjson"}); c != http.StatusOK || b2["errors"] != false {
			t.Fatalf("gen2 bulk failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/filebeat-8.15.5/_refresh", "", nil); c != http.StatusOK {
			t.Fatalf("_refresh failed: %d %s", c, r)
		}
		code, dsSearch, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodGet, "/filebeat-8.15.5/_search", "", nil)
		if code != http.StatusOK || len(dsSearch["hits"].(map[string]any)["hits"].([]any)) != 2 {
			t.Fatalf("expected 2 docs across rolled-over Filebeat data stream, got %d %s", code, raw)
		}
	})

	t.Run("OpenMetadata_DataHub_OpenSearchMode_ISM_SQL_And_AliasSwap", func(t *testing.T) {
		t.Parallel()
		_, ts := newR71EcosystemServer(t, true)

		code, hsDoc, hdr, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodGet, "/", "", nil)
		ver, _ := hsDoc["version"].(map[string]any)
		if code != http.StatusOK || ver["distribution"] != "opensearch" || hdr.Get("X-Elastic-Product") != "" {
			t.Fatalf("unexpected OpenSearch handshake: %d hdr=%v %s", code, hdr, raw)
		}

		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/om_entities_v1", `{
			"mappings": {"properties": {"fqn": {"type": "keyword"}, "entityType": {"type": "keyword"}}}
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT om_entities_v1 failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/om_entities_v2", `{
			"mappings": {"properties": {"fqn": {"type": "keyword"}, "entityType": {"type": "keyword"}}}
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT om_entities_v2 failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/_search/pipeline/om_rank", `{
			"request_processors": [{"filter_query": {"term": {"entityType": "table"}}}]
		}`, nil); c != http.StatusOK {
			t.Fatalf("PUT _search/pipeline failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/_plugins/_ism/policies/om_ret", `{
			"policy": {"description": "retention", "default_state": "active"}
		}`, nil); c != http.StatusCreated {
			t.Fatalf("PUT ISM policy failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_plugins/_ism/add/om_entities_v1", `{"policy_id":"om_ret"}`, nil); c != http.StatusOK {
			t.Fatalf("ISM add failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPut, "/om_entities_v2/_doc/tbl1?refresh=true", `{"fqn":"prod.sales.orders","entityType":"table"}`, nil); c != http.StatusCreated && c != http.StatusOK {
			t.Fatalf("index tbl1 into v2 failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"om_entities_v1","alias":"om_entities"}}]}`, nil); c != http.StatusOK {
			t.Fatalf("initial alias failed: %d %s", c, r)
		}
		if c, _, _, r := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_aliases", `{
			"actions": [
				{"remove": {"index": "om_entities_v1", "alias": "om_entities"}},
				{"add":    {"index": "om_entities_v2", "alias": "om_entities"}}
			]
		}`, nil); c != http.StatusOK {
			t.Fatalf("atomic alias swap failed: %d %s", c, r)
		}
		code, sDoc, _, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/om_entities/_search?search_pipeline=om_rank", `{"query":{"match_all":{}}}`, nil)
		if code != http.StatusOK || len(sDoc["hits"].(map[string]any)["hits"].([]any)) != 1 {
			t.Fatalf("OpenMetadata alias+search_pipeline search failed: %d %s", code, raw)
		}
		code, sqlDoc, hdrSQL, raw := doR71EcoHTTP(t, client, ts.URL, http.MethodPost, "/_plugins/_sql", `{"query":"SELECT fqn FROM om_entities_v2 WHERE entityType = 'table'"}`, nil)
		if code != http.StatusOK || sqlDoc["status"] != float64(200) || hdrSQL.Get("X-Elastic-Product") != "" {
			t.Fatalf("OpenMetadata _plugins/_sql failed: %d hdr=%v %s", code, hdrSQL, raw)
		}
	})
}

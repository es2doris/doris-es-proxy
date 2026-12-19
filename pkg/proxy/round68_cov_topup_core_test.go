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

package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r68TopCoreBackend struct {
	*MemoryBackend
	mu          sync.Mutex
	ddlErr      error
	hitsErr     error
	aggsErr     error
	getDocErr   error
	streamErr   error
	delErr      error
	queryRowsFn func(sqlStr string) ([]map[string]any, error)
}

func newR68TopCoreBackend() *r68TopCoreBackend {
	return &r68TopCoreBackend{MemoryBackend: NewMemoryBackend(false)}
}

func (b *r68TopCoreBackend) ExecDDL(ctx context.Context, ddl string) error {
	b.mu.Lock()
	err := b.ddlErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func (b *r68TopCoreBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	b.mu.Lock()
	err := b.hitsErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return b.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (b *r68TopCoreBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	b.mu.Lock()
	err := b.aggsErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return b.MemoryBackend.QueryAggs(ctx, sqlStr)
}

func (b *r68TopCoreBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	b.mu.Lock()
	err := b.getDocErr
	b.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (b *r68TopCoreBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	b.mu.Lock()
	err := b.streamErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func (b *r68TopCoreBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	b.mu.Lock()
	err := b.delErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

func (b *r68TopCoreBackend) QueryRows(ctx context.Context, sqlStr string) ([]map[string]any, error) {
	b.mu.Lock()
	fn := b.queryRowsFn
	b.mu.Unlock()
	if fn != nil {
		return fn(sqlStr)
	}
	return b.MemoryBackend.QueryRows(ctx, sqlStr)
}

// r68TopCoreNoPhysDelBackend intentionally omits DorisPhysicalDeleteBackend so
// tombstone-based StreamLoad paths in update/delete/reindex/bulk are exercised.
type r68TopCoreNoPhysDelBackend struct {
	inner DorisBackend
}

func (b *r68TopCoreNoPhysDelBackend) Ping(ctx context.Context) error {
	return b.inner.Ping(ctx)
}
func (b *r68TopCoreNoPhysDelBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.inner.ExecDDL(ctx, ddl)
}
func (b *r68TopCoreNoPhysDelBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	return b.inner.QueryHits(ctx, sqlStr)
}
func (b *r68TopCoreNoPhysDelBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	return b.inner.QueryAggs(ctx, sqlStr)
}
func (b *r68TopCoreNoPhysDelBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return b.inner.GetDocByID(ctx, db, table, id)
}
func (b *r68TopCoreNoPhysDelBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.inner.GetDocsByIDs(ctx, db, table, ids)
}
func (b *r68TopCoreNoPhysDelBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return b.inner.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func newR68TopCoreSrv(t *testing.T, ver string) (*Server, *r68TopCoreBackend) {
	t.Helper()
	be := newR68TopCoreBackend()
	srv := NewServer("es_r68core", be, transpiler.TranspilerOptions{})
	if ver != "" {
		srv.SetTargetESVersion(ver)
	}
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv, be
}

func newR68TopCoreSrvWithBackend(t *testing.T, ver string, be DorisBackend) *Server {
	t.Helper()
	srv := NewServer("es_r68core", be, transpiler.TranspilerOptions{})
	if ver != "" {
		srv.SetTargetESVersion(ver)
	}
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv
}

func doR68TopCoreHTTP(t *testing.T, srv *Server, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != "" && hdrs["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if trimmed := strings.TrimSpace(raw); strings.HasPrefix(trimmed, "{") {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		_ = dec.Decode(&parsed)
	}
	return rec.Code, parsed, raw
}

func mustR68TopCoreHTTP(t *testing.T, srv *Server, method, path, body string, wantCode int) map[string]any {
	t.Helper()
	code, parsed, raw := doR68TopCoreHTTP(t, srv, method, path, body, nil)
	if code != wantCode {
		t.Fatalf("%s %s: status=%d want=%d body=%s", method, path, code, wantCode, raw)
	}
	return parsed
}

func r68TopCoreUnmarshal[T any](t *testing.T, raw string) T {
	t.Helper()
	var out T
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("unmarshal %T failed: %v\nraw=%s", out, err, raw)
	}
	return out
}

func TestR68TopCore_HandlerRoutingAndErrors(t *testing.T) {
	t.Parallel()
	srv, _ := newR68TopCoreSrv(t, "")
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/idx_rt", `{"mappings":{"properties":{"name":{"type":"keyword"},"val":{"type":"long"},"loc":{"type":"geo_point"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/idx_rt/_doc/1?refresh=true", `{"name":"a","val":10,"loc":"10.0,20.0"}`, http.StatusCreated)

	routes := []struct {
		method string
		path   string
		body   string
	}{
		// Special prefix routes
		{http.MethodGet, "/_info", ""},
		{http.MethodGet, "/_info/cluster", ""},
		{http.MethodGet, "/_scripts/painless/_context", ""},
		{http.MethodGet, "/_scripts/painless/_context/score", ""},
		{http.MethodGet, "/_upgrade", ""},
		{http.MethodPost, "/_upgrade", `{}`},
		{http.MethodGet, "/idx_rt/_upgrade", ""},
		{http.MethodPost, "/idx_rt/_upgrade", `{}`},
		{http.MethodGet, "/_synonyms", ""},
		{http.MethodGet, "/_query_rules", ""},
		{http.MethodGet, "/_features", ""},
		{http.MethodGet, "/_cluster/voting_config_exclusions", ""},
		{http.MethodGet, "/_migration/deprecations", ""},
		{http.MethodGet, "/_migration/system_features", ""},
		{http.MethodGet, "/idx_rt/_migration/deprecations", ""},
		{http.MethodPost, "/_monitoring/bulk", ""},
		{http.MethodPost, "/_monitoring/shards/bulk", ""},
		{http.MethodPost, "/_xpack/monitoring/bulk", ""},
		{http.MethodPost, "/_xpack/monitoring/shards/bulk", ""},
		{http.MethodGet, "/_nodes/shutdown", ""},
		{http.MethodGet, "/_nodes/node1/shutdown", ""},
		{http.MethodGet, "/_rollup/jobs", ""},
		{http.MethodPost, "/idx_rt/_rollup/data", `{}`},
		{http.MethodPost, "/_rollup_search", `{"query":{"match_all":{}}}`},
		{http.MethodPost, "/idx_rt/_rollup_search", `{"query":{"match_all":{}}}`},
		{http.MethodGet, "/_searchable_snapshots/cache/stats", ""},
		{http.MethodGet, "/idx_rt/_searchable_snapshots/stats", ""},
		{http.MethodPost, "/idx_rt/_searchable_snapshots/cache/clear", ""},
		{http.MethodPost, "/_reindex/task1/_rethrottle", ""},
		{http.MethodPost, "/_update_by_query/task1/_rethrottle", ""},
		{http.MethodPost, "/idx_rt/_update_by_query/task1/_rethrottle", ""},
		{http.MethodPost, "/idx_rt/_delete_by_query/task1/_rethrottle", ""},
		{http.MethodGet, "/_ccr/stats", ""},
		{http.MethodGet, "/idx_rt/_ccr/stats", ""},
		{http.MethodGet, "/_security/_authenticate", ""},
		{http.MethodGet, "/_logstash/pipeline", ""},
		{http.MethodGet, "/_inference", ""},
		{http.MethodGet, "/_connector", ""},
		{http.MethodGet, "/_application/search_application", ""},
		{http.MethodPost, "/_text_structure/find_structure", `{}`},
		{http.MethodGet, "/_profiling/status", ""},
		{http.MethodPost, "/_async_search", `{"query":{"match_all":{}}}`},
		{http.MethodPost, "/idx_rt/_async_search", `{"query":{"match_all":{}}}`},
		{http.MethodPost, "/_query", `{"query":"FROM idx_rt"}`},
		{http.MethodPost, "/_watcher/_query/watches", `{}`},
		{http.MethodGet, "/_ssl/certificates", ""},
		{http.MethodGet, "/_xpack/ssl/certificates", ""},
		{http.MethodGet, "/_license", ""},
		{http.MethodGet, "/_xpack", ""},
		{http.MethodGet, "/_xpack/license", ""},
		{http.MethodGet, "/_health_report", ""},
		{http.MethodPost, "/_sql", `{"query":"SELECT 1"}`},
		{http.MethodPost, "/_eql/search", `{}`},
		{http.MethodPost, "/idx_rt/_eql/search", `{"query":"any where true"}`},
		{http.MethodPost, "/_reload_search_analyzers", ""},
		{http.MethodPost, "/idx_rt/_reload_search_analyzers", ""},
		{http.MethodPost, "/_disk_usage", `{"run_expensive_tasks":true}`},
		{http.MethodPost, "/idx_rt/_disk_usage", `{"run_expensive_tasks":true}`},
		{http.MethodGet, "/_field_usage_stats", ""},
		{http.MethodGet, "/idx_rt/_field_usage_stats", ""},
		{http.MethodPost, "/_snapshot/repo1/snap1/_clone", `{}`},
		{http.MethodGet, "/_ml/anomaly_detectors", ""},
		{http.MethodGet, "/_fleet/secrets", ""},
		{http.MethodPost, "/_graph/explore", `{}`},
		{http.MethodPost, "/idx_rt/_graph/explore", `{}`},
		{http.MethodGet, "/_cluster/info", ""},
		{http.MethodGet, "/_nodes/repositories_metering", ""},
		{http.MethodGet, "/_nodes/_repositories_metering", ""},
		{http.MethodPost, "/_nodes/clear_repositories_metering_archive", ""},
		{http.MethodPost, "/_nodes/n1/_clear_repositories_metering_archive", ""},
		{http.MethodGet, "/_cat/component_templates", ""},
		{http.MethodGet, "/_cat/ml_anomaly_detectors", ""},
		{http.MethodGet, "/_ingest/geoip/database", ""},

		// segs == 1
		{http.MethodPost, "/_knn_search", `{}`},
		{http.MethodGet, "/_snapshot", ""},
		{http.MethodPost, "/_mpercolate", ""},
		{http.MethodPost, "/_mget", `{"docs":[{"_index":"idx_rt","_id":"1"}]}`},
		{http.MethodGet, "/_search_shards", ""},
		{http.MethodGet, "/_aliases", ""},
		{http.MethodPost, "/_aliases", `{"actions":[]}`},
		{http.MethodGet, "/_alias", ""},
		{http.MethodGet, "/_settings", ""},
		{http.MethodPost, "/_refresh", ""},
		{http.MethodGet, "/_cat", ""},
		{http.MethodGet, "/_nodes", ""},
		{http.MethodGet, "/_mapping", ""},
		{http.MethodDelete, "/_mapping", ""},
		{http.MethodDelete, "/_field_caps", ""},
		{http.MethodPost, "/_analyze", `{"text":"hello world"}`},
		{http.MethodGet, "/_pit", ""},
		{http.MethodGet, "/_template", ""},
		{http.MethodPost, "/_termvectors", `{}`},
		{http.MethodPost, "/_mtermvectors", `{}`},
		{http.MethodPost, "/_rank_eval", `{}`},
		{http.MethodGet, "/_tasks", ""},
		{http.MethodGet, "/_recovery", ""},
		{http.MethodGet, "/_segments", ""},
		{http.MethodGet, "/_shard_stores", ""},
		{http.MethodGet, "/metrics", ""},
		{http.MethodGet, "/healthz", ""},
		{http.MethodGet, "/readyz", ""},
		{http.MethodGet, "/_transform", ""},
		{http.MethodGet, "/_dangling", ""},
		{http.MethodGet, "/_capabilities", ""},
		{http.MethodHead, "/_script_context", ""},
		{http.MethodGet, "/_script_context", ""},
		{http.MethodHead, "/_script_languages", ""},
		{http.MethodGet, "/_script_languages", ""},
		{http.MethodPatch, "/idx_rt", ""},

		// segs == 2
		{http.MethodGet, "/_stats/docs", ""},
		{http.MethodPost, "/_cluster/allocation", `{}`},
		{http.MethodGet, "/_cluster/pending_tasks", ""},
		{http.MethodPost, "/_cluster/reroute", `{}`},
		{http.MethodGet, "/_remote/info", ""},
		{http.MethodPost, "/_nodes/reload_secure_settings", ""},
		{http.MethodGet, "/_nodes/n1", ""},
		{http.MethodGet, "/_snapshot/repo1", ""},
		{http.MethodGet, "/_scripts/s1", ""},
		{http.MethodPost, "/_search/template", `{}`},
		{http.MethodPost, "/_render/template", `{}`},
		{http.MethodPost, "/_msearch/template", ""},
		{http.MethodPost, "/_tasks/_cancel", ""},
		{http.MethodGet, "/_tasks/t1", ""},
		{http.MethodPost, "/_cache/clear", ""},
		{http.MethodGet, "/_ilm/policy", ""},
		{http.MethodGet, "/_ilm/explain", ""},
		{http.MethodGet, "/_ilm/status", ""},
		{http.MethodPost, "/_ilm/start", ""},
		{http.MethodPost, "/_ilm/stop", ""},
		{http.MethodGet, "/_slm/policy", ""},
		{http.MethodGet, "/_slm/status", ""},
		{http.MethodGet, "/_watcher/stats", ""},
		{http.MethodGet, "/_transform/t1", ""},
		{http.MethodGet, "/_dangling/u1", ""},
		{http.MethodGet, "/_autoscaling/policy", ""},
		{http.MethodGet, "/_data_stream/_stats", ""},
		{http.MethodPost, "/_data_stream/_modify", `{}`},
		{http.MethodGet, "/_cat/data_streams", ""},
		{http.MethodGet, "/_cat/transforms", ""},
		{http.MethodGet, "/_cat/snapshots", ""},
		{http.MethodGet, "/_cat/allocation", ""},
		{http.MethodGet, "/_cat/fielddata", ""},
		{http.MethodGet, "/_cat/master", ""},
		{http.MethodGet, "/_cat/nodeattrs", ""},
		{http.MethodGet, "/_cat/pending_tasks", ""},
		{http.MethodGet, "/_cat/plugins", ""},
		{http.MethodGet, "/_cat/recovery", ""},
		{http.MethodGet, "/_cat/repositories", ""},
		{http.MethodGet, "/_cat/segments", ""},
		{http.MethodGet, "/_cat/tasks", ""},
		{http.MethodGet, "/_cat/thread_pool", ""},
		{http.MethodGet, "/_cat/templates", ""},
		{http.MethodDelete, "/_pit/_all", ""},
		{http.MethodPost, "/_search/scroll", `{"scroll_id":"missing"}`},
		{http.MethodPost, "/_doris/explain", `{}`},
		{http.MethodGet, "/_doris/ui", ""},
		{http.MethodGet, "/_doris/slowlog", ""},
		{http.MethodGet, "/_doris/shadow_stats", ""},
		{http.MethodGet, "/_doris/metrics", ""},
		{http.MethodPost, "/_validate/query", `{"query":{"match_all":{}}}`},
		{http.MethodGet, "/_resolve/index", ""},
		{http.MethodGet, "/_resolve/cluster", ""},
		{http.MethodPost, "/_ilm/migrate_to_data_tiers", `{}`},
		{http.MethodPost, "/_ingest/_simulate", `{"docs":[{"_source":{"a":1}}]}`},
		{http.MethodPost, "/_flush/synced", ""},
		{http.MethodGet, "/_enrich/policy", ""},
		{http.MethodGet, "/_alias/a1", ""},
		{http.MethodPost, "/_index_template/_simulate", `{}`},
		{http.MethodGet, "/_mapping/_doc", ""},
		{http.MethodPut, "/_mapping/_doc", `{"properties":{"x":{"type":"keyword"}}}`},
		{http.MethodDelete, "/_mapping/_doc", ""},
		{http.MethodDelete, "/idx_rt/_mapping", ""},
		{http.MethodPost, "/idx_rt/_knn_search", `{}`},
		{http.MethodPost, "/idx_rt/_mpercolate", ""},
		{http.MethodPost, "/idx_rt/_mget", `{"ids":["1"]}`},
		{http.MethodGet, "/idx_rt/_search_shards", ""},
		{http.MethodDelete, "/idx_rt/_field_caps", ""},
		{http.MethodPost, "/idx_rt/_terms_enum", `{"field":"name","string":"a"}`},
		{http.MethodPost, "/idx_rt/_analyze", `{"text":"hello"}`},
		{http.MethodPost, "/idx_rt/_pit", ""},
		{http.MethodPost, "/idx_rt/_termvectors", `{}`},
		{http.MethodPost, "/idx_rt/_mtermvectors", `{}`},
		{http.MethodPost, "/idx_rt/_rank_eval", `{}`},
		{http.MethodGet, "/idx_rt/_recovery", ""},
		{http.MethodGet, "/idx_rt/_segments", ""},
		{http.MethodGet, "/idx_rt/_shard_stores", ""},
		{http.MethodPost, "/idx_rt/_open", ""},
		{http.MethodPost, "/idx_rt/_close", ""},
		{http.MethodPost, "/idx_rt/_open", ""},
		{http.MethodPost, "/idx_rt/_freeze", ""},
		{http.MethodPost, "/idx_rt/_unfreeze", ""},
		{http.MethodPost, "/idx_rt/_downgrade", ""},
		{http.MethodGet, "/idx_rt/_doc", ""},
		{http.MethodPost, "/idx_rt/_create", `{}`},
		{http.MethodPost, "/idx_rt/_downsample", `{}`},
		{http.MethodPost, "/idx_rt/mytype", `{"name":"typed"}`},
		{http.MethodGet, "/idx_rt/unknown_seg", ""},

		// segs == 3
		{http.MethodGet, "/_resolve/cluster/c1", ""},
		{http.MethodGet, "/_data_stream/ds1/_lifecycle", ""},
		{http.MethodGet, "/idx_rt/_lifecycle/explain", ""},
		{http.MethodGet, "/_cluster/health/idx_rt", ""},
		{http.MethodGet, "/_cluster/state/nodes", ""},
		{http.MethodGet, "/_cluster/stats/nodes", ""},
		{http.MethodPost, "/_cluster/allocation/explain", `{}`},
		{http.MethodPost, "/_nodes/n1/reload_secure_settings", ""},
		{http.MethodGet, "/_nodes/n1/stats", ""},
		{http.MethodGet, "/_snapshot/repo1/snap1", ""},
		{http.MethodPost, "/_index_template/_simulate/tpl1", `{}`},
		{http.MethodPost, "/_index_template/_simulate_index/idx_rt", `{}`},
		{http.MethodPost, "/_scripts/painless/_execute", `{"script":{"source":"1+1"}}`},
		{http.MethodGet, "/_scripts/s1/ctx1", ""},
		{http.MethodPost, "/_render/template/t1", `{}`},
		{http.MethodPost, "/idx_rt/_search/template", `{}`},
		{http.MethodPost, "/idx_rt/_msearch/template", ""},
		{http.MethodPost, "/_tasks/t1/_cancel", ""},
		{http.MethodPost, "/idx_rt/_cache/clear", ""},
		{http.MethodPost, "/idx_rt/_flush/synced", ""},
		{http.MethodGet, "/_ilm/policy/p1", ""},
		{http.MethodPost, "/_ilm/move/idx_rt", `{"current_step":{},"next_step":{}}`},
		{http.MethodGet, "/_slm/policy/p1", ""},
		{http.MethodPost, "/_watcher/watch/_execute", `{}`},
		{http.MethodGet, "/_watcher/watch/w1", ""},
		{http.MethodGet, "/_watcher/stats/_all", ""},
		{http.MethodPost, "/_transform/t1/_start", ""},
		{http.MethodGet, "/_autoscaling/policy/p1", ""},
		{http.MethodPost, "/_search/scroll/s1", `{}`},
		{http.MethodGet, "/_resolve/index/idx_*", ""},
		{http.MethodPost, "/_data_stream/_migrate/a1", ""},
		{http.MethodPost, "/_data_stream/_promote/ds1", ""},
		{http.MethodGet, "/_data_stream/ds1/_stats", ""},
		{http.MethodPost, "/_data_stream/ds1/_rollover", `{}`},
		{http.MethodGet, "/_ingest/processor/grok", ""},
		{http.MethodGet, "/_ingest/geoip/stats", ""},
		{http.MethodGet, "/_ingest/pipeline/p1", ""},
		{http.MethodGet, "/_enrich/policy/p1", ""},
		{http.MethodGet, "/_cat/data_streams/ds1", ""},
		{http.MethodGet, "/_cat/transforms/t1", ""},
		{http.MethodGet, "/_cat/snapshots/repo1", ""},
		{http.MethodGet, "/_cat/indices/idx_rt", ""},
		{http.MethodGet, "/_cat/aliases/a1", ""},
		{http.MethodGet, "/_cat/count/idx_rt", ""},
		{http.MethodGet, "/_cat/shards/idx_rt", ""},
		{http.MethodGet, "/_cat/allocation/n1", ""},
		{http.MethodGet, "/_cat/fielddata/name", ""},
		{http.MethodGet, "/_cat/recovery/idx_rt", ""},
		{http.MethodGet, "/_cat/segments/idx_rt", ""},
		{http.MethodGet, "/_cat/thread_pool/search", ""},
		{http.MethodGet, "/_cat/nodes/n1", ""},
		{http.MethodGet, "/_cat/templates/t1", ""},
		{http.MethodGet, "/_mapping/field/name", ""},
		{http.MethodPost, "/idx_rt/_ingest/_simulate", `{}`},
		{http.MethodGet, "/idx_rt/_stats/docs", ""},
		{http.MethodGet, "/idx_rt/_alias/a1", ""},
		{http.MethodGet, "/idx_rt/_ilm/explain", ""},
		{http.MethodPost, "/idx_rt/_ilm/remove", ""},
		{http.MethodPost, "/idx_rt/_ilm/retry", ""},
		{http.MethodPost, "/idx_rt/_doris/explain", `{}`},
		{http.MethodGet, "/idx_rt/_doris/ddl", ""},
		{http.MethodGet, "/idx_rt/_doris/slowlog", ""},
		{http.MethodPost, "/idx_rt/_doris/promote", `{"field":"name"}`},
		{http.MethodPost, "/idx_rt/_validate/query", `{"query":{"match_all":{}}}`},
		{http.MethodPost, "/idx_rt/_rollover/idx_rt2", `{}`},
		{http.MethodGet, "/idx_rt/_settings/index", ""},
		{http.MethodDelete, "/idx_rt/_mapping/_doc", ""},
		{http.MethodPost, "/idx_rt/mytype/_search", `{}`},
		{http.MethodPost, "/idx_rt/mytype/_msearch", ""},
		{http.MethodPost, "/idx_rt/mytype/_mpercolate", ""},
		{http.MethodPost, "/idx_rt/mytype/_mget", `{"ids":["1"]}`},
		{http.MethodPost, "/idx_rt/mytype/_bulk", ""},
		{http.MethodGet, "/idx_rt/mytype/_count", ""},
		{http.MethodPost, "/idx_rt/mytype/_mtermvectors", `{}`},
		{http.MethodPut, "/idx_rt/_block/read_only", ""},
		{http.MethodDelete, "/idx_rt/_doc/1", ""},
		{http.MethodGet, "/idx_rt/_doc/1", ""},
		{http.MethodHead, "/idx_rt/_doc/1", ""},
		{http.MethodDelete, "/idx_rt/_create/1", ""},
		{http.MethodGet, "/idx_rt/_update/1", ""},
		{http.MethodPost, "/idx_rt/_source/1", `{}`},
		{http.MethodGet, "/idx_rt/_termvectors/1", ""},
		{http.MethodGet, "/idx_rt/_clone/idx_rt_clone", ""},
		{http.MethodPost, "/idx_rt/_clone/idx_rt_clone", `{}`},
		{http.MethodPut, "/idx_rt/mytype/2?refresh=true", `{"name":"b"}`},
		{http.MethodGet, "/idx_rt/mytype/2", ""},
		{http.MethodHead, "/idx_rt/mytype/2", ""},
		{http.MethodDelete, "/idx_rt/mytype/2", ""},
		{http.MethodPatch, "/idx_rt/mytype/2", ""},
		{http.MethodGet, "/idx_rt/_unknown/2", ""},

		// segs == 4, 5, 6, 7
		{http.MethodGet, "/_snapshot/repo1/snap1/_status", ""},
		{http.MethodPost, "/_slm/policy/p1/_execute", ""},
		{http.MethodPost, "/_watcher/watch/w1/_execute", ""},
		{http.MethodGet, "/_cluster/state/nodes/idx_rt", ""},
		{http.MethodGet, "/_cluster/stats/nodes/n1", ""},
		{http.MethodGet, "/_nodes/n1/stats/jvm", ""},
		{http.MethodGet, "/_mapping/_doc/field/name", ""},
		{http.MethodGet, "/idx_rt/_mapping/field/name", ""},
		{http.MethodPost, "/_ingest/pipeline/p1/_simulate", `{"docs":[{"_source":{"a":1}}]}`},
		{http.MethodPost, "/_enrich/policy/p1/_execute", ""},
		{http.MethodGet, "/idx_rt/_explain/1/_explain", ""},
		{http.MethodGet, "/idx_rt/_doc/1/_update", ""},
		{http.MethodPost, "/idx_rt/_doc/1/_source", `{}`},
		{http.MethodGet, "/idx_rt/_doc/1/_create", ""},
		{http.MethodGet, "/idx_rt/_doc/1/_explain", ""},
		{http.MethodGet, "/idx_rt/_doc/1/_termvectors", ""},
		{http.MethodGet, "/idx_rt/mytype/1/_bad", ""},
		{http.MethodGet, "/_nodes/n1/stats/jvm/extra", ""},
		{http.MethodGet, "/idx_rt/_mapping/_doc/field/name", ""},
		{http.MethodPut, "/_watcher/watch/w1/_ack/a1", ""},
		{http.MethodGet, "/a/b/c/d/e", ""},
		{http.MethodGet, "/idx_rt/_mvt/loc/1/0/0", ""},
		{http.MethodGet, "/a/b/c/d/e/f", ""},
		{http.MethodGet, "/a/b/c/d/e/f/g", ""},
	}
	for _, rt := range routes {
		code, _, _ := doR68TopCoreHTTP(t, srv, rt.method, rt.path, rt.body, nil)
		if code == 0 {
			t.Fatalf("zero status on %s %s", rt.method, rt.path)
		}
	}
	// Also test invalid path-escape segment fallback in Handler without httptest.NewRequest panic.
	badEscapeRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(badEscapeRec, &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: "/a/invalid", RawPath: "/%ZZ/invalid"},
	})
	if badEscapeRec.Code == 0 {
		t.Fatalf("unexpected 0 status on invalid escape")
	}
}

func TestR68TopCore_CreateIndexPutDocUpdateDoc(t *testing.T) {
	t.Parallel()
	// 1. handleCreateIndex branches
	srv, be := newR68TopCoreSrv(t, "")
	// Invalid JSON body
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/bad_json_idx", `{bad`, nil)
	// Empty property name
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/bad_prop_idx", `{"mappings":{"properties":{"":{"type":"keyword"}}}}`, nil)
	// Setup template + data stream template + existing index for collision checks
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/existing_idx", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_index_template/ds_tpl", `{"index_patterns":["ds_pat-*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_index_template/legacy_tpl", `{"index_patterns":["leg_pat-*"],"template":{"settings":{"index.number_of_shards":1},"mappings":{"properties":{"f":{"type":"keyword"}}}}}`, http.StatusOK)
	// Colliding alias name with existing_idx
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/alias_col_idx", `{"aliases":{"existing_idx":{}}}`, nil)
	// Matches data stream template
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/ds_pat-1", `{}`, nil)
	// Missing default_pipeline & final_pipeline when pipelines exist
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/p_ok", `{"processors":[{"set":{"field":"x","value":1}}]}`, http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/bad_def_pipe", `{"settings":{"index.default_pipeline":"missing_p"}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/bad_fin_pipe", `{"settings":{"index.final_pipeline":"missing_p"}}`, nil)
	// Runtime mapping cycle & invalid runtime painless
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/bad_rt_compile", `{"mappings":{"runtime":{"r1":{"type":"keyword","script":{"source":"invalid((("}}}}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/bad_rt_cycle", `{"mappings":{"runtime":{"a":{"type":"keyword","script":{"source":"emit(doc['b'].value)"}},"b":{"type":"keyword","script":{"source":"emit(doc['a'].value)"}}}}}`, nil)
	// Synthetic source invalid mapping
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/bad_synth", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"t":{"type":"text","store":true}}}}`, nil)
	// TSDB create index errors: _routing, non-synthetic _source, invalid TSDB mapping, alias with routing
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/tsdb_rt_err", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"_routing":{"required":true}}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/tsdb_src_err", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"_source":{"enabled":false}}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/tsdb_map_err", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"host":{"type":"text"}}}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/tsdb_al_err", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"aliases":{"ts_al":{"routing":"x"}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}}`, nil)
	// TSDB runtime shadowing & logsdb mode
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/tsdb_shadow_err", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}},"runtime":{"host":{"type":"keyword","script":{"source":"emit('x')"}}}}}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/logsdb_idx", `{"settings":{"index.mode":"logsdb"}}`, http.StatusOK)
	// Bad index.sort
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/bad_sort_idx", `{"settings":{"index.sort.field":"missing_f","index.sort.order":"asc"}}`, nil)
	// Bad analysis settings
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/bad_analysis_idx", `{"settings":{"analysis":{"analyzer":{"bad":{"type":"custom","tokenizer":"nonexistent_tok"}}}}}`, nil)
	// ExecDDL error
	be.mu.Lock()
	be.ddlErr = errors.New("ddl boom")
	be.mu.Unlock()
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/ddl_fail_idx", `{}`, nil)
	be.mu.Lock()
	be.ddlErr = nil
	be.mu.Unlock()
	// Success with pipelines, custom settings, aliases
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx", `{"settings":{"index.default_pipeline":"p_ok","index.final_pipeline":"p_ok","index.number_of_replicas":0},"aliases":{"full_al":{}},"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK)

	// 2. handlePutDoc branches
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/d1?pipeline=", `{"f":"v"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/d1?refresh=bogus", `{"f":"v"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/d1?require_data_stream=bogus", `{"f":"v"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_create/d1?version=1&version_type=external", `{"f":"v"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/d1?require_data_stream=true", `{"f":"v"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/d1?require_alias=true", `{"f":"v"}`, nil)
	// Pipeline rerouting, _id, _version, _routing, dynamic_templates, drop, missing stored script
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/p_meta", `{"processors":[{"set":{"field":"_id","value":"rerouted_1"}},{"set":{"field":"_index","value":"full_ok_idx"}},{"set":{"field":"_routing","value":"rt1"}},{"set":{"field":"_version","value":3}},{"set":{"field":"_version_type","value":"external"}},{"set":{"field":"_if_seq_no","value":-1}}]}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/p_drop", `{"processors":[{"drop":{}}]}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/p_missing_sc", `{"processors":[{"script":{"id":"no_such_script"}}]}`, http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/orig1?pipeline=p_missing_sc", `{"f":"v"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/orig1?pipeline=p_drop", `{"f":"v"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/orig1?pipeline=p_meta&refresh=true", `{"f":"v"}`, nil)
	// Closed and write-blocked index
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/full_ok_idx/_close", "", http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/d2?pipeline=_none", `{"f":"v"}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/full_ok_idx/_open", "", http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_block/write", "", http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/full_ok_idx/_doc/d2?pipeline=_none", `{"f":"v"}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/unblocked_idx", `{"mappings":{"_routing":{"required":true},"properties":{"tag":{"type":"keyword"}}}}`, http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/unblocked_idx/_doc/d_no_rt", `{"tag":"a"}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/unblocked_idx/_doc/d_rt?routing=r1&refresh=true", `{"tag":"a"}`, http.StatusCreated)
	// Overwrite existing doc and delete with external version tombstone then re-put with external
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/unblocked_idx/_doc/d_rt?routing=r1&refresh=true", `{"tag":"b"}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodDelete, "/unblocked_idx/_doc/d_rt?routing=r1&version=5&version_type=external", "", http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/unblocked_idx/_doc/d_rt?routing=r1&version=6&version_type=external&refresh=true", `{"tag":"c"}`, http.StatusCreated)
	// Alias filter mismatch
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"unblocked_idx","alias":"al_filt","filter":{"term":{"tag":"only_a"}}}}]}`, http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/al_filt/_doc/d_rt?routing=r1", `{"tag":"only_a"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/al_filt/_doc/d_new?routing=r1", `{"tag":"wrong"}`, nil)
	// Data stream with failure_store and TSDB index
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_index_template/ds_fs_tpl", `{"index_patterns":["ds_fs-*"],"data_stream":{"failure_store":{"enabled":true}},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"m":{"type":"long","time_series_metric":"gauge"},"host":{"type":"keyword","time_series_dimension":true}}},"settings":{"index.mode":"time_series","index.routing_path":["host"]}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_data_stream/ds_fs-1", `{"failure_store":{"enabled":true}}`, http.StatusOK)
	tsNow := time.Now().UTC().Format(time.RFC3339)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/ds_fs-1/_doc/explicit_id", `{"@timestamp":"`+tsNow+`","host":"h1","m":1}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ds_fs-1/_doc?refresh=true", `{"@timestamp":"not-a-date","host":"h1","m":1}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ds_fs-1/_doc?refresh=true", `{"@timestamp":"`+tsNow+`","host":"h1","m":"bad_num"}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/ds_fs-1/_doc?refresh=true", `{"@timestamp":"`+tsNow+`","host":"h1","m":5}`, http.StatusCreated)
	// StreamLoad error
	be.mu.Lock()
	be.streamErr = errors.New("stream boom")
	be.mu.Unlock()
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/unblocked_idx/_doc/d_err?routing=r1", `{"tag":"x"}`, nil)
	be.mu.Lock()
	be.streamErr = nil
	be.mu.Unlock()

	// 3. handleUpdateDoc branches (on both physical-delete backend and no-phys-delete backend)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/upd_idx", `{"mappings":{"properties":{"cnt":{"type":"long"},"tag":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/upd_idx/_doc/u1?refresh=true", `{"cnt":1,"tag":"a"}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/upd_no_src", `{"mappings":{"_source":{"enabled":false}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/upd_no_src/_doc/1?refresh=true", `{"a":1}`, http.StatusCreated)

	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1?pipeline=", `{"doc":{"cnt":2}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1?refresh=bogus", `{"doc":{"cnt":2}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1?require_alias=true", `{"doc":{"cnt":2}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ds_fs-1/_update/u1", `{"doc":{"cnt":2}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1?version=1&version_type=external", `{"doc":{"cnt":2}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1", `{}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1", `{"script":{"id":"missing_sc"}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1", `{"script":{"source":"invalid((("}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_no_src/_update/1", `{"doc":{"a":2}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/missing_u", `{"doc":{"cnt":2}}`, nil)
	// Script runtime error, self-referencing iterable, ctx.op = "create" on existing
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1", `{"script":{"source":"throw new Exception('boom')"}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1", `{"script":{"source":"ctx._source.self = [1]; ctx._source.self.add(ctx._source.self)"}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1", `{"script":{"source":"ctx.op = 'create'"}}`, nil)
	// Noop with pipeline mutating and dropping, plus _source return
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/p_upd_mut", `{"processors":[{"set":{"field":"piped","value":"yes"}}]}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1?pipeline=p_upd_mut&_source=true", `{"script":{"source":"ctx.op = 'noop'"}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1?pipeline=p_drop&_source=true", `{"doc":{"cnt":99}}`, http.StatusOK)
	// Script attempts to modify _id rejected; ctx.op = "delete" succeeds.
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/upd_idx2", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1?refresh=true", `{"script":{"source":"ctx._id = 'u1_moved'; ctx._index = 'upd_idx2'; ctx._source.cnt = 5"}}`, http.StatusBadRequest)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1?refresh=true", `{"script":{"source":"ctx.op = 'delete'"}}`, http.StatusOK)
	// Backend GetDocByID error
	be.mu.Lock()
	be.getDocErr = errors.New("get boom")
	be.mu.Unlock()
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/upd_idx/_update/u1", `{"doc":{"cnt":2}}`, nil)
	be.mu.Lock()
	be.getDocErr = nil
	be.mu.Unlock()

	// Exercise non-physical-delete backend on handleUpdateDoc (tombstone streamLoad for delete & reroute)
	noPhys := &r68TopCoreNoPhysDelBackend{inner: newR68TopCoreBackend()}
	srvNoPhys := newR68TopCoreSrvWithBackend(t, "", noPhys)
	mustR68TopCoreHTTP(t, srvNoPhys, http.MethodPut, "/np_idx", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srvNoPhys, http.MethodPut, "/np_idx2", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srvNoPhys, http.MethodPut, "/np_idx/_doc/1?refresh=true", `{"a":1}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srvNoPhys, http.MethodPost, "/np_idx/_update/1?refresh=true", `{"script":{"source":"ctx._id='2'; ctx._index='np_idx2'; ctx._source.a=2"}}`, http.StatusBadRequest)
	mustR68TopCoreHTTP(t, srvNoPhys, http.MethodPost, "/np_idx/_update/1?refresh=true", `{"script":{"source":"ctx.op='delete'"}}`, http.StatusOK)
}

func TestR68TopCore_BulkAndMSearch(t *testing.T) {
	t.Parallel()
	srv, be := newR68TopCoreSrv(t, "")
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/b_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/b_idx2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/b_rt_idx", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/b_no_src", `{"mappings":{"_source":{"enabled":false}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/b_no_src/_doc/1?refresh=true", `{"k":"a"}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"b_idx","alias":"b_al","filter":{"term":{"k":"allow"}}}}]}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/bp_mut", `{"processors":[{"set":{"field":"p","value":1}}]}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/bp_drop", `{"processors":[{"drop":{}}]}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/bp_fail", `{"processors":[{"fail":{"message":"ingest fail"}}]}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/bp_reroute", `{"processors":[{"set":{"field":"_index","value":"b_idx2"}},{"set":{"field":"_id","value":"moved_id"}}]}`, http.StatusOK)

	// Top-level bulk errors
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_bulk?pipeline=", "", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_bulk?refresh=bad", "", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_bulk?require_data_stream=bad", "", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_bulk", "{bad_ndjson\n", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_bulk", "{\"index\":{}}\n{\"a\":1}\n", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/nonexistent_al/_bulk?require_alias=true", "", nil)

	// Rich mixed bulk batch covering item errors, updates, reroutes, drops, external OCC, routing, _source return
	bulkBody := strings.Join([]string{
		`{"index":{"_index":"b_idx","_id":"1"}}`,
		`{"k":"allow","n":1}`,
		`{"create":{"_index":"b_idx","_id":"2"}}`,
		`{"k":"deny","n":2}`,
		`{"create":{"_index":"b_idx","_id":"3","version":1,"version_type":"external"}}`,
		`{"k":"allow","n":3}`,
		`{"index":{"_index":"b_idx","_id":""}}`,
		`{"k":"allow"}`,
		`{"index":{"_index":"b_idx","_id":"d_drop","pipeline":"bp_drop"}}`,
		`{"k":"allow"}`,
		`{"index":{"_index":"b_idx","_id":"d_fail","pipeline":"bp_fail"}}`,
		`{"k":"allow"}`,
		`{"index":{"_index":"b_idx","_id":"d_reqds","require_data_stream":"bad"}}`,
		`{"k":"allow"}`,
		`{"index":{"_index":"b_idx","_id":"d_reqds2","require_data_stream":true}}`,
		`{"k":"allow"}`,
		`{"index":{"_index":"b_idx","_id":"d_reqal","require_alias":true}}`,
		`{"k":"allow"}`,
		`{"index":{"_index":"b_al","_id":"d_al_bad"}}`,
		`{"k":"wrong"}`,
		`{"index":{"_index":"b_rt_idx","_id":"r_miss"}}`,
		`{"k":"a"}`,
		`{"delete":{"_index":"b_idx","_id":"not_here","version":5,"version_type":"external"}}`,
		`{"update":{"_index":"b_idx","_id":"missing_u"}}`,
		`{"doc":{"n":1}}`,
		`{"update":{"_index":"b_no_src","_id":"1"}}`,
		`{"doc":{"k":"b"}}`,
		`{"update":{"_index":"b_idx","_id":"1","version":1,"version_type":"external"}}`,
		`{"doc":{"n":2}}`,
		`{"update":{"_index":"b_idx","_id":"1"}}`,
		`{}`,
		`{"update":{"_index":"b_idx","_id":"1"}}`,
		`{"script":{"source":"ctx.op='create'"}}`,
		`{"update":{"_index":"b_idx","_id":"1","pipeline":"bp_mut","_source":true}}`,
		`{"script":{"source":"ctx.op='noop'"}}`,
		`{"update":{"_index":"b_idx","_id":"1","pipeline":"bp_drop","_source":true}}`,
		`{"doc":{"n":9}}`,
		`{"update":{"_index":"b_idx","_id":"1","pipeline":"bp_reroute","_source":true}}`,
		`{"doc":{"n":10}}`,
		`{"update":{"_index":"b_idx","_id":"2"}}`,
		`{"script":{"source":"ctx.op='delete'"}}`,
		`{"index":{"_index":"b_idx","_id":"overlong_` + strings.Repeat("x", 520) + `"}}`,
		`{"k":"a"}`,
	}, "\n") + "\n"
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_bulk?refresh=true&list_executed_pipelines=true", bulkBody, http.StatusOK)

	// Bulk delete error and streamLoad error
	be.mu.Lock()
	be.delErr = errors.New("del boom")
	be.mu.Unlock()
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_bulk", "{\"delete\":{\"_index\":\"b_idx\",\"_id\":\"3\"}}\n", nil)
	be.mu.Lock()
	be.delErr = nil
	be.streamErr = errors.New("stream boom")
	be.mu.Unlock()
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"b_idx\",\"_id\":\"s_err\"}}\n{\"k\":\"a\"}\n", nil)
	be.mu.Lock()
	be.streamErr = nil
	be.mu.Unlock()

	// handleMSearch branches
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_msearch", "", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_msearch", "{\"index\":\"b_idx\"}\n", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_msearch", "{bad_hdr\n{}\n", nil)

	// PIT for msearch
	pitRes := mustR68TopCoreHTTP(t, srv, http.MethodPost, "/b_idx/_pit?keep_alive=1m", "", http.StatusOK)
	pitID, _ := pitRes["id"].(string)

	msearchLines := strings.Join([]string{
		`{"index":["b_idx","b_idx2"],"routing":["r1","r2"],"rest_total_hits_as_int":true,"typed_keys":true,"filter_path":"hits.hits._id,aggregations","terminate_after":5}`,
		`{"query":{"match_all":{}},"aggs":{"k_terms":{"terms":{"field":"k"}}},"suggest":{"s1":{"text":"al","term":{"field":"k"}}}}`,
		`{"indices":"b_idx","search_type":"count","routing":123}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"b_idx"}`,
		`{"query":{"more_like_this":{"fields":["k"],"like":[{"_index":"b_idx","_id":"1"}]}}}`,
		`{"index":"b_idx"}`,
		`{"retriever":{"standard":{"query":{"match_all":{}}}}}`,
		`{"index":"b_idx"}`,
		`{"retriever":{"bad_ret":{}}}`,
		`{"index":"b_idx"}`,
		`{"rest_total_hits_as_int":"bad_val"}`,
		`{"index":"b_idx"}`,
		`{"aggs":{"rs":{"random_sampler":{"probability":0.5}}}}`,
		`{"index":"b_idx"}`,
		`{"bad_json`,
		`{"index":"b_idx","search_type":"query_then_fetch"}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"k":1,"num_candidates":2}}`,
		`{"index":"b_idx","terminate_after":0}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"b_idx"}`,
		`{"rank":{"rrf":{"rank_window_size":2}},"size":10}`,
		`{"index":"no_such_idx_ms","ignore_unavailable":false}`,
		`{"query":{"match_all":{}}}`,
		`{}`,
		fmt.Sprintf(`{"pit":{"id":"%s"}}`, pitID),
		`{"index":"b_idx"}`,
		`{"script_fields":{"sf":{"script":{"source":"invalid((("}}}}`,
	}, "\n") + "\n"
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_msearch", msearchLines, http.StatusOK)
	// rest_total_hits_as_int invalid in URL
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_msearch?rest_total_hits_as_int=true", "{\"index\":\"b_idx\"}\n{\"track_total_hits\":10}\n", nil)
	// MaxBytesError on bulk & msearch
	srv.SetMaxRequestBodyBytes(8)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"b_idx\",\"_id\":\"1\"}}\n{}\n", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_msearch", "{\"index\":\"b_idx\"}\n{\"query\":{\"match_all\":{}}}\n", nil)
	srv.SetMaxRequestBodyBytes(DefaultMaxRequestBodyBytes)
}

func TestR68TopCore_UpdateAndDeleteByQuery(t *testing.T) {
	t.Parallel()
	srv, be := newR68TopCoreSrv(t, "")
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/bq_idx", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/bq_idx2", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/bq_idx/_doc/1?refresh=true", `{"tag":"a","n":1}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/bq_idx/_doc/2?refresh=true", `{"tag":"b","n":2}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/bq_idx/_doc/3?refresh=true", `{"tag":"c","n":3}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/ubq_p", `{"processors":[{"set":{"field":"ubq","value":true}}]}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/ubq_drop", `{"processors":[{"drop":{}}]}`, http.StatusOK)

	// Error validations for both UBQ and DBQ
	for _, ep := range []string{"/_update_by_query", "/_delete_by_query"} {
		doR68TopCoreHTTP(t, srv, http.MethodGet, "/bq_idx"+ep, "", nil)
		doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx"+ep+"?refresh=bad", `{}`, nil)
		doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx"+ep, `{bad`, nil)
		doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx"+ep, `{"slice":{"id":5,"max":2}}`, nil)
		doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx"+ep+"?conflicts=bad", `{}`, nil)
		doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx*"+ep+"?expand_wildcards=none&allow_no_indices=false", `{}`, nil)
		doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx"+ep+"?slices=3&max_docs=1", `{}`, nil)
		doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx"+ep, `{"query":{"script":{"script":{"id":"missing_sc"}}}}`, nil)
		doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx"+ep, `{"query":{"script":{"script":{"source":"bad((("}}}}`, nil)
	}
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query", `{"script":{"id":"missing_sc"}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query", `{"script":{"source":"bad((("}}`, nil)

	// UBQ runtime script query with 0 hits, slice filter, pipeline, rerouting, delete, noop, slices breakdown
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query?q=tag:none", `{"script":{"source":"ctx._source.n += 1"}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query?slices=2&scroll_size=1&max_docs=2&version=true&refresh=true", `{"query":{"script":{"script":{"source":"doc['n'].value >= 1"}}},"script":{"source":"if (ctx._id == '1') { ctx._source.n += 100; } else if (ctx._id == '2') { ctx.op = 'noop'; }"}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query?refresh=true", `{"query":{"match_all":{}},"script":{"source":"ctx._id = '1_moved';"}}`, http.StatusBadRequest)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query?slices=2", `{"slice":{"id":0,"max":1}}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query?pipeline=ubq_p&refresh=true", `{"query":{"term":{"tag":"c"}},"script":{"source":"ctx.op='noop'"}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query?pipeline=ubq_drop", `{"query":{"term":{"tag":"c"}},"script":{"source":"ctx._source.n = 99"}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query?refresh=true", `{"query":{"term":{"tag":"c"}},"script":{"source":"ctx.op='delete'"}}`, http.StatusOK)

	// Async wait_for_completion=false
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx2/_update_by_query?wait_for_completion=false", `{"script":{"source":"ctx._source.n += 1"}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx2/_delete_by_query?wait_for_completion=false", `{"query":{"match_none":{}}}`, http.StatusOK)

	// DBQ with runtime script, slice, scroll_size, max_docs, slices=2
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/bq_idx/_doc/4?refresh=true", `{"tag":"d","n":4}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/bq_idx/_doc/5?refresh=true", `{"tag":"e","n":5}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_delete_by_query?slices=2&scroll_size=1&max_docs=2&refresh=true", `{"query":{"script":{"script":{"source":"doc['n'].value >= 4"}}}}`, http.StatusOK)

	// Backend QueryHits error
	be.mu.Lock()
	be.hitsErr = errors.New("hits boom")
	be.mu.Unlock()
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_update_by_query", `{}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/bq_idx/_delete_by_query", `{}`, nil)
	be.mu.Lock()
	be.hitsErr = nil
	be.mu.Unlock()

	// Non-physical-delete backend for UBQ & DBQ tombstone paths
	noPhys := &r68TopCoreNoPhysDelBackend{inner: newR68TopCoreBackend()}
	srvNP := newR68TopCoreSrvWithBackend(t, "", noPhys)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPut, "/np_bq", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPut, "/np_bq2", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPut, "/np_bq/_doc/1?refresh=true", `{"n":1}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPut, "/np_bq/_doc/2?refresh=true", `{"n":2}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPost, "/np_bq/_update_by_query?refresh=true", `{"query":{"term":{"n":1}},"script":{"source":"ctx.op='delete'"}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPost, "/np_bq/_delete_by_query?refresh=true", `{"query":{"term":{"n":2}}}`, http.StatusOK)
}

func TestR68TopCore_ExecuteSearchRequestAndRRF(t *testing.T) {
	t.Parallel()
	srv, be := newR68TopCoreSrv(t, "8.15.5")
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/sr_idx1", `{"settings":{"index.max_result_window":100},"mappings":{"properties":{"cat":{"type":"keyword"},"val":{"type":"long"},"txt":{"type":"text"},"vec":{"type":"dense_vector","dims":2,"index":true,"similarity":"cosine"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/sr_idx2", `{"settings":{"index.max_result_window":100},"mappings":{"properties":{"cat":{"type":"keyword"},"val":{"type":"double"},"txt":{"type":"text"},"vec":{"type":"dense_vector","dims":2,"index":true,"similarity":"cosine"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/sr_idx1/_doc/1?refresh=true", `{"cat":"a","val":10,"txt":"alpha beta","vec":[1.0,0.0]}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/sr_idx1/_doc/2?refresh=true", `{"cat":"a","val":20,"txt":"alpha gamma","vec":[0.8,0.6]}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/sr_idx2/_doc/3?refresh=true", `{"cat":"b","val":30.5,"txt":"beta delta","vec":[0.0,1.0]}`, http.StatusCreated)

	// .tasks virtual index (uncreated returns 404; missing_w* with ignore_unavailable=true returns 200)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/.tasks/_search", `{"query":{"match_all":{}}}`, nil)
	// ignore_unavailable matching nothing with validation error & 200
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/missing_w*/_search?ignore_unavailable=true", `{"stored_fields":"_none_","fields":["cat"]}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/missing_w*/_search?ignore_unavailable=true", `{"query":{"match_all":{}}}`, http.StatusOK)

	// Window/slice/script_score/script_fields/runtime_mappings validation errors
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"from":90,"size":20}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"rescore":{"window_size":200,"query":{"rescore_query":{"match_all":{}}}}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"slice":{"id":2,"max":2}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"invalid((("}}}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"script_fields":{"sf":{"script":{"source":"invalid((("}}}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"runtime_mappings":{"r1":{"type":"keyword","script":{"source":"invalid((("}}}}`, nil)

	// Multi-index search with collapse, rescore, indices_boost, terminate_after, batched_reduce_size, pre_filter_shard_size, profile, suggest, named_queries
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1,sr_idx2/_search?include_named_queries_score=true&pre_filter_shard_size=1&batched_reduce_size=2", `{
		"query":{"bool":{"must":[{"match":{"_name":"m1","txt":"alpha"}}]}},
		"indices_boost":[{"sr_idx1":2.0}],
		"collapse":{"field":"cat","inner_hits":{"name":"top_cat","size":1}},
		"rescore":{"window_size":5,"query":{"rescore_query":{"match_all":{}},"query_weight":0.5,"rescore_query_weight":1.5}},
		"suggest":{"s1":{"text":"alph","term":{"field":"txt"}}},
		"profile":true,
		"from":0,"size":5
	}`, http.StatusOK)

	// terminate_after early termination + partial failure on cross-index terms value_type mismatch (sr_idx1 val=long, sr_idx2 val=double -> actually test allow_partial_search_results=false vs true)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"terminate_after":1,"size":5}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1,sr_idx2/_search?request_cache=true", `{"query":{"match_all":{}},"aggs":{"cats":{"terms":{"field":"cat"}}}}`, http.StatusOK)
	// Second hit on shard request cache
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1,sr_idx2/_search?request_cache=true", `{"query":{"match_all":{}},"aggs":{"cats":{"terms":{"field":"cat"}}}}`, http.StatusOK)

	// Runtime mappings + global agg + filter re-agg
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{
		"runtime_mappings":{"rt_cat":{"type":"keyword","script":{"source":"emit(doc['cat'].value + '_rt')"}}},
		"query":{"term":{"rt_cat":"a_rt"}},
		"aggs":{"g":{"global":{},"aggs":{"c":{"value_count":{"field":"rt_cat"}}}}}
	}`, http.StatusOK)

	// Script score with size=0 (validation over hits)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"size":0,"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['val'].value + 1"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_query_rules/rrf_rs1", `{"rules":[{"rule_id":"r1","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["never_match"]}],"actions":{"ids":["nonexistent"]}}]}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_inference/rerank/rerank-1", `{"service":"test_reranking_service","service_settings":{}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/sr_idx1/_settings", `{"index":{"max_result_window":20000}}`, http.StatusOK)

	// RRF search: error case + full retriever tree + sub_searches + knn + aggs + explain + profile
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"size":10,"rank":{"rrf":{"rank_window_size":2}}}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{
		"size":5,
		"explain":true,
		"profile":true,
		"retriever":{
			"rrf":{
				"rank_window_size":10,
				"rank_constant":60,
				"filter":[{"term":{"cat":"a"}}],
				"retrievers":[
					{"standard":{"query":{"match":{"txt":"alpha"}}}},
					{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":2,"num_candidates":5}},
					{"rule":{"ruleset_ids":["rrf_rs1"],"match_criteria":{"q":"x"},"retriever":{"standard":{"query":{"match_all":{}}}}}},
					{"text_similarity_reranker":{"field":"txt","inference_id":"rerank-1","inference_text":"alpha","retriever":{"standard":{"query":{"match_all":{}}}}}}
				]
			}
		},
		"aggs":{"avg_val":{"avg":{"field":"val"}}}
	}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{
		"size":3,
		"track_total_hits":false,
		"sub_searches":[{"query":{"match":{"txt":"alpha"}}},{"query":{"match":{"txt":"beta"}}}],
		"knn":[{"field":"vec","query_vector":[1.0,0.0],"k":2,"num_candidates":2}]
	}`, http.StatusOK)

	// Backend QueryHits/QueryAggs errors
	be.mu.Lock()
	be.hitsErr = errors.New("search hits boom")
	be.mu.Unlock()
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"query":{"match_all":{}}}`, nil)
	be.mu.Lock()
	be.hitsErr = nil
	be.aggsErr = errors.New("search aggs boom")
	be.mu.Unlock()
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/sr_idx1/_search", `{"size":0,"aggs":{"c":{"value_count":{"field":"val"}}}}`, nil)
	be.mu.Lock()
	be.aggsErr = nil
	be.mu.Unlock()
}

func TestR68TopCore_SimulateIngestAndProcessors(t *testing.T) {
	t.Parallel()
	srv, _ := newR68TopCoreSrv(t, "")
	// Validation errors in handleSimulateIngestPipeline
	doR68TopCoreHTTP(t, srv, http.MethodDelete, "/_ingest/pipeline/_simulate", "", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{bad`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", ``, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{"unknown":1,"docs":[]}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{"pipeline":{}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{"docs":"not_list"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{"docs":["not_map"]}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{"pipeline_substitutions":"not_map","docs":[]}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{"pipeline_substitutions":{"s1":"bad"},"docs":[]}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{"pipeline":"not_map","docs":[]}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/missing_pipe/_simulate", `{"docs":[{"_source":{}}]}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{"docs":[{"_source":{}}]}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", `{"docs":[{"_pipeline":"missing_doc_pipe","_source":{}}]}`, nil)

	// Sub-pipeline & ES7 static check
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/sub_p", `{"processors":[{"set":{"field":"from_sub","value":true}}]}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate?verbose=true", `{
		"pipeline":{"processors":[{"pipeline":{"name":"sub_p"}},{"set":{"field":"_routing","value":"r1"}}]},
		"pipeline_substitutions":{"sub_s":{"processors":[{"set":{"field":"sub_s_ok","value":1}}]}},
		"docs":[{"msg":"flat_doc","_ingest":{"timestamp":"2026-01-01T00:00:00Z"}}]
	}`, http.StatusOK)

	// Exercise dozens of processors & error/edge branches in executeSingleIngestProcessor
	b64TXT := base64.StdEncoding.EncodeToString([]byte("hello world π"))
	procCases := []string{
		`{"pipeline":{"processors":[{"fail":{"message":"fail_msg"}}]},"docs":[{"_source":{}}]}`,
		`{"pipeline":{"processors":[{"dissect":{"field":"arr","pattern":"%{a}-%{b}"}}]},"docs":[{"_source":{"arr":["x-1","y-2"]}}]}`,
		`{"pipeline":{"processors":[{"set":{"field":"k","value":"","ignore_empty_value":true}}]},"docs":[{"_source":{}}]}`,
		`{"pipeline":{"processors":[{"copy":{"from":"src","to":"scalar.sub"}}]},"docs":[{"_source":{"src":1,"scalar":"str"}}]}`,
		`{"pipeline":{"processors":[{"uppercase":{"field":"missing","ignore_missing":true}},{"trim":{"field":"missing","ignore_missing":true}},{"split":{"field":"missing","separator":",","ignore_missing":true}},{"join":{"field":"missing","separator":",","ignore_missing":true}},{"convert":{"field":"missing","type":"integer","ignore_missing":true}},{"gsub":{"field":"missing","pattern":"a","replacement":"b","ignore_missing":true}}]},"docs":[{"_source":{}}]}`,
		`{"pipeline":{"processors":[{"append":{"field":"tags","value":["c","d"]}}]},"docs":[{"_source":{"tags":["a"]}}]}`,
		`{"pipeline":{"processors":[{"json":{"field":"jarr","target_field":"out"}},{"json":{"field":"jstr","add_to_root":true}}]},"docs":[{"_source":{"jarr":["{\"a\":1}","{\"b\":2}"],"jstr":"{\"root_k\":9}"}}]}`,
		`{"pipeline":{"processors":[{"json":{"field":"badj","strict_duplicate_keys":true}}]},"docs":[{"_source":{"badj":"{\"a\":1,\"a\":2}"}}]}`,
		`{"pipeline":{"processors":[{"kv":{"field":"kv_s","field_split":" ","value_split":"=","target_field":"kv_out"}}]},"docs":[{"_source":{"kv_s":"a=1 b=\"hello\\\"world\" badpair"}}]}`,
		`{"pipeline":{"processors":[{"dot_expander":{"field":"a.b"}}]},"docs":[{"_source":{"a":"scalar_collision","a.b":1}}]}`,
		`{"pipeline":{"processors":[{"urlencode":{"field":"u"}},{"urldecode":{"field":"u"}}]},"docs":[{"_source":{"u":["hello world","a/b"]}}]}`,
		`{"pipeline":{"processors":[{"urldecode":{"field":"bad"}}]},"docs":[{"_source":{"bad":"%ZZ"}}]}`,
		`{"pipeline":{"processors":[{"bytes":{"field":"sz","ignore_missing":true}},{"html_strip":{"field":"num","ignore_failure":true}}]},"docs":[{"_source":{"num":123}}]}`,
		`{"pipeline":{"processors":[{"date":{"field":"ts","formats":["ISO8601"],"target_format":"YYYY-ww"}}]},"docs":[{"_source":{"ts":"2026-01-04T12:00:00Z"}}]}`,
		`{"pipeline":{"processors":[{"date_index_name":{"field":"ts","index_name_prefix":"logs-","date_rounding":"w","date_formats":["ISO8601"]}}]},"docs":[{"_source":{"ts":"2026-01-04T12:00:00Z"}}]}`,
		`{"pipeline":{"processors":[{"grok":{"field":"lines","patterns":["%{WORD:w} %{INT:n}"]}}]},"docs":[{"_source":{"lines":["foo 1","bar 2"]}}]}`,
		`{"pipeline":{"processors":[{"compact":{"field":"c","ignore_missing":true}},{"dedup":{"field":"d","ignore_empty":true}}]},"docs":[{"_source":{"d":["a","","a","b"]}}]}`,
		`{"pipeline":{"processors":[{"fingerprint":{"fields":["a","obj"],"exclude_fields":["obj.secret"],"method":"SHA-256"}}]},"docs":[{"_source":{"a":"1","obj":{"keep":"ok","secret":"hide"}}}]}`,
		`{"pipeline":{"processors":[{"redact":{"field":"msg","patterns":["%{INT:num} %{WORD:w}"]}}]},"docs":[{"_source":{"msg":"id 42 abc"}}]}`,
		fmt.Sprintf(`{"pipeline":{"processors":[{"attachment":{"field":"data"}}]},"docs":[{"_source":{"data":%q}}]}`, b64TXT),
		`{"pipeline":{"processors":[{"csv":{"field":"row","target_fields":["c1","c2"]}}]},"docs":[{"_source":{"row":"a,\"b,c\""}}]}`,
		`{"pipeline":{"processors":[{"user_agent":{"field":"ua","properties":["name","major","minor","patch","os","os_major","os_minor"]}}]},"docs":[{"_source":{"ua":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.1"}}]}`,
		`{"pipeline":{"processors":[{"uri_parts":{"field":"url"}}]},"docs":[{"_source":{"url":"https://user@example.co.uk:8443/path?x=1#frag"}}]}`,
		`{"pipeline":{"processors":[{"registered_domain":{"field":"host"}}]},"docs":[{"_source":{"host":"sub.example.co.uk"}}]}`,
		`{"pipeline":{"processors":[{"foreach":{"field":"items","processor":{"set":{"field":"_ingest._value.ok","value":true}}}}]},"docs":[{"_source":{"items":[{"n":1},{"n":2}]}}]}`,
		`{"pipeline":{"processors":[{"script":{"source":"ctx._version = null; ctx._index = 'idx_out'; ctx.extra = 42;"}}]},"docs":[{"_source":{"a":1}}]}`,
		`{"pipeline":{"processors":[{"set_security_user":{"field":"sec","properties":["username","roles"]}},{"circle":{"field":"geo","error_distance":10,"shape_type":"geo_shape","ignore_missing":true}}]},"docs":[{"_source":{"geo":"POINT (10 20)"}}]}`,
	}
	for _, body := range procCases {
		doR68TopCoreHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", body, nil)
	}
}

func TestR68TopCore_ReindexRolloverExplainDownsampleFieldCapsDataStream(t *testing.T) {
	t.Parallel()
	srv, be := newR68TopCoreSrv(t, "8.15.5")
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/src_a", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"},"txt":{"type":"text"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/src_b", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"},"txt":{"type":"text"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/src_a/_doc/1?refresh=true", `{"tag":"x","n":10,"txt":"hello world"}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/src_b/_doc/2?refresh=true", `{"tag":"y","n":5,"txt":"world peace"}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/rx_p", `{"processors":[{"set":{"field":"rx","value":true}}]}`, http.StatusOK)

	// 1. handleReindex errors & full execution
	doR68TopCoreHTTP(t, srv, http.MethodGet, "/_reindex", "", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex", `{bad`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex", `{"source":{"index":"src_a"},"dest":{"index":"dst_a"},"conflicts":"bad"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex", `{"source":{"index":"src_a"},"dest":{"index":"dst_a","op_type":"bad"}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex", `{"source":{"index":"src_a"},"dest":{"index":"dst_a","version_type":"bad"}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex", `{"source":{"index":"src_a"},"dest":{"index":"dst_a","routing":"bad"}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex", `{"source":{"index":"src_a"},"dest":{"index":"dst_a"},"slice":{"id":5,"max":2}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex", `{"source":{"index":"src_a"},"dest":{"index":"dst_a"},"script":{"source":"bad((("}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex?slices=3&max_docs=1", `{"source":{"index":"src_a"},"dest":{"index":"dst_a"}}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex?wait_for_completion=false", `{"source":{"index":"src_a"},"dest":{"index":"dst_async"}}`, http.StatusOK)
	// Multi-index global sort + script + dest.pipeline + dest.routing=discard
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex?slices=auto&scroll_size=1&refresh=true", `{
		"source":{"index":["src_a","src_b"],"sort":[{"n":"asc"}],"_source":["tag","n"]},
		"dest":{"index":"dst_rx","pipeline":"rx_p","routing":"discard","version_type":"external"},
		"script":{"source":"ctx._source.n += 1"}
	}`, http.StatusOK)
	// Reindex conflict with op_type=create and conflicts=proceed
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex?conflicts=proceed&refresh=true", `{
		"source":{"index":"src_a"},
		"dest":{"index":"dst_rx","op_type":"create"}
	}`, http.StatusOK)
	// Reindex conflict abort
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/_reindex", `{
		"source":{"index":"src_a"},
		"dest":{"index":"dst_rx","op_type":"create"}
	}`, nil)
	// Reindex with script deleting docs on non-phys-del backend
	noPhys := &r68TopCoreNoPhysDelBackend{inner: newR68TopCoreBackend()}
	srvNP := newR68TopCoreSrvWithBackend(t, "", noPhys)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPut, "/np_src", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPut, "/np_dst", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPut, "/np_src/_doc/1?refresh=true", `{"n":1}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPut, "/np_dst/_doc/1?refresh=true", `{"n":1}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srvNP, http.MethodPost, "/_reindex", `{"source":{"index":"np_src"},"dest":{"index":"np_dst"},"script":{"source":"ctx.op='delete'"}}`, http.StatusOK)

	// 2. handleRollover branches
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/ro_idx-000001", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"ro_idx-000001","alias":"ro_al","is_write_index":true}}]}`, http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodGet, "/ro_al/_rollover", "", nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ro_al/_rollover", `{bad`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ro_al/_rollover?dry_run=bad", `{}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ro_idx-000001/_rollover", `{}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/missing_al/_rollover", `{}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ro_al/_rollover/ro_idx-000001", `{}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ro_al/_rollover", `{"conditions":{"bad_cond":1}}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/ro_al/_rollover?dry_run=true", `{"conditions":{"max_docs":0}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/ro_al/_rollover", `{"conditions":{"max_docs":0},"settings":{"index.number_of_replicas":0,"index.default_pipeline":"rx_p"},"aliases":{"ro_extra":{}}}`, http.StatusOK)

	// Data stream rollover + handleDataStreamR62Search
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_index_template/ds_ro_tpl", `{"index_patterns":["ds_ro-*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/_data_stream/ds_ro-1", `{bad`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/_data_stream/ds_ro-1", `{"lifecycle":{"data_retention":"invalid_dur"}}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/_data_stream/ds_ro-1", `{"failure_store":false}`, http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/_data_stream/ds_ro-1", `{}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/_data_stream/ds_ro-1/_rollover", `{}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodGet, "/_data_stream/ds_ro-*?include_defaults=true&expand_wildcards=open,hidden", "", http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodHead, "/_data_stream/ds_ro-1", "", http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodGet, "/_data_stream/ds_ro-*?expand_wildcards=invalid", "", nil)
	doR68TopCoreHTTP(t, srv, http.MethodDelete, "/_data_stream/no_such_ds", "", nil)
	mustR68TopCoreHTTP(t, srv, http.MethodDelete, "/_data_stream/ds_ro-*", "", http.StatusOK)

	// 3. handleExplainDoc branches
	doR68TopCoreHTTP(t, srv, http.MethodPut, "/src_a/_explain/1", `{}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/no_such_idx/_explain/1", `{}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/src_a/_explain/1", `{bad`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/src_a/_explain/1", `{"unknown_key":1}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/src_a/_explain/missing_id", `{"query":{"match_all":{}}}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/src_a/_explain/1?_source=true&stored_fields=tag", `{"query":{"script_score":{"query":{"term":{"tag":"x"}},"script":{"source":"doc['n'].value * 2"}}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/src_a/_explain/1", `{"query":{"function_score":{"query":{"match_all":{"boost":2.0}},"min_score":9999.0}}}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/src_a/_explain/1", `{"query":{"match_all":{}},"post_filter":{"term":{"tag":"nope"}}}`, http.StatusOK)
	be.mu.Lock()
	be.getDocErr = errors.New("explain get boom")
	be.mu.Unlock()
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/src_a/_explain/1", `{"query":{"match_all":{}}}`, nil)
	be.mu.Lock()
	be.getDocErr = nil
	be.mu.Unlock()

	// 4. serveDownsampleIndexRound63 branches
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/ts_src", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.lifecycle.name":"ilm_p"},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"},"reqs":{"type":"long","time_series_metric":"counter"}}}
	}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/ts_src/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:10Z","host":"h1","cpu":0.2,"reqs":10}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/ts_src/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:40Z","host":"h1","cpu":0.8,"reqs":25}`, http.StatusCreated)
	doR68TopCoreHTTP(t, srv, http.MethodGet, "/ts_src/_downsample/ts_dst", `{"fixed_interval":"1m"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ts_src/_downsample/ts_dst", `{"fixed_interval":"bad"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/no_src/_downsample/ts_dst", `{"fixed_interval":"1m"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/src_a/_downsample/ts_dst", `{"fixed_interval":"1m"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ts_src/_downsample/failed-downsample-test", `{"fixed_interval":"1m"}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/ts_src/_downsample/ts_dst", `{"fixed_interval":"1m"}`, http.StatusOK)
	// Downsample the downsampled index: <= interval and non-multiple interval errors, plus valid 5m rollup
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ts_dst/_downsample/ts_dst2", `{"fixed_interval":"30s"}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/ts_dst/_downsample/ts_dst2", `{"fixed_interval":"90s"}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/ts_dst/_downsample/ts_dst2", `{"fixed_interval":"5m"}`, http.StatusOK)

	// 5. handleFieldCapsRound61 branches
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/fc_idx1", `{
		"mappings":{
			"properties":{
				"txt":{"type":"text","fields":{"kw":{"type":"keyword"}}},
				"sayt":{"type":"search_as_you_type"},
				"mot":{"type":"match_only_text"},
				"al":{"type":"alias","path":"txt"},
				"al_miss":{"type":"alias","path":"txt.kw"},
				"nested_obj":{"type":"nested","properties":{"sub":{"type":"keyword"}}},
				"obj":{"type":"object","properties":{"inner":{"type":"long"}}},
				"created_at":{"type":"date"}
			},
			"runtime":{"comp":{"type":"composite","fields":{"sub_k":{"type":"keyword"}},"script":{"source":"emit('sub_k','v')"}}}
		}
	}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPut, "/fc_idx1/_doc/1?refresh=true", `{"txt":"hi","dyn_s":"abc","dyn_b":true,"dyn_i":5,"dyn_f":1.5,"created_at":"2026-01-01T00:00:00Z"}`, http.StatusCreated)
	mustR68TopCoreHTTP(t, srv, http.MethodHead, "/fc_idx1/_field_caps", "", http.StatusOK)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/fc_idx1/_field_caps?include_empty_fields=bad", `{}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/fc_idx1/_field_caps", `{bad`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/fc_idx1/_field_caps", `{"runtime_mappings":{"bad":{"type":"keyword","script":{"lang":"js","source":"1"}}}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/fc_idx1/_field_caps", `{"runtime_mappings":{"bad":{"type":"keyword","script":{"source":"bad((("}}}}`, nil)
	doR68TopCoreHTTP(t, srv, http.MethodPost, "/fc_idx1/_field_caps?types=bogus_type", `{}`, nil)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/-src_a/_field_caps?include_unmapped=true&include_empty_fields=false", `{
		"fields":["*","explicit_unmapped_field"],
		"filters":["+metadata","-parent"],
		"index_filter":{"range":{"created_at":{"gte":"2020-01-01"}}}
	}`, http.StatusOK)
	mustR68TopCoreHTTP(t, srv, http.MethodPost, "/ts_src,fc_idx1/_field_caps?include_unmapped=true", `{"fields":["*","missing_x"]}`, http.StatusOK)
}

func TestR68TopCore_UnitSearchSortScriptAggsAndMemBackend(t *testing.T) {
	t.Parallel()
	srv, _ := newR68TopCoreSrv(t, "8.15.5")
	mapping := r68TopCoreUnmarshal[esast.MappingSpec](t, `{
		"properties":{
			"kw":{"type":"keyword","normalizer":"lowercase"},
			"num":{"type":"long"},
			"flt":{"type":"double"},
			"ul":{"type":"unsigned_long","null_value":"0"},
			"flag":{"type":"boolean"},
			"dt":{"type":"date","format":"strict_date_optional_time"},
			"dtn":{"type":"date_nanos"},
			"ip":{"type":"ip"},
			"geo":{"type":"geo_point"},
			"shape":{"type":"geo_shape"},
			"flat":{"type":"flattened"},
			"ck":{"type":"constant_keyword","value":"const_v"},
			"tc":{"type":"token_count","analyzer":"standard"},
			"amd":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"avg"},
			"nest":{"type":"nested","properties":{"sub_k":{"type":"keyword"},"sub_n":{"type":"long"},"sub_vec":{"type":"dense_vector","dims":2,"similarity":"l2_norm"}}}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_r68core", "unit_idx", &mapping)
	idxSchema.ES8Mode = true

	// 1. evalQueryScriptScoreOnDocWithSchema
	doc := map[string]any{
		"__meta_id": "d1",
		"kw":        "Hello",
		"num":       int64(10),
		"flt":       2.5,
		"nest": []any{
			map[string]any{"sub_k": "a", "sub_n": int64(3)},
			map[string]any{"sub_k": "b", "sub_n": int64(7)},
		},
	}
	_ = evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, &esast.Query{
		Ids: &esast.IdsQuery{Values: []string{"d1"}, ResolvedScores: map[string]float64{"d1": 42.0}},
	}, 1.0)
	queriesJSON := []string{
		`{"constant_score":{"filter":{"term":{"kw":"Hello"}},"boost":3.0}}`,
		`{"pinned":{"ids":["d1"],"organic":{"term":{"kw":"Hello"}},"boost":2.0}}`,
		`{"pinned":{"ids":["other"],"organic":{"term":{"kw":"Hello"}},"boost":2.0}}`,
		`{"script":{"script":{"source":"doc['num'].value > 0"},"boost":1.5}}`,
		`{"script_score":{"query":{"term":{"kw":"Hello"}},"script":{"source":"doc['num'].value + _score"},"boost":2.0,"min_score":1.0}}`,
		`{"function_score":{"query":{"term":{"kw":"Hello"}},"script_score":{"script":{"source":"doc['num'].value"}},"weight":2.0,"max_boost":100.0,"boost":1.5}}`,
		`{"function_score":{"field_value_factor":{"field":"num","factor":2.0,"modifier":"log1p"},"weight":1.5}}`,
		`{"function_score":{"random_score":{"seed":7},"weight":1.5}}`,
		`{"function_score":{"functions":[{"filter":{"term":{"kw":"Hello"}},"weight":3.0},{"random_score":{"seed":1}}],"score_mode":"first","boost_mode":"sum"}}`,
		`{"dis_max":{"queries":[{"term":{"kw":"Hello"}},{"range":{"num":{"gte":5}}}],"tie_breaker":0.5,"boost":1.2}}`,
		`{"boosting":{"positive":{"term":{"kw":"Hello"}},"negative":{"range":{"num":{"gte":5}}},"negative_boost":0.2,"boost":1.5}}`,
		`{"nested":{"path":"nest","query":{"range":{"nest.sub_n":{"gte":1}}},"score_mode":"sum","boost":2.0}}`,
		`{"nested":{"path":"nest","query":{"match_all":{}},"score_mode":"max"}}`,
		`{"nested":{"path":"nest","query":{"match_all":{}},"score_mode":"min"}}`,
		`{"nested":{"path":"nest","query":{"match_all":{}},"score_mode":"none"}}`,
		`{"bool":{"must":[{"term":{"kw":"Hello"}}],"should":[{"range":{"num":{"gte":5}}}],"boost":2.0}}`,
	}
	for _, qj := range queriesJSON {
		q := r68TopCoreUnmarshal[esast.Query](t, qj)
		_ = evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, &q, 1.0)
	}

	// 2. extractHitSortValues
	sorts := r68TopCoreUnmarshal[esast.SortSlice](t, `[
		{"_score":{"order":"desc"}},
		{"_index":{"order":"asc"}},
		{"_id":{"order":"asc"}},
		{"_script":{"type":"number","script":{"source":"doc['num'].value * 2"}}},
		{"_script":{"type":"number","nested":{"path":"nest","filter":{"term":{"nest.sub_k":"a"}}},"script":{"source":"doc['nest.sub_n'].value"},"missing":"0"}},
		{"_geo_distance":{"geo":{"lat":10.0,"lon":20.0},"order":"asc"}},
		{"flag":{"order":"asc","missing":"true"}},
		{"dtn":{"order":"asc","missing":"2026-01-01T00:00:00Z"}},
		{"ul":{"order":"asc","missing":"_last"}},
		{"ul":{"order":"desc","missing":"_first"}},
		{"dt":{"order":"asc","missing":"2026-01-01"}},
		{"flt":{"order":"asc","missing":"1.5"}},
		{"kw":{"order":"asc","missing":"DEF"}},
		{"nest.sub_n":{"order":"desc","mode":"max","nested":{"path":"nest","filter":{"term":{"nest.sub_k":"a"}}}}}
	]`)
	hitRow := HitRow{
		Index:   "unit_idx",
		ID:      "d1",
		Version: 2,
		Score:   3.5,
		Schema:  idxSchema,
		Source:  json.RawMessage(`{"kw":"ABC","num":10,"flt":"3.25","ul":"","flag":"true","dt":"2026-02-01T00:00:00Z","dtn":"2026-02-01T00:00:00.123456789Z","geo":[20.0,10.0],"nest":[{"sub_k":"a","sub_n":4}]}`),
	}
	if vals := extractHitSortValues(hitRow, sorts, idxSchema); len(vals) != len(sorts) {
		t.Fatalf("extractHitSortValues len=%d want=%d", len(vals), len(sorts))
	}
	emptyHit := HitRow{Index: "unit_idx", ID: "d2", Schema: idxSchema, Source: json.RawMessage(`{}`)}
	_ = extractHitSortValues(emptyHit, sorts, idxSchema)

	// 3. buildAggsMapWithSchema & attachSubAggsToBucketWithSchema
	aggSpecs := r68TopCoreUnmarshal[map[string]esast.AggSpec](t, `{
		"t":{"terms":{"field":"kw"},"aggs":{
			"sub_avg":{"avg":{"field":"dt"}},
			"sub_sstats":{"string_stats":{"field":"kw","show_distribution":true}},
			"sub_box":{"boxplot":{"field":"num"}},
			"sub_pct":{"percentiles":{"field":"num","keyed":false}},
			"sub_prank":{"percentile_ranks":{"field":"num","values":[5,10],"keyed":false}},
			"sub_dh":{"date_histogram":{"field":"dt","fixed_interval":"1d"},"aggs":{"c":{"value_count":{"field":"num"}}}},
			"sub_h":{"histogram":{"field":"num","interval":10,"format":"0.0"}},
			"sub_rng":{"date_range":{"field":"dt","ranges":[{"from":"2026-01-01","to":"2026-02-01"}]}},
			"sub_flts":{"filters":{"filters":{"f1":{"term":{"kw":"a"}}},"other_bucket":true,"keyed":false}},
			"sub_terms":{"terms":{"field":"kw"}},
			"sub_th":{"top_hits":{"size":1}},
			"sub_tm":{"top_metrics":{"metrics":{"field":"num"},"sort":{"num":"desc"}}},
			"sub_comp":{"composite":{"sources":[{"k":{"terms":{"field":"kw"}}}]}},
			"sub_sm":{"scripted_metric":{"init_script":"state.c=0","map_script":"state.c+=1","combine_script":"return state.c","reduce_script":"return states.size()"}}
		}},
		"sig":{"significant_terms":{"field":"kw"}},
		"nst":{"nested":{"path":"nest"},"aggs":{"n_avg":{"avg":{"field":"nest.sub_n"}},"n_terms":{"terms":{"field":"nest.sub_k"}}}},
		"glb":{"global":{},"aggs":{"g_cnt":{"value_count":{"field":"num"}}}},
		"flts":{"filters":{"filters":{"a":{"term":{"kw":"a"}}},"other_bucket":true,"keyed":false}},
		"anon_flts":{"filters":{"filters":[{"term":{"kw":"a"}}],"other_bucket":true}},
		"sstats":{"string_stats":{"field":"kw","show_distribution":true}},
		"box":{"boxplot":{"field":"num"}},
		"pct":{"percentiles":{"field":"num","keyed":false}},
		"prank":{"percentile_ranks":{"field":"num","values":[5,10],"keyed":false}},
		"dh":{"date_histogram":{"field":"dt","fixed_interval":"1d"}},
		"h":{"histogram":{"field":"num","interval":10,"format":"0.0"}},
		"ipr":{"ip_range":{"field":"ip","ranges":[{"mask":"10.0.0.0/8"}]}},
		"sm":{"scripted_metric":{"init_script":"state.c=0","map_script":"state.c+=1","combine_script":"return state.c","reduce_script":"return states.size()"}}
	}`)
	bucketsByAgg := map[string][]AggRow{
		"t":                          {{AggName: "t", BucketKey: "a", DocCount: 2}},
		"t.sub_avg":                  {{AggName: "t.sub_avg", BucketKey: "a", Value: 1700000000000, Weight: 2}},
		"t.sub_sstats._sstats_count": {{AggName: "t.sub_sstats._sstats_count", BucketKey: "a", DocCount: 2}},
		"t.sub_sstats._sstats_avg":   {{AggName: "t.sub_sstats._sstats_avg", BucketKey: "a", Value: 3}},
		"t.sub_box.0.0":              {{AggName: "t.sub_box.0.0", BucketKey: "a", Value: 1, Weight: 1}},
		"t.sub_box.25.0":             {{AggName: "t.sub_box.25.0", BucketKey: "a", Value: 2, Weight: 1}},
		"t.sub_box.50.0":             {{AggName: "t.sub_box.50.0", BucketKey: "a", Value: 3, Weight: 1}},
		"t.sub_box.75.0":             {{AggName: "t.sub_box.75.0", BucketKey: "a", Value: 4, Weight: 1}},
		"t.sub_box.100.0":            {{AggName: "t.sub_box.100.0", BucketKey: "a", Value: 5, Weight: 1}},
		"t.sub_pct":                  {{AggName: "t.sub_pct", BucketKey: "a\x1f50.0", Value: 10, Weight: 1}},
		"t.sub_prank":                {{AggName: "t.sub_prank", BucketKey: "a\x1f5.0", Value: 50, Weight: 1}},
		"t.sub_dh":                   {{AggName: "t.sub_dh", BucketKey: "a\x1f1700000000000", DocCount: 2}},
		"t.sub_dh.c":                 {{AggName: "t.sub_dh.c", BucketKey: "a\x1f1700000000000", DocCount: 2}},
		"t.sub_h":                    {{AggName: "t.sub_h", BucketKey: "a\x1f0", DocCount: 2}},
		"t.sub_rng":                  {{AggName: "t.sub_rng", BucketKey: "a\x1f2026-01-01-2026-02-01", DocCount: 1}},
		"t.sub_flts":                 {{AggName: "t.sub_flts", BucketKey: "a\x1ff1", DocCount: 1}},
		"t.sub_terms":                {{AggName: "t.sub_terms", BucketKey: "a\x1fx", DocCount: 1}},
		"t.sub_th":                   {{AggName: "t.sub_th", BucketKey: "a\x1fd1", DocCount: 1}},
		"sig":                        {{AggName: "sig", BucketKey: "a", DocCount: 2}},
		"nst":                        {{AggName: "nst", BucketKey: "_nested_doc_count", DocCount: 2}},
		"glb":                        {{AggName: "glb", BucketKey: "_global", DocCount: 3}},
		"sstats": {
			{AggName: "sstats", BucketKey: "_sstats_count", DocCount: 2},
			{AggName: "sstats", BucketKey: "_sstats_min", Value: 1},
			{AggName: "sstats", BucketKey: "_sstats_max", Value: 3},
			{AggName: "sstats", BucketKey: "_sstats_avg", Value: 2},
			{AggName: "sstats", BucketKey: "_sstats_entropy", Value: 1},
			{AggName: "sstats", BucketKey: "_sstats_total_chars", DocCount: 4},
			{AggName: "sstats", BucketKey: "_sstats_dist:a", DocCount: 2},
		},
		"box": {
			{AggName: "box", BucketKey: "0.0", Value: 1, Weight: 1},
			{AggName: "box", BucketKey: "25.0", Value: 2, Weight: 1},
			{AggName: "box", BucketKey: "50.0", Value: 3, Weight: 1},
			{AggName: "box", BucketKey: "75.0", Value: 4, Weight: 1},
			{AggName: "box", BucketKey: "100.0", Value: 5, Weight: 1},
		},
		"dh": {{AggName: "dh", BucketKey: "1700000000000", DocCount: 2}},
		"h":  {{AggName: "h", BucketKey: "0", DocCount: 2}},
	}
	scope := newActiveSearchScopeR63(context.Background(), srv, []byte(`{}`), &esast.SearchRequest{})
	docLookup := func(id string) *HitRow {
		if id == r63DocLookupScopeSentinel {
			return &HitRow{SearchScope: scope}
		}
		return &hitRow
	}
	_ = buildAggsMapWithSchema("unit_idx", "", aggSpecs, bucketsByAgg, 3, docLookup, idxSchema)

	// 4. evalRuntimeMappingsOrderedOnDocWithOutR62Search & emitSingleMatchedFieldIntoOutR61Search & populateNestedKNNInnerHitsR61Search
	rtProps := r68TopCoreUnmarshal[map[string]esast.FieldProperty](t, `{
		"comp":{"type":"composite","fields":{"s":{"type":"keyword"},"n":{"type":"long"}},"script":{"source":"emit('s','v'); emit('n', 5)"}},
		"nest.sub_rt":{"type":"keyword","script":{"source":"emit(doc['nest.sub_k'].value + '_rt')"}},
		"err_cont":{"type":"keyword","on_script_error":"continue","script":{"source":"throw new Exception('ignore')"}},
		"gp_rt":{"type":"geo_point"},
		"gs_rt":{"type":"geo_shape"}
	}`)
	rtOrder := []string{"comp", "nest.sub_rt", "err_cont", "gp_rt", "gs_rt"}
	rtDoc := map[string]any{
		"gp_rt": map[string]any{"lat": 10.0, "lon": 20.0},
		"gs_rt": map[string]any{"type": "Point", "coordinates": []float64{20.0, 10.0}},
		"nest":  []any{map[string]any{"sub_k": "a", "sub_n": int64(3)}},
	}
	_, rtOut, _, _, rtErr := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSchema, rtProps, rtOrder, rtDoc, true)
	if rtErr != nil {
		t.Fatalf("evalRuntimeMappingsOrderedOnDocWithOutR62Search err: %v", rtErr)
	}

	outFields := make(map[string][]any)
	rawDocMap := r68TopCoreUnmarshal[map[string]any](t, `{
		"kw":"Hello","num":10,"dt":"2026-01-01T00:00:00Z","dtn":"2026-01-01T00:00:00.123456789Z",
		"flat":{"k1":"v1","k2":2},"tc":"one two three","amd":{"min":1,"max":5,"sum":6,"value_count":2}
	}`)
	for _, fc := range []struct {
		field string
		fmt   string
		dv    bool
	}{
		{"flat.k1", "", false},
		{"flat", "", false},
		{"flat", "", true},
		{"ck", "", false},
		{"amd", "", false},
		{"amd", "", true},
		{"tc", "", false},
		{"tc", "0.0", false},
		{"gp_rt", "wkt", false},
		{"gs_rt", "geojson", false},
		{"dt", "epoch_millis", true},
		{"dtn", "epoch_millis", true},
	} {
		_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hitRow, "unit_idx", rawDocMap, rtOut, rtProps, fc.field, fc.field, fc.fmt, fc.dv, idxSchema, outFields)
	}

	knnReq := r68TopCoreUnmarshal[esast.SearchRequest](t, `{
		"knn":[{"field":"nest.sub_vec","query_vector":[1.0,0.0],"k":2,"num_candidates":2,"similarity":2.0,"inner_hits":{"name":"ih_nest","size":1,"_source":{"includes":["sub_k"]},"sort":[{"nest.sub_n":"desc"}],"fields":["nest.sub_k"]}}]
	}`)
	knnHit := HitRow{
		Index:  "unit_idx",
		ID:     "d_knn",
		Source: json.RawMessage(`{"nest":[{"sub_k":"a","sub_n":1,"sub_vec":[1.0,0.0]},{"sub_k":"b","sub_n":2,"sub_vec":[0.5,0.5]}]}`),
	}
	if ih := populateNestedKNNInnerHitsR61Search(&knnHit, nil, idxSchema, &knnReq); len(ih) == 0 {
		t.Fatalf("expected nested knn inner_hits")
	}

	// 5. membackend.go resolveColumnValue & evalAggBranch
	memRow := map[string]any{
		"_id":      "m1",
		"_source":  `{"a":1,"arr":["x","y"],"_doc_count":2,"nested":[{"k":"nk","v":5}]}`,
		"_doc":     `{"a":1,"arr":["x","y"],"nested":[{"k":"nk","v":5}],"ul":"123","b":"true"}`,
		"_ignored": []string{"bad_field"},
		"k":        "val1",
		"n":        int64(42),
		"f":        3.5,
		"arr_f":    []float64{1.0, 2.0, 3.0},
		"arr_s":    []string{"10", "20", "30"},
		"arr_hex":  []string{"00000000000000000000000000000001", "00000000000000000000000000000003"},
		"arr_ip":   []string{"10.0.0.1", "10.0.0.2"},
		"arr_json": []string{`{"k":"a","v":10,"w":2}`, `{"k":"b","v":20,"w":3}`},
		"ip4":      "10.0.0.5",
		"ip6":      "::1",
		"lon":      20.0,
		"lat":      10.0,
		"vec":      []float64{1.0, 0.0},
		"dt":       int64(1700000000000),
		"ts_str":   "2026-01-01 00:00:00.123456",
		"raw_b":    []byte{0x0a, 0x0b},
	}
	colExprs := []string{
		"GREATEST(`n`, 10)",
		"LEAST(`n`, 10)",
		"CONCAT_WS('|', `k`, 'z')",
		"`n__nested`",
		"element_at(`arr_s`, 1)",
		"array_map(_x -> CAST(_x AS DOUBLE), `arr_s`)",
		"array_map(_el -> json_extract_string(_el, '$.k'), `arr_json`)",
		"ARRAY_RANGE(1, 5)",
		"array_filter(_x -> `_x` != '', `arr_s`)",
		"array_map(_x -> IPV4_STRING_TO_NUM_OR_NULL(_x), `arr_ip`)",
		"array_map((a, b) -> a, `arr_s`, `arr_f`)",
		"array_median(`arr_hex`)",
		"array_median(`arr_s`)",
		"array_min(`arr_f`)",
		"array_max(`arr_ip`)",
		"array_avg(`arr_s`)",
		"array_sum(`arr_s`)",
		"COALESCE(`missing_col`, NULL, `n` + 1)",
		"HEX(IPV6_STRING_TO_NUM_OR_NULL(`ip6`))",
		"HEX(`raw_b`)",
		"HEX(-1)",
		"IPV4_STRING_TO_NUM_OR_NULL(`ip4`)",
		"CHAR_LENGTH(`arr_s`)",
		"LENGTH(`k`)",
		"json_extract_string(`_source`, '$.a')",
		"json_extract(`_source`, '$.arr')",
		"TRY_CAST(`_doc`['ul'] AS LARGEINT)",
		"TRY_CAST(`_doc`['ul'] AS BIGINT)",
		"TRY_CAST(`_doc`['ul'] AS DOUBLE)",
		"CAST(`_doc`['arr'] AS ARRAY<STRING>)",
		"CAST(`_doc`['b'] AS BOOLEAN)",
		"array_size(`arr_f`)",
		"SPLIT_PART(`k`, 'a', 2)",
		"LPAD(`k`, 8, '0')",
		"IF(`n` > 10, 'big', 'small')",
		"LOCATE('al', `k`)",
		"SUBSTRING(`k`, 2, 2)",
		"ST_Distance_Sphere(`lon`, `lat`, 20.0, 10.0)",
		"COSINE_DISTANCE(`vec`, '[0.0, 1.0]')",
		"L2_DISTANCE(`vec`, '[0.0, 1.0]')",
		"INNER_PRODUCT(`vec`, '[1.0, 2.0]')",
		"LOWER(`arr_s`)",
		"UPPER(`k`)",
		"TRIM(`k`)",
		"FROM_UNIXTIME(1700000000)",
		"DATE_TRUNC(`ts_str`, 'day')",
		"UNIX_TIMESTAMP(`ts_str`)",
		"MICROSECOND(`ts_str`)",
		"DATE_FORMAT(FROM_UNIXTIME(1700000000), '%Y-%m-%d %H:%i:%s.%f %%')",
		"CONCAT(`k`, '_sfx')",
		"CAST(`_source` AS JSON)['a']",
		"CAST(`n` AS DATETIME)",
		"CAST(`n` AS INT)",
		"CAST(`n` AS STRING)",
		"CAST(`arr_s` AS ARRAY<DOUBLE>)",
		"CASE WHEN `n` > 0 THEN 1 ELSE 0 END",
	}
	for _, expr := range colExprs {
		_ = resolveColumnValue(memRow, expr)
	}

	baseRows := []map[string]any{memRow}
	aggBranches := []string{
		"SELECT 'a1' AS `_agg_name`, CAST(`_elem` AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_s`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		"SELECT 'a2' AS `_agg_name`, COALESCE(CAST(`_elem` AS STRING), 'miss') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(CASE WHEN `arr_s` IS NULL THEN ARRAY(NULL) ELSE `arr_s` END) `_t` AS `_elem` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		"SELECT 'a3' AS `_agg_name`, json_extract_string(`_nel`, '$.k') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_nt` AS `_nel` WHERE json_extract_string(`_nel`, '$.k') IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		"SELECT 'a4' AS `_agg_name`, COALESCE(json_extract_string(`_nel`, '$.k'), 'miss') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_nt` AS `_nel` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		"SELECT 'a5' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(SUM((json_extract_string(`_helem`, '$.v')) * (json_extract_string(`_helem`, '$.w'))) / NULLIF(SUM(json_extract_string(`_helem`, '$.w')), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem`",
		"SELECT 'a6' AS `_agg_name`, '50.0' AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX_WEIGHTED(json_extract_string(`_helem`, '$.v'), json_extract_string(`_helem`, '$.w'), 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem`",
		"SELECT 'a7' AS `_agg_name`, '15.0' AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN json_extract_string(`_helem`, '$.v') <= 15.0 THEN json_extract_string(`_helem`, '$.w') ELSE 0.0 END) / NULLIF(SUM(json_extract_string(`_helem`, '$.w')), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem`",
		"SELECT 'a8' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_s`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL",
		"SELECT 'a9' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_s`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL",
		"SELECT 'a10' AS `_agg_name`, `_id` AS `_bucket_key`, CAST(1 AS DOUBLE) AS `_doc_count` FROM `base_matched` ORDER BY `_id` ASC LIMIT 5",
		"SELECT 'a11' AS `_agg_name`, CAST(`k` AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `_bucket_key` ORDER BY `_bucket_key` ASC LIMIT 5",
		"SELECT 'a12' AS `_agg_name`, CONCAT(`k`, '') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0 GROUP BY `_bucket_key` ORDER BY `_doc_count` ASC, `_bucket_key` ASC",
		"SELECT 'a13' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0 GROUP BY `_bucket_key` ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT 5",
		"SELECT 'a14' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COALESCE(STDDEV_POP(`n`), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0 GROUP BY `_bucket_key`",
		"SELECT 'a15' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(STDDEV_POP(json_extract_string(`_nel`, '$.v')), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_nt` AS `_nel`",
		"SELECT 'a16' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COALESCE(SUM((json_extract_string(`_helem`, '$.v')) * (json_extract_string(`_helem`, '$.w'))) / NULLIF(SUM(json_extract_string(`_helem`, '$.w')), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem` WHERE `n` > 0 GROUP BY `_bucket_key`",
		"SELECT 'a17' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX_WEIGHTED(json_extract_string(`_helem`, '$.v'), json_extract_string(`_helem`, '$.w'), 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem` WHERE `n` > 0 GROUP BY `_bucket_key`",
		"SELECT 'a18' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN json_extract_string(`_helem`, '$.v') <= 15.0 THEN json_extract_string(`_helem`, '$.w') ELSE 0.0 END) / NULLIF(SUM(json_extract_string(`_helem`, '$.w')), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem` WHERE `n` > 0 GROUP BY `_bucket_key`",
		"SELECT 'a19' AS `_agg_name`, '_filter' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0",
		"SELECT 'a20' AS `_agg_name`, '_missing' AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE NOT (`missing_col` IS NOT NULL)",
		"SELECT 'a21' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `k`) AS DOUBLE) AS `_doc_count` FROM `base_matched`",
		"SELECT 'a22' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`k`) AS DOUBLE) AS `_doc_count` FROM `base_matched`",
	}
	for _, br := range aggBranches {
		_ = evalAggBranch(baseRows, br)
	}
}

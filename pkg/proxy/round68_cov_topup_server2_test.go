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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r68Top2SrvBackend struct {
	*MemoryBackend
	mu          sync.Mutex
	ddlErr      error
	ddlErrAt    int
	ddlCalls    int
	hitsErr     error
	aggsErr     error
	getDocErr   error
	streamErr   error
	delErr      error
	pingErr     error
	queryRowsFn func(sqlStr string) ([]map[string]any, error)
}

func (b *r68Top2SrvBackend) Ping(ctx context.Context) error {
	b.mu.Lock()
	err := b.pingErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.Ping(ctx)
}

func newR68Top2SrvBackend() *r68Top2SrvBackend {
	return &r68Top2SrvBackend{MemoryBackend: NewMemoryBackend(false)}
}

func (b *r68Top2SrvBackend) ExecDDL(ctx context.Context, ddl string) error {
	b.mu.Lock()
	b.ddlCalls++
	callNum := b.ddlCalls
	err := b.ddlErr
	errAt := b.ddlErrAt
	b.mu.Unlock()
	if err != nil && (errAt == 0 || callNum == errAt) {
		return err
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func (b *r68Top2SrvBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	b.mu.Lock()
	err := b.hitsErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return b.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (b *r68Top2SrvBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	b.mu.Lock()
	err := b.aggsErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return b.MemoryBackend.QueryAggs(ctx, sqlStr)
}

func (b *r68Top2SrvBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	b.mu.Lock()
	err := b.getDocErr
	b.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (b *r68Top2SrvBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	b.mu.Lock()
	err := b.streamErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func (b *r68Top2SrvBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	b.mu.Lock()
	err := b.delErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

func (b *r68Top2SrvBackend) QueryRows(ctx context.Context, sqlStr string) ([]map[string]any, error) {
	b.mu.Lock()
	fn := b.queryRowsFn
	b.mu.Unlock()
	if fn != nil {
		return fn(sqlStr)
	}
	return b.MemoryBackend.QueryRows(ctx, sqlStr)
}

type r68Top2SrvNoPhysDelBackend struct {
	inner DorisBackend
}

func (b *r68Top2SrvNoPhysDelBackend) Ping(ctx context.Context) error {
	return b.inner.Ping(ctx)
}
func (b *r68Top2SrvNoPhysDelBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.inner.ExecDDL(ctx, ddl)
}
func (b *r68Top2SrvNoPhysDelBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	return b.inner.QueryHits(ctx, sqlStr)
}
func (b *r68Top2SrvNoPhysDelBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	return b.inner.QueryAggs(ctx, sqlStr)
}
func (b *r68Top2SrvNoPhysDelBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return b.inner.GetDocByID(ctx, db, table, id)
}
func (b *r68Top2SrvNoPhysDelBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.inner.GetDocsByIDs(ctx, db, table, ids)
}
func (b *r68Top2SrvNoPhysDelBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return b.inner.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func newR68Top2Srv(t *testing.T, ver string) (*Server, *r68Top2SrvBackend) {
	t.Helper()
	be := newR68Top2SrvBackend()
	srv := NewServer("es_r68srv2", be, transpiler.TranspilerOptions{})
	if ver != "" {
		srv.SetTargetESVersion(ver)
	}
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv, be
}

func newR68Top2SrvWithBackend(t *testing.T, ver string, be DorisBackend) *Server {
	t.Helper()
	srv := NewServer("es_r68srv2", be, transpiler.TranspilerOptions{})
	if ver != "" {
		srv.SetTargetESVersion(ver)
	}
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv
}

func doR68Top2SrvHTTP(t *testing.T, srv *Server, method, path, body string, hdrs map[string]string) (int, map[string]any, string) {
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

func mustR68Top2SrvHTTP(t *testing.T, srv *Server, method, path, body string, wantCode int) map[string]any {
	t.Helper()
	code, parsed, raw := doR68Top2SrvHTTP(t, srv, method, path, body, nil)
	if code != wantCode {
		t.Fatalf("%s %s: status=%d want=%d body=%s", method, path, code, wantCode, raw)
	}
	return parsed
}

func r68Top2SrvBasicAuthHdr(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func r68Top2SrvUnmarshal[T any](t *testing.T, raw string) T {
	t.Helper()
	var out T
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("unmarshal %T failed: %v\nraw=%s", out, err, raw)
	}
	return out
}

func TestR68Top2Srv_ExecuteSearchRequestAndRRF(t *testing.T) {
	t.Parallel()
	srv, be := newR68Top2Srv(t, "8.15.5")

	// Setup indices with snapshot store.type, tsdb, nested, geo_point, dense_vector, synthetic source, max_slices_per_scroll
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_snap", `{
		"settings":{"store.type":"snapshot","index.max_slices_per_scroll":2,"index.max_result_window":1000},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"cat":{"type":"keyword"},"val":{"type":"long"},"txt":{"type":"text"},"loc":{"type":"geo_point"},"grid":{"type":"geo_point"},"nest":{"type":"nested","properties":{"k":{"type":"keyword"},"v":{"type":"long"},"vec":{"type":"dense_vector","dims":2,"index":true,"similarity":"cosine"}}},"vec":{"type":"dense_vector","dims":2,"index":true,"similarity":"cosine"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_idx2", `{
		"settings":{"index.max_result_window":1000},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"cat":{"type":"keyword"},"val":{"type":"double"},"txt":{"type":"text"},"nest":{"type":"nested","properties":{"k":{"type":"keyword"},"v":{"type":"long"},"vec":{"type":"dense_vector","dims":2,"index":true,"similarity":"cosine"}}},"vec":{"type":"dense_vector","dims":2,"index":true,"similarity":"cosine"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_synth", `{
		"mappings":{"_source":{"mode":"synthetic"},"properties":{"cat":{"type":"keyword"},"val":{"type":"long"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}
	}`, http.StatusOK)

	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_snap/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","cat":"a","val":10,"txt":"alpha beta","loc":"10,20","vec":[1.0,0.0],"nest":[{"k":"nk1","v":5,"vec":[1.0,0.0]},{"k":"nk2","v":8,"vec":[0.5,0.5]}]}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_snap/_doc/2?refresh=true", `{"@timestamp":"2026-01-02T00:00:00Z","cat":"a","val":20,"txt":"alpha gamma","loc":"11,21","vec":[0.8,0.6],"nest":[{"k":"nk1","v":12,"vec":[0.8,0.6]}]}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_snap/_doc/3?refresh=true", `{"@timestamp":"2026-01-03T00:00:00Z","cat":"b","val":30,"txt":"beta delta","loc":"12,22","vec":[0.0,1.0]}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_idx2/_doc/4?refresh=true", `{"@timestamp":"2026-01-04T00:00:00Z","cat":"b","val":40.5,"txt":"alpha beta","vec":[0.0,1.0]}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_synth/_doc/5?refresh=true", `{"cat":"s","val":50}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_tsdb/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":7}`, http.StatusCreated)

	// Downsampled index for downsample agg validation error
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_ds_src", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_ds_src/_downsample/s2_ds_tgt", `{"fixed_interval":"1h"}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_ds_tgt/_search", `{"size":0,"aggs":{"dh":{"date_histogram":{"field":"@timestamp","fixed_interval":"1m"}}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_ds_tgt,s2_snap/_search", `{"size":0,"aggs":{"dh":{"date_histogram":{"field":"@timestamp","fixed_interval":"1m"}}}}`, nil)

	// Alias with now filter & unindexed variant field cache auto-promote
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"s2_snap","alias":"s2_al_now","filter":{"range":{"@timestamp":{"gte":"now-1000d"}}}}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_al_now/_search", `{"query":{"match_all":{}}}`, http.StatusOK)

	// Early validation errors on missing_w* with ignore_unavailable=true
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/missing_w*/_search?ignore_unavailable=true", `{"from":10000,"size":20}`, nil)

	// Slice exceeding index.max_slices_per_scroll
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"slice":{"id":0,"max":5}}`, nil)
	// Spatial / geo_grid validation errors on query & post_filter
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"size":0,"aggs":{"gh":{"geohash_grid":{"field":"loc","precision":99}}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"post_filter":{"geo_grid":{"val":{"geohash":"u09"}}}}`, nil)
	// post_filter invalid script_score
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"post_filter":{"script_score":{"query":{"match_all":{}},"script":{"source":"bad((("}}}}`, nil)
	// disallow_expensive_queries on joining (nested) query
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_cluster/settings", `{"transient":{"search.allow_expensive_queries":false}}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"query":{"nested":{"path":"nest","query":{"match_all":{}}}}}`, nil)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_cluster/settings", `{"transient":{"search.allow_expensive_queries":null}}`, http.StatusOK)

	// Terms order path validation error
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"size":0,"aggs":{"t":{"terms":{"field":"cat","order":{"missing_sub":"asc"}}}}}`, nil)

	// TSDB runtime shadowing in search runtime_mappings
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_tsdb/_search", `{"runtime_mappings":{"host":{"type":"keyword","script":{"source":"emit('x')"}}}}`, nil)
	// Runtime mapping with top_metrics agg validation
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"runtime_mappings":{"rt":{"type":"long","script":{"source":"emit(1)"}}},"size":0,"aggs":{"tm":{"top_metrics":{"metrics":{"field":"rt"},"sort":{"rt":"desc"}}}}}`, nil)
	// Runtime mapping runtime error during hit evaluation (fail vs continue)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"runtime_mappings":{"rt_err":{"type":"keyword","script":{"source":"throw new Exception('rt fail')"}}},"query":{"match_all":{}}}`, nil)
	// Runtime mapping + script_score without sub-query
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"runtime_mappings":{"rt_v":{"type":"long","script":{"source":"emit(doc['val'].value + 1)"}}},"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['rt_v'].value"}}}}`, http.StatusOK)

	// Nested scoring with sort + fetchSize < 1000 + rescore + search_after + collapse + indices_boost
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{
		"query":{"nested":{"path":"nest","query":{"range":{"nest.v":{"gte":1}}},"score_mode":"sum"}},
		"sort":[{"_score":"desc"},{"val":"asc"}],
		"rescore":{"window_size":5,"query":{"rescore_query":{"match_all":{}}}},
		"size":2
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap,s2_idx2/_search", `{
		"query":{"nested":{"path":"nest","query":{"match_all":{}},"score_mode":"max"}},
		"sort":[{"_score":"desc"},{"_id":"asc"}],
		"size":2
	}`, http.StatusOK)
	// Snapshot index implicit @timestamp sort + date range pruning (skipped shards)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"query":{"range":{"@timestamp":{"gte":"2099-01-01","lte":"2099-01-02"}}}}`, http.StatusOK)
	// Collapse + indices_boost + search_after + from >= len(allHits)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{
		"query":{"match_all":{}},
		"indices_boost":[{"s2_snap":2.0}],
		"collapse":{"field":"cat"},
		"sort":[{"cat":"asc"}],
		"search_after":["a"],
		"size":5
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{
		"query":{"match_all":{}},
		"from":50,"size":5
	}`, http.StatusOK)
	// search_after without collapse/rescore
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"sort":[{"val":"asc"}],"search_after":[15],"size":5}`, http.StatusOK)
	// terminate_after partial slice (from + len(hits) > terminate_after)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"terminate_after":2,"from":1,"size":5}`, http.StatusOK)
	// highlight + script_fields + fields + docvalue_fields + nested knn inner_hits + named_queries_score + synthetic source
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search?include_named_queries_score=true", `{
		"query":{"bool":{"must":[{"match":{"_name":"q1","txt":"alpha"}}]}},
		"highlight":{"fields":{"txt":{}}},
		"script_fields":{"sf":{"script":{"source":"doc['val'].value * 2"}}},
		"fields":["cat"],
		"knn":[{"field":"nest.vec","query_vector":[1.0,0.0],"k":1,"num_candidates":2,"inner_hits":{"name":"nest_knn","size":1}}],
		"size":5
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_synth/_search", `{"query":{"match_all":{}}}`, http.StatusOK)
	// fields validation error when 0 hits
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"query":{"match_none":{}},"fields":[{"field":"@timestamp","format":"bad_fmt"}]}`, nil)
	// script_fields validation error when 0 hits
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"query":{"term":{"cat":"a"}},"script_fields":{"sf":{"script":{"source":"1/0"}}}}`, nil)

	// Cross-index terms value_type mismatch (partial failure) & weighted_avg multi-weight error & stats date overflow
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap,s2_idx2/_search?allow_partial_search_results=true", `{"size":0,"aggs":{"vt":{"terms":{"field":"val","value_type":"long"}}}}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"size":0,"aggs":{"wa":{"weighted_avg":{"value":{"field":"val"},"weight":{"field":"nest.v"}}}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"size":0,"aggs":{"st":{"stats":{"field":"val","format":"epoch_millis"}}}}`, nil)
	// Pipeline agg runtime error
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"size":0,"aggs":{"h":{"histogram":{"field":"val","interval":10},"aggs":{"s":{"sum":{"field":"val"}},"bs":{"bucket_script":{"buckets_path":{"a":"s"},"script":{"source":"1/0"}}}}}}}`, nil)

	// Query cache + shard request cache hits with unindexed variant fields
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_var_idx", `{"mappings":{"properties":{"dyn_f":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_var_idx/_doc/1?refresh=true", `{"dyn_f":"x","extra_unidx":"u1"}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_var_idx/_search?request_cache=true", `{"query":{"term":{"extra_unidx":"u1"}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_var_idx/_search?request_cache=true", `{"query":{"term":{"extra_unidx":"u1"}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_var_idx/_search", `{"query":{"term":{"extra_unidx":"u1"}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_var_idx/_search", `{"query":{"term":{"extra_unidx":"u1"}}}`, http.StatusOK)

	// RRF search branches: from>0, size>100, standard with only filter, knn in sub-retriever, top-level knn with global filter, empty aggs allIDs, explain, profile
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_snap/_settings", `{"index":{"max_result_window":20000}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{
		"from":1,"size":105,
		"explain":true,"profile":true,
		"retriever":{
			"rrf":{
				"rank_constant":60,
				"filter":[{"term":{"cat":"a"}}],
				"retrievers":[
					{"standard":{"filter":[{"term":{"cat":"a"}}]}},
					{"knn":{"field":"vec","query_vector":[1.0,0.0],"num_candidates":3}},
					{"standard":{"query":{"match":{"txt":"alpha"}}}}
				]
			}
		},
		"aggs":{"c":{"value_count":{"field":"val"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{
		"size":5,"explain":true,"profile":true,
		"rank":{"rrf":{"rank_window_size":5}},
		"sub_searches":[{"query":{"term":{"cat":"none_match"}}}],
		"knn":[{"field":"vec","query_vector":[1.0,0.0],"num_candidates":5}],
		"aggs":{"c":{"value_count":{"field":"val"}}}
	}`, http.StatusOK)
	// RRF error from failing sub-retriever
	be.mu.Lock()
	be.hitsErr = errors.New("rrf hits err")
	be.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{"retriever":{"rrf":{"rank_window_size":5,"retrievers":[{"standard":{"query":{"match_all":{}}}}]}}}`, nil)
	be.mu.Lock()
	be.hitsErr = nil
	be.mu.Unlock()

	// RBAC check in executeSearchRequest (401 unauthenticated and 403 forbidden)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/user/sec_adm", `{"password":"pw","roles":["superuser"]}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/role/no_read_role", `{"indices":[{"names":["other_idx"],"privileges":["read"]}]}`, r68Top2SrvBasicAuthHdr("sec_adm", "pw"))
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/user/limited_u", `{"password":"pw","roles":["no_read_role"]}`, r68Top2SrvBasicAuthHdr("sec_adm", "pw"))
	// 401 unauthenticated on missing* and concrete s2_snap
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/missing_w*/_search?ignore_unavailable=true", `{}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{}`, nil)
	// 403 forbidden on concrete s2_snap
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_snap/_search", `{}`, r68Top2SrvBasicAuthHdr("limited_u", "pw"))
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/missing_w*/_search?ignore_unavailable=true", `{}`, r68Top2SrvBasicAuthHdr("limited_u", "pw"))
}

func TestR68Top2Srv_AggsFilterSortAttachBuildAndPipelineVal(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")
	mapping := r68Top2SrvUnmarshal[esast.MappingSpec](t, `{
		"properties":{
			"kw":{"type":"keyword"},
			"num":{"type":"long"},
			"flt":{"type":"double"},
			"dt":{"type":"date","format":"strict_date_optional_time||epoch_millis"},
			"ip":{"type":"ip"},
			"nest":{"type":"nested","properties":{"sk":{"type":"keyword"},"sn":{"type":"long"}}}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_r68srv2", "agg_idx", &mapping)
	idxSchema.ES8Mode = true

	hit1 := HitRow{
		Index: "agg_idx", ID: "d1", Version: 1, Score: 2.0, Schema: idxSchema,
		Source: json.RawMessage(`{"kw":"a","num":10,"flt":1.5,"dt":"2026-01-01T00:00:00Z","ip":"10.0.0.1","nest":[{"sk":"n1","sn":5}]}`),
	}
	hit2 := HitRow{
		Index: "agg_idx", ID: "d2", Version: 1, Score: 1.0, Schema: idxSchema,
		Source: json.RawMessage(`{"kw":"b","num":20,"flt":2.5,"dt":"2026-01-02T00:00:00Z","ip":"10.0.0.2"}`),
	}
	scope := newActiveSearchScopeR63(context.Background(), srv, []byte(`{}`), &esast.SearchRequest{})
	docLookup := func(id string) *HitRow {
		if id == r63DocLookupScopeSentinel {
			return &HitRow{SearchScope: scope}
		}
		if id == "d2" {
			return &hit2
		}
		return &hit1
	}

	// 1. filterAndSortTermsRowsWithSubAggs branches (bracket notation, bounds, sstats, percentiles, boxplot, missing, numeric keys, any-val, limit > DefaultMaxAggBuckets)
	rows := []AggRow{
		{AggName: "t", BucketKey: "10", DocCount: 3},
		{AggName: "t", BucketKey: "20.5", DocCount: 2},
		{AggName: "t", BucketKey: "30", DocCount: 5},
		{AggName: "t", BucketKey: "__ES_MISSING_BUCKET__", DocCount: 1},
	}
	subAggs := r68Top2SrvUnmarshal[map[string]esast.AggSpec](t, `{
		"st":{"extended_stats":{"field":"num"}},
		"ss":{"string_stats":{"field":"kw","show_distribution":true}},
		"pct":{"percentiles":{"field":"num","percents":[0,50,100],"keyed":true}},
		"box":{"boxplot":{"field":"num"}},
		"sm":{"scripted_metric":{"init_script":"state.c=0","map_script":"state.c+=1","combine_script":"return state.c","reduce_script":"return states.size()"}},
		"th":{"top_hits":{"size":1}},
		"dh":{"date_histogram":{"field":"dt","fixed_interval":"1d"}},
		"h":{"histogram":{"field":"num","interval":10}},
		"dr":{"date_range":{"field":"dt","ranges":[{"from":"2026-01-01","to":"2026-01-10"}]}},
		"ct":{"counted_terms":{"field":"kw"}},
		"sig":{"significant_terms":{"field":"kw"}},
		"sigt":{"significant_text":{"field":"kw"}},
		"comp":{"composite":{"sources":[{"k":{"terms":{"field":"kw"}}}]}},
		"ipr":{"ip_prefix":{"field":"ip","prefix_length":24}}
	}`)
	bucketsByAgg := map[string][]AggRow{
		"t":                        rows,
		"t.st._stats_count":        {{AggName: "t.st._stats_count", BucketKey: "10", Value: 3}, {AggName: "t.st._stats_count", BucketKey: "20.5", Value: 2}},
		"t.st._stats_min":          {{AggName: "t.st._stats_min", BucketKey: "10", Value: 1}, {AggName: "t.st._stats_min", BucketKey: "20.5", Value: 2}},
		"t.st._stats_max":          {{AggName: "t.st._stats_max", BucketKey: "10", Value: 9}, {AggName: "t.st._stats_max", BucketKey: "20.5", Value: 8}},
		"t.st._stats_sum":          {{AggName: "t.st._stats_sum", BucketKey: "10", Value: 15}},
		"t.st._stats_std":          {{AggName: "t.st._stats_std", BucketKey: "10", Value: 2}},
		"t.ss._sstats_count":       {{AggName: "t.ss._sstats_count", BucketKey: "10", DocCount: 3}},
		"t.ss._sstats_min":         {{AggName: "t.ss._sstats_min", BucketKey: "10", Value: 1}},
		"t.ss._sstats_max":         {{AggName: "t.ss._sstats_max", BucketKey: "10", Value: 4}},
		"t.ss._sstats_avg":         {{AggName: "t.ss._sstats_avg", BucketKey: "10", Value: 2.5}},
		"t.ss._sstats_entropy":     {{AggName: "t.ss._sstats_entropy", BucketKey: "10", Value: 1.1}},
		"t.ss._sstats_total_chars": {{AggName: "t.ss._sstats_total_chars", BucketKey: "10", DocCount: 8}},
		"t.ss._sstats_dist:a":      {{AggName: "t.ss._sstats_dist:a", BucketKey: "10", DocCount: 4}},
		"t.pct.0.0":                {{AggName: "t.pct.0.0", BucketKey: "10", Value: 1}},
		"t.pct.50.0":               {{AggName: "t.pct.50.0", BucketKey: "10", Value: 5}},
		"t.pct.100.0":              {{AggName: "t.pct.100.0", BucketKey: "10", Value: 9}},
		"t.pct":                    {{AggName: "t.pct", BucketKey: "10\x1f50.0", Value: 5, Weight: 1}, {AggName: "t.pct", BucketKey: "20.5\x1f50.0", Value: -1, Weight: -1}},
		"t.box.0.0":                {{AggName: "t.box.0.0", BucketKey: "10", Value: 1, Weight: 1}},
		"t.box.25.0":               {{AggName: "t.box.25.0", BucketKey: "10", Value: 2, Weight: 1}},
		"t.box.50.0":               {{AggName: "t.box.50.0", BucketKey: "10", Value: 5, Weight: 1}},
		"t.box.75.0":               {{AggName: "t.box.75.0", BucketKey: "10", Value: 8, Weight: 1}},
		"t.box.100.0":              {{AggName: "t.box.100.0", BucketKey: "10", Value: 9, Weight: 1}},
		"t.sm":                     {{AggName: "t.sm", BucketKey: "10", Weight: -1}},
		"t.th":                     {{AggName: "t.th", BucketKey: "10\x1fd1", DocCount: 1}},
		"t.dh":                     {{AggName: "t.dh", BucketKey: "10\x1f1767225600000", DocCount: 2}, {AggName: "t.dh", BucketKey: "10\x1f1767312000000", DocCount: 1}},
		"t.h":                      {{AggName: "t.h", BucketKey: "10\x1f0", DocCount: 2}, {AggName: "t.h", BucketKey: "10\x1f10", DocCount: 1}},
		"t.dr":                     {{AggName: "t.dr", BucketKey: "10\x1f2026-01-01-2026-01-10", DocCount: 2}},
		"t.ct":                     {{AggName: "t.ct", BucketKey: "10\x1fa", DocCount: 2}},
		"t.sig":                    {{AggName: "t.sig", BucketKey: "10\x1fa", DocCount: 2}},
		"t.sigt":                   {{AggName: "t.sigt", BucketKey: "10\x1fa", DocCount: 2, Value: 1.5, Weight: 3}},
		"t.sigt.__sig_bg":          {{AggName: "t.sigt.__sig_bg", BucketKey: "10", DocCount: 10}},
		"t.comp":                   {{AggName: "t.comp", BucketKey: "10\x1fa", DocCount: 2}},
		"t.ipr":                    {{AggName: "t.ipr", BucketKey: "10\x1f10.0.0.0/24", DocCount: 2}},
	}
	// nil spec fast path
	_, _ = filterAndSortTermsRowsWithSubAggsIndexedR72(rows, nil, "t", "", bucketsByAgg, nil, subAggs, "agg_idx", docLookup, idxSchema)

	orderSpecs := []string{
		`{"field":"num","size":999999,"missing":"m","order":{"st.std_deviation_bounds.lower_population":"desc","_key":"desc"}}`,
		`{"field":"num","order":{"st.std_deviation_bounds.lower":"asc"}}`,
		`{"field":"num","order":{"st.count":"asc"}}`,
		`{"field":"num","order":{"st.min":"asc"}}`,
		`{"field":"num","order":{"st.max":"desc"}}`,
		`{"field":"num","order":{"st.sum":"desc"}}`,
		`{"field":"num","order":{"ss.min_length":"asc"}}`,
		`{"field":"num","order":{"ss.max_length":"desc"}}`,
		`{"field":"num","order":{"ss.entropy":"desc"}}`,
		`{"field":"num","order":{"pct.50.0":"desc"}}`,
		`{"field":"num","order":{"pct.50":"asc"}}`,
		`{"field":"num","order":{"pct.q2":"asc"}}`,
		`{"field":"num","order":{"box.lower":"asc"}}`,
		`{"field":"num","order":{"th[hits][hits][0][_source][num]":"desc"}}`,
		`{"field":"num","order":{"th[unclosed":"asc"}}`,
		`{"field":"num","order":{"_term":"desc"}}`,
		`{"field":"num","order":{"_count":"asc"}}`,
		`{"field":"kw","order":{"_key":"desc"}}`,
		`{"field":"kw","order":{"sm.val":"asc"}}`,
	}
	for _, osj := range orderSpecs {
		ts := r68Top2SrvUnmarshal[esast.TermsAggSpec](t, osj)
		_, _ = filterAndSortTermsRowsWithSubAggsIndexedR72(rows, &ts, "t", "parent", bucketsByAgg, nil, subAggs, "agg_idx", docLookup, idxSchema)
	}
	// float64 numeric key sorting on double field
	fltTS := r68Top2SrvUnmarshal[esast.TermsAggSpec](t, `{"field":"flt","order":{"_key":"desc"}}`)
	_, _ = filterAndSortTermsRowsWithSubAggsIndexedR72([]AggRow{
		{AggName: "t", BucketKey: "1.25", DocCount: 1},
		{AggName: "t", BucketKey: "2.75", DocCount: 1},
	}, &fltTS, "t", "", bucketsByAgg, nil, nil, "agg_idx", docLookup, idxSchema)

	// 2. attachSubAggsToBucketWithSchema & buildAggsMapWithSchema branches
	topSpecs := r68Top2SrvUnmarshal[map[string]esast.AggSpec](t, `{
		"t":{"terms":{"field":"kw"},"aggs":{
			"sub_avg":{"avg":{"field":"num","format":"0.0"}},
			"sub_pct":{"percentiles":{"field":"num","percents":[50]}},
			"sub_ss_empty":{"string_stats":{"field":"kw","show_distribution":true}},
			"sub_dh":{"date_histogram":{"field":"dt","fixed_interval":"1d","order":{"_count":"desc"}}},
			"sub_h":{"histogram":{"field":"num","interval":10,"order":{"_count":"desc"}}},
			"sub_dr":{"date_range":{"field":"dt.keyword","ranges":[{"to":"2026-02-01"}]}},
			"sub_ct":{"counted_terms":{"field":"kw"}},
			"sub_sig":{"significant_terms":{"field":"kw"}},
			"sub_sigt":{"significant_text":{"field":"kw"}},
			"sub_comp":{"composite":{"sources":[{"k":{"terms":{"field":"kw"}}}]}},
			"sub_ipr":{"ip_prefix":{"field":"ip","prefix_length":24}}
		}},
		"flt_nest":{"filter":{"match_all":{}},"aggs":{
			"nst":{"nested":{"path":"nest"},"aggs":{"c":{"value_count":{"field":"nest.sn"}}}}
		}},
		"top_avg":{"avg":{"field":"num","format":"0.0"}},
		"top_rate":{"rate":{"field":"num"}},
		"top_rate_nil":{"rate":{"field":"num"}},
		"top_ss_empty":{"string_stats":{"field":"kw","show_distribution":true}},
		"top_dr":{"date_range":{"field":"dt.keyword","ranges":[{"to":"2026-02-01"}]}},
		"top_sigt":{"significant_text":{"field":"kw"}}
	}`)
	bucketsByAgg["top_avg"] = []AggRow{{AggName: "top_avg", BucketKey: "_metric", Value: 15, Weight: 2}}
	bucketsByAgg["top_rate"] = []AggRow{{AggName: "top_rate", BucketKey: "_metric", Value: 3.5, Weight: 1}}
	bucketsByAgg["top_rate_nil"] = []AggRow{{AggName: "top_rate_nil", BucketKey: "_metric", Value: 0, Weight: -1}}
	bucketsByAgg["top_dr"] = []AggRow{{AggName: "top_dr", BucketKey: "*-2026-02-01", DocCount: 1}}
	bucketsByAgg["top_sigt"] = []AggRow{{AggName: "top_sigt", BucketKey: "a", DocCount: 2, Value: 1.2}}
	bucketsByAgg["flt_nest"] = []AggRow{{AggName: "flt_nest", BucketKey: "_filter", DocCount: 1}}
	bucketsByAgg["flt_nest.nst"] = []AggRow{{AggName: "flt_nest.nst", BucketKey: "_nested_doc_count", DocCount: 2}}
	bucketsByAgg["flt_nest.nst.c"] = []AggRow{{AggName: "flt_nest.nst.c", BucketKey: "_nested_doc_count", DocCount: 2}}
	bucketsByAgg["t.sub_avg"] = []AggRow{{AggName: "t.sub_avg", BucketKey: "a", Value: 10, Weight: 1}}
	bucketsByAgg["t.sub_pct"] = []AggRow{{AggName: "t.sub_pct", BucketKey: "a\x1f50.0", Value: 0, Weight: -1}}
	bucketsByAgg["t.sub_dh"] = []AggRow{{AggName: "t.sub_dh", BucketKey: "a\x1f1767225600000", DocCount: 1}, {AggName: "t.sub_dh", BucketKey: "a\x1f1767312000000", DocCount: 3}}
	bucketsByAgg["t.sub_h"] = []AggRow{{AggName: "t.sub_h", BucketKey: "a\x1f0", DocCount: 1}, {AggName: "t.sub_h", BucketKey: "a\x1f10", DocCount: 3}}
	bucketsByAgg["t.sub_dr"] = []AggRow{{AggName: "t.sub_dr", BucketKey: "a\x1f*-2026-02-01", DocCount: 1}}
	bucketsByAgg["t.sub_ct"] = []AggRow{{AggName: "t.sub_ct", BucketKey: "a\x1fa", DocCount: 1}}
	bucketsByAgg["t.sub_sig"] = []AggRow{{AggName: "t.sub_sig", BucketKey: "a\x1fa", DocCount: 1}}
	bucketsByAgg["t.sub_sigt"] = []AggRow{{AggName: "t.sub_sigt", BucketKey: "a\x1fa", DocCount: 1, Value: 1.0}}
	bucketsByAgg["t.sub_comp"] = []AggRow{{AggName: "t.sub_comp", BucketKey: "a\x1fa", DocCount: 1}}
	bucketsByAgg["t.sub_ipr"] = []AggRow{{AggName: "t.sub_ipr", BucketKey: "a\x1f10.0.0.0/24", DocCount: 1}}
	bucketsByAgg["t"] = []AggRow{{AggName: "t", BucketKey: "a", DocCount: 2}}

	aggsOut := buildAggsMapWithSchema("agg_idx", "", topSpecs, bucketsByAgg, 2, docLookup, idxSchema)
	_ = aggsOut

	// 3. validateTopHitsAndPipelineScriptErrorsR65 branches
	// Empty fast path
	if err := validateTopHitsAndPipelineScriptErrorsR65(nil, nil, nil, docLookup); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	pipeAggs := r68Top2SrvUnmarshal[map[string]esast.AggSpec](t, `{
		"dh":{
			"date_histogram":{"field":"dt","fixed_interval":"1d"},
			"aggs":{
				"th":{"top_hits":{"size":1}},
				"s":{"sum":{"field":"num"}},
				"bs_th_miss":{"bucket_script":{"buckets_path":{"v":"th>_source.no_such_field"},"script":{"source":"params.v"}}},
				"bs_ins":{"bucket_script":{"buckets_path":{"a":"s","b":"missing_m"},"gap_policy":"insert_zeros","script":{"source":"params.a + params.b"}}},
				"bs_keep":{"bucket_script":{"buckets_path":{"a":"s","b":"missing_m"},"gap_policy":"keep_values","script":{"source":"params.a"}}},
				"bs_skip":{"bucket_script":{"buckets_path":{"a":"s","b":"missing_m"},"gap_policy":"skip","script":{"source":"params.a"}}},
				"bsel_err":{"bucket_selector":{"buckets_path":{"a":"s"},"script":{"source":"throw new Exception('sel err')"}}}
			}
		},
		"flt_empty":{
			"filters":{"filters":{"f1":{"term":{"kw":"none"}}}},
			"aggs":{
				"bsel_empty":{"bucket_selector":{"buckets_path":{"a":"missing_m"},"script":{"params":{"x":null},"source":"params.x.foo > 0"}}}
			}
		}
	}`)
	pipeAllRows := []AggRow{
		{AggName: "dh.th", BucketKey: "1767225600000\x1fd1", DocCount: 1},
		{AggName: "flt_empty", BucketKey: "f1", DocCount: 0},
	}
	pipeOutGap := map[string]any{
		"dh": map[string]any{
			"buckets": []any{
				map[string]any{
					"key":       int64(1767225600000),
					"doc_count": int64(1),
					"s":         map[string]any{"value": 10.0},
					"th": map[string]any{
						"hits": map[string]any{
							"hits": []any{map[string]any{"_id": "d1", "_source": []byte(`{"num":10}`)}},
						},
					},
				},
			},
		},
	}
	if err := validateTopHitsAndPipelineScriptErrorsR65(pipeAggs, pipeAllRows, pipeOutGap, docLookup); err == nil {
		t.Fatalf("expected error from validateTopHitsAndPipelineScriptErrorsR65")
	}
	// Also test empty []any buckets triggering NullPointerException in empty selector + map[string]any walk
	emptySelAggs := r68Top2SrvUnmarshal[map[string]esast.AggSpec](t, `{
		"dh_empty":{
			"date_histogram":{"field":"dt","fixed_interval":"1d"},
			"aggs":{"bsel_empty":{"bucket_selector":{"buckets_path":{"a":"m"},"script":{"params":{"x":null},"source":"params.x.foo > 0"}}}}
		},
		"flt_keyed":{
			"filters":{"filters":{"f1":{"term":{"kw":"a"}}}},
			"aggs":{"th":{"top_hits":{"size":1}}}
		}
	}`)
	emptySelOut := map[string]any{
		"dh_empty":  map[string]any{"buckets": []any{}},
		"flt_keyed": map[string]any{"buckets": map[string]any{"f1": map[string]any{"doc_count": int64(1)}}},
	}
	if err := validateTopHitsAndPipelineScriptErrorsR65(emptySelAggs, []AggRow{{AggName: "dh_empty", BucketKey: "0"}}, emptySelOut, docLookup); err == nil {
		t.Fatalf("expected NPE error on empty selector with null param")
	}
	// Test top_hits source missing when bucket has no hits in aggsOut (falls back to pipeAllRows)
	thFallbackAggs := r68Top2SrvUnmarshal[map[string]esast.AggSpec](t, `{
		"dh":{
			"date_histogram":{"field":"dt","fixed_interval":"1d"},
			"aggs":{
				"th":{"top_hits":{"size":1}},
				"bs":{"bucket_script":{"buckets_path":{"v":"th>_source.missing_x"},"script":{"source":"params.v"}}}
			}
		}
	}`)
	if err := validateTopHitsAndPipelineScriptErrorsR65(thFallbackAggs, []AggRow{{AggName: "dh.th", BucketKey: "1767225600000\x1fd1"}}, map[string]any{"dh": map[string]any{"buckets": []any{}}}, docLookup); err == nil {
		t.Fatalf("expected top_hits missing source path error")
	}
}

func TestR68Top2Srv_MemBackendResolveColumnValueAndEval(t *testing.T) {
	t.Parallel()
	nowRow := map[string]any{
		"_id":       "r1",
		"_source":   `{"a":1,"arr":["x","y"],"b":"true","n":"42","missing_inner":null}`,
		"_doc":      `{"a":1,"arr":["x","y"],"b":"true","n":"42"}`,
		"_ignored":  []string{"bad_f"},
		"k":         "hello",
		"k_pad":     "ab",
		"n":         int64(42),
		"f":         3.5,
		"b_true":    true,
		"b_slice":   []string{"true", "false"},
		"arr_s":     []string{"10", "20", "30"},
		"arr_s2":    []any{"1", "2"},
		"arr_nil":   []any{nil, "10", "2026-01-01T00:00:00Z"},
		"arr_empty": []any{},
		"arr_hex":   []string{"00000000000000000000000000000001", "00000000000000000000000000000002", "00000000000000000000000000000003", "00000000000000000000000000000004"},
		"arr_ip":    []string{"10.0.0.2", "10.0.0.1"},
		"arr_json":  []string{`{"k":"a","v":10,"w":2}`, `{"k":"b","v":20,"w":0}`},
		"arr_bytes": []any{[]byte{0x0a, 0x0b}, int64(255)},
		"ip4":       "10.0.0.5",
		"vec":       []float64{1.0, 0.0},
		"dt":        int64(1700000000000),
		"ts_str":    "2026-01-01 00:00:00.123456",
		"obj_val":   map[string]any{"x": 1},
		"__tsid":    "tsid_1",
	}

	exprs := []string{
		// Multiple columns / NaN / Inf / ARRAY_RANGE edge cases
		"(`n`, `f`)",
		"(0.0 / 0.0)",
		"ARRAY_RANGE(1, 20000)",
		"ARRAY_RANGE(0.0/0.0, 5)",
		"ARRAY_RANGE(1)",
		"array_map(_x -> IPV4_STRING_TO_NUM_OR_NULL(_x), `arr_empty`)",
		"array_map((a, b) -> a, `missing_col`, `arr_s`)",
		"array_map((a, b) -> a, `arr_s`, `arr_s2`)",
		"array_median(`arr_hex`)",
		"array_median(`arr_empty`)",
		"array_median(`arr_s`)",
		"array_avg(`arr_empty`)",
		"array_min(`arr_nil`)",
		"array_max(`arr_nil`)",
		"array_min(`arr_ip`)",
		"COALESCE(`missing_col`, -99, 1.5, TRUE)",
		"COALESCE(`missing_col`, 3.14)",
		"HEX(`arr_empty`)",
		"HEX(`arr_bytes`)",
		"HEX(NULL)",
		"IPV4_STRING_TO_NUM_OR_NULL(`arr_empty`)",
		"LENGTH(`missing_col`)",
		"CHAR_LENGTH(`arr_s`)",
		"LENGTH(`arr_s`)",
		"json_extract_string(`_source`, '$._ignored')",
		"TRY_CAST(json_extract_string(`_source`, '$.missing') AS BIGINT)",
		"json_extract_string(`_source`, '$.arr') AS ARRAY<LARGEINT>",
		"TRY_CAST(`_doc`['arr'] AS ARRAY<LARGEINT>)",
		"TRY_CAST(`_doc`['b'] AS BOOLEAN)",
		"CAST(`b_slice` AS BOOLEAN)",
		"CAST(`missing_col` AS BOOLEAN)",
		"LPAD(`k_pad`, 5, '')",
		"LPAD(`k_pad`, 5, 'xy')",
		"LPAD(`missing_col`, 5, '0')",
		"IF(`missing_col` > 0, 'a', 'b')",
		"IF(1)",
		"LOCATE('zzz', `k`)",
		"SUBSTRING(`k`, 0, 0)",
		"SUBSTRING(`k`, -1, 2)",
		"COSINE_DISTANCE(`missing_col`, '[1,0]')",
		"UPPER(`missing_col`)",
		"TRIM(`missing_col`)",
		"FROM_UNIXTIME(1, 2)",
		"CONVERT_TZ(1)",
		"DATE_TRUNC(1)",
		"SECONDS_ADD(1)",
		"TIMESTAMPDIFF(1)",
		"UNIX_TIMESTAMP(1, 2)",
		"MICROSECOND(1, 2)",
		"DATE_FORMAT(FROM_UNIXTIME(`n` + 1700000000), '%Y-%m-%d')",
		"DATE_FORMAT(`missing_col`, '%Y')",
		"CONCAT(`k`, `missing_col`)",
		"CAST(`missing_col` AS JSON)['a']",
		"CAST(`obj_val` AS JSON)['x']",
		"CAST(12345 AS LARGEINT)",
		"CAST(`missing_col` AS LARGEINT)",
		"CAST(`arr_empty` AS ARRAY<DOUBLE>)",
		"CAST(`arr_nil` AS BIGINT)",
		"CAST(`arr_empty` AS BIGINT)",
		"CAST(UNIX_TIMESTAMP(`ts_str`) AS BIGINT)",
		"CAST(1 + 2 AS BIGINT)",
		"CAST(`arr_empty` AS INT)",
		"CAST(1 + 2 AS INT)",
		"CAST(`missing_col` AS INT)",
		"CAST(`arr_empty` AS ARRAY<STRING>)",
		"CAST(`f` AS STRING)",
		"CAST([] AS ARRAY<STRING>)",
		"CAST(`arr_s` AS ARRAY<LARGEINT>)",
		"CAST([1.0, 2.0] AS ARRAY<FLOAT>)",
		"CAST([] AS ARRAY<FLOAT>)",
		"CAST(`b_slice` AS ARRAY<BOOLEAN>)",
		"CAST(`arr_empty` AS ARRAY<BOOLEAN>)",
		"CAST(`missing_col` AS BOOLEAN)",
	}
	for _, expr := range exprs {
		_ = resolveColumnValue(nowRow, expr)
	}

	// evalAggBranch edge branches
	rows := []map[string]any{
		nowRow,
		{
			"_id": "r2", "k": "world", "n": int64(10), "__tsid": "tsid_2",
			"arr_s": []string{"", "10"}, "arr_json": []string{`{"k":"c","v":5,"w":0}`},
		},
	}
	branches := []string{
		"SELECT 'b1' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0 GROUP BY `_bucket_key` HAVING COUNT(*) > 0 LIMIT 1",
		"SELECT 'b2' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0 GROUP BY `_bucket_key` ORDER BY `_doc_count` ASC, `_bucket_key` ASC LIMIT 1",
		"SELECT 'b3' AS `_agg_name`, CAST(`_elem` AS STRING) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_s`) `_t` AS `_elem` WHERE (`n` > 100) AND `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		"SELECT 'b4' AS `_agg_name`, CAST(LOWER(`_elem`) AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_s`) `_t` AS `_elem` WHERE `_elem` IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		"SELECT 'b5' AS `_agg_name`, COALESCE(CAST(LOWER(`_elem`) AS STRING), 'miss') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(CASE WHEN `arr_s` IS NULL THEN ARRAY(NULL) ELSE `arr_s` END) `_t` AS `_elem` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		"SELECT 'b6' AS `_agg_name`, json_extract_string(`_nel`, '$.k') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_nt` AS `_nel` WHERE (`n` > 100) AND json_extract_string(`_nel`, '$.k') IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		"SELECT 'b7' AS `_agg_name`, CAST(json_extract_string(`_nel`, '$.missing') AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_nt` AS `_nel` WHERE json_extract_string(`_nel`, '$.missing') IS NOT NULL GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		"SELECT 'b8' AS `_agg_name`, COALESCE(json_extract_string(`_nel`, '$.missing'), 'miss') AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_nt` AS `_nel` GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 10",
		// zero weight weighted_avg / percentile_weighted / percentile_rank_weighted / metric
		"SELECT 'b9' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(SUM((json_extract_string(`_helem`, '$.v')) * (json_extract_string(`_helem`, '$.missing'))) / NULLIF(SUM(json_extract_string(`_helem`, '$.missing')), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem`",
		"SELECT 'b10' AS `_agg_name`, '50.0' AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX_WEIGHTED(json_extract_string(`_helem`, '$.v'), json_extract_string(`_helem`, '$.missing'), 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem`",
		"SELECT 'b11' AS `_agg_name`, '15.0' AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN json_extract_string(`_helem`, '$.v') <= 15.0 THEN json_extract_string(`_helem`, '$.missing') ELSE 0.0 END) / NULLIF(SUM(json_extract_string(`_helem`, '$.missing')), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem`",
		"SELECT 'b12' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COALESCE(AVG(`missing_col`), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched`",
		// scalar terms on __tsid
		"SELECT 'b13' AS `_agg_name`, CAST(`__tsid` AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE (`n` > 0) AND `__tsid` IS NOT NULL GROUP BY `__tsid` ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 1",
		// card array & value_count array
		"SELECT 'b14' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(DISTINCT `_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_s`) `_t` AS `_elem` WHERE (`n` > 0) AND `_elem` IS NOT NULL",
		"SELECT 'b15' AS `_agg_name`, '_metric' AS `_bucket_key`, CAST(COUNT(`_elem`) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_s`) `_t` AS `_elem` WHERE (`n` > 0) AND `_elem` IS NOT NULL",
		// date_histogram & histogram with interval <= 0
		"SELECT 'b16' AS `_agg_name`, CAST(CAST(FLOOR(`dt` / 0) * 0 AS BIGINT) AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `dt` IS NOT NULL GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS BIGINT) ASC",
		"SELECT 'b17' AS `_agg_name`, CAST(FLOOR((`n` - 0) / 0) * 0 + 0 AS STRING) AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` IS NOT NULL GROUP BY `_bucket_key` ORDER BY CAST(`_bucket_key` AS DOUBLE) ASC",
		// sub_terms DESC with COUNT(DISTINCT _id)
		"SELECT 'b18' AS `_agg_name`, CONCAT(`k`, '\\x1f', `k`) AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0 GROUP BY `_bucket_key` ORDER BY `_doc_count` DESC, `_bucket_key` ASC",
		// sub_top_hits limit 0
		"SELECT 'b19' AS `_agg_name`, CONCAT(`k`, '\\x1f', `_id`) AS `_bucket_key`, CAST(ROW_NUMBER() OVER (PARTITION BY `k` ORDER BY `_id` ASC) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0) `_agg_sub_1` WHERE `_doc_count` <= 0",
		// sub_weighted_avg / sub_percentile_weighted / sub_percentile_rank_weighted with 0 weight
		"SELECT 'b20' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COALESCE(SUM((json_extract_string(`_helem`, '$.v')) * (json_extract_string(`_helem`, '$.missing'))) / NULLIF(SUM(json_extract_string(`_helem`, '$.missing')), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem` WHERE `n` > 0 GROUP BY `_bucket_key`",
		"SELECT 'b21' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COALESCE(PERCENTILE_APPROX_WEIGHTED(json_extract_string(`_helem`, '$.v'), json_extract_string(`_helem`, '$.missing'), 0.5), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem` WHERE `n` > 0 GROUP BY `_bucket_key`",
		"SELECT 'b22' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COALESCE(100.0 * SUM(CASE WHEN json_extract_string(`_helem`, '$.v') <= 15.0 THEN json_extract_string(`_helem`, '$.missing') ELSE 0.0 END) / NULLIF(SUM(json_extract_string(`_helem`, '$.missing')), 0), 0) AS DOUBLE) AS `_doc_count` FROM `base_matched` LATERAL VIEW EXPLODE(`arr_json`) `_ht` AS `_helem` WHERE `n` > 0 GROUP BY `_bucket_key`",
		// sub_metric COUNT(*)
		"SELECT 'b23' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COUNT(*) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE `n` > 0 GROUP BY `_bucket_key`",
		// generic grouped buckets with HAVING
		"SELECT 'b24' AS `_agg_name`, `k` AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` GROUP BY `_bucket_key` HAVING COUNT(*) > 0 ORDER BY `_doc_count` DESC, `_bucket_key` ASC LIMIT 5",
	}
	for _, br := range branches {
		_ = evalAggBranch(rows, br)
	}
}

func TestR68Top2Srv_NestedInnerHitsFieldsIntervalsScriptScoreRuntime(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")
	mapping := r68Top2SrvUnmarshal[esast.MappingSpec](t, `{
		"_source":{"enabled":false},
		"properties":{
			"kw":{"type":"keyword","normalizer":"lowercase","store":true},
			"kw_alias":{"type":"alias","path":"_id"},
			"txt":{"type":"text","analyzer":"standard","search_analyzer":"standard","store":true},
			"num":{"type":"long","store":true},
			"ip":{"type":"ip"},
			"flag":{"type":"boolean"},
			"flat":{"type":"flattened"},
			"amd":{"type":"aggregate_metric_double","metrics":["min","max","sum"],"default_metric":"avg"},
			"tc":{"type":"token_count","analyzer":"standard"},
			"mapped_sc":{"type":"keyword","script":{"source":"emit(doc['kw'].value + '_m'); emit(doc['kw'].value + '_m')"}},
			"nest":{
				"type":"nested",
				"properties":{
					"sk":{"type":"keyword","store":true},
					"stxt":{"type":"text","store":true},
					"sn":{"type":"long"},
					"child":{"type":"nested","properties":{"ck":{"type":"keyword","store":true},"cn":{"type":"long"}}}
				}
			}
		}
	}`)
	idxSchema := schema.CompileIndexSchema("es_r68srv2", "nf_idx", &mapping)
	idxSchema.ES8Mode = true

	// 1. buildNestedInnerHitsForHitWithOpts branches
	badHit := HitRow{Index: "nf_idx", ID: "h0", Source: json.RawMessage(`{bad`)}
	nq := r68Top2SrvUnmarshal[esast.NestedQuery](t, `{
		"path":"nest",
		"query":{
			"bool":{
				"must":[
					{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['nest.sn'].value + 1"}}},
					{"nested":{"path":"nest.child","query":{"term":{"nest.child.ck":"c1"}},"inner_hits":{"name":"child_ih","size":1}}}
				]
			}
		},
		"inner_hits":{
			"name":"parent_ih",
			"from":0,
			"size":2,
			"version":true,
			"seq_no_primary_term":true,
			"_source":true,
			"sort":[{"nest.sn":"desc"}],
			"fields":["nest.sk","*"],
			"highlight":{"fields":{"*":{},"stxt":{}}}
		}
	}`)
	nq.InnerHits.From = -1
	_ = buildNestedInnerHitsForHitWithOpts(badHit, "nf_idx", idxSchema, &nq, false)

	// Empty candidates & no matching candidates
	emptyCandHit := HitRow{Index: "nf_idx", ID: "h1", Source: json.RawMessage(`{"kw":"a"}`)}
	_ = buildNestedInnerHitsForHitWithOpts(emptyCandHit, "nf_idx", idxSchema, &nq, false)
	noMatchHit := HitRow{Index: "nf_idx", ID: "h2", Source: json.RawMessage(`{"nest":[{"sk":"s1","sn":1,"child":[{"ck":"other","cn":1}]}]}`)}
	_ = buildNestedInnerHitsForHitWithOpts(noMatchHit, "nf_idx", idxSchema, &nq, false)

	// Full match with stored fields, highlight, recursive child inner_hits, seq_no fallback, from >= len(matched)
	fullHit := HitRow{
		Index: "nf_idx", ID: "h3", Version: 3, HasSeqNo: false,
		Source: json.RawMessage(`{"kw":"a","nest":[{"sk":"s1","stxt":"hello world","sn":5,"child":[{"ck":"c1","cn":1}]},{"sk":"s2","stxt":"foo bar","sn":10,"child":[{"ck":"c1","cn":2}]}]}`),
	}
	_ = buildNestedInnerHitsForHitWithOpts(fullHit, "nf_idx", idxSchema, &nq, false)
	nqFromOOB := nq
	nqFromOOB.InnerHits.From = 100
	_ = buildNestedInnerHitsForHitWithOpts(fullHit, "nf_idx", idxSchema, &nqFromOOB, false)

	// 2. emitSingleMatchedFieldIntoOutR61Search branches
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/lkp_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/lkp_idx/_doc/k1?refresh=true", `{"k":"k1","v":"lv"}`, http.StatusCreated)
	scope := newActiveSearchScopeR63(context.Background(), srv, []byte(`{}`), &esast.SearchRequest{})
	hEmit := HitRow{
		Index: "nf_idx", ID: "k1", SearchScope: scope,
		Source: json.RawMessage(`{"kw":"VAL","flat":{"k1":"v1","k2":2},"amd":{"min":1,"max":5,"sum":6},"nest":[{"sk":"s1"}]}`),
	}
	docEmit := r68Top2SrvUnmarshal[map[string]any](t, string(hEmit.Source))
	docEmit["__meta_id"] = "k1"
	docEmit["kw"] = "k1"
	rtDefs := r68Top2SrvUnmarshal[map[string]esast.FieldProperty](t, `{
		"rt_empty_t":{"script":{"source":"emit('x')"}},
		"lkp_f":{"type":"lookup","target_index":"lkp_idx","input_field":"kw","target_field":"k","fetch_fields":["v"]},
		"gp":{"type":"geo_point"},
		"gs":{"type":"geo_shape"},
		"nest.rt_sub":{"type":"keyword"}
	}`)
	rtDoc := map[string]any{
		"gp":   map[string]any{"nested": map[string]any{"lat": 1.0, "lon": 2.0}},
		"gs":   []any{map[string]any{"type": "Point", "coordinates": []float64{2.0, 1.0}}},
		"nest": map[string]any{"rt_sub": "ns_val"},
	}
	outEmit := make(map[string][]any)
	emitCases := []struct {
		field, pat, fmtStr string
		dv                 bool
	}{
		{"kw_alias", "kw_alias", "", false},
		{"flat.sub*", "flat.sub*", "", false},
		{"rt_empty_t", "rt_empty_t", "", false},
		{"nest.rt_sub", "nest.rt_sub", "", false},
		{"lkp_f", "lkp_f", "", true},  // docvalue error on lookup
		{"lkp_f", "lkp_f", "", false}, // resolved lookup
		{"gp", "gp", "bad_fmt", false},
		{"gp", "gp", "use_field_mapping", false},
		{"gs", "gs", "bad_fmt", false},
		{"gs", "gs", "use_field_mapping", false},
		{"flat", "flat", "", true},
		{"flat", "flat", "", false},
		{"amd", "amd", "", false},
		{"tc", "tc", "", false},
		{"mapped_sc", "mapped_sc", "", true},
	}
	for _, ec := range emitCases {
		_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hEmit, "nf_idx", docEmit, rtDoc, rtDefs, ec.field, ec.pat, ec.fmtStr, ec.dv, idxSchema, outEmit)
	}
	// Array of flattened objects & array of aggregate_metric_double
	hArr := HitRow{Index: "nf_idx", ID: "k2", Source: json.RawMessage(`{}`)}
	docArr := map[string]any{
		"flat": []any{map[string]any{"a": 1}, map[string]any{"b": 2}},
		"amd":  []any{map[string]any{"min": 1.0, "max": 2.0, "sum": nil, "extra": "ignored"}},
	}
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hArr, "nf_idx", docArr, nil, nil, "flat", "flat", "", false, idxSchema, outEmit)
	_, _, _ = emitSingleMatchedFieldIntoOutR61Search(hArr, "nf_idx", docArr, nil, nil, "amd", "amd", "", false, idxSchema, outEmit)

	// 3. evalAndValidateSearchScriptScoreR61Search branches
	docSc := map[string]any{"__meta_id": "s1", "kw": "hello", "num": int64(5), "txt": "quick brown fox"}
	_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(nil, idxSchema, docSc, nil, 1.0, true)
	ssCases := []string{
		`{"script_score":{"query":{"match_all":{}},"script":{"source":"invalid((("}}}`,
		`{"script_score":{"query":{"intervals":{"txt":{"match":{"query":"nonexistent"}}}},"script":{"source":"_score + 1"}}}`,
		`{"script_score":{"query":{"script_score":{"query":{"term":{"kw":"hello"}},"script":{"source":"2.0"}}},"script":{"source":"_score + 1"}}}`,
		`{"function_score":{"query":{"intervals":{"txt":{"match":{"query":"nonexistent"}}}},"weight":2.0}}`,
		`{"function_score":{"query":{"term":{"kw":"none"}},"weight":2.0}}`,
		`{"function_score":{"query":{"function_score":{"query":{"term":{"kw":"hello"}},"weight":2.0}},"weight":3.0}}`,
		`{"function_score":{"script_score":{"script":{"source":"invalid((("}}}}`,
		`{"function_score":{"script_score":{"script":{"source":"1/0"}}}}`,
		`{"function_score":{"script_score":{"script":{"source":"'not_num'"}}}}`,
		`{"function_score":{"script_score":{"script":{"source":"-5.0"}}}}`,
		`{"function_score":{"script_score":{"script":{"source":"2.0"}},"weight":3.0}}`,
		`{"function_score":{"field_value_factor":{"field":"num"},"weight":2.0}}`,
		`{"function_score":{"random_score":{"seed":1},"weight":2.0}}`,
		`{"function_score":{"weight":2.0}}`,
		`{"function_score":{"functions":[{"script_score":{"script":{"source":"2.0"}}},{"random_score":{"seed":1}}],"max_boost":1.5}}`,
		`{"bool":{"must_not":[{"term":{"kw":"hello"}}]}}`,
		`{"bool":{"filter":[{"term":{"kw":"none"}}]}}`,
		`{"bool":{"must":[{"term":{"kw":"none"}}]}}`,
		`{"bool":{"should":[{"term":{"kw":"hello"}},{"term":{"kw":"none"}}],"minimum_should_match":2,"boost":2.0}}`,
		`{"bool":{"filter":[{"term":{"kw":"hello"}}],"boost":3.0}}`,
		`{"constant_score":{"filter":{"term":{"kw":"none"}},"boost":2.0}}`,
	}
	for _, qs := range ssCases {
		q := r68Top2SrvUnmarshal[esast.Query](t, qs)
		_, _, _, _ = evalAndValidateSearchScriptScoreWithServerR77(nil, idxSchema, docSc, &q, 1.0, true)
	}

	// 4. evalIntervalsCompoundQueryR61Search branches
	_, _, _ = evalIntervalsCompoundQueryR61Search(idxSchema, docSc, nil, true, true)
	docInt := map[string]any{
		"kw":   "ALPHA",
		"txt":  "quick brown lazy fox",
		"nest": []any{map[string]any{"stxt": "inside one"}, map[string]any{"stxt": "inside two"}},
	}
	intCases := []struct {
		qJSON     string
		inScoring bool
	}{
		{`{"intervals":{"kw":{"match":{"query":"alpha"}}}}`, true},
		{`{"intervals":{"txt":{"match":{"query":"quick fox","max_gaps":5,"filter":{"script":{"params":{"maxG":5},"source":"interval.gaps <= params.maxG"}}}}}}`, true},
		{`{"bool":{"must_not":[{"intervals":{"txt":{"match":{"query":"quick"}}}}]}}`, true},
		{`{"bool":{"filter":[{"intervals":{"txt":{"match":{"query":"missing"}}}}]}}`, true},
		{`{"bool":{"should":[{"intervals":{"txt":{"match":{"query":"quick"}}}}],"minimum_should_match":2}}`, true},
		{`{"bool":{"filter":[{"intervals":{"txt":{"match":{"query":"quick"}}}}],"boost":2.0}}`, false},
		{`{"bool":{"filter":[{"intervals":{"txt":{"match":{"query":"quick"}}}}],"boost":2.0}}`, true},
		{`{"constant_score":{"filter":{"intervals":{"txt":{"match":{"query":"missing"}}}}}}`, false},
		{`{"constant_score":{"filter":{"intervals":{"txt":{"match":{"query":"quick"}}}},"boost":2.0}}`, false},
		{`{"boosting":{"positive":{"intervals":{"txt":{"match":{"query":"missing"}}}},"negative":{"intervals":{"txt":{"match":{"query":"quick"}}}},"negative_boost":0.2}}`, true},
		{`{"dis_max":{"queries":[{"intervals":{"txt":{"match":{"query":"missing"}}}}]}}`, true},
		{`{"dis_max":{"queries":[{"intervals":{"txt":{"match":{"query":"quick"}}}}]}}`, false},
		{`{"nested":{"path":"nest","query":{"intervals":{"nest.stxt":{"match":{"query":"missing"}}}}}}`, true},
		{`{"nested":{"path":"nest","query":{"intervals":{"nest.stxt":{"match":{"query":"inside"}}}},"score_mode":"max"}}`, true},
		{`{"nested":{"path":"nest","query":{"intervals":{"nest.stxt":{"match":{"query":"inside"}}}},"score_mode":"min"}}`, true},
		{`{"function_score":{"query":{"intervals":{"txt":{"match":{"query":"missing"}}}},"weight":2.0}}`, true},
		{`{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"}}}`, true},
	}
	for _, ic := range intCases {
		q := r68Top2SrvUnmarshal[esast.Query](t, ic.qJSON)
		_, _, _ = evalIntervalsCompoundQueryR61Search(idxSchema, docInt, &q, true, ic.inScoring)
	}

	// 5. evalRuntimeMappingsOnHitRows & evalRuntimeMappingsOrderedOnDocWithOutR62Search
	srv.evalRuntimeMappingsOnHitRows(idxSchema, nil, nil)
	rtHitMap := r68Top2SrvUnmarshal[map[string]esast.FieldProperty](t, `{
		"no_sc":{"type":"keyword"},
		"empty_sc":{"type":"keyword","script":{"source":"  "}},
		"ul_u":{"type":"unsigned_long","script":{"params":{"p":1},"source":"emit(10); emit('20'); emit('30.0')"}},
		"l_n":{"type":"long","script":{"source":"emit(doc['num'].value + 1.5)"}},
		"b_f":{"type":"boolean","script":{"source":"emit('false'); emit('0')"}},
		"dt_f":{"type":"date","format":"epoch_millis","script":{"source":"emit(1700000000000L); emit('not_a_date')"}},
		"a.b":{"type":"keyword","script":{"source":"emit('dotted')"}}
	}`)
	rtHits := []HitRow{{Index: "nf_idx", ID: "rth1", Source: json.RawMessage(`{"num":5}`)}}
	srv.evalRuntimeMappingsOnHitRows(idxSchema, rtHitMap, rtHits)

	_, _, _, _, _ = evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSchema, nil, nil, map[string]any{}, true)
	ordProps := r68Top2SrvUnmarshal[map[string]esast.FieldProperty](t, `{
		"comp_err":{"type":"composite","on_script_error":"continue","fields":{"s":{"type":""},"n":{"type":"long","format":"0"}},"script":{"params":{"p":1},"source":"throw new Exception('c err')"}},
		"comp_empty_sc":{"type":"composite","fields":{"s":{"type":""}},"script":{"source":" "}},
		"nest.sub_empty":{"type":"keyword","script":{"source":" "}},
		"nest.sub_p":{"type":"date","format":"epoch_millis","on_script_error":"continue","script":{"params":{"p":1},"source":"throw new Exception('n err')"}},
		"nest.sub_arr":{"type":"keyword","script":{"source":"return ['x','y']"}},
		"gp_nested":{"type":"geo_point"},
		"gs_nested":{"type":"geo_shape"},
		"del_if_empty":{"type":"long","script":{"source":"return []"}},
		"dot.multi":{"type":"keyword","script":{"source":"emit('v1'); emit('v2')"}}
	}`)
	ordOrder := []string{"comp_err", "comp_empty_sc", "nest.sub_empty", "nest.sub_p", "nest.sub_arr", "gp_nested", "gs_nested", "del_if_empty", "dot.multi"}
	ordDoc := map[string]any{
		"del_if_empty": int64(99),
		"gp_nested":    map[string]any{"lat": 1.0, "lon": 2.0},
		"gs_nested":    map[string]any{"type": "Point", "coordinates": []float64{2.0, 1.0}},
		"nest":         []any{map[string]any{"sk": "s1"}},
	}
	_, _, _, _, _ = evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSchema, ordProps, ordOrder, ordDoc, true)
	// Script failure without on_script_error=continue
	failOrdProps := r68Top2SrvUnmarshal[map[string]esast.FieldProperty](t, `{"f_err":{"type":"keyword","script":{"source":"throw new Exception('boom')"}}}`)
	_, _, _, _, errOrd := evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSchema, failOrdProps, []string{"f_err"}, map[string]any{}, true)
	if errOrd == nil {
		t.Fatalf("expected runtime mapping error")
	}
}

func TestR68Top2Srv_CRUDIndicesScrollMappingPutUpdateBulk(t *testing.T) {
	t.Parallel()
	srv, be := newR68Top2Srv(t, "8.15.5")

	// 1. handleGetMappingsWithTypesR61CRUD & handlePutMappingR61CRUD
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/m_closed/_close", "", http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/.m_hidden", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/m_ds_tpl", `{"index_patterns":["m_ds-*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_data_stream/m_ds-1", `{}`, http.StatusOK)

	// GetMappings branches: 405, HEAD errors/ok, closed, hidden, .ds-*-000001, missing types, include_type_name=false
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/m_idx/_mapping", `{}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodHead, "/m_idx/_mapping?expand_wildcards=invalid", "", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodHead, "/missing*/_mapping?allow_no_indices=false", "", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodHead, "/m_idx/_mapping", "", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodHead, "/m_idx/_mapping/missing_type", "", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_all/_mapping?expand_wildcards=closed", "", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/.ds-m_ds-1-000001/_mapping", "", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/m_idx/_mapping?include_type_name=false", "", nil)
	// Legacy multi-type missing error
	srv7, _ := newR68Top2Srv(t, "7.17.0")
	mustR68Top2SrvHTTP(t, srv7, http.MethodPut, "/m7_idx?include_type_name=true", `{"mappings":{"t1":{"properties":{"k":{"type":"keyword"}}}}}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv7, http.MethodGet, "/m7_idx/_mapping/t1,miss_t2", "", nil)
	doR68Top2SrvHTTP(t, srv7, http.MethodGet, "/m7_idx/_mapping/t1,miss_t2,miss_t3", "", nil)

	// PutMapping branches: empty index (_all), bad json, missing concrete, TSDB runtime conflict/shadowing, alias error, synthetic source error, TSDB mapping/text error
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_mapping", `{"properties":{"a":{"type":"keyword"}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/m_idx/_mapping", `{bad`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/no_such_m/_mapping", `{"properties":{"a":{"type":"keyword"}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/m_tsdb/_mapping", `{"runtime":{"host.sub":{"type":"keyword","script":{"source":"emit('x')"}}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/m_tsdb/_mapping", `{"runtime":{"host":{"type":"keyword","script":{"source":"emit('x')"}}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/m_idx/_mapping", `{"properties":{"bad_al":{"type":"alias","path":"nonexistent"}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/m_idx/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"txt":{"type":"text","store":true}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/m_tsdb/_mapping", `{"properties":{"bad_ts":{"type":"text"}}}`, nil)

	// 2. resolveTargetIndicesWithOptionsOnce & ensureWritableIndexSchemaWithDocsErrR61CRUD
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/h_ds_tpl", `{"index_patterns":["h_ds-*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_data_stream/h_ds-1", `{}`, http.StatusOK)
	srv.mu.Lock()
	if ds := srv.dataStreams["h_ds-1"]; ds != nil {
		ds["hidden"] = true
	}
	srv.mu.Unlock()
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"m_ds-1","alias":"al_ds"}},{"add":{"index":".m_hidden","alias":"al_hid"}}]}`, http.StatusOK)
	_, _ = srv.resolveTargetIndicesWithOptionsOnce("m_idx,-m_idx,,-", false)
	_, _ = srv.resolveTargetIndicesWithOptionsOnce("m_ds*,h_ds*,-m_ds-1", false)
	_, _ = srv.resolveTargetIndicesWithOptionsOnce("al_ds,al_hid", false)

	// ensureWritableIndexSchemaWithDocsErrR61CRUD: empty index with TSDB settings + alias + template pipelines & aliases + DDL error
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/p_auto", `{"processors":[{"set":{"field":"p","value":1}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/auto_tpl", `{
		"index_patterns":["auto_ens-*"],
		"template":{
			"settings":{"index.default_pipeline":"p_auto","index.final_pipeline":"p_auto","index.number_of_replicas":0},
			"aliases":{"auto_ens_al":{}},
			"mappings":{"properties":{"k":{"type":"keyword"}}}
		}
	}`, http.StatusOK)
	reqCtx := httptest.NewRequest(http.MethodPost, "/auto_ens-1/_doc", nil)
	if _, err := srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), reqCtx, "auto_ens-1", []json.RawMessage{json.RawMessage(`{"k":"v","n":1}`)}); err != nil {
		t.Fatalf("ensureWritableIndexSchemaWithDocsErrR61CRUD auto_ens-1 err: %v", err)
	}
	// Resolve via alias
	_, _ = srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), reqCtx, "auto_ens_al", []json.RawMessage{json.RawMessage(`{"k":"v2"}`)})
	// Empty schema with TSDB settings -> alter DDL
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/empty_ts", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]}}`, http.StatusOK)
	_, _ = srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), reqCtx, "empty_ts", []json.RawMessage{json.RawMessage(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":1}`)})
	// ExecDDL error inside ensureWritableIndexSchemaWithDocsErrR61CRUD
	be.mu.Lock()
	be.ddlErr = errors.New("ensure ddl boom")
	be.mu.Unlock()
	_, _ = srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), reqCtx, "ddl_fail_ens", []json.RawMessage{json.RawMessage(`{"a":1}`)})
	be.mu.Lock()
	be.ddlErr = nil
	be.mu.Unlock()

	// 3. executeStatefulScrollR61CRUD branches
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/scr_idx", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, http.StatusOK)
	for i := 1; i <= 5; i++ {
		mustR68Top2SrvHTTP(t, srv, http.MethodPut, fmt.Sprintf("/scr_idx/_doc/%d?refresh=true", i), fmt.Sprintf(`{"v":%d}`, i), http.StatusCreated)
	}
	// Start a scroll with track_total_hits=true and rest_total_hits_as_int=true
	scrInit := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/scr_idx/_search?scroll=1m&rest_total_hits_as_int=true", `{"size":2,"track_total_hits":true,"sort":[{"v":"asc"}]}`, http.StatusOK)
	scrID, _ := scrInit["_scroll_id"].(string)
	// Also test track_total_hits=1 scroll reaching EOF
	scrThresh := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/scr_idx/_search?scroll=1m", `{"size":2,"track_total_hits":1,"sort":[{"v":"asc"}]}`, http.StatusOK)
	scrThreshID, _ := scrThresh["_scroll_id"].(string)
	for i := 0; i < 4; i++ {
		mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrThreshID), http.StatusOK)
	}
	// Next scroll page
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll?rest_total_hits_as_int=true", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrID), http.StatusOK)
	// Simulate server restart / stateless cursor fallback by deleting from st.scrollSessions while keeping scroll token valid
	st := getOrCreateServerStateR61CRUD(srv)
	st.mu.Lock()
	delete(st.scrollSessions, scrID)
	st.mu.Unlock()
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrID), http.StatusOK)
	// Scroll until EOF
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrID), http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll?rest_total_hits_as_int=true", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrID), http.StatusOK)
	// Expired scroll session -> 404
	st.mu.Lock()
	if sess := st.scrollSessions[scrID]; sess != nil {
		sess.ExpiresAtMs = time.Now().Add(-10 * time.Second).UnixMilli()
	}
	st.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrID), nil)
	// track_total_hits=false scroll EOF with rest_total_hits_as_int=true (set on session directly)
	scrNoTot := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/scr_idx/_search?scroll=1m", `{"size":10}`, http.StatusOK)
	scrNoTotID, _ := scrNoTot["_scroll_id"].(string)
	st.mu.Lock()
	if sess := st.scrollSessions[scrNoTotID]; sess != nil {
		fVal := false
		sess.Req.TrackTotalHits = fVal
	}
	st.mu.Unlock()
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll?rest_total_hits_as_int=true", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scrNoTotID), http.StatusOK)

	// 4. Direct backing index write, builtin stack data stream validation, TSDB bulk/put errors
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/.ds-m_ds-1-000001/_create/1", `{"@timestamp":"2026-01-01T00:00:00Z"}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/.ds-m_ds-1-000001/_doc/1", `{"@timestamp":"2026-01-01T00:00:00Z"}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/logs-generic-default/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","data_stream":{"type":"metrics"}}`, nil)

	// TSDB bulk errors & conflicts
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/b_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}
	}`, http.StatusOK)
	tsBulk := strings.Join([]string{
		`{"create":{"_index":"b_tsdb"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":1}`,
		`{"create":{"_index":"b_tsdb"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":2}`,
		`{"create":{"_index":"b_tsdb"}}`,
		`{"@timestamp":"bad-date","host":"h1","m":3}`,
		`{"delete":{"_index":"b_tsdb","_id":"bad_tsdb_id"}}`,
		`{"create":{"_index":".ds-m_ds-1-000001","_id":"b1"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z"}`,
		`{"create":{"_index":"logs-generic-default"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","data_stream":{"type":"metrics"}}`,
		`{"index":{"_index":"m_ds-1","_id":"explicit_ds_id"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z"}`,
		`{"index":{"_index":"m_closed","_id":"c1"}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"m_idx","_id":"ub_1"}}`,
		`{"k":"v"}`,
	}, "\n") + "\n"
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_bulk?refresh=true", tsBulk, http.StatusOK)

	// Bulk update with doc_as_upsert, if_seq_no/if_primary_term, _source filter on noop/missing, routing_missing
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/b_rt2", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/b_rt2/_doc/r1?routing=rtA&refresh=true", `{"k":"a"}`, http.StatusCreated)
	updBulk := strings.Join([]string{
		`{"update":{"_index":"b_rt2","_id":"r1"}}`,
		`{"doc":{"k":"b"}}`,
		`{"update":{"_index":"b_rt2","_id":"r1","routing":"wrong_rt"}}`,
		`{"doc":{"k":"b"}}`,
		`{"update":{"_index":"b_rt2","_id":"new_up","routing":"rtA"}}`,
		`{"doc":{"k":"c"},"doc_as_upsert":true}`,
		`{"update":{"_index":"m_idx","_id":"ub_1","_source":{"includes":["k"]}}}`,
		`{"script":{"source":"ctx.op='noop'"}}`,
		`{"update":{"_index":"m_idx","_id":"ub_1"}}`,
		`{bad_json}`,
		`{"update":{"_index":"m_idx","_id":"ub_missing"}}`,
		`{"doc":{"k":"z"}}`,
	}, "\n") + "\n"
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_bulk?refresh=true", updBulk, http.StatusOK)

	// 5. handleUpdateByQuery & handleDeleteByQuery remaining branches: conflicts=proceed, max_docs via size param, no-phys-delete errors, query hits/runtime errors
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ubq_rt", `{"mappings":{"_routing":{"required":true},"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ubq_rt/_doc/1?routing=r1&refresh=true", `{"tag":"a","n":1}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ubq_rt/_doc/2?routing=r2&refresh=true", `{"tag":"b","n":2}`, http.StatusCreated)
	// Invalid q URI param
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_rt/_update_by_query?q=tag:(unclosed", `{}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_rt/_delete_by_query?q=tag:(unclosed", `{}`, nil)
	// Empty index (all indices) + closed index check
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_update_by_query", `{}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_delete_by_query", `{}`, nil)
	// wait_for_active_shards invalid
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_rt/_update_by_query?wait_for_active_shards=99", `{}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_rt/_delete_by_query?wait_for_active_shards=99", `{}`, nil)
	// conflicts=proceed with ctx.op='create' (rejected by UBQ op validation) & alias partition conflict
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_rt/_update_by_query?conflicts=proceed&routing=r1", `{"query":{"term":{"tag":"a"}},"script":{"source":"ctx.op='create'"}}`, nil)
	// conflicts=abort with ctx.op='create' -> 409
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_rt/_update_by_query?conflicts=abort&routing=r1", `{"query":{"term":{"tag":"a"}},"script":{"source":"ctx.op='create'"}}`, nil)
	// Self-referencing iterable in UBQ
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_rt/_update_by_query?routing=r1", `{"query":{"term":{"tag":"a"}},"script":{"source":"ctx._source.s=[1]; ctx._source.s.add(ctx._source.s)"}}`, nil)
	// Delete by query with max_docs query param + slice field
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_rt/_delete_by_query?max_docs=1&refresh=true", `{"slice":{"id":0,"max":2,"field":"tag"},"query":{"match_all":{}}}`, http.StatusOK)
	// DBQ runtime script error on 0 SQL hits
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_rt/_delete_by_query", `{"query":{"bool":{"must":[{"term":{"tag":"none"}},{"script":{"script":{"source":"1/0"}}}]}}}`, nil)

	// Physical delete & StreamLoad error paths in UBQ and DBQ
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ubq_err", `{"mappings":{"properties":{"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ubq_err/_doc/1?refresh=true", `{"n":1}`, http.StatusCreated)
	be.mu.Lock()
	be.delErr = errors.New("phys del boom")
	be.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_err/_update_by_query", `{"script":{"source":"ctx.op='delete'"}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_err/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	be.mu.Lock()
	be.delErr = nil
	be.streamErr = errors.New("stream load boom")
	be.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ubq_err/_update_by_query", `{"script":{"source":"ctx._source.n=2"}}`, nil)
	be.mu.Lock()
	be.streamErr = nil
	be.mu.Unlock()

	// Non-phys-delete backend DBQ streamLoad error
	noPhys := &r68Top2SrvNoPhysDelBackend{inner: newR68Top2SrvBackend()}
	srvNP := newR68Top2SrvWithBackend(t, "", noPhys)
	mustR68Top2SrvHTTP(t, srvNP, http.MethodPut, "/np_idx", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srvNP, http.MethodPut, "/np_idx/_doc/1?refresh=true", `{"n":1}`, http.StatusCreated)
	innerNP := noPhys.inner.(*r68Top2SrvBackend)
	innerNP.mu.Lock()
	innerNP.streamErr = errors.New("np stream boom")
	innerNP.mu.Unlock()
	doR68Top2SrvHTTP(t, srvNP, http.MethodPost, "/np_idx/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	innerNP.mu.Lock()
	innerNP.streamErr = nil
	innerNP.mu.Unlock()
}

func TestR68Top2Srv_CreatePutUpdateDocAndBulkExtra(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "")
	// 1. handleCreateIndex extra branches: template legacy type mismatch, template pipelines cleared by "", TSDB RawMapping nil, custom settings
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/p_tpl", `{"processors":[{"set":{"field":"x","value":1}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/c2_tpl", `{
		"index_patterns":["c2_*"],
		"template":{
			"settings":{"index.default_pipeline":"p_tpl","index.final_pipeline":"p_tpl","index.number_of_replicas":0,"index.max_result_window":500},
			"mappings":{"properties":{"k":{"type":"keyword"}}}
		}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_clear_pipes", `{"settings":{"index.default_pipeline":"","index.final_pipeline":""}}`, http.StatusOK)
	// Legacy template with conflicting _type
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_template/leg_t2?include_type_name=true", `{"index_patterns":["leg2_*"],"mappings":{"t_a":{"properties":{"k":{"type":"keyword"}}}}}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/leg2_conflict?include_type_name=true", `{"mappings":{"t_b":{"properties":{"k":{"type":"keyword"}}}}}`, nil)
	// TSDB create without explicit mappings -> sets synthetic source
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_tsdb_empty", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]}}`, http.StatusOK)
	// Mapping limit exceeded (total fields > 1000 via depth/count or settings)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_limit_err", `{"settings":{"index.mapping.total_fields.limit":1},"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"}}}}`, nil)

	// 2. handlePutDoc extra branches: pipeline reroute + require_data_stream, dynamic templates, TSDB errors & tombstone, external tombstone on existing
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/c2_ds_tpl", `{"index_patterns":["c2ds-*"],"data_stream":{"failure_store":{"enabled":true}},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}},"settings":{"index.mode":"time_series","index.routing_path":["host"]}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_data_stream/c2ds-1", `{"failure_store":{"enabled":true}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/p_to_idx", `{"processors":[{"set":{"field":"_index","value":"c2_clear_pipes"}},{"set":{"field":"_id","value":"p_doc_1"}},{"set":{"field":"_routing","value":"pr1"}}]}`, http.StatusOK)
	// Pipeline reroutes out of c2ds-1 with require_data_stream=true -> fails require_data_stream on target
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/c2ds-1/_doc?pipeline=p_to_idx&require_data_stream=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":1}`, nil)
	// Auto-create disabled -> prepareAutoCreateTargetR62Search error in PutDoc, UpdateDoc, Bulk
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":"false"}}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/no_auto_idx/_doc/1", `{"a":1}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/no_auto_idx/_update/1", `{"doc":{"a":1},"doc_as_upsert":true}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"no_auto_idx\",\"_id\":\"1\"}}\n{\"a\":1}\n", nil)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_cluster/settings", `{"transient":{"action.auto_create_index":"true"}}`, http.StatusOK)

	// TSDB PutDoc conflict, overwrite, delete tombstone, re-create
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}
	}`, http.StatusOK)
	crTS := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/c2_tsdb/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":10}`, http.StatusCreated)
	tsID, _ := crTS["_id"].(string)
	// Put with explicit TSDB doc ID (overwrite -> 200) and create -> 409 conflict
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, fmt.Sprintf("/c2_tsdb/_doc/%s?refresh=true", tsID), `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":20}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, fmt.Sprintf("/c2_tsdb/_create/%s", tsID), `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":30}`, nil)
	// Delete TSDB doc then recreate same TSDB doc (tombVer > 0)
	mustR68Top2SrvHTTP(t, srv, http.MethodDelete, fmt.Sprintf("/c2_tsdb/_doc/%s?refresh=true", tsID), "", http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/c2_tsdb/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":40}`, http.StatusCreated)
	// PutDoc external version on existing non-tombstone doc (ver < current -> conflict)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_ext", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_ext/_doc/e1?version=5&version_type=external&refresh=true", `{"k":"a"}`, http.StatusCreated)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_ext/_doc/e1?version=3&version_type=external", `{"k":"b"}`, nil)

	// 3. handleUpdateDoc extra branches: routing mismatch, pipeline noop->created, routing required missing, bad shred type
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/u2_idx", `{"mappings":{"_routing":{"required":true},"properties":{"n":{"type":"long"},"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/u2_idx/_doc/1?routing=rt1&refresh=true", `{"n":1,"k":"a"}`, http.StatusCreated)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/u2_idx/_update/1?routing=wrong_rt", `{"doc":{"n":2}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/u2_idx/_update/1?routing=rt1", `{"doc":{"n":"bad_long"}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/u2_idx/_update/missing_no_rt", `{"doc":{"n":1},"doc_as_upsert":true}`, nil)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/u2_idx/_update/up_p_new?routing=rt1&pipeline=p_tpl&refresh=true", `{"doc":{"n":5},"doc_as_upsert":true}`, http.StatusCreated)
	// UpdateDoc noop with pipeline on new scripted_upsert doc
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/u2_idx/_update/up_noop_pipe?routing=rt1&pipeline=p_tpl&refresh=true", `{"script":{"source":"ctx.op='noop'"},"scripted_upsert":true}`, http.StatusOK)

	// 4. handleBulk extra branches: RBAC 403 per-item, multi-routing, TSDB bulk update/create/tombstone, doc_as_upsert noop with _source
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/b2_idx", `{"mappings":{"properties":{"n":{"type":"long"},"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/b2_idx/_doc/1?routing=r1&refresh=true", `{"n":1,"k":"a"}`, http.StatusCreated)
	bulkExtra := strings.Join([]string{
		`{"update":{"_index":"b2_idx","_id":"1","routing":"r1,r2"}}`,
		`{"doc":{"n":2}}`,
		`{"update":{"_index":"b2_idx","_id":"new_noop","_source":true}}`,
		`{"script":{"source":"ctx.op='noop'"},"scripted_upsert":true}`,
		`{"index":{"_index":"c2_tsdb"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":99}`,
		`{"create":{"_index":"c2_tsdb"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","m":100}`,
		`{"index":{"_index":"b2_idx","_id":"bad_shred"}}`,
		`{"n":"not_a_number"}`,
	}, "\n") + "\n"
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_bulk?refresh=true", bulkExtra, http.StatusOK)
	// Write-blocked index in bulk
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/b2_idx/_block/write", "", http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"b2_idx\",\"_id\":\"blk\"}}\n{\"n\":1}\n", http.StatusOK)
	// RBAC 403 per-item in bulk
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/user/b2_adm", `{"password":"pw","roles":["superuser"]}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/role/b2_ro", `{"indices":[{"names":["other"],"privileges":["read"]}]}`, r68Top2SrvBasicAuthHdr("b2_adm", "pw"))
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/user/b2_u", `{"password":"pw","roles":["b2_ro"]}`, r68Top2SrvBasicAuthHdr("b2_adm", "pw"))
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"c2_ext\",\"_id\":\"1\"}}\n{\"k\":\"x\"}\n", r68Top2SrvBasicAuthHdr("b2_u", "pw"))

	// 5. Extra evalRuntimeMappingsOnHitRows & validateTopHitsAndPipelineScriptErrorsR65 cases
	sc := srv.ensureIndexSchema(context.Background(), "b2_idx")
	rtM := r68Top2SrvUnmarshal[map[string]esast.FieldProperty](t, `{
		"ul_u64":{"type":"unsigned_long","script":{"source":"emit(18446744073709551615L)"}},
		"ul_flt":{"type":"unsigned_long","script":{"source":"emit(42.0)"}},
		"dt_num":{"type":"date","script":{"source":"emit(1700000000000.0)"}},
		"empty_c":{"type":"long","script":{"source":"emit('not_num')"}}
	}`)
	srv.evalRuntimeMappingsOnHitRows(sc, rtM, []HitRow{{Index: "b2_idx", ID: "1", Source: json.RawMessage(`{}`)}})

	pAggs := r68Top2SrvUnmarshal[map[string]esast.AggSpec](t, `{
		"dh":{
			"date_histogram":{"field":"@timestamp","fixed_interval":"1d"},
			"aggs":{
				"s":{"sum":{"field":"n"}},
				"bs_ins":{"bucket_script":{"buckets_path":{"a":"s","b":"miss"},"gap_policy":"insert_zeros","script":{"source":"params.a + params.b"}}},
				"bs_keep":{"bucket_script":{"buckets_path":{"a":"s","b":"miss"},"gap_policy":"keep_values","script":{"source":"params.a"}}},
				"bs_npe":{"bucket_script":{"buckets_path":{"a":"s"},"script":{"params":{"x":null},"source":"params.x.foo"}}}
			}
		}
	}`)
	pOut := map[string]any{
		"dh": map[string]any{
			"buckets": []map[string]any{
				{"key": int64(1700000000000), "doc_count": int64(1), "s": map[string]any{"value": 10.0}},
			},
		},
	}
	_ = validateTopHitsAndPipelineScriptErrorsR65(pAggs, nil, pOut, nil)
}

func TestR68Top2Srv_ReindexRolloverExplainTermsEnum(t *testing.T) {
	t.Parallel()
	srv, be := newR68Top2Srv(t, "8.15.5")
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_src", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"},"ver":{"type":"version"},"flat":{"type":"flattened"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_dst", `{"mappings":{"_routing":{"required":true},"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_dst2", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_closed", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/rx_closed/_close", "", http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_rb", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_rb/_block/read", "", http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_wb", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_wb/_block/write", "", http.StatusOK)

	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_src/_doc/1?refresh=true", `{"tag":"a","n":1,"ver":"1.0.0","flat":{"k":"v"}}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_src/_doc/2?refresh=true", `{"tag":"b","n":2,"ver":"2.0.0"}`, http.StatusCreated)
	// Unrefreshed doc in rx_src
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_src/_doc/3?refresh=false", `{"tag":"c","n":3}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/rx_fail", `{"processors":[{"fail":{"message":"rx fail"}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/rx_reroute", `{"processors":[{"set":{"field":"_index","value":"rx_dst2"}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/rx_ds_tpl", `{"index_patterns":["rx_ds-*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_data_stream/rx_ds-1", `{}`, http.StatusOK)

	// 1. handleReindex error and edge branches
	for _, body := range []string{
		`{bad`,
		`{"source":{"index":"rx_src","query":{"script":{"script":{"id":"missing_sc"}}}},"dest":{"index":"rx_dst2"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"},"conflicts":"bogus"}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2","op_type":"bogus"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2","version_type":"bogus"}}`,
		`{"source":{"index":""},"dest":{"index":"rx_dst2"}}`,
		`{"source":{"index":"rx_closed"},"dest":{"index":"rx_dst2"}}`,
		`{"source":{"index":"rx_rb"},"dest":{"index":"rx_dst2"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_ds-1"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_wb"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"},"max_docs":1}`,
		`{"source":{"index":"rx_src","routing":["r1"]},"dest":{"index":"rx_dst2"}}`,
		`{"source":{"index":"rx_src","slice":{"id":0,"max":2},"_source":["nonexistent"]},"dest":{"index":"rx_dst2"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2","pipeline":"rx_fail"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"},"script":{"source":"ctx._index='bad_idx_missing'"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"},"script":{"source":"throw new Exception('boom')"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst"}}`, // missing required routing
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst"},"script":{"source":"ctx.op='delete'"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"},"script":{"source":"ctx._version=null"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2","pipeline":"rx_reroute"}}`,
		`{"source":{"index":"rx_src","query":{"script_score":{"script":{"source":"doc['n'].value"}}}},"dest":{"index":"rx_dst2"}}`,
		`{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2","version_type":"external_gte"}}`,
	} {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_reindex", body, nil)
	}
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_reindex?slices=3&max_docs=1", `{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_reindex?wait_for_active_shards=99", `{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"}}`, nil)
	// Reindex conflicts=proceed & external_gte & delete on existing
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/rx_dst2/_doc/1?version=10&version_type=external&refresh=true", `{"tag":"old"}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_reindex?refresh=true", `{"conflicts":"proceed","source":{"index":"rx_src"},"dest":{"index":"rx_dst2","version_type":"external_gte"}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_reindex?refresh=true", `{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"},"script":{"source":"ctx.op='delete'"}}`, http.StatusOK)
	// Reindex backend errors
	be.mu.Lock()
	be.hitsErr = errors.New("rx hits boom")
	be.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"}}`, nil)
	be.mu.Lock()
	be.hitsErr = nil
	be.streamErr = errors.New("rx stream boom")
	be.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src"},"dest":{"index":"rx_dst2"}}`, nil)
	be.mu.Lock()
	be.streamErr = nil
	be.mu.Unlock()

	// 2. handleRollover extra branches
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/ro_ds2_tpl", `{"index_patterns":["ro_ds2-*"],"data_stream":{},"template":{"settings":{"index.default_pipeline":"rx_reroute","index.final_pipeline":"rx_reroute","index.number_of_replicas":0},"aliases":{"ro_tpl_al":{}},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_data_stream/ro_ds2-1", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_data_stream/ro_ds2-1/_rollover", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ro_x-000001", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ro_x-000002", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"ro_x-000001","alias":"ro_x_al","is_write_index":true}}]}`, http.StatusOK)
	// Next auto index ro_x-000002 already exists -> 400
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ro_x_al/_rollover", `{}`, nil)
	// Direct handleRollover empty alias check
	recEmpty := httptest.NewRecorder()
	srv.handleRollover(recEmpty, httptest.NewRequest(http.MethodPost, "/_rollover", strings.NewReader(`{}`)))
	// Rollover ExecDDL error
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ro_y-000001", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"ro_y-000001","alias":"ro_y_al","is_write_index":true}}]}`, http.StatusOK)
	be.mu.Lock()
	be.ddlErr = errors.New("ro ddl boom")
	be.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ro_y_al/_rollover", `{}`, nil)
	be.mu.Lock()
	be.ddlErr = nil
	be.mu.Unlock()

	// 3. handleExplainDoc extra branches
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/exp_idx", `{"mappings":{"_routing":{"required":true},"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/exp_idx/_doc/1?routing=r1&refresh=true", `{"tag":"a","n":10}`, http.StatusCreated)
	for _, ep := range []struct {
		path string
		body string
	}{
		{"/exp*/_explain/1", `{}`},
		{"/exp_idx/_explain/1?q=(", ``},
		{"/exp_idx/_explain/1", `{}`},
		{"/exp_idx/_explain/1?routing=r1", `{"query":{"bad_q":{}}}`},
		{"/exp_idx/_explain/1?routing=wrong", `{"query":{"match_all":{}}}`},
		{"/exp_idx/_explain/1?routing=r1", `{"runtime_mappings":{"rt":{"type":"keyword","script":{"source":"throw new Exception('rt')"}}},"query":{"match_all":{}}}`},
		{"/exp_idx/_explain/1?routing=r1", `{"query":{"script_score":{"script":{"source":"1/0"}}}}`},
		{"/exp_idx/_explain/1?routing=r1", `{"query":{"script_score":{"query":{"match_all":{}},"min_score":999,"script":{"source":"1.0"}}}}`},
		{"/exp_idx/_explain/1?routing=r1", `{"query":{"function_score":{"query":{"match_all":{}},"min_score":999,"weight":1.0}}}`},
		{"/exp_idx/_explain/1?routing=r1&_source=true&stored_fields=_none_,tag", `{"query":{"match_all":{"boost":2.0}}}`},
	} {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, ep.path, ep.body, nil)
	}

	// 4. handleTermsEnum extra branches
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/rx_src/_terms_enum", `{"field":"tag","timeout":123}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/rx_src/_terms_enum", `{bad`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/rx_src/_terms_enum", `{"field":"tag","size":999999}`, nil)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/rx_src/_terms_enum", `{"field":"ver","search_after":"1.0.0"}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/rx_src/_terms_enum", `{"field":"flat.k"}`, http.StatusOK)
}

func TestR68Top2Srv_FieldCapsTemplatesMSearchAndMappingDirect(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/fc_idx1", `{
		"mappings":{"properties":{
			"k":{"type":"keyword"},
			"t":{"type":"text","fields":{"kw":{"type":"keyword"}}},
			"al":{"type":"alias","path":"k"},
			"bad_al":{"type":"alias","path":"k"},
			"sayt":{"type":"search_as_you_type"},
			"n":{"type":"long"},
			"d":{"type":"double"},
			"b":{"type":"boolean"},
			"dt":{"type":"date"},
			"nest":{"type":"nested","properties":{"nk":{"type":"keyword"}}}
		}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/fc_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/fc_idx1/_doc/1?refresh=true", `{"k":"a","t":"hello","n":1,"d":1.5,"b":true,"dt":"2026-01-01T00:00:00Z","dyn_num":42,"dyn_flt":1.25,"dyn_txt":"world","nest":[{"nk":"v"}]}`, http.StatusCreated)

	// 1. handleFieldCapsRound61 branches
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/fc_idx1/_field_caps", `{"runtime_mappings":{"a":{"type":"keyword","script":{"source":"emit(doc['b'].value)"}},"b":{"type":"keyword","script":{"source":"emit(doc['a'].value)"}}}}`, nil)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/fc_idx1,fc_tsdb/_field_caps?fields=*&types=keyword,long,double,boolean,text,date,unmapped&include_unmapped=true", `{
		"index_filter":{"term":{"k":"a"}},
		"runtime_mappings":{
			"comp":{"type":"composite","fields":{"s":{"type":"keyword"},"empty_t":{"type":""}},"script":{"source":"emit('s','x')"}},
			"rt_inline":{"type":"keyword","script":{"inline":"emit('z')"}}
		}
	}`, http.StatusOK)

	// 2. handleComposableOrLegacyTemplateRound58 branches
	doR68Top2SrvHTTP(t, srv, http.MethodPatch, "/_index_template/t1", `{}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodHead, "/_index_template", "", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/", `{}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodDelete, "/_index_template/", "", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_template/t_bad_type", `{"index_patterns":["x*"],"mappings":{"my_type":{"properties":{"a":{"type":"keyword"}}}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/t_bad_json", `{bad`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/t_bad_lc", `{"index_patterns":["lc*"],"template":{"lifecycle":{"data_retention":"invalid"}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/t_miss_comp", `{"index_patterns":["mc*"],"composed_of":["missing_comp"]}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/t_bad_map", `{"index_patterns":["bm*"],"template":{"mappings":{"properties":{"a":{"type":"bogus_type"}}}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_index_template/logs", "", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_index_template/missing_tpl_x,missing_tpl_y", "", nil)

	// 3. handleMSearch branches
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ms_rb", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/ms_rb/_block/read", "", http.StatusOK)
	pit := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/fc_idx1/_pit?keep_alive=1m", "", http.StatusOK)
	pitID, _ := pit["id"].(string)
	// Nil body direct call
	reqNil := httptest.NewRequest(http.MethodPost, "/_msearch", nil)
	reqNil.Body = nil
	srv.handleMSearch(httptest.NewRecorder(), reqNil)
	// Batch of msearch items hitting error/edge branches
	msBody := strings.Join([]string{
		`{"index":"fc_idx1","routing":"r1"}`,
		`{"slice":{"id":0,"max":2},"query":{"match_all":{}}}`,
		`{"index":"fc_idx1"}`,
		`{"retriever":{"standard":{"bogus":1}}}`,
		`{"index":"fc_idx1"}`,
		`{"track_total_hits":-1,"aggs":{"st":{"significant_text":{"field":"t"}}}}`,
		`{"index":"fc_idx1"}`,
		`{"knn":{"field":"vec","query_vector":[1,0],"k":5,"num_candidates":1}}`,
		`{"index":"ms_rb"}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"fc_idx1"}`,
		`{"rank":{"rrf":{"rank_window_size":5}}}`,
		`{"index":"fc_idx1"}`,
		`{"_source":false}`,
	}, "\n") + "\n"
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_msearch", msBody, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_msearch", fmt.Sprintf("{\"index\":\"fc_idx1\"}\n{\"pit\":{\"id\":%q}}\n", pitID), nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_msearch?q=(", "{\"index\":\"fc_idx1\"}\n{}\n", nil)

	// 4. Direct handleGetMappingsWithTypesR61CRUD & handlePutMappingR61CRUD branches
	recM := httptest.NewRecorder()
	srv.handleGetMappingsWithTypesR61CRUD(recM, httptest.NewRequest(http.MethodPost, "/fc_idx1/_mapping", nil), false)
	recH1 := httptest.NewRecorder()
	srv.handleGetMappingsWithTypesR61CRUD(recH1, httptest.NewRequest(http.MethodHead, "/fc_idx1/_mapping?expand_wildcards=bad", nil), false)
	recH2 := httptest.NewRecorder()
	srv.handleGetMappingsWithTypesR61CRUD(recH2, httptest.NewRequest(http.MethodHead, "/missing*/_mapping?expand_wildcards=none&allow_no_indices=false", nil), false)
	recH3 := httptest.NewRecorder()
	srv.handleGetMappingsWithTypesR61CRUD(recH3, httptest.NewRequest(http.MethodHead, "/fc_idx1/_mapping", nil), false)

	srv7, _ := newR68Top2Srv(t, "7.17.0")
	mustR68Top2SrvHTTP(t, srv7, http.MethodPut, "/m7_2?include_type_name=true", `{"mappings":{"t1":{"properties":{"k":{"type":"keyword"}}}}}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv7, http.MethodGet, "/m7_2/_mapping/t1?include_type_name=false", "", nil)
	doR68Top2SrvHTTP(t, srv7, http.MethodPut, "/m7_2/_mapping?include_type_name=true", `{bad`, nil)
	// Direct PutMapping with empty index -> _all
	recPM := httptest.NewRecorder()
	srv.handlePutMappingR61CRUD(recPM, httptest.NewRequest(http.MethodPut, "/_mapping", strings.NewReader(`{"properties":{"x":{"type":"keyword"}}}`)))
	// PutMapping mergedPreview errors: alias target missing, synthetic source, TSDB mapping, mapping limit
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/fc_idx1/_mapping", `{"properties":{"al2":{"type":"alias","path":"no_such_target"}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/fc_idx1/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"t_s":{"type":"text","store":true}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/fc_tsdb/_mapping", `{"properties":{"_id":{"type":"keyword"}}}`, nil)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/fc_lim", `{"settings":{"index.mapping.total_fields.limit":1},"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/fc_lim/_mapping", `{"properties":{"b":{"type":"keyword"}}}`, nil)
}

func TestR68Top2Srv_ScrollAndTargetFuncsTopup(t *testing.T) {
	t.Parallel()
	srv, be := newR68Top2Srv(t, "8.15.5")
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/st_idx", `{"mappings":{"properties":{"v":{"type":"long"}}}}`, http.StatusOK)
	for i := 1; i <= 4; i++ {
		mustR68Top2SrvHTTP(t, srv, http.MethodPut, fmt.Sprintf("/st_idx/_doc/%d?refresh=true", i), fmt.Sprintf(`{"v":%d}`, i), http.StatusCreated)
	}
	// Cleared session, invalidated root token, mid-scroll hitsErr, FetchedCount > Total
	scr1 := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/st_idx/_search?scroll=1m", `{"size":1,"sort":[{"v":"asc"}]}`, http.StatusOK)
	sid1, _ := scr1["_scroll_id"].(string)
	st := getOrCreateServerStateR61CRUD(srv)
	st.mu.Lock()
	if sess := st.scrollSessions[sid1]; sess != nil {
		sess.FetchedCount = 10 // > Total -> remaining clamped to 0, trims hits & max_score=nil
	}
	st.mu.Unlock()
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, sid1), http.StatusOK)

	// Mid-scroll backend hitsErr
	be.mu.Lock()
	be.hitsErr = errors.New("scroll hits boom")
	be.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, sid1), nil)
	be.mu.Lock()
	be.hitsErr = nil
	be.mu.Unlock()

	// Root token invalidated in srv.scrollContexts
	st.mu.Lock()
	if sess := st.scrollSessions[sid1]; sess != nil {
		srv.mu.Lock()
		delete(srv.scrollContexts, sess.Tokens[0])
		srv.mu.Unlock()
	}
	st.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, sid1), nil)

	// Cleared session flag
	scr2 := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/st_idx/_search?scroll=1m", `{"size":1}`, http.StatusOK)
	sid2, _ := scr2["_scroll_id"].(string)
	st.mu.Lock()
	if sess := st.scrollSessions[sid2]; sess != nil {
		sess.Cleared = true
	}
	st.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, sid2), nil)

	// Bulk MaxBytesError & multi-op same-doc reroute in batch
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/bk_idx1", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/bk_idx2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/bk_move", `{"processors":[{"set":{"field":"_index","value":"bk_idx2"}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/bk_idx1/_doc/m1?refresh=true", `{"k":"a"}`, http.StatusCreated)
	batchSame := strings.Join([]string{
		`{"update":{"_index":"bk_idx1","_id":"m1","pipeline":"bk_move"}}`,
		`{"doc":{"k":"b"}}`,
		`{"update":{"_index":"bk_idx1","_id":"m1"}}`,
		`{"doc":{"k":"c"}}`,
	}, "\n") + "\n"
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_bulk?refresh=true", batchSame, http.StatusOK)
}

func TestR68Top2Srv_SearchAggsMemBackendTopup(t *testing.T) {
	t.Parallel()
	srv, be := newR68Top2Srv(t, "8.15.5")
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_main", `{
		"settings":{"number_of_shards":2,"number_of_replicas":0,"index.max_result_window":50},
		"mappings":{"properties":{
			"k":{"type":"keyword"},
			"t":{"type":"text","copy_to":"all_txt"},
			"all_txt":{"type":"text"},
			"n":{"type":"long"},
			"d":{"type":"double"},
			"hf":{"type":"half_float","ignore_malformed":true},
			"fl":{"type":"float"},
			"b":{"type":"boolean"},
			"dt":{"type":"date","format":"strict_date_optional_time||epoch_millis"},
			"ip":{"type":"ip"},
			"ul":{"type":"unsigned_long"},
			"m3":{"type":"murmur3"},
			"ver":{"type":"version"},
			"flat":{"type":"flattened"},
			"al":{"type":"alias","path":"k"},
			"gp":{"type":"geo_point"},
			"gs":{"type":"geo_shape"},
			"am":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"max"},
			"nest":{"type":"nested","properties":{"nk":{"type":"keyword"},"nv":{"type":"long"}}}
		}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_other", `{
		"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_main/_doc/1?refresh=true&routing=r1", `{
		"k":"alpha","t":"quick brown fox jumps over lazy dog","n":10,"d":2.5,"hf":1.5,"fl":2.25,"b":true,
		"dt":"2026-01-02T03:04:05Z","ip":"10.0.0.1","ul":"42","m3":"hashme","ver":"1.2.0",
		"flat":{"sub":"v1","n":7},"gp":"40.7,-74.0","gs":{"type":"point","coordinates":[-74.0,40.7]},
		"am":{"min":1.0,"max":9.0,"sum":10.0,"value_count":2},"unidx":"rawval",
		"nest":[{"nk":"c1","nv":1},{"nk":"c2","nv":5}]
	}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_main/_doc/2?refresh=true&routing=r2", `{
		"k":"beta","t":"lazy fox sleeps peacefully tonight","n":20,"d":5.5,"hf":3.5,"fl":4.5,"b":false,
		"dt":1700000000000,"ip":"10.0.0.2","ul":99,"ver":"2.0.0",
		"nest":[{"nk":"c1","nv":9},{"nk":"c3","nv":3}]
	}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_other/_doc/3?refresh=true", `{"k":"alpha","n":30}`, http.StatusCreated)

	// 1. Search edge cases: cached query repeat with unindexed field + DisallowExpensiveQueries + TSDB runtime shadow + runtime error
	srv.transpileOpts.MaxResultWindow = 100
	srv.SetAutoPromoteThreshold(1)
	for _, sCase := range []struct {
		path string
		body string
	}{
		{"/s2_main/_search", `{"query":{"term":{"unidx.keyword":"rawval"}}}`},
		{"/s2_main/_search", `{"query":{"term":{"unidx.keyword":"rawval"}}}`},
		{"/s2_main/_search", `{"size":0,"query":{"script_score":{"query":{"term":{"k":"missing"}},"script":{"source":"1.0 / params.d","params":{"d":0}}}}}`},
		{"/s2_main/_search", `{"size":0,"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"'notnum'"}}}}`},
		{"/s2_main/_search", `{"runtime_mappings":{"bad":{"type":"keyword","script":{"source":"1/0"}}},"fields":["bad"],"query":{"match_all":{}}}`},
		{"/s2_main/_search", `{"from":99,"size":10,"query":{"match_all":{}}}`},
		{"/s2_main/_search", `{"search_after":["beta"],"sort":[{"k":"asc"}],"query":{"match_all":{}}}`},
		{"/s2_main/_search", `{"indices_boost":[{"s2_main":2.0},{"s2_other":0.5}],"rescore":{"window_size":5,"query":{"rescore_query":{"term":{"k":"alpha"}}}},"collapse":{"field":"k","inner_hits":{"name":"ih","version":true,"seq_no_primary_term":true,"stored_fields":["k"],"script_fields":{"sf":{"script":{"source":"doc['n'].value * 2"}}}},"max_concurrent_group_searches":1},"post_filter":{"match_all":{}},"query":{"match_all":{}}}`},
		{"/s2_main,s2_other/_search", `{"query":{"match_all":{}},"sort":[{"n":"desc"}]}`},
		{"/s2_main/_search", `{"size":0,"aggs":{"sig":{"significant_text":{"field":"t","size":5,"min_doc_count":1,"include":".*","exclude":"nobody","source_fields":["t","all_txt"]}}}}`},
		{"/s2_main/_search", `{"size":0,"aggs":{"mt":{"multi_terms":{"terms":[{"field":"n","value_type":"long"},{"field":"k"}],"shard_min_doc_count":1,"shard_size":1}}}}`},
		{"/s2_main/_search", `{"size":0,"aggs":{"by_k":{"terms":{"field":"k"},"aggs":{"n":{"nested":{"path":"nest"},"aggs":{"th":{"top_hits":{"size":2,"version":true,"seq_no_primary_term":true,"fields":["nest.nk"],"docvalue_fields":["nest.nv"],"stored_fields":["nest.nk"]}}}}}}}}`},
		{"/s2_main/_search", `{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match":{"t":"fox"}}}},{"knn":{"field":"n","query_vector":[1,2],"k":2,"num_candidates":5}}],"rank_window_size":5,"rank_constant":10}},"explain":true,"aggs":{"c":{"value_count":{"field":"k"}}}}`},
		{"/s2_main/_search", `{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"term":{"k":"none"}}}}]}},"aggs":{"c":{"value_count":{"field":"k"}}}}`},
	} {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, sCase.path, sCase.body, nil)
	}

	// TSDB runtime shadowing check in executeSearchRequest
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/s2_ts", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}
	}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_ts/_search", `{"runtime_mappings":{"host":{"type":"keyword","script":{"source":"emit('x')"}}}}`, nil)

	// DisallowExpensiveQueries check
	origExp := srv.transpileOpts.DisallowExpensiveQueries
	srv.transpileOpts.DisallowExpensiveQueries = true
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/s2_main/_search", `{"query":{"nested":{"path":"nest","query":{"term":{"nest.nk":"c1"}}}}}`, nil)
	srv.transpileOpts.DisallowExpensiveQueries = origExp

	// 2. Unit calls for compareCompositeSourceValWithSchema, formatUnifiedFieldSliceR61Search, evalRuntimeMappingsOnHitRows, evalQueryScriptScoreOnDocWithSchema, evalRuntimeSearchScoreWithErrorRound59
	idxSc := srv.indices["s2_main"]
	cmpCases := []struct {
		a, b any
		ent  esast.AggSpec
	}{
		{nil, nil, esast.AggSpec{Terms: &esast.TermsAggSpec{Order: "desc", MissingOrder: "last"}}},
		{"1.2.0", "2.0.0", esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "ver", Order: "desc"}}},
		{"true", "0", esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "b"}}},
		{"10.0.0.1", "10.0.0.2", esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "ip", Order: "desc"}}},
		{json.Number("10"), json.Number("20"), esast.AggSpec{Histogram: &esast.HistogramAggSpec{Order: "desc"}}},
		{1.5, 2.5, esast.AggSpec{DateHistogram: &esast.DateHistogramAggSpec{Order: "desc"}}},
	}
	for _, cc := range cmpCases {
		_ = compareCompositeSourceValWithSchema(cc.a, cc.b, cc.ent, idxSc)
	}

	_, _, _, _ = formatUnifiedFieldSliceR61Search("gp", "gp", []any{"40.7,-74.0"}, "badfmt", false, idxSc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("gs", "gs", []any{"POINT (0 0)"}, "badfmt", false, idxSc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("hf", "hf", []any{math.NaN(), 1.5}, "0.0", false, idxSc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("fl", "fl", []any{math.Inf(1), "badnum"}, "0.0", false, idxSc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("b", "b", []any{"notbool", true}, "", false, idxSc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("ip", "ip", []any{"not-an-ip", "10.0.0.1"}, "", false, idxSc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("m3", "m3", []any{"hello"}, "0", false, idxSc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("ul", "ul", []any{"123"}, "", false, idxSc)
	_, _, _, _ = formatUnifiedFieldSliceR61Search("dt", "dt", []any{"2026-01-01T00:00:00Z"}, "epoch_millis", true, idxSc)

	hitRows := []HitRow{
		{ID: "h1", Index: "s2_main", Source: json.RawMessage(`{"n":5,"b":"false"}`), Schema: idxSc},
		{ID: "h2", Index: "s2_main", Source: nil, Schema: idxSc},
	}
	srv.evalRuntimeMappingsOnHitRows(idxSc, map[string]esast.FieldProperty{
		"rt_ul":  {Type: "unsigned_long", Script: &esast.ScriptSpec{Source: "emit(12)"}},
		"rt_lg":  {Type: "long", Script: &esast.ScriptSpec{Source: "emit(3.5)"}},
		"rt_bl":  {Type: "boolean", Script: &esast.ScriptSpec{Source: "emit('false')"}},
		"rt_dt":  {Type: "date", Script: &esast.ScriptSpec{Source: "emit('2026-01-01')"}},
		"rt_dt2": {Type: "date", Script: &esast.ScriptSpec{Source: "emit(1700000000000)"}},
	}, hitRows)

	docMap := map[string]any{"__meta_id": "1", "k": "alpha", "t": "fox", "n": 10.0, "nest": []any{map[string]any{"nk": "c1", "nv": 1.0}}}
	w0 := 0.0
	w2 := 2.0
	maxB := 5.0
	minS := 99.0
	for _, q := range []*esast.Query{
		nil,
		{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "none"}}}}},
		{Wrapper: &esast.WrapperQuery{Decoded: &esast.Query{MatchAll: map[string]any{}}}},
		{Pinned: &esast.PinnedQuery{Organic: &esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "alpha"}}}}},
		{MoreLikeThis: &esast.MoreLikeThisQuery{Like: []any{"fox"}, Fields: []string{"t"}}},
		{Script: &esast.ScriptQuery{Script: esast.ScriptSpec{Source: "doc['n'].value > 1"}}},
		{ScriptScore: &esast.ScriptScoreQuery{Query: &esast.Query{MatchAll: map[string]any{}}, MinScore: &minS, Script: esast.ScriptSpec{Source: "doc['n'].value"}}},
		{FunctionScore: &esast.FunctionScoreQuery{Weight: &w2, MaxBoost: &maxB, Query: &esast.Query{MatchAll: map[string]any{}}}},
		{FunctionScore: &esast.FunctionScoreQuery{MaxBoost: &maxB, FieldValueFactor: &esast.FieldValueFactorSpec{Field: "n"}}},
		{Boosting: &esast.BoostingQuery{Positive: esast.Query{MatchAll: map[string]any{}}, Negative: esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "alpha"}}}, NegativeBoost: 0.5}},
		{Nested: &esast.NestedQuery{Path: "nest", ScoreMode: "none", Query: esast.Query{MatchAll: map[string]any{}}}},
		{Nested: &esast.NestedQuery{Path: "nest", ScoreMode: "max", Query: esast.Query{MatchAll: map[string]any{}}}},
		{Nested: &esast.NestedQuery{Path: "nest", ScoreMode: "min", Query: esast.Query{MatchAll: map[string]any{}}}},
		{DisMax: &esast.DisMaxQuery{TieBreaker: 0.3, Queries: []esast.Query{{Term: map[string]esast.TermEntry{"k": {Value: "none"}}}}}},
		{Bool: &esast.BoolQuery{Must: []esast.Query{{MatchAll: map[string]any{}}}, Boost: &w0}},
	} {
		_ = evalQueryScriptScoreOnDocWithSchema(idxSc, docMap, q, math.NaN())
		_, _ = evalRuntimeSearchScoreWithErrorWithServerR77(nil, idxSc, docMap, q, 1.0)
	}

	// 3. MemBackend direct SQL: evalAggBranch, resolveColumnValue, evalColumnFuncR63Mem
	tbl := srv.indices["s2_main"].DorisTable
	aggSQLs := []string{
		fmt.Sprintf("SELECT 'agg_gc' AS agg_name, k AS bucket_key, COUNT(*) AS doc_count, 0.0 AS val, GROUP_CONCAT(k) AS str_val FROM %s GROUP BY k HAVING COUNT(*) > 0 LIMIT 1", tbl),
		fmt.Sprintf("SELECT 'agg_gc_empty' AS agg_name, '_metric' AS bucket_key, COUNT(*) AS doc_count, 0.0 AS val, GROUP_CONCAT(k) AS str_val FROM %s WHERE k = 'nope' HAVING COUNT(*) > 0", tbl),
		fmt.Sprintf("SELECT 'agg_wavg_0' AS agg_name, '_metric' AS bucket_key, 0 AS doc_count, 0.0 AS val FROM %s WHERE k = 'nope'", tbl),
		fmt.Sprintf("SELECT 'agg_card_arr' AS agg_name, '_metric' AS bucket_key, COUNT(DISTINCT e) AS doc_count, 0.0 AS val FROM %s LATERAL VIEW explode(nest) tmp AS e WHERE n >= 0", tbl),
		fmt.Sprintf("SELECT 'agg_vc_arr' AS agg_name, '_metric' AS bucket_key, COUNT(e) AS doc_count, 0.0 AS val FROM %s LATERAL VIEW explode(nest) tmp AS e WHERE n >= 0", tbl),
	}
	for _, q := range aggSQLs {
		_, _ = be.QueryAggs(context.Background(), q)
	}
	sampleRow := map[string]any{
		"_id":     "1",
		"_source": `{"k":"alpha","t":"abc,def","n":10,"b":true,"_ignored":["x"],"arr":["a","b","a"],"nums":[1,3,5]}`,
		"k":       "alpha",
		"n":       json.Number("10"),
		"arr":     []any{"a", "b", "a", nil},
		"nums":    []any{1, 3, 5},
		"nilcol":  nil,
	}
	for _, expr := range []string{
		"SEQUENCE(1, 5)", "SEQUENCE(5, 1)", "SEQUENCE('bad', 2)",
		"BASE64_DECODE('aGVsbG8=')", "BASE64_DECODE(nilcol)",
		"TRANSLATE(k, 'ap', 'AP')", "TRANSLATE(nilcol, 'a', 'b')",
		"REGEXP_LIKE(k, '^al')", "REGEXP_LIKE(nilcol, 'x')",
		"REGEXP_EXTRACT(k, '(al)', 1)", "REGEXP_EXTRACT(nilcol, '(x)', 1)",
		"ARRAY_JOIN(arr, '-')", "ARRAY_JOIN(nilcol, '-')",
		"SPLIT_BY_STRING(t, ',')", "SPLIT_BY_STRING(nilcol, ',')",
		"ROUND(12.345, 2)", "ROUND(nilcol, 2)",
		"ARRAY_CONTAINS(arr, 'a')", "ARRAY_CONTAINS(arr, nilcol)",
		"ARRAY_UNION(arr, nums)", "ARRAY_UNION(nilcol, arr)",
		"ARRAY_INTERSECT(arr, arr)", "ARRAY_INTERSECT(nilcol, arr)",
		"ARRAY_EXCEPT(arr, nums)", "ARRAY_EXCEPT(nilcol, arr)",
		"ARRAY_AVG(nums)", "ARRAY_AVG(nilcol)", "ARRAY_MIN(nums)", "ARRAY_MAX(nums)",
		"CHAR_LENGTH(k)", "LENGTH(k)",
		"CAST(n AS BIGINT)", "TRY_CAST(k AS BIGINT)", "CAST(UNIX_TIMESTAMP('2026-01-01 00:00:00') AS BIGINT)",
		"CASE WHEN nilcol > 0 THEN 1 ELSE 0 END",
		"_ignored",
	} {
		_ = resolveColumnValue(sampleRow, expr)
	}
}

func TestR68Top2Srv_CRUDBulkUBQDBQAnalyzeDownsample(t *testing.T) {
	t.Parallel()
	srv, be := newR68Top2Srv(t, "8.15.5")
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_idx", `{
		"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"t":{"type":"text"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_idx2", `{
		"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_idx/_alias/c2_al", `{"filter":{"term":{"k":"ok"}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_idx2/_alias/c2_al2", `{"filter":{"term":{"k":"match"}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_ro", `{
		"settings":{"index.routing.required":true},
		"mappings":{"properties":{"k":{"type":"keyword"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/c2_closed/_close", ``, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_wb", `{"settings":{"index.blocks.write":true},"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)

	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/c2_fail", `{"processors":[{"fail":{"message":"boom"}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/c2_longid", `{"processors":[{"set":{"field":"_id","value":"`+strings.Repeat("x", 520)+`"}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/c2_reroute", `{"processors":[{"set":{"field":"_index","value":"c2_idx2"}},{"set":{"field":"_routing","value":"r9"}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/c2_drop", `{"processors":[{"drop":{}}]}`, http.StatusOK)

	// TSDB & Data Stream for bulk/put edge cases
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_ts", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.downsample.fixed_interval":"1m"},
		"mappings":{"properties":{"@timestamp":{"type":"date","format":"strict_date_optional_time||yyyy-MM-dd"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"},"cnt":{"type":"long","time_series_metric":"counter"},"am":{"type":"aggregate_metric_double","metrics":["min","max","sum","value_count"],"default_metric":"max"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/c2_ds_tpl", `{
		"index_patterns":["c2-logs-*"],
		"data_stream":{},
		"priority":200
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_data_stream/c2-logs-1", ``, http.StatusOK)

	// 1. handleCreateIndex error/setting branches
	for _, cCase := range []struct {
		path string
		body string
	}{
		{"/c2_bad_json", `{bad`},
		{"/c2_bad_script_prop", `{"mappings":{"properties":{"f":{"type":"keyword","script":{"source":"1/0"}}}}}`},
		{"/c2_bad_synth", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"t":{"type":"text"}}}}`},
		{"/c2_bad_ts1", `{"settings":{"index.mode":"time_series"}}`},
		{"/c2_bad_ts2", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"_source":{"mode":"synthetic"},"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"t":{"type":"text"}}}}`},
		{"/c2_bad_ts_rt", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"runtime":{"host":{"type":"keyword"}},"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}}`},
	} {
		doR68Top2SrvHTTP(t, srv, http.MethodPut, cCase.path, cCase.body, nil)
	}

	// 2. handlePutDoc & handleUpdateDoc edge cases
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_idx/_doc/d1?refresh=true", `{"k":"ok","n":1}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_idx2/_doc/d_conflict?refresh=true", `{"k":"other","n":2}`, http.StatusCreated)
	for _, pCase := range []struct {
		m, p, b string
	}{
		{http.MethodPut, "/.ds-c2-logs-1-2026.01.01-000001/_doc/1", `{"@timestamp":"2026-01-01T00:00:00Z"}`},
		{http.MethodPut, "/c2_idx/_doc/d2?pipeline=c2_longid", `{"k":"ok"}`},
		{http.MethodPut, "/c2-logs-1/_doc/explicit_not_allowed", `{"@timestamp":"2026-01-01T00:00:00Z"}`},
		{http.MethodPut, "/c2_ts/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":10,"cnt":1,"am":{"min":1,"max":5,"sum":6,"value_count":2}}`},
		{http.MethodPut, "/c2_ts/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","val":20,"cnt":3}`},
		{http.MethodPost, "/c2_ts/_create/ts_dup", `{"@timestamp":"2026-01-02","host":"h1","val":30,"cnt":2}`},
		{http.MethodPost, "/c2_ts/_create/ts_dup", `{"@timestamp":"2026-01-02","host":"h1","val":30,"cnt":2}`},
		{http.MethodPost, "/c2_idx/_update/d1", `{"badfield":1}`},
		{http.MethodPost, "/c2_idx/_update/d1?pipeline=c2_reroute", `{"doc":{"k":"match"}}`},
		{http.MethodPost, "/c2_al2/_update/d_conflict?pipeline=c2_reroute", `{"doc":{"k":"nomatch"}}`},
		{http.MethodPost, "/c2_ro/_update/ro1", `{"doc":{"k":"x"},"doc_as_upsert":true}`},
	} {
		doR68Top2SrvHTTP(t, srv, pCase.m, pCase.p, pCase.b, nil)
	}

	// 3. handleBulk edge cases
	bulkPayload := strings.Join([]string{
		`{"index":{"_index":".ds-c2-logs-1-2026.01.01-000001","_id":"b0"}}`, `{"@timestamp":"2026-01-01T00:00:00Z"}`,
		`{"index":{"_index":"c2_closed","_id":"b1"}}`, `{"k":"ok"}`,
		`{"index":{"_index":"c2_wb","_id":"b2"}}`, `{"k":"ok"}`,
		`{"index":{"_index":"c2_idx","_id":"b3","pipeline":"c2_fail"}}`, `{"k":"ok"}`,
		`{"index":{"_index":"c2_idx","_id":"b4","pipeline":"c2_drop","routing":"r1"}}`, `{"k":"ok"}`,
		`{"index":{"_index":"c2-logs-1","_id":"explicit_ds"}}`, `{"@timestamp":"2026-01-01T00:00:00Z"}`,
		`{"index":{"_index":"c2_ro","_id":"no_rt"}}`, `{"k":"ok"}`,
		`{"create":{"_index":"c2_ts","_id":"t1"}}`, `{"@timestamp":"2026-01-01T00:00:00Z","host":"h2","val":5,"cnt":1}`,
		`{"create":{"_index":"c2_ts","_id":"t1"}}`, `{"@timestamp":"2026-01-01T00:00:00Z","host":"h2","val":5,"cnt":1}`,
		`{"delete":{"_index":"c2_ts","_id":"t1"}}`,
		`{"delete":{"_index":"c2_idx","_id":"d_ext_del","version":5,"version_type":"external"}}`,
		`{"update":{"_index":"c2_idx","_id":"bad_u"}}`, `{bad`,
		`{"update":{"_index":"c2_idx","_id":"missing_u"}}`, `{"doc":{"k":"x"}}`,
		`{"update":{"_index":"c2_idx","_id":"upsert_p","pipeline":"c2_reroute"}}`, `{"upsert":{"k":"match","n":5},"doc":{"n":6}}`,
		`{"update":{"_index":"c2_idx","_id":"noop_u","routing":"r1"}}`, `{"script":{"source":"ctx.op = 'none'"}}`,
		`{"update":{"_index":"c2_idx","_id":"drop_u","pipeline":"c2_drop","routing":"r1"}}`, `{"upsert":{"k":"ok"}}`,
	}, "\n") + "\n"
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/c2_idx/_bulk?require_alias=true", `{"index":{"_id":"ra1"}}`+"\n"+`{"k":"x"}`+"\n", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_bulk?refresh=true", bulkPayload, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_bulk", `{bad`+"\n", nil)

	// 4. handleUpdateByQuery & handleDeleteByQuery edge cases
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_bq", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_bq/_doc/q1?refresh=true&routing=r1", `{"k":"a","n":1}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_bq/_doc/q2?refresh=true&routing=r2", `{"k":"b","n":2}`, http.StatusCreated)
	for _, ep := range []struct{ p, b string }{
		{"/c2_bq/_update_by_query", `{bad`},
		{"/c2_bq/_update_by_query?conflicts=bogus", `{}`},
		{"/c2_bq/_update_by_query?slices=bad", `{}`},
		{"/c2_bq/_update_by_query?q=(", ``},
		{"/c2_missing/_update_by_query?allow_no_indices=false", `{}`},
		{"/c2_closed/_update_by_query", `{}`},
		{"/c2_bq/_update_by_query?slices=3&max_docs=1", `{}`},
		{"/c2_bq/_update_by_query", `{"query":{"script":{"script":{"id":"no_such_script"}}}}`},
		{"/c2_bq/_update_by_query", `{"query":{"script":{"script":{"source":"1/0"}}}}`},
		{"/c2_bq/_update_by_query?wait_for_active_shards=99&timeout=1ms", `{}`},
		{"/c2_bq/_update_by_query?slices=2&max_docs=2&routing=r1&refresh=true", `{"script":{"source":"ctx._source.n += 1; ctx._index = 'c2_idx2'"}}`},
		{"/c2_bq/_delete_by_query", `{bad`},
		{"/c2_bq/_delete_by_query?conflicts=bogus", `{}`},
		{"/c2_bq/_delete_by_query?slices=bad", `{}`},
		{"/c2_bq/_delete_by_query?q=(", ``},
		{"/c2_missing/_delete_by_query?allow_no_indices=false", `{}`},
		{"/c2_closed/_delete_by_query", `{}`},
		{"/c2_bq/_delete_by_query?slices=3&max_docs=1", `{}`},
		{"/c2_bq/_delete_by_query?wait_for_active_shards=99&timeout=1ms", `{}`},
		{"/c2_bq/_delete_by_query?wait_for_completion=false", `{}`},
		{"/c2_bq/_delete_by_query?slices=2&size=1&routing=r2&refresh=true", `{"query":{"match_all":{}}}`},
	} {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, ep.p, ep.b, nil)
	}

	// 5. serveDownsampleIndexRound63
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/c2_ts/_refresh", ``, http.StatusOK)
	for _, dsCase := range []struct {
		p, b string
		want int
	}{
		{"/c2_ts/_downsample/", `{"fixed_interval":"1h"}`, http.StatusBadRequest},
		{"/c2_ts/_downsample/BAD_NAME", `{"fixed_interval":"1h"}`, http.StatusBadRequest},
		{"/c2_ts/_downsample/c2_ts", `{"fixed_interval":"1h"}`, http.StatusBadRequest},
		{"/c2_ts/_downsample/c2_ts_1d", `{"fixed_interval":"1d"}`, http.StatusOK},
		{"/c2_ts_1d/_downsample/c2_ts_bad", `{"fixed_interval":"90m"}`, http.StatusBadRequest},
	} {
		mustR68Top2SrvHTTP(t, srv, http.MethodPost, dsCase.p, dsCase.b, dsCase.want)
	}
	be.mu.Lock()
	be.ddlErr = errors.New("ddl fail")
	be.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/c2_ts/_downsample/c2_ts_fail", `{"fixed_interval":"2h"}`, nil)
	be.mu.Lock()
	be.ddlErr = nil
	be.mu.Unlock()

	// 6. serveAnalyzeR62Admin
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_idx/_alias/c2_multi_al", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_idx2/_alias/c2_multi_al", `{}`, http.StatusOK)
	for _, anCase := range []struct {
		m, p, b string
	}{
		{http.MethodDelete, "/_analyze", ``},
		{http.MethodPost, "/c2_multi_al/_analyze", `{"text":"hi"}`},
		{http.MethodPost, "/_analyze", `{bad`},
		{http.MethodPost, "/_analyze", `{"analyzer":"standard"}`},
		{http.MethodPost, "/_analyze", `{"text":"hi","filter":["no_such_filter_xyz"]}`},
		{http.MethodPost, "/_analyze", `{"text":"<b>hi</b>","tokenizer":"standard","char_filter":"htmlStrip","explain":"true","attributes":"token,type"}`},
	} {
		doR68Top2SrvHTTP(t, srv, anCase.m, anCase.p, anCase.b, nil)
	}

	// 7. handleMPercolate
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_perc", `{
		"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c2_perc/_doc/pq1?refresh=true", `{"query":{"match":{"msg":"hello"}}}`, http.StatusCreated)
	mpBody := strings.Join([]string{
		`{"percolate":{"indices":["c2_perc"],"field":"query","percolate_routing":"r1","allow_no_indices":true}}`,
		`{"document":{"msg":"hello world"}}`,
		`{"count":{"index":"c2_perc","id":"missing_doc"}}`,
		`{"percolate":{"index":"c2_closed","id":"1"}}`,
		`{"percolate":{}}`,
		`{"doc":{"msg":"bad"}}`,
		`{"percolate":{"index":"c2_perc"}}`,
		`{bad`,
	}, "\n") + "\n"
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_mpercolate?ignore_unavailable=true", mpBody, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_mpercolate", `{"percolate":{},"extra":{}}`+"\n"+`{}`+"\n", nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_mpercolate", `{bad`+"\n"+`{}`+"\n", nil)
}

func TestR68Top2Srv_FieldCapsTemplatesHealthMappingsAndValidate(t *testing.T) {
	t.Parallel()
	srv, be := newR68Top2Srv(t, "8.15.5")
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/f2_main", `{
		"settings":{"index.highlight.max_analyzed_offset":100},
		"mappings":{
			"properties":{
				"k":{"type":"keyword"},
				"dis":{"type":"keyword","enabled":false},
				"t":{"type":"text","fields":{"kw":{"type":"keyword","enabled":false}}},
				"sayt":{"type":"search_as_you_type"},
				"dt":{"type":"date"},
				"l":{"type":"long"},
				"d":{"type":"double"},
				"b":{"type":"boolean"},
				"al":{"type":"alias","path":"k"},
				"nest":{"type":"nested","properties":{"nk":{"type":"keyword"}}}
			}
		}
	}`, http.StatusOK)
	srv.indices["f2_main"].Fields["al_miss"] = schema.FieldBinding{ESFieldPath: "al_miss", ESType: "alias", AliasTarget: "no_such_target"}
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/f2_ts", `{
		"settings":{"index.mode":"time_series","index.routing_path":["dim"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/f2_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/f2_closed/_close", ``, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/.f2_hidden", `{"settings":{"index.hidden":true},"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/f2_main/_doc/1?refresh=true", `{"k":"a","t":"txt","l":1,"d":1.5,"b":true,"dyn_flt":2.5,"dyn_int":7,"dyn_txt":"hi"}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/f2_ds_tpl", `{"index_patterns":["f2-ds-*"],"data_stream":{},"priority":200}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_data_stream/f2-ds-1", ``, http.StatusOK)

	// 1. handleFieldCapsRound61 & handleGetFieldMappingR61CRUD
	for _, ep := range []struct {
		m, p, b string
	}{
		{http.MethodPost, "/f2_main,f2_ts,f2-ds-1/_field_caps?fields=*,nest.*&types=keyword,text,long,double,boolean,date,search_as_you_type,unmapped&include_unmapped=true", `{"index_filter":{"match_all":{}}}`},
		{http.MethodPost, "/f2_main/_field_caps", `{"runtime_mappings":{"c1":{"type":"keyword","script":{"source":"emit(doc['c2'].value)"}},"c2":{"type":"keyword","script":{"source":"emit(doc['c1'].value)"}}}}`},
		{http.MethodDelete, "/f2_main/_mapping/field/*", ``},
		{http.MethodGet, "/f2_main/_mapping/field/*?local=true", ``},
		{http.MethodGet, "/f2_main/_mapping/field/*?expand_wildcards=bogus", ``},
		{http.MethodGet, "/f2_main,f2-ds-1/_mapping/field/*?include_defaults=true", ``},
		{http.MethodHead, "/f2_main/_mapping/_doc/field/k", ``},
		{http.MethodHead, "/f2_main/_mapping/wrongtype/field/k", ``},
		{http.MethodGet, "/f2_main/_mapping/wrongtype/field/k", ``},
	} {
		doR68Top2SrvHTTP(t, srv, ep.m, ep.p, ep.b, nil)
	}
	srv.SetTargetESVersion("7.17.0")
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/f2_main/_mapping/field/k?local=true", ``, nil)
	srv.SetTargetESVersion("8.15.5")

	// 2. resolveGetAliasTargetIndicesR61CRUD & handleClusterHealthR61Admin & handleIndexTemplate
	for _, ep := range []struct {
		m, p, b string
	}{
		{http.MethodHead, "/f2_*/_alias?expand_wildcards=bogus", ``},
		{http.MethodGet, "/f2_*/_alias?expand_wildcards=bogus", ``},
		{http.MethodHead, "/f2_missing/_alias?allow_no_indices=false", ``},
		{http.MethodGet, "/f2_missing/_alias?allow_no_indices=false", ``},
		{http.MethodHead, "/f2_*/_alias?expand_wildcards=none&allow_no_indices=false", ``},
		{http.MethodGet, "/f2_*/_alias?expand_wildcards=none&allow_no_indices=false", ``},
		{http.MethodGet, "/f2_*,f2_closed,.f2_hidden/_alias?expand_wildcards=open,closed,hidden", ``},
		{http.MethodPost, "/_cluster/health", ``},
		{http.MethodGet, "/_cluster/health?timeout=bogus", ``},
		{http.MethodGet, "/_cluster/health?wait_for_active_shards=all&wait_for_nodes=1&expand_wildcards=open,closed,hidden", ``},
		{http.MethodGet, "/_cluster/health?wait_for_nodes=bogus", ``},
		{http.MethodGet, "/_cluster/health?expand_wildcards=bogus", ``},
		{http.MethodGet, "/_cluster/health/f2_*,f2_closed?expand_wildcards=none", ``},
	} {
		doR68Top2SrvHTTP(t, srv, ep.m, ep.p, ep.b, nil)
	}
	be.mu.Lock()
	be.pingErr = errors.New("ping down")
	be.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_cluster/health/f2_main?level=shards&local=false", ``, nil)
	be.mu.Lock()
	be.pingErr = nil
	be.mu.Unlock()

	// handleIndexTemplate direct (_component_template PUT/HEAD/GET/DELETE edge cases)
	for _, ep := range []struct {
		m, p, nm, b string
	}{
		{http.MethodPut, "/_component_template/", "", `{"template":{}}`},
		{http.MethodPut, "/_component_template/ct_bad", "ct_bad", `{bad`},
		{http.MethodPut, "/_component_template/ct_empty", "ct_empty", ``},
		{http.MethodPut, "/_component_template/ct_1", "ct_1", `{"template":{"settings":{"number_of_shards":1}}}`},
		{http.MethodHead, "/_component_template/ct_1", "ct_1", ``},
		{http.MethodHead, "/_component_template/ct_*", "ct_*", ``},
		{http.MethodHead, "/_component_template/no_such_ct", "no_such_ct", ``},
		{http.MethodGet, "/_component_template/ct_1", "ct_1", ``},
		{http.MethodDelete, "/_component_template/ct_1", "ct_1", ``},
	} {
		req := httptest.NewRequest(ep.m, ep.p, bytes.NewBufferString(ep.b))
		req.SetPathValue("name", ep.nm)
		rec := httptest.NewRecorder()
		srv.handleIndexTemplate(rec, req)
	}

	// 3. validatePipelineAggs direct unit calls covering every error branch
	for _, aggs := range []map[string]esast.AggSpec{
		{"cs": {CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "cs"}}},
		{"cc": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "cc"}}},
		{"dv": {Derivative: &esast.PipelineAggSpec{BucketsPath: "missing"}}},
		{"hist": {Histogram: &esast.HistogramAggSpec{Field: "l", Interval: 1}, Aggs: map[string]esast.AggSpec{
			"sub_cc": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "bad"}},
		}}},
		{"hist": {Histogram: &esast.HistogramAggSpec{Field: "l", Interval: 1}, Aggs: map[string]esast.AggSpec{
			"sub_mp": {MovingPercentiles: &esast.MovingPercentilesAggSpec{BucketsPath: "bad"}},
		}}},
		{"hist": {Histogram: &esast.HistogramAggSpec{Field: "l", Interval: 1}, Aggs: map[string]esast.AggSpec{
			"sub_sd": {SerialDiff: &esast.SerialDiffAggSpec{BucketsPath: "bad"}},
		}}},
		{"hist": {Histogram: &esast.HistogramAggSpec{Field: "l", Interval: 1}, Aggs: map[string]esast.AggSpec{
			"sub_nm": {Normalize: &esast.NormalizeAggSpec{BucketsPath: "bad"}},
		}}},
		{"hist": {Histogram: &esast.HistogramAggSpec{Field: "l", Interval: 1}, Aggs: map[string]esast.AggSpec{
			"sub_bs": {BucketScript: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "bad"}}},
		}}},
		{"hist": {Histogram: &esast.HistogramAggSpec{Field: "l", Interval: 1}, Aggs: map[string]esast.AggSpec{
			"sub_sel": {BucketSelector: &esast.BucketSelectorAggSpec{}},
		}}},
		{"hist": {Histogram: &esast.HistogramAggSpec{Field: "l", Interval: 1}, Aggs: map[string]esast.AggSpec{
			"sub_sel2": {BucketSelector: &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "bad"}}},
		}}},
		{"sb": {SumBucket: &esast.PipelineAggSpec{BucketsPath: "by_k"}}},
		{"by_k": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{"sub_t": {Terms: &esast.TermsAggSpec{Field: "k"}}}}},
		{"sb2": {SumBucket: &esast.PipelineAggSpec{BucketsPath: "t1>t2>_count"}}, "t1": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{"t2": {Terms: &esast.TermsAggSpec{Field: "k"}}}}},
	} {
		_ = validatePipelineAggs(aggs)
	}
}

func TestR68Top2Srv_MoreServerCrudSearchMemTopup(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")

	// Setup indices, closed index, hidden data stream, TSDB template & lookup join tables
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_src", `{
		"mappings":{"properties":{"key":{"type":"keyword"},"mv":{"type":"keyword"},"val":{"type":"long"},"ck":{"type":"constant_keyword","value":"fixed"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_closed", `{"mappings":{"properties":{"key":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/m2_closed/_close", ``, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_lkp", `{"mappings":{"properties":{"key":{"type":"keyword"},"info":{"type":"keyword"},"score":{"type":"double"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_lkp_dup", `{"mappings":{"properties":{"key":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_lkp_mv", `{"mappings":{"properties":{"mv":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_src/_doc/1?refresh=true", `{"key":"k1","mv":"m1","val":10}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_src/_doc/2?refresh=true", `{"key":"k_miss","mv":["m1","m2"],"val":20}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_lkp/_doc/l1?refresh=true", `{"key":"k1","info":"ok","score":1.5}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_lkp/_doc/l2?refresh=true", `{"info":"nokey"}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_lkp_dup/_doc/d1?refresh=true", `{"key":"k1"}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_lkp_dup/_doc/d2?refresh=true", `{"key":"k1"}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_lkp_mv/_doc/mv1?refresh=true", `{"mv":["m1","m2"]}`, http.StatusCreated)

	// TSDB template auto-create + constant_keyword conflict in ensureWritableIndexSchemaWithDocsErrR61CRUD
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/m2_ts_tpl", `{
		"index_patterns":["m2_tsauto*"],
		"priority":200,
		"template":{"settings":{"index.mode":"time_series","index.routing_path":["dim"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"t":{"type":"text","doc_values":false,"index":true,"fields":{"kw":{"type":"keyword","doc_values":false}}}}}}
	}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_tsauto1/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","dim":"d1"}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/m2_src/_doc/ck_bad", `{"ck":"wrong"}`, nil)

	// Hidden data stream + resolveTargetIndicesWithOptionsOnce
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/.m2-hidden-idx", `{"settings":{"index.hidden":true},"mappings":{"properties":{"key":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/m2_ds_tpl", `{"index_patterns":["m2-ds-*"],"data_stream":{},"priority":200}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_data_stream/m2-ds-1", ``, http.StatusOK)
	srv.mu.Lock()
	srv.dataStreams[".m2-hidden-ds"] = map[string]any{"name": ".m2-hidden-ds", "hidden": true, "indices": []any{map[string]any{"index_name": ".m2-hidden-idx"}}}
	srv.mu.Unlock()
	_, _ = srv.resolveTargetIndicesWithOptionsOnce("", false)
	_, _ = srv.resolveTargetIndicesWithOptionsOnce("m2_src,-m2_src", true)
	_, _ = srv.resolveTargetIndicesWithOptionsOnce(".m2-*,m2-ds-*,-*closed*", false)
	_, _ = srv.resolveTargetIndicesWithOptionsOnce(".m2-*,m2-ds-*,-*closed*", true)

	// 1. handleMSearch edge cases
	msBody := strings.Join([]string{
		`{"index":"m2_src"}`, `{"track_total_hits":"bogus","query":{"match_all":{}}}`,
		`{"index":"m2_src"}`, `{bad`,
		`{"index":"m2_src"}`, `{"knn":{"field":"val","query_vector":[1],"k":0,"num_candidates":1}}`,
		`{"index":"m2_closed"}`, `{"query":{"match_all":{}}}`,
		`{"index":"m2_no_such_index_xyz"}`, `{"query":{"match_all":{}}}`,
		`{"index":"m2_src"}`, `{"size":0,"aggs":{"ext":{"extended_stats":{"field":"val","missing":0}}}}`,
	}, "\n") + "\n"
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_msearch", msBody, nil)

	// 2. ESQL LOOKUP JOIN & inspectESQLFromTargetSchemasRound63
	for _, eq := range []string{
		`FROM m2_src | LOOKUP JOIN m2_lkp ON key`,
		`FROM m2_src | LOOKUP JOIN`,
		`FROM m2_src | LOOKUP JOIN m2_lkp key`,
		`FROM m2_src | LOOKUP JOIN m2_lkp ON ,`,
		`FROM m2_src | LOOKUP JOIN m2_lkp_dup ON key`,
		`FROM m2_src | LOOKUP JOIN m2_lkp_mv ON mv`,
		`FROM m2_src | LOOKUP JOIN m2_missing_idx ON key`,
		`FROM m2_tsauto1 | LIMIT 1`,
	} {
		b, _ := json.Marshal(map[string]any{"query": eq})
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_query", string(b), nil)
	}

	// 3. extractBucketMetricBySegs unit cases
	_, _ = extractBucketMetricBySegs(nil, []string{"_count"})
	_, _ = extractBucketMetricBySegs(map[string]any{"key": "alpha"}, []string{"_key"})
	_, _ = extractBucketMetricBySegs(map[string]any{"ms": map[string]any{"fields": []map[string]any{{"name": "n", "mean": 3.5}}}}, []string{"ms", "n", "mean"})
	_, _ = extractBucketMetricBySegs(map[string]any{"bp": map[string]any{"q1": 1.5, "q2": 2.5}}, []string{"bp", "q1"})
	_, _ = extractBucketMetricBySegs(map[string]any{"pct": map[string]any{"values": map[string]any{"95.0": 42.0}}}, []string{"pct", "95"})
	_, _ = extractBucketMetricBySegs(map[string]any{
		"flts": map[string]any{"buckets": map[string]any{"f1": map[string]any{"doc_count": float64(0), "val": map[string]any{"value": 9.0}}}},
	}, []string{"flts", "f1", "val"})
	_, _ = extractBucketMetricBySegs(map[string]any{
		"rng": map[string]any{"buckets": []any{map[string]any{"key": "r1", "doc_count": float64(0), "val": map[string]any{"value": 7.0}}}},
	}, []string{"rng", "r1", "val"})
}

func TestR68Top2Srv_PromptTargetsFinalPolish(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/p2_idx", `{
		"mappings":{"properties":{
			"k":{"type":"keyword"},
			"t":{"type":"text","analyzer":"standard"},
			"t_al":{"type":"alias","path":"t"},
			"n":{"type":"long"},
			"dt":{"type":"date"},
			"nest":{"type":"nested","properties":{"nk":{"type":"keyword"},"nv":{"type":"long"}}}
		}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/p2_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/p2_closed/_close", ``, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/.p2_hidden", `{"settings":{"index.hidden":true},"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/p2_idx/_doc/1?refresh=true", `{"k":"a","t":"quick brown fox jumps over lazy dog","n":10,"dt":"2026-01-01T00:00:00Z","nest":[{"nk":"c1","nv":5}]}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/p2_idx/_doc/2?refresh=true", `{"k":"b","t":"another quick silver fox runs fast","n":20,"dt":"2026-01-02T00:00:00Z","nest":[{"nk":"c2","nv":8}]}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/p2_idx/_doc/3?refresh=true", `{"k":"a","t":"brown dog rests nearby","n":30,"dt":"2026-01-03T00:00:00Z","nest":[{"nk":"c1","nv":12}]}`, http.StatusCreated)

	// 1. buildAggsMapWithSchema + attachSubAggsToBucketWithSchema + filterAndSortTermsRowsWithSubAggs + evalIntervalsCompoundQueryR61Search
	for _, sCase := range []struct {
		body string
	}{
		{`{"size":0,"aggs":{"ss":{"string_stats":{"field":"k","show_distribution":true}}}}`},
		{`{"size":0,"aggs":{"by_k":{"terms":{"field":"k","order":{"pct.95.0":"desc"}},"aggs":{"pct":{"percentiles":{"field":"n"}}}}}}`},
		{`{"size":0,"aggs":{"by_k":{"terms":{"field":"k","order":{"ss.count":"asc"}},"aggs":{"ss":{"string_stats":{"field":"k"}}}}}}`},
		{`{"size":0,"aggs":{"by_k":{"terms":{"field":"k","order":{"ext.std_deviation_bounds.lower":"desc"}},"aggs":{"ext":{"extended_stats":{"field":"n"}}}}}}`},
		{`{"size":0,"aggs":{"by_k":{"terms":{"field":"k","order":{"dr.recent.n_sum":"desc"}},"aggs":{"dr":{"date_range":{"field":"dt","ranges":[{"key":"recent","from":"2026-01-01","to":"2026-01-10"}]},"aggs":{"n_sum":{"sum":{"field":"n"}}}}}}}}`},
		{`{"size":0,"aggs":{"by_k":{"terms":{"field":"k"},"aggs":{"dh":{"date_histogram":{"field":"dt","calendar_interval":"1d","offset":"+1h"}},"dr":{"date_range":{"field":"dt","format":"yyyy-MM-dd","ranges":[{"from":"2026-01-01","to":"2026-01-05"}]}}}}}}`},
		{`{"size":0,"aggs":{"n":{"nested":{"path":"nest"},"aggs":{"by_nk":{"terms":{"field":"nest.nk"}},"back":{"reverse_nested":{},"aggs":{"parent_sum":{"sum":{"field":"n"}}}}}}}}`},
		{`{"query":{"intervals":{"t_al":{"all_of":{"ordered":true,"max_gaps":3,"intervals":[{"match":{"query":"quick fox","max_gaps":2}},{"match":{"query":"dog"}}],"filter":{"not_overlapping":{"match":{"query":"silver"}}}}}}}}`},
	} {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/p2_idx/_search", sCase.body, nil)
	}

	// 2. handleGetMappingsWithTypesR61CRUD & handlePutMappingR61CRUD
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/p2_ts", `{
		"settings":{"index.mode":"time_series","index.routing_path":["dim"]},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"dim":{"type":"keyword","time_series_dimension":true},"m":{"type":"long","time_series_metric":"gauge"}}}
	}`, http.StatusOK)
	for _, ep := range []struct{ m, p, b string }{
		{http.MethodHead, "/p2_missing/_mapping?allow_no_indices=false", ``},
		{http.MethodGet, "/p2_missing/_mapping?allow_no_indices=false", ``},
		{http.MethodGet, "/p2_closed,.p2_hidden/_mapping?expand_wildcards=open", ``},
		{http.MethodPut, "/p2_ts/_mapping", `{"runtime":{"dim":{"type":"keyword"}}}`},
		{http.MethodPut, "/p2_ts/_mapping", `{"properties":{"t_bad":{"type":"text"}}}`},
		{http.MethodPut, "/p2_idx/_mapping", `{"properties":{"bad_alias":{"type":"alias","path":"bad_alias"}}}`},
	} {
		doR68Top2SrvHTTP(t, srv, ep.m, ep.p, ep.b, nil)
	}

	// 3. executeStatefulScrollR61CRUD expired + exhausted scroll without sleep
	scResp := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/p2_idx/_search?scroll=1m", `{"size":2,"query":{"match_all":{}}}`, http.StatusOK)
	scID, _ := scResp["_scroll_id"].(string)
	if scID != "" {
		// Page 2 and trailing exhausted empty page
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scID), nil)
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scID), nil)
	}
	// Cleared/expired scroll session check
	scExpResp := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/p2_idx/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, http.StatusOK)
	scExpID, _ := scExpResp["_scroll_id"].(string)
	if scExpID != "" {
		step1 := mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, scExpID), http.StatusOK)
		nextID, _ := step1["_scroll_id"].(string)
		if nextID == "" {
			nextID = scExpID
		}
		mustR68Top2SrvHTTP(t, srv, http.MethodDelete, "/_search/scroll", fmt.Sprintf(`{"scroll_id":%q}`, nextID), http.StatusOK)
		mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, nextID), http.StatusNotFound)
	}
}

func TestR68Top2Srv_IngestSimulateAndSearchExtraTopup(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")

	// 1. Ingest processor coverage via POST /_ingest/pipeline/_simulate (hits executeSingleIngestProcessor branches)
	simCases := []string{
		// set: ignore_empty_value + scalar ancestor skip + template error
		`{"pipeline":{"processors":[{"set":{"field":"empty_out","value":"","ignore_empty_value":true}},{"set":{"field":"scalar.sub","value":"x"}},{"set":{"field":"bad","value":"{{bad_expr"}}]},"docs":[{"_source":{"scalar":"str"}}]}`,
		// dissect: mismatch error + on_failure restoring ingest metadata
		`{"pipeline":{"on_failure":[{"set":{"field":"failed","value":"yes"}}],"processors":[{"dissect":{"field":"msg","pattern":"%{a} %{b}"}}]},"docs":[{"_source":{"msg":"nospace"}},{"_source":{"msg":123}}]}`,
		// json: add_to_root object & error, target_field conflict, trailing tokens, strict_duplicate_keys
		`{"pipeline":{"processors":[{"json":{"field":"jobj","add_to_root":true}}]},"docs":[{"_source":{"jobj":"{\"a\":1,\"b\":2}"}}]}`,
		`{"pipeline":{"processors":[{"json":{"field":"jstr","add_to_root":true}}]},"docs":[{"_source":{"jstr":"\"scalar\""}}]}`,
		`{"pipeline":{"processors":[{"json":{"field":"jstr","add_to_root":true,"target_field":"t"}}]},"docs":[{"_source":{"jstr":"{}"}}]}`,
		`{"pipeline":{"processors":[{"json":{"field":"jdup","strict_duplicate_keys":true}}]},"docs":[{"_source":{"jdup":["{\"k\":1,\"k\":2}"]}}]}`,
		`{"pipeline":{"processors":[{"json":{"field":"jtrail"}}]},"docs":[{"_source":{"jtrail":"{\"a\":1} {\"b\":2}"}}]}`,
		// kv: quoted & escaped separators + empty pairs
		`{"pipeline":{"processors":[{"kv":{"field":"kv","field_split":"&","value_split":"="}}]},"docs":[{"_source":{"kv":"a=\"x\\\"y\"&&b=2"}}]}`,
		// date & date_index_name: week-year format, invalid format
		`{"pipeline":{"processors":[{"date":{"field":"dt","formats":["ISO8601"],"output_format":"xxxx-ww"}},{"date_index_name":{"field":"dt","index_name_prefix":"p-","date_rounding":"d","index_name_format":"yyyy-MM"}}]},"docs":[{"_source":{"dt":"2026-01-05T00:00:00Z"}}]}`,
		`{"pipeline":{"processors":[{"date":{"field":"dt","formats":["ISO8601"],"output_format":"INVALID_FMT_%"}}]},"docs":[{"_source":{"dt":"2026-01-05T00:00:00Z"}}]}`,
		// grok: trace_match + bracket field path + repeated capture array
		`{"pipeline":{"processors":[{"grok":{"field":"line","patterns":["%{WORD:[meta][user]} %{NUMBER:vals} %{NUMBER:vals}"],"trace_match":true}}]},"docs":[{"_source":{"line":"alice 1 2"}}]}`,
		// fingerprint: invalid method + conflicting fields/exclude_fields
		`{"pipeline":{"processors":[{"fingerprint":{"fields":["k"],"method":"NO_SUCH_ALG"}}]},"docs":[{"_source":{"k":"v"}}]}`,
		`{"pipeline":{"processors":[{"fingerprint":{"fields":["k"],"exclude_fields":["x"]}}]},"docs":[{"_source":{"k":"v"}}]}`,
		// redact: array with non-string element + ignore_missing
		`{"pipeline":{"processors":[{"redact":{"field":"miss","patterns":[".*"],"ignore_missing":true}},{"redact":{"field":"arr","patterns":["secret"]}}]},"docs":[{"_source":{"arr":["secret",123]}}]}`,
		// csv: custom separator/quote & empty target field skip
		`{"pipeline":{"processors":[{"csv":{"field":"row","separator":"|","quote":"'","target_fields":["c1","","c2"]}}]},"docs":[{"_source":{"row":"'a|1'|b2"}}]}`,
		// user_agent: os_major / os_minor
		`{"pipeline":{"processors":[{"user_agent":{"field":"ua","properties":["OS_MAJOR","OS_MINOR","NAME"]}}]},"docs":[{"_source":{"ua":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"}}]}`,
		// registered_domain: 2-level public suffix (.co.uk) + subdomain
		`{"pipeline":{"processors":[{"registered_domain":{"field":"host"}}]},"docs":[{"_source":{"host":"sub.mail.example.co.uk"}}]}`,
		// foreach: terminate & reroute inside loop, plus null field error
		`{"pipeline":{"processors":[{"foreach":{"field":"items","processor":{"terminate":{"if":"ctx._ingest._value == 'stop'"}}}}]},"docs":[{"_source":{"items":["ok","stop","after"]}}]}`,
		`{"pipeline":{"processors":[{"foreach":{"field":"items","processor":{"set":{"field":"_index","value":"other_idx"}}}}]},"docs":[{"_source":{"items":["one"]}}]}`,
		`{"pipeline":{"processors":[{"foreach":{"field":"items","processor":{"set":{"field":"x","value":1}}}}]},"docs":[{"_source":{"items":null}}]}`,
		// script: inline alias + circle/geo_grid errors
		`{"pipeline":{"processors":[{"script":{"inline":"ctx.res = 42"}}]},"docs":[{"_source":{"a":1}}]}`,
		`{"pipeline":{"processors":[{"circle":{"field":"pt","target_field":"poly","radius":"10m","error_distance":1}}]},"docs":[{"_source":{"pt":"0,0"}}]}`,
		`{"pipeline":{"processors":[{"geo_grid":{"field":"missing_geo","target_field":"grid","tile":{"precision":4}}}]},"docs":[{"_source":{}}]}`,
	}
	for _, sc := range simCases {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_ingest/pipeline/_simulate", sc, nil)
	}

	// 2. executeSearchRequest extra paths: empty index terms agg + cross-index value_type shard failure + ES7 vs ES8 rescore/search_after/from
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/es_empty", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/es_kw", `{"mappings":{"properties":{"f":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/es_txt", `{"mappings":{"properties":{"f":{"type":"text"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/es_kw/_doc/1?refresh=true", `{"f":"k1","n":1}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/es_kw/_doc/2?refresh=true", `{"f":"k2","n":2}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/es_txt/_doc/3?refresh=true", `{"f":"t1","n":3}`, http.StatusCreated)

	// Empty index with size=0, min_doc_count=0 terms agg
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/es_empty/_search", `{"size":0,"aggs":{"t":{"terms":{"field":"k","min_doc_count":0}}}}`, nil)
	// Cross-index terms value_type shard failure
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/es_kw,es_txt/_search", `{"size":0,"aggs":{"t":{"terms":{"field":"f"}}}}`, nil)
	// search_after + from >= hits + rescore in ES7 mode (collapseBeforeRescore == false)
	srv.SetTargetESVersion("7.17.0")
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/es_kw/_search", `{"search_after":[1],"sort":[{"n":"asc"}],"rescore":{"window_size":5,"query":{"rescore_query":{"term":{"f":"k2"}}}},"query":{"match_all":{}}}`, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/es_kw/_search", `{"from":50,"size":10,"query":{"match_all":{}}}`, nil)
	srv.SetTargetESVersion("8.15.5")
	// Script score on size=0 with zero matching docs triggers chkReq in executeSearchRequest
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/es_kw/_search", `{"size":0,"query":{"script_score":{"query":{"term":{"f":"k1"}},"script":{"source":"1/0"}}}}`, nil)
}

func TestR68Top2Srv_SQL_ESQL_EQL_And_DirectIngestTopup(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")

	// 1. Direct executeSingleIngestProcessor unit coverage (all processor branches & errors)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/sub_fail", `{
		"processors":[{"fail":{"message":"subfail"}}],
		"on_failure":[{"set":{"field":"recovered","value":true}}]
	}`, http.StatusOK)
	procCases := []map[string]any{
		{"fail": map[string]any{"message": "{{bad"}},
		{"pipeline": map[string]any{"name": "{{bad"}},
		{"pipeline": map[string]any{"name": "no_such_pipe", "ignore_missing_pipeline": true, "tag": "t1", "description": "d1"}, "if": "ctx.x == 1"},
		{"pipeline": map[string]any{"name": "sub_fail"}},
		{"dissect": map[string]any{"field": "msg", "pattern": "%{a} %{b}"}},
		{"set": map[string]any{"field": "emp", "value": "", "ignore_empty_value": true}},
		{"set": map[string]any{"field": "scalar.sub", "value": "x"}},
		{"set": map[string]any{"field": "bad", "value": "{{bad"}},
		{"rename": map[string]any{"field": "{{bad", "target_field": "out"}},
		{"rename": map[string]any{"field": "msg", "target_field": "scalar.sub"}},
		{"split": map[string]any{"field": "arrnum", "separator": ","}},
		{"join": map[string]any{"field": "arrnum", "separator": ","}},
		{"join": map[string]any{"field": "x", "separator": ","}},
		{"convert": map[string]any{"field": "arrnum", "type": "integer"}},
		{"gsub": map[string]any{"field": "arrnum", "pattern": "a", "replacement": "b"}},
		{"json": map[string]any{"field": "jstr", "add_to_root": true}},
		{"json": map[string]any{"field": "jstr", "add_to_root": true, "target_field": "t"}},
		{"json": map[string]any{"field": "jdup", "strict_duplicate_keys": true}},
		{"json": map[string]any{"field": "jtrail"}},
		{"json": map[string]any{"field": "jarr"}},
		{"kv": map[string]any{"field": "kv", "field_split": "&", "value_split": "="}},
		{"date": map[string]any{"field": "dt", "formats": []any{"ISO8601"}, "output_format": "xxxx-ww"}},
		{"date": map[string]any{"field": "dt", "formats": []any{"ISO8601"}, "output_format": "BAD_%"}},
		{"date_index_name": map[string]any{"field": "dt", "index_name_prefix": "p-", "date_rounding": "bad"}},
		{"grok": map[string]any{"field": "gline", "patterns": []any{"%{WORD:[meta][user]} %{NUMBER:vals} %{NUMBER:vals}"}, "trace_match": true}},
		{"fingerprint": map[string]any{"fields": []any{"k"}, "method": "NO_SUCH"}},
		{"fingerprint": map[string]any{"fields": []any{"k"}, "exclude_fields": []any{"x"}}},
		{"redact": map[string]any{"field": "miss", "patterns": []any{".*"}, "ignore_missing": true}},
		{"redact": map[string]any{"field": "arrnum", "patterns": []any{"s"}}},
		{"csv": map[string]any{"field": "csvline", "separator": "|", "quote": "'", "target_fields": []any{"c1", "", "c2"}}},
		{"user_agent": map[string]any{"field": "ua", "properties": []any{"OS_MAJOR", "OS_MINOR", "NAME"}}},
		{"registered_domain": map[string]any{"field": "host"}},
		{"foreach": map[string]any{"field": "items", "processor": map[string]any{"terminate": map[string]any{"if": "ctx._ingest._value == 'stop'"}}}},
		{"foreach": map[string]any{"field": "items", "processor": map[string]any{"set": map[string]any{"field": "_index", "value": "dest_i"}}}},
		{"foreach": map[string]any{"field": "nilfield", "processor": map[string]any{"set": map[string]any{"field": "y", "value": 1}}}},
		{"script": map[string]any{"inline": "ctx.out = 9"}},
		{"circle": map[string]any{"field": "pt", "target_field": "poly", "radius": "10m", "error_distance": 1.0}},
		{"geo_grid": map[string]any{"field": "miss_g", "target_field": "g", "tile": map[string]any{"precision": 4}}},
	}
	for _, pMap := range procCases {
		doc := map[string]any{
			"x":        1,
			"msg":      "nospace",
			"scalar":   "str",
			"arrnum":   []any{"s", 123},
			"jstr":     `"scalar"`,
			"jdup":     []any{`{"k":1,"k":2}`},
			"jtrail":   `{"a":1} {"b":2}`,
			"jarr":     []any{123},
			"kv":       `a="x\"y"&&b=2`,
			"dt":       "2026-01-05T00:00:00Z",
			"gline":    "alice 1 2",
			"k":        "v",
			"csvline":  `'a|1'|b2`,
			"ua":       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
			"host":     "sub.mail.example.co.uk",
			"items":    []any{"ok", "stop", "after"},
			"nilfield": nil,
			"pt":       "0,0",
			"_ingest": map[string]any{
				"on_failure_message":        "prev",
				"on_failure_processor_type": "fail",
				"on_failure_processor_tag":  "t0",
				"on_failure_pipeline":       "p0",
			},
		}
		var trace []map[string]any
		_, _, _, _, _, _ = executeSingleIngestProcessorBudgetedR81(srv, doc, pMap, 0, &trace, new(int))
	}

	// 2. Setup index & enrich policy for SQL / ESQL / EQL coverage
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/e2_events", `{
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"k":{"type":"keyword"},
			"msg":{"type":"text"},
			"n":{"type":"long"},
			"ip":{"type":"ip"},
			"tags":{"type":"keyword"},
			"ignored_f":{"type":"keyword","ignore_above":2}
		}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/e2_events/_alias/e2_al", `{}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/e2_events/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","k":"alpha","msg":"user alice ok","n":10,"ip":"10.0.0.1","tags":["t1","t2"],"ignored_f":"toolong"}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/e2_events/_doc/2?refresh=true", `{"@timestamp":"2026-01-01T00:10:00Z","k":"alpha","msg":"user bob err","n":30,"ip":"10.0.0.2","tags":["t3"]}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/e2_events/_doc/3?refresh=true", `{"@timestamp":"2026-01-01T00:20:00Z","k":"beta","msg":"short","n":null,"ip":"10.0.0.3"}`, http.StatusCreated)

	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/e2_ip_src", `{"mappings":{"properties":{"cidr":{"type":"ip_range"},"owner":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/e2_ip_src/_doc/1?refresh=true", `{"cidr":"10.0.0.0/24","owner":"corp"}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_enrich/policy/e2_ip_pol", `{"range":{"indices":"e2_ip_src","match_field":"cidr","enrich_fields":["owner"]}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_enrich/policy/e2_ip_pol/_execute", ``, http.StatusOK)

	// 3. ESQL queries (executeESQLQueryEngine, executeESQLExtraStageWithBody, evalESQLFunc)
	for _, eq := range []string{
		`FROM e2_events | WHERE n IS NOT NULL | EVAL sq = n * 2, arr = MV_APPEND(tags, 'z') | STATS cnt = COUNT(*), s = SUM(n) BY k | RENAME cnt AS c | SORT c DESC, n NULLS LAST | LIMIT 5`,
		`FROM e2_events | MV_EXPAND tags | DISSECT msg "%{u} %{rest}" | GROK msg "%{WORD:w}" | ENRICH e2_ip_pol ON ip | KEEP k, w, owner`,
		`FROM e2_events | RENAME k`,
		`FROM e2_events | EVAL = 1`,
		`FROM e2_events | STATS SUM()`,
		`FROM e2_events | STATS COUNT(*) BY`,
		``,
	} {
		b, _ := json.Marshal(map[string]any{"query": eq})
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_query", string(b), nil)
	}

	// 4. SQL queries (handleSQLQueryRound57 + evalSQLExprOnRow)
	for _, sq := range []struct {
		q  string
		fs int
	}{
		{`SELECT k, COUNT(*), SUM(n), AVG(n), MIN(n), MAX(n) FROM e2_events WHERE n BETWEEN 5 AND 50 AND k LIKE 'al%' AND k IN ('alpha', 'beta') GROUP BY k ORDER BY k DESC LIMIT 5`, 0},
		{`SELECT k, n + 1, n - 1, n * 2, n / 2, n % 3 FROM e2_events ORDER BY n NULLS LAST`, 1},
		{`SELECT n / 0, n % 0 FROM e2_events`, 0},
		{`SELECT * FROM e2_* ORDER BY k`, 0},
		{`SHOW TABLES LIKE 'e2_%'`, 0},
		{`SHOW COLUMNS FROM e2_events`, 0},
		{`SELECT FROM`, 0},
	} {
		payload := map[string]any{"query": sq.q}
		if sq.fs > 0 {
			payload["fetch_size"] = sq.fs
		}
		b, _ := json.Marshal(payload)
		_, resp, _ := doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_sql", string(b), nil)
		if cur, ok := resp["cursor"].(string); ok && cur != "" {
			cb, _ := json.Marshal(map[string]any{"cursor": cur})
			doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_sql", string(cb), nil)
		}
	}

	// 5. EQL search (handleEQLSearchAPIRound57 + evalEQLExpr)
	for _, eqlBody := range []string{
		`{"query":"any where k == \"alpha\" and n >= 10 and n <= 50 and stringContains(k, \"al\") and cidrMatch(ip, \"10.0.0.0/8\")"}`,
		`{"query":"sequence by k with maxspan=1h [any where n == 10] [any where n == 30]"}`,
		`{"query":"sequence by k [any where n == 999] [any where n == 888]"}`,
		`{"query":"invalid eql (("}`,
	} {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/e2_events/_eql/search?wait_for_completion_timeout=1ms", eqlBody, nil)
	}
}

func TestR68Top2Srv_SecurityAndDataStreamRolloverTopup(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")

	// 1. Data stream handleRollover coverage (pipeline, custom settings, aliases, generation, dry_run error)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/ds_def_p", `{"processors":[{"set":{"field":"p1","value":"v1"}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/ds_fin_p", `{"processors":[{"set":{"field":"p2","value":"v2"}}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_index_template/ro_ds_tpl", `{
		"index_patterns":["ro-ds-*"],
		"data_stream":{},
		"priority":200,
		"template":{
			"settings":{"index.default_pipeline":"ds_def_p","index.final_pipeline":"ds_fin_p","index.number_of_replicas":0,"index.refresh_interval":"5s"},
			"aliases":{"ro_tpl_al":{}}
		}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_data_stream/ro-ds-main", ``, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/ro-ds-main/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`, http.StatusCreated)
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/ro-ds-main/_rollover", ``, nil)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/ro-ds-main/_rollover?dry_run=notbool", `{}`, nil)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/ro-ds-main/_rollover", `{"conditions":{"max_docs":1}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/ro-ds-main/_rollover", `{"conditions":{"max_docs":0}}`, http.StatusOK)

	// 2. Security API & Query DSL coverage
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/role/sec_r1", `{"cluster":["monitor","manage_api_key"],"indices":[{"names":["ro-*"],"privileges":["read"]}]}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/role/sec_r1", `{"cluster":["all"],"indices":[{"names":["*"],"privileges":["all"]}],"metadata":{"team":"eng"}}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/role", `{"sec_r2":{"cluster":["monitor"]},"sec_bad":123}`, nil)
	mustR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/user/u1", `{"password":"pw123456","roles":["sec_r1"],"full_name":"User One"}`, http.StatusOK)
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/user/u1/_password", `{"password":"pw654321"}`, r68Top2SrvBasicAuthHdr("u1", "pw123456"))
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/user/u1/_disable", ``, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/user/u1/_enable", ``, r68Top2SrvBasicAuthHdr("elastic", "pass"))
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_security/user/elastic", ``, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_security/user/u1/_has_privileges", `{"cluster":["monitor"]}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_security/user/u1/_has_privileges", ``, r68Top2SrvBasicAuthHdr("elastic", "pass"))

	// Privileges, Role mappings, Service tokens, OAuth2, API Keys & _security/_query
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/privilege/app1/read_ui", `{"app1":{"read_ui":{"actions":["data:read/*"],"metadata":{"env":"dev"}}}}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_security/privilege/app1", ``, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/role_mapping/rm1", `{"roles":["sec_r1"],"enabled":true,"rules":{"field":{"username":"u1"}}}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_security/role_mapping/rm1", ``, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	_, svcTok, _ := doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/service/elastic/fleet-server/credential/token/svc_t1", `{}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	_ = svcTok
	_, oaResp, _ := doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/oauth2/token", `{"grant_type":"client_credentials"}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	if accTok, _ := oaResp["access_token"].(string); accTok != "" {
		doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_security/_authenticate", ``, map[string]string{"Authorization": "Bearer " + accTok})
		if refTok, _ := oaResp["refresh_token"].(string); refTok != "" {
			doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/oauth2/token", fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":%q}`, refTok), nil)
		}
		doR68Top2SrvHTTP(t, srv, http.MethodDelete, "/_security/oauth2/token", fmt.Sprintf(`{"token":%q}`, accTok), r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	}
	_, ak1, _ := doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/api_key", `{"name":"ak1","role_descriptors":{"r":{"cluster":["monitor"]}}}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	_, ak2, _ := doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/api_key", `{"name":"ak2"}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	_, _ = ak1, ak2
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/_security/api_key?username=u1&active_only=true&with_limited_by=true", ``, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/_query/api_key", `{"query":{"term":{"username":"u1"}},"sort":[{"name":{"order":"asc"}}],"search_after":["ak0"],"aggs":{"by_u":{"terms":{"field":"username"}}}}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/_query/user", `{"query":{"match_all":{}},"sort":[{"username":"desc"}]}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/_query/role", `{"query":{"match_all":{}},"aggs":{"cnt":{"value_count":{"field":"name"}}}}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodDelete, "/_security/api_key", `{"username":"u1"}`, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodDelete, "/_security/service/elastic/fleet-server/credential/token/svc_t1", ``, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
	doR68Top2SrvHTTP(t, srv, http.MethodDelete, "/_security/role_mapping/rm1", ``, r68Top2SrvBasicAuthHdr("u1", "pw654321"))
}

func TestR68Top2Srv_TransformMLDatafeedsTextStructAndEnrichTopup(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/t2_src", `{
		"mappings":{"properties":{"@timestamp":{"type":"date"},"k":{"type":"keyword"},"v":{"type":"long"},"role":{"type":"keyword"}}}
	}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/t2_src/_doc/1?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","k":"a","v":10,"role":"admin"}`, http.StatusCreated)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ingest/pipeline/t2_pipe", `{"processors":[{"set":{"field":"seen","value":true}}]}`, http.StatusOK)

	// 1. handleTransform & handleTransformAction
	trBody := `{
		"source":{"index":["t2_src"]},
		"dest":{"index":"t2_dst","pipeline":"t2_pipe"},
		"pivot":{"group_by":{"k":{"terms":{"field":"k"}}},"aggregations":{"sum_v":{"sum":{"field":"v"}}}}
	}`
	for _, ep := range []struct{ m, p, b string }{
		{http.MethodGet, "/_transform/_preview", trBody},
		{http.MethodPost, "/_transform/_preview", trBody},
		{http.MethodHead, "/_transform/t1", ``},
		{http.MethodPut, "/_transform/", trBody},
		{http.MethodPut, "/_transform/" + strings.Repeat("a", 65), trBody},
		{http.MethodPut, "/_transform/t1", `{bad`},
		{http.MethodPut, "/_transform/t1", trBody},
		{http.MethodHead, "/_transform/t1", ``},
		{http.MethodGet, "/_transform/t1?from=bad", ``},
		{http.MethodGet, "/_transform/t1?from=0&size=1", ``},
		{http.MethodGet, "/_transform/t1/_stats", ``},
		{http.MethodGet, "/_transform/t1/_start", ``},
		{http.MethodPost, "/_transform/t1/_start?from=", ``},
		{http.MethodPost, "/_transform/t1/_start?from=bad_ts", ``},
		{http.MethodPost, "/_transform/t1/_start?from=2026-01-01T00:00:00Z", ``},
		{http.MethodPost, "/_transform/t1/_update", `{"dest":{"pipeline":"missing_pipe"}}`},
		{http.MethodPost, "/_transform/t1/_update", `{"description":"updated"}`},
		{http.MethodPost, "/_transform/t1/_stop", ``},
		{http.MethodPost, "/_transform/t1/_reset", ``},
		{http.MethodPost, "/_transform/t1/_schedule_now_tasks", ``},
		{http.MethodDelete, "/_transform/t1", ``},
	} {
		doR68Top2SrvHTTP(t, srv, ep.m, ep.p, ep.b, nil)
	}

	// 2. handleMLDatafeeds & handleMLTrainedModelSubRoute
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/_ml/anomaly_detectors/j2", `{
		"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]},
		"data_description":{"time_field":"@timestamp"}
	}`, http.StatusOK)
	for _, ep := range []struct{ m, p, b string }{
		{http.MethodPut, "/_ml/datafeeds/df2", `{"job_id":"j2","indices":["t2_src"]}`},
		{http.MethodHead, "/_ml/datafeeds/df2", ``},
		{http.MethodGet, "/_ml/datafeeds/df2", ``},
		{http.MethodGet, "/_ml/datafeeds/df2/_stats", ``},
		{http.MethodPost, "/_ml/datafeeds/df2/_start", `{}`},
		{http.MethodPost, "/_ml/datafeeds/df2/_update", `{"chunking_config":{"mode":"manual","time_span":"1h"}}`},
		{http.MethodGet, "/_ml/datafeeds/df2/_preview", ``},
		{http.MethodPost, "/_ml/datafeeds/df2/_stop", `{}`},
		{http.MethodDelete, "/_ml/datafeeds/df2", ``},
		{http.MethodPut, "/_ml/trained_models/tm1", `{"input":{"field_names":["k"]},"inference_config":{"classification":{"num_top_classes":2}}}`},
		{http.MethodPost, "/_ml/trained_models/tm1/deployment/_start", `{}`},
		{http.MethodPost, "/_ml/trained_models/tm1/_infer", `{"docs":[{"k":"a"}]}`},
		{http.MethodPost, "/_ml/trained_models/tm1/deployment/_stop", `{}`},
		{http.MethodGet, "/_ml/trained_models/tm1", ``},
		{http.MethodDelete, "/_ml/trained_models/tm1", ``},
	} {
		doR68Top2SrvHTTP(t, srv, ep.m, ep.p, ep.b, nil)
	}

	// 3. handleTextStructureAPI & handleEnrichAPI & executeEnrichProcessor
	for _, ep := range []struct{ m, p, b string }{
		{http.MethodGet, "/_text_structure/find_structure", ``},
		{http.MethodPost, "/_text_structure/find_structure?charset=UTF-8", `[{"a":1,"ts":"2026-01-01T00:00:00Z"},{"a":2,"ts":"2026-01-02T00:00:00Z"}]`},
		{http.MethodPost, "/_text_structure/find_structure?charset=ISO-8859-1", `{"text":["2026-01-01 INFO ok","2026-01-01 WARN err"]}`},
		{http.MethodPost, "/_text_structure/find_structure?charset=US-ASCII", `{"text":"hello world"}`},
		{http.MethodPost, "/_text_structure/find_structure?charset=UTF-16", `{"text":"a,b\n1,2"}`},
		{http.MethodPut, "/_enrich/policy/e2_m", `{"match":{"indices":"t2_src","match_field":"k","enrich_fields":["role"]}}`},
		{http.MethodPut, "/_enrich/policy/e2_bad", `{"match":{"indices":"t2_src","enrich_fields":["role"]}}`},
		{http.MethodPost, "/_enrich/policy/e2_m/_execute", ``},
		{http.MethodGet, "/_enrich/policy/e2_m", ``},
		{http.MethodPost, "/_ingest/pipeline/_simulate", `{"pipeline":{"processors":[{"enrich":{"policy_name":"e2_m","field":"k","target_field":"en","max_matches":2}}]},"docs":[{"_source":{"k":"a"}}]}`},
		{http.MethodPost, "/_ingest/pipeline/_simulate", `{"pipeline":{"processors":[{"enrich":{"policy_name":"e2_m","field":"k","target_field":"en","shape_relation":"BAD_REL"}}]},"docs":[{"_source":{"k":"a"}}]}`},
		{http.MethodDelete, "/_enrich/policy/e2_m", ``},
	} {
		doR68Top2SrvHTTP(t, srv, ep.m, ep.p, ep.b, nil)
	}
}

func TestR68Top2Srv_CCRObservabilityMonitoringAndExplainTopup(t *testing.T) {
	t.Parallel()
	srv, _ := newR68Top2Srv(t, "8.15.5")
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c3_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68Top2SrvHTTP(t, srv, http.MethodPut, "/c3_idx/_doc/1?refresh=true", `{"k":"alpha","n":5}`, http.StatusCreated)
	srv.SetAuth("elastic", "secret123", "tok_proxy_123")

	// 1. authorizeMonitoringBulkRequestR66 (all auth schemes & failure branches)
	badB64 := base64.StdEncoding.EncodeToString([]byte("nocolon"))
	wrongCred := base64.StdEncoding.EncodeToString([]byte("elastic:wrong"))
	okCred := base64.StdEncoding.EncodeToString([]byte("elastic:secret123"))
	for _, hdr := range []map[string]string{
		nil,
		{"Authorization": "BadHeader"},
		{"Authorization": "Basic %%%"},
		{"Authorization": "Basic " + badB64},
		{"Authorization": "Basic " + wrongCred},
		{"Authorization": "ApiKey %%%"},
		{"Authorization": "ApiKey " + badB64},
		{"Authorization": "ApiKey " + base64.StdEncoding.EncodeToString([]byte("id:badsecret"))},
		{"Authorization": "ApiKey tok_proxy_123"},
		{"Authorization": "Bearer wrongtok"},
		{"Authorization": "Bearer tok_proxy_123"},
		{"Authorization": "UnknownScheme tok"},
		{"Authorization": "Basic " + okCred},
	} {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_monitoring/bulk", `{"index":{"_index":".monitoring-es-7"}}`+"\n"+`{"type":"cluster_stats"}`+"\n", hdr)
	}
	authHdr := r68Top2SrvBasicAuthHdr("elastic", "secret123")
	// Dynamic user (disabled) + API key for _monitoring/bulk
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/user/mon_dis", `{"password":"pw123456","roles":["superuser"],"enabled":false}`, authHdr)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_monitoring/bulk", `{}`, r68Top2SrvBasicAuthHdr("mon_dis", "pw123456"))
	_, akResp, _ := doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/api_key", `{"name":"mon_ak","role_descriptors":{"r":{"cluster":["monitor","manage"]}}}`, authHdr)
	if encAK, _ := akResp["encoded"].(string); encAK != "" {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_monitoring/bulk", `{}`, map[string]string{"Authorization": "ApiKey " + encAK})
	}

	// 2. handleCCR (followers + auto_follow + invalid methods & JSON)
	for _, ep := range []struct{ m, p, b string }{
		{http.MethodGet, "/_ccr/follow/f1/_follow", ``},
		{http.MethodPut, "/_ccr/follow/f1/_follow", `{bad`},
		{http.MethodPut, "/_ccr/follow/f1/_follow", `{"remote_cluster":"rc1","leader_index":"li1"}`},
		{http.MethodPost, "/_ccr/follow/f1/_info", ``},
		{http.MethodHead, "/_ccr/follow/f1/_info", ``},
		{http.MethodGet, "/_ccr/follow/f1/_info", ``},
		{http.MethodPost, "/_ccr/follow/f1/_stats", ``},
		{http.MethodGet, "/_ccr/follow/f1/_pause", ``},
		{http.MethodPost, "/_ccr/follow/f1/_pause", ``},
		{http.MethodGet, "/_ccr/follow/f1/_resume", ``},
		{http.MethodPost, "/_ccr/follow/f1/_resume", ``},
		{http.MethodGet, "/_ccr/follow/f1/_unfollow", ``},
		{http.MethodPost, "/_ccr/follow/f1/_unfollow", ``},
		{http.MethodPost, "/_ccr/stats", ``},
		{http.MethodGet, "/_ccr/stats", ``},
		{http.MethodGet, "/_ccr/forget_follower/f1", ``},
		{http.MethodPost, "/_ccr/forget_follower/f1", `{"follower_index":"f1"}`},
		{http.MethodPut, "/_ccr/auto_follow/", `{}`},
		{http.MethodPut, "/_ccr/auto_follow/af1", `{bad`},
		{http.MethodPut, "/_ccr/auto_follow/af1", `{"remote_cluster":"rc1","leader_index_patterns":["logs-*"]}`},
		{http.MethodGet, "/_ccr/auto_follow/af1", ``},
		{http.MethodDelete, "/_ccr/auto_follow/af1", ``},
		{http.MethodDelete, "/_ccr/auto_follow/", ``},
		{http.MethodGet, "/_ccr/unknown_sub", ``},
	} {
		doR68Top2SrvHTTP(t, srv, ep.m, ep.p, ep.b, authHdr)
	}

	// 3. handleExplainDoc remaining paths
	for _, ep := range []struct{ p, b string }{
		{"/c3_idx/_explain/1?q=(", ``},
		{"/c3_idx/_explain/1", `{"query":{"script_score":{"min_score":999,"script":{"source":"doc['n'].value"}}}}`},
		{"/c3_idx/_explain/1", `{"query":{"function_score":{"min_score":999,"weight":2.0}}}`},
		{"/c3_idx/_explain/1?_source=false&stored_fields=_none_", `{"query":{"term":{"k":{"value":"alpha","boost":1.5}}}}`},
	} {
		doR68Top2SrvHTTP(t, srv, http.MethodPost, ep.p, ep.b, authHdr)
	}

	// 4. resolveGetAliasTargetIndicesR61CRUD & handleGetFieldMappingR61CRUD inferred Doris types + checkDynamicRBACR67
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/c3_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, authHdr)
	srv.mu.Lock()
	srv.closedIndices["c3_closed"] = true
	srv.indices["c3_idx"].Fields["inferred_ul"] = schema.FieldBinding{ESFieldPath: "inferred_ul", DorisType: schema.DorisLargeInt}
	srv.indices["c3_idx"].Fields["inferred_bi"] = schema.FieldBinding{ESFieldPath: "inferred_bi", DorisType: schema.DorisBigInt}
	srv.indices["c3_idx"].Fields["createdAt"] = schema.FieldBinding{ESFieldPath: "createdAt", DorisType: schema.DorisBigInt}
	srv.indices["c3_idx"].Fields["inferred_dbl"] = schema.FieldBinding{ESFieldPath: "inferred_dbl", DorisType: schema.DorisDouble}
	srv.indices["c3_idx"].Fields["inferred_bool"] = schema.FieldBinding{ESFieldPath: "inferred_bool", DorisType: schema.DorisBoolean}
	srv.indices["c3_idx"].Fields["inferred_str"] = schema.FieldBinding{ESFieldPath: "inferred_str", DorisType: schema.DorisString, KeywordCompanion: "k_cmp"}
	srv.indices["c3_idx"].Fields["sayt"] = schema.FieldBinding{ESFieldPath: "sayt", ESType: "search_as_you_type"}
	srv.mu.Unlock()
	doR68Top2SrvHTTP(t, srv, http.MethodGet, "/c3_idx/_mapping/field/*?include_defaults=true", ``, authHdr)
	doR68Top2SrvHTTP(t, srv, http.MethodHead, "/c3_idx/_mapping/wrongtype/field/*", ``, authHdr)

	for _, ga := range []struct{ m, u, raw string }{
		{http.MethodHead, "/_alias?expand_wildcards=bogus", "_all"},
		{http.MethodGet, "/_alias?expand_wildcards=none&allow_no_indices=false", "*"},
		{http.MethodHead, "/_alias?expand_wildcards=none&allow_no_indices=false", "*"},
		{http.MethodHead, "/c3_closed/_alias?expand_wildcards=open&allow_no_indices=false", "*"},
		{http.MethodGet, "/c3_closed/_alias?expand_wildcards=open&allow_no_indices=false", "*"},
		{http.MethodHead, "/no_such_c3/_alias", "no_such_c3"},
		{http.MethodGet, "/c3_*,no_such_c3/_alias?expand_wildcards=none&allow_no_indices=false", "no_*"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(ga.m, ga.u, nil)
		_, _ = srv.resolveGetAliasTargetIndicesR61CRUD(rec, req, ga.raw)
	}

	// checkDynamicRBACR67 extra role/route branches
	doR68Top2SrvHTTP(t, srv, http.MethodPut, "/_security/role/rb_lim", `{"cluster":["monitor"],"indices":[{"names":["c3_*"],"privileges":["read"]}]}`, authHdr)
	doR68Top2SrvHTTP(t, srv, http.MethodPost, "/_security/user/rb_u", `{"password":"pw123456","roles":["rb_lim"]}`, authHdr)
	rbHdr := r68Top2SrvBasicAuthHdr("rb_u", "pw123456")
	for _, ep := range []struct{ m, p, b string }{
		{http.MethodGet, "/_query_rules/q1", ``},
		{http.MethodPost, "/_application/analytics/app/event", `{}`},
		{http.MethodGet, "/_application/analytics/app", ``},
		{http.MethodDelete, "/_security/api_key", `{"name":"x"}`},
		{http.MethodPost, "/_security/api_key/grant", `{}`},
		{http.MethodGet, "/c3_idx/_search", `{}`},
	} {
		doR68Top2SrvHTTP(t, srv, ep.m, ep.p, ep.b, rbHdr)
	}
}

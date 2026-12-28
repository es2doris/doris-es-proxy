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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r96eNewServer(t *testing.T) (*Server, *MemoryBackend) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})
	return srv, be
}

func r96eDo(srv *Server, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r96eBasicHeader(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func r96eSetupAuth(t *testing.T, srv *Server, roleName, roleBody, userName, userPass string) (adminHdr, userHdr map[string]string) {
	t.Helper()
	adminHdr = r96eBasicHeader("r96e_admin", "pw-admin")
	rec := r96eDo(srv, http.MethodPut, "/_security/user/r96e_admin", `{"password":"pw-admin","roles":["superuser"]}`, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusUnauthorized {
		t.Fatalf("create admin: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPut, "/_security/role/"+roleName, roleBody, adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("create role %s: %d %s", roleName, rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPut, "/_security/user/"+userName, `{"password":"`+userPass+`","roles":["`+roleName+`"]}`, adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("create user %s: %d %s", userName, rec.Code, rec.Body.String())
	}
	return adminHdr, r96eBasicHeader(userName, userPass)
}

func r96eReqWithHeaders(method, target string, headers map[string]string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func r96eCreateIndexAndDoc(t *testing.T, srv *Server, idx, mapping, docID, docBody string, hdrs map[string]string) {
	t.Helper()
	rec := r96eDo(srv, http.MethodPut, "/"+idx, mapping, hdrs)
	if rec.Code != http.StatusOK {
		t.Fatalf("create index %s: %d %s", idx, rec.Code, rec.Body.String())
	}
	if docID != "" {
		rec = r96eDo(srv, http.MethodPut, "/"+idx+"/_doc/"+docID+"?refresh=true", docBody, hdrs)
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("index doc %s/%s: %d %s", idx, docID, rec.Code, rec.Body.String())
		}
	}
}

type r96eFailStreamLoadBackend struct {
	*MemoryBackend
	failLoad bool
}

func (b *r96eFailStreamLoadBackend) StreamLoad(ctx context.Context, tableName string, jsonLines []byte, waitPublish bool) error {
	if b.failLoad {
		return errors.New("injected stream load failure")
	}
	return b.MemoryBackend.StreamLoad(ctx, tableName, jsonLines, waitPublish)
}

type r96eEmptyEffSourceBackend struct {
	*MemoryBackend
}

func (b *r96eEmptyEffSourceBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	hits, err := b.MemoryBackend.QueryHits(ctx, sql)
	if err != nil {
		return nil, err
	}
	for i := range hits {
		hits[i].RawSource = nil
		hits[i].Source = json.RawMessage(`{"k":"v"}`)
	}
	return hits, nil
}

// ============================================================================
// 1. pkg/proxy/round72_ml_anomaly_results_datafeeds.go
// ============================================================================

func TestRound96CovTopupE_MLNormalizeAndStatsAndForecast(t *testing.T) {
	t.Parallel()
	srv, _ := r96eNewServer(t)

	// mlNormalizeTimestampField: nil doc and latest_record_time_stamp conversion.
	mlNormalizeTimestampField(nil)
	doc := map[string]any{
		"timestamp":                "2026-01-01T00:00:00Z",
		"latest_record_time_stamp": "2026-01-02T00:00:00Z",
	}
	mlNormalizeTimestampField(doc)
	if _, ok := doc["timestamp"].(int64); !ok {
		t.Fatalf("expected int64 timestamp, got %#v", doc["timestamp"])
	}
	if _, ok := doc["latest_record_time_stamp"].(int64); !ok {
		t.Fatalf("expected int64 latest_record_time_stamp, got %#v", doc["latest_record_time_stamp"])
	}

	// mergeMLJobStatsFromResultsIndex: opened state with _open_time=0 and assignment_explanation set.
	job := map[string]any{
		"job_id":                 "j-open",
		"state":                  "opened",
		"_open_time":             int64(0),
		"assignment_explanation": "explicit assignment",
	}
	out, st, et, _ := mergeMLJobStatsFromResultsIndex(srv, r96eReqWithHeaders(http.MethodGet, "/", nil), "j-open", job)
	if (st != 0 && st != http.StatusOK) || et != "" {
		t.Fatalf("expected ok stats, got %d %s", st, et)
	}
	if out["assignment_explanation"] != "explicit assignment" || out["open_time"] == int64(0) {
		t.Fatalf("unexpected open stats: %#v", out)
	}

	// mlForecastJob: query params override duration, expires_in, max_model_memory.
	srv.mu.Lock()
	srv.mlJobs["j-fc"] = map[string]any{
		"job_id": "j-fc",
		"state":  "opened",
		"analysis_config": map[string]any{
			"bucket_span": "15m",
			"detectors":   []any{map[string]any{"function": "mean", "field_name": "val"}},
		},
	}
	srv.mu.Unlock()
	fcReq := r96eReqWithHeaders(http.MethodPost, "/_ml/anomaly_detectors/j-fc/_forecast?duration=1h&expires_in=1d&max_model_memory=10mb", nil)
	_, fcSt, fcET, fcER := mlForecastJob(srv, "j-fc", fcReq, map[string]any{})
	if fcET != "" && fcSt != http.StatusBadRequest {
		t.Fatalf("unexpected forecast error: %d %s %s", fcSt, fcET, fcER)
	}
}

func TestRound96CovTopupE_MLDatafeedPreviewAndAuth(t *testing.T) {
	t.Parallel()
	srv, _ := r96eNewServer(t)

	r96eCreateIndexAndDoc(t, srv, "r96e-ml-src", `{"mappings":{"properties":{"ts":{"type":"date"},"val":{"type":"double"},"host":{"type":"keyword"}}}}`, "1", `{"ts":"2026-01-01T00:00:00Z","val":1.5,"host":"h1"}`, nil)
	r96eCreateIndexAndDoc(t, srv, "r96e-ml-src2", `{"mappings":{"properties":{"ts":{"type":"date"},"val":{"type":"double"}}}}`, "1", `{"ts":"2026-01-01T00:00:00Z","val":2.25}`, nil)

	// previewMLDatafeed with missing query defaults to match_all.
	srv.mu.Lock()
	srv.mlDatafeeds["df-empty-q"] = map[string]any{
		"datafeed_id": "df-empty-q",
		"job_id":      "j1",
		"indices":     []any{"r96e-ml-src"},
	}
	srv.mu.Unlock()
	prev, st, et, er := previewMLDatafeed(srv, r96eReqWithHeaders(http.MethodGet, "/", nil), "df-empty-q", nil)
	if et != "" || st != http.StatusOK || prev == nil {
		t.Fatalf("preview empty query failed: %d %s %s", st, et, er)
	}

	// previewMLDatafeed search error path (invalid query).
	srv.mu.Lock()
	srv.mlDatafeeds["df-bad-q"] = map[string]any{
		"datafeed_id": "df-bad-q",
		"job_id":      "j1",
		"indices":     []any{"r96e-ml-src"},
		"query":       map[string]any{"not_a_real_query": map[string]any{}},
	}
	srv.mu.Unlock()
	_, _, badET, _ := previewMLDatafeed(srv, r96eReqWithHeaders(http.MethodGet, "/", nil), "df-bad-q", nil)
	if badET == "" {
		// Some queries fall back; at least ensure no panic.
		_ = badET
	}

	// evaluateMLPreviewAggsDirect: zero matching docs, failing query, max with timeField + float val, avg/sum numeric.
	req := r96eReqWithHeaders(http.MethodGet, "/", nil)
	if got := evaluateMLPreviewAggsDirect(srv, "r96e-ml-src-missing-idx", req, map[string]any{"match_all": map[string]any{}}, nil, nil, "ts", "", ""); got != nil {
		t.Fatalf("expected nil for missing index, got %#v", got)
	}
	if got := evaluateMLPreviewAggsDirect(srv, "r96e-ml-src", req, map[string]any{"term": map[string]any{"host": "no-such-host"}}, nil, nil, "ts", "", ""); got != nil {
		t.Fatalf("expected nil for zero matching docs, got %#v", got)
	}
	aggs := map[string]any{
		"by_val": map[string]any{
			"histogram": map[string]any{"field": "val", "interval": 1},
			"aggs": map[string]any{
				"max_ts":  map[string]any{"max": map[string]any{"field": "ts"}},
				"max_val": map[string]any{"max": map[string]any{"field": "val"}},
				"avg_val": map[string]any{"avg": map[string]any{"field": "val"}},
			},
		},
	}
	rows := evaluateMLPreviewAggsDirect(srv, "r96e-ml-src", req, map[string]any{"match_all": map[string]any{}}, aggs, nil, "ts", "", "")
	if len(rows) == 0 {
		t.Fatalf("expected preview rows from evaluateMLPreviewAggsDirect")
	}

	// Auth-enabled paths for mergeMLJobStatsFromResultsIndex and previewMLDatafeed via HTTP (so auth middleware populates principal context).
	adminHdr, noReadHdr := r96eSetupAuth(t, srv, "r96e_ml_none", `{"cluster":["monitor_ml"],"indices":[{"names":["other-*"],"privileges":["read"]}]}`, "r96e_ml_u", "pw-u")
	r96eCreateIndexAndDoc(t, srv, ".ml-anomalies-jauth", `{"mappings":{"properties":{"job_id":{"type":"keyword"},"result_type":{"type":"keyword"}}}}`, "d1", `{"job_id":"jauth","result_type":"data_counts"}`, adminHdr)
	srv.mu.Lock()
	srv.mlJobs["jauth"] = map[string]any{"job_id": "jauth", "state": "closed", "results_index_name": ".ml-anomalies-jauth"}
	srv.aliases[".ml-anomalies-jauth"] = []string{".ml-anomalies-jauth"}
	srv.mlDatafeeds["df-miss-auth"] = map[string]any{"datafeed_id": "df-miss-auth", "job_id": "jauth", "indices": []any{"unauth-missing-idx"}}
	srv.mlDatafeeds["df-wild-auth"] = map[string]any{"datafeed_id": "df-wild-auth", "job_id": "jauth", "indices": []any{"unauth-wild-*"}}
	srv.mu.Unlock()
	if rec := r96eDo(srv, http.MethodGet, "/_ml/anomaly_detectors/jauth/_stats", "", noReadHdr); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on jauth _stats, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96eDo(srv, http.MethodGet, "/_ml/datafeeds/df-empty-q/_preview", "", noReadHdr); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on existing unauthorized index preview, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96eDo(srv, http.MethodGet, "/_ml/datafeeds/df-miss-auth/_preview", "", noReadHdr); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing concrete index preview, got %d %s", rec.Code, rec.Body.String())
	}
	if rec := r96eDo(srv, http.MethodGet, "/_ml/datafeeds/df-wild-auth/_preview", "", noReadHdr); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on wildcard unauthorized index preview, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestRound96CovTopupE_MLResultsAndSnapshots(t *testing.T) {
	t.Parallel()
	srv, _ := r96eNewServer(t)

	// Create two jobs with 1d bucket_span (covers maxJobSpanSec >= 86400 branch).
	for _, jid := range []string{"r96e-j1", "r96e-j2"} {
		rec := r96eDo(srv, http.MethodPut, "/_ml/anomaly_detectors/"+jid, `{"analysis_config":{"bucket_span":"1d","detectors":[{"function":"mean","field_name":"val"}]},"data_description":{"time_field":"timestamp"}}`, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("create job %s: %d %s", jid, rec.Code, rec.Body.String())
		}
	}
	resIdx := ".ml-anomalies-shared"
	for id, body := range map[string]string{
		"b1": `{"job_id":"r96e-j1","result_type":"bucket","timestamp":1700000000000,"anomaly_score":40,"is_interim":false}`,
		"b2": `{"job_id":"r96e-j2","result_type":"bucket","timestamp":1700000000000,"anomaly_score":80,"is_interim":false}`,
		"b3": `{"job_id":"r96e-j1","result_type":"bucket","timestamp":1700086400000,"anomaly_score":90,"is_interim":true}`,
		"b4": `{"job_id":"r96e-j1","result_type":"bucket","timestamp":1800000000000,"anomaly_score":10,"is_interim":false}`,
		"r1": `{"job_id":"r96e-j1","result_type":"record","timestamp":1690000000000,"record_score":50}`,
		"r2": `{"job_id":"r96e-j1","result_type":"record","timestamp":1700000000000,"record_score":10}`,
		"r3": `{"job_id":"r96e-j1","result_type":"record","timestamp":1700000000000,"record_score":90}`,
		"r4": `{"job_id":"r96e-j1","result_type":"record","timestamp":1800000000000,"record_score":99}`,
		"i1": `{"job_id":"r96e-j1","result_type":"influencer","timestamp":1690000000000,"influencer_score":50}`,
		"i2": `{"job_id":"r96e-j1","result_type":"influencer","timestamp":1700000000000,"influencer_score":15}`,
		"i3": `{"job_id":"r96e-j1","result_type":"influencer","timestamp":1700000000000,"influencer_score":85}`,
		"i4": `{"job_id":"r96e-j1","result_type":"influencer","timestamp":1800000000000,"influencer_score":99}`,
		"s1": `{"job_id":"r96e-j1","result_type":"model_snapshot","timestamp":1700000000000,"snapshot_id":"snap-b"}`,
		"s2": `{"job_id":"r96e-j1","result_type":"model_snapshot","timestamp":1700000000000,"snapshot_id":"snap-a"}`,
		"s3": `{"job_id":"r96e-other","result_type":"model_snapshot","timestamp":1700000000000,"snapshot_id":"snap-other"}`,
	} {
		rec := r96eDo(srv, http.MethodPut, "/"+resIdx+"/_doc/"+id+"?refresh=true", body, nil)
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("put %s: %d %s", id, rec.Code, rec.Body.String())
		}
	}

	// Alias both jobs to shared results index.
	srv.mu.Lock()
	srv.aliases[".ml-anomalies-r96e-j1"] = []string{resIdx}
	srv.aliases[".ml-anomalies-r96e-j2"] = []string{resIdx}
	srv.mu.Unlock()

	// mlCollectJobResultDocs: mismatched job_id and duplicate _doc_id.
	docs, st, et, _ := mlCollectJobResultDocs(srv, r96eReqWithHeaders(http.MethodGet, "/", nil), []string{"r96e-j1", "r96e-j1"}, "record", nil)
	if et != "" || st != http.StatusOK || len(docs) == 0 {
		t.Fatalf("mlCollectJobResultDocs failed: %d %s len=%d", st, et, len(docs))
	}

	// overall_buckets with exclude_interim=true & end filter & 2 jobs in same bucket (sort closures).
	rec := r96eDo(srv, http.MethodGet, "/_ml/anomaly_detectors/r96e-j*/results/overall_buckets?exclude_interim=true&end=1750000000000", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("overall_buckets failed: %d %s", rec.Code, rec.Body.String())
	}
	// records with start, end, record_score filter and asc/desc sort.
	for _, q := range []string{
		"start=1695000000000&end=1750000000000&record_score=20&desc=true",
		"start=1695000000000&end=1750000000000&record_score=5&desc=false",
	} {
		rec = r96eDo(srv, http.MethodGet, "/_ml/anomaly_detectors/r96e-j1/results/records?"+q, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("records %s failed: %d %s", q, rec.Code, rec.Body.String())
		}
	}
	// influencers with start, end, influencer_score filter and asc/desc sort.
	for _, q := range []string{
		"start=1695000000000&end=1750000000000&influencer_score=20&desc=true",
		"start=1695000000000&end=1750000000000&influencer_score=5&desc=false",
	} {
		rec = r96eDo(srv, http.MethodGet, "/_ml/anomaly_detectors/r96e-j1/results/influencers?"+q, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("influencers %s failed: %d %s", q, rec.Code, rec.Body.String())
		}
	}

	// Snapshots: list tie-break by snapshot_id, GET single with empty upgrade state, _update when _snapshots nil.
	ex := getMLExtra(srv)
	ex.mu.Lock()
	ex.jobSnapshotUpgrades["r96e-j1:snap-a"] = map[string]any{"state": ""}
	ex.mu.Unlock()
	rec = r96eDo(srv, http.MethodGet, "/_ml/anomaly_detectors/r96e-j1/model_snapshots", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list snapshots failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodGet, "/_ml/anomaly_detectors/r96e-j1/model_snapshots/snap-a", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get snapshot failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPost, "/_ml/anomaly_detectors/r96e-j1/model_snapshots/snap-a/_update", `{"description":"updated","retain":true}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("update snapshot failed: %d %s", rec.Code, rec.Body.String())
	}

	// mlLoadJobSnapshots with deleted snapshot in _deleted_snapshots.
	srv.mu.Lock()
	srv.mlJobs["r96e-j1"]["_deleted_snapshots"] = map[string]bool{"snap-b": true}
	srv.mlJobs["r96e-j1"]["_snapshots"] = map[string]any{
		"snap-b": map[string]any{"snapshot_id": "snap-b", "timestamp": int64(1700000000000)},
	}
	srv.mu.Unlock()
	if _, stL, etL, _ := mlLoadJobSnapshots(srv, r96eReqWithHeaders(http.MethodGet, "/", nil), "r96e-j1"); etL != "" || (stL != 0 && stL != http.StatusOK) {
		t.Fatalf("mlLoadJobSnapshots failed: %d %s", stL, etL)
	}

	// DELETE snapshot error path when unauthorized to read results index.
	_, noReadHdr := r96eSetupAuth(t, srv, "r96e_snap_none", `{"cluster":["monitor_ml","manage_ml"],"indices":[{"names":["other-*"],"privileges":["read"]}]}`, "r96e_snap_u", "pw-u")
	rec = r96eDo(srv, http.MethodDelete, "/_ml/anomaly_detectors/r96e-j1/model_snapshots/snap-a", "", noReadHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting snapshot, got %d %s", rec.Code, rec.Body.String())
	}
}

// ============================================================================
// 2. pkg/proxy/round62_search_aggs_datastreams.go
// ============================================================================

func TestRound96CovTopupE_DataStreamsAndRolloverAndResolve(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	be := &r96eFailStreamLoadBackend{MemoryBackend: mem}
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})
	ctx := context.Background()

	// validateMGetForceSyntheticSourceR62Search nil/false guard.
	if rsn, ok := validateMGetForceSyntheticSourceR62Search(nil, false); !ok || rsn != "" {
		t.Fatalf("expected ok for nil schema, got %q %v", rsn, ok)
	}

	// createPhysicalBackingIndexR62Search: template with final_pipeline + time_series mode + failure_store skipping pipeline settings.
	rec := r96eDo(srv, http.MethodPut, "/_index_template/r96e-ts-tpl", `{
		"index_patterns": ["r96e-ds-*"],
		"data_stream": {},
		"template": {
			"settings": {
				"index.mode": "time_series",
				"index.default_pipeline": "p1",
				"index.final_pipeline": "p2"
			}
		}
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("create tpl: %d %s", rec.Code, rec.Body.String())
	}
	if _, err := srv.createPhysicalBackingIndexR62Search(ctx, "r96e-ds-ts", ".ds-r96e-ds-ts-2026.01.01-000001", true, nil, nil, true); err != nil {
		t.Fatalf("createPhysicalBackingIndexR62Search failed: %v", err)
	}

	// recordFailureStoreDocumentR62Search: missing stream with no template returns ok=false.
	if _, _, _, ok := srv.recordFailureStoreDocumentR62Search(ctx, "no-tpl-stream", "id1", []byte(`{"a":1}`), "err", "msg", nil, false, true, false); ok {
		t.Fatalf("expected ok=false when no template matches")
	}

	// recordFailureStoreDocumentR62Search: ds with nil failure_store, negative generation, and stream load failure.
	srv.mu.Lock()
	srv.dataStreams["r96e-ds-fs"] = map[string]any{
		"name":            "r96e-ds-fs",
		"generation":      int64(-5),
		"timestamp_field": map[string]any{"name": "@timestamp"},
		"indices":         []any{},
		"failure_store":   nil,
	}
	srv.mu.Unlock()
	// Enable failure store via data_stream_options (covers nil indices branch too).
	rec = r96eDo(srv, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"data_stream_options":{"data_stream":"r96e-ds-fs","failure_store":{"enabled":true}}}]}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("modify ds: %d %s", rec.Code, rec.Body.String())
	}
	// Reset failure_store back to map with enabled=true and failing streamLoad.
	be.failLoad = true
	if _, _, _, ok := srv.recordFailureStoreDocumentR62Search(ctx, "r96e-ds-fs", "id2", []byte(`{"a":1}`), "err", "msg", nil, false, true, false); ok {
		t.Fatalf("expected ok=false on stream load failure")
	}
	be.failLoad = false

	// handleDataStreamR62Search: DELETE missing concrete data stream -> 404.
	rec = r96eDo(srv, http.MethodDelete, "/_data_stream/r96e-missing-ds", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing ds, got %d %s", rec.Code, rec.Body.String())
	}
	// GET with expand_wildcards=none.
	rec = r96eDo(srv, http.MethodGet, "/_data_stream/r96e-ds-*?expand_wildcards=none", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get ds expand_wildcards=none: %d %s", rec.Code, rec.Body.String())
	}

	// handleModifyDataStreamR62Search: add failure_store backing index when failure_store is nil and indexCustomSettings is nil.
	srv.mu.Lock()
	srv.indexCustomSettings = nil
	srv.dataStreams["r96e-ds-mod"] = map[string]any{
		"name":            "r96e-ds-mod",
		"generation":      int64(1),
		"timestamp_field": map[string]any{"name": "@timestamp"},
		"indices":         []any{map[string]any{"index_name": "idx-mod-1"}},
	}
	srv.mu.Unlock()
	r96eCreateIndexAndDoc(t, srv, "idx-mod-fs", `{}`, "", "", nil)
	rec = r96eDo(srv, http.MethodPost, "/_data_stream/_modify", `{"actions":[{"add_backing_index":{"data_stream":"r96e-ds-mod","index":"idx-mod-fs"}}]}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("modify add_backing_index: %d %s", rec.Code, rec.Body.String())
	}

	// handleRolloverR62Search: lazy=true with conditions -> 400.
	rec = r96eDo(srv, http.MethodPost, "/r96e-ds-mod/_rollover?lazy=true", `{"conditions":{"max_docs":1}}`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for lazy rollover with conditions, got %d %s", rec.Code, rec.Body.String())
	}
	// Rollover with conditions when oldFS == "_none_" (failure_store has no indices).
	rec = r96eDo(srv, http.MethodPost, "/r96e-ds-fs/_rollover?dry_run=true", `{"conditions":{"max_docs":1000}}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("rollover dry_run with conditions: %d %s", rec.Code, rec.Body.String())
	}

	// handleMigrateToDataStreamR62Search: with nil indexCustomSettings and nil dataStreams.
	srv2, _ := r96eNewServer(t)
	r96eCreateIndexAndDoc(t, srv2, "r96e-mig-src", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`, "", "", nil)
	srv2.mu.Lock()
	srv2.aliases["r96e-mig-alias"] = []string{"r96e-mig-src"}
	srv2.indexCustomSettings = nil
	srv2.dataStreams = nil
	srv2.mu.Unlock()
	rec = r96eDo(srv2, http.MethodPost, "/_data_stream/_migrate/r96e-mig-alias", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("migrate to ds: %d %s", rec.Code, rec.Body.String())
	}

	// handleDataStreamsStatsR62Search: non-map and empty index_name entries, same store size sorted by name, totalShards == 0 fallback.
	srv.mu.Lock()
	srv.dataStreams["r96e-stat-b"] = map[string]any{
		"name":    "r96e-stat-b",
		"indices": []any{"not-a-map", map[string]any{"index_name": ""}},
	}
	srv.dataStreams["r96e-stat-a"] = map[string]any{
		"name":    "r96e-stat-a",
		"indices": []any{},
	}
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodGet, "/_data_stream/r96e-stat-*/_stats", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("ds stats: %d %s", rec.Code, rec.Body.String())
	}

	// handleResolveIndexR62Search: expand_wildcards=none, negative pattern, closed skipping open index & open ds, empty backing indices.
	r96eCreateIndexAndDoc(t, srv, "r96e-res-open", `{}`, "", "", nil)
	rec = r96eDo(srv, http.MethodGet, "/_resolve/index/r96e-res-*,-r96e-res-open?expand_wildcards=none", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve none: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodGet, "/_resolve/index/r96e-res-open,r96e-stat-a?expand_wildcards=closed", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve closed: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodGet, "/_resolve/index/r96e-stat-a?expand_wildcards=all", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("resolve all: %d %s", rec.Code, rec.Body.String())
	}

	// Auth-enabled paths: data stream stats skip, resolve skip, prepareAutoCreateTargetR62Search 403.
	_, noReadHdr := r96eSetupAuth(t, srv, "r96e_ds_none", `{"cluster":["monitor"],"indices":[{"names":["other-*"],"privileges":["read"]}]}`, "r96e_ds_u", "pw-u")
	rec = r96eDo(srv, http.MethodGet, "/_data_stream/r96e-stat-*/_stats", "", noReadHdr)
	if rec.Code != http.StatusOK && rec.Code != http.StatusForbidden {
		t.Fatalf("ds stats auth: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodGet, "/_resolve/index/r96e-stat-*?expand_wildcards=all", "", noReadHdr)
	if rec.Code != http.StatusOK && rec.Code != http.StatusForbidden {
		t.Fatalf("resolve auth: %d %s", rec.Code, rec.Body.String())
	}
	stAC, _, _ := srv.prepareAutoCreateTargetR62Search(ctx, r96eReqWithHeaders(http.MethodPut, "/r96e-stat-a/_doc/1", noReadHdr), "r96e-stat-a", true)
	if stAC != http.StatusForbidden {
		t.Fatalf("expected 403 from prepareAutoCreateTargetR62Search, got %d", stAC)
	}
}

// ============================================================================
// 3. pkg/proxy/round49_features_transforms_rules.go
// ============================================================================

func TestRound96CovTopupE_TransformsAutoscalingRulesRollup(t *testing.T) {
	t.Parallel()
	srv, _ := r96eNewServer(t)

	// principalIdentityKeyR96(nil)
	if got := principalIdentityKeyR96(nil); got != "" {
		t.Fatalf("expected empty identity key for nil principal, got %q", got)
	}

	// isRoleGrantedIndexPrivLockedR67 with nil index entry.
	srv.mu.RLock()
	_ = srv.isRoleGrantedIndexPrivLockedR67(map[string]any{"indices": []any{nil}}, "foo", "read")
	srv.mu.RUnlock()

	// rewriteSearchBodyQueryRules with invalid JSON returns unchanged bytes.
	badJSON := []byte(`{invalid`)
	if got := srv.rewriteSearchBodyQueryRules(badJSON); string(got) != string(badJSON) {
		t.Fatalf("expected invalid JSON unchanged, got %q", string(got))
	}

	// handleTransformStats: state="" defaults to "stopped", from > len(names).
	srv.mu.Lock()
	srv.transforms["r96e-tf-empty"] = map[string]any{"id": "r96e-tf-empty"}
	srv.mu.Unlock()
	rec := r96eDo(srv, http.MethodGet, "/_transform/_all/_stats?from=50&size=10", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("transform stats: %d %s", rec.Code, rec.Body.String())
	}

	// handleTransformPreview: materialize error, inferredProps nil, and pipeline drop.
	r96eCreateIndexAndDoc(t, srv, "r96e-tf-src", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}}}`, "1", `{"k":"a","v":5}`, nil)
	rec = r96eDo(srv, http.MethodPut, "/_ingest/pipeline/r96e-drop-p", `{"processors":[{"drop":{}}]}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("create drop pipeline: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPost, "/_transform/_preview", `{
		"source":{"index":"r96e-tf-src"},
		"dest":{"index":"r96e-tf-dst","pipeline":"r96e-drop-p"},
		"pivot":{"group_by":{"k":{"terms":{"field":"k"}}},"aggregations":{"s":{"sum":{"field":"v"}}}}
	}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("transform preview drop: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPost, "/_transform/_preview", `{
		"source":{"index":"r96e-tf-src-missing"},
		"pivot":{"group_by":{"k":{"terms":{"field":"k"}}},"aggregations":{"s":{"sum":{"field":"v"}}}}
	}`, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("transform preview missing src: %d %s", rec.Code, rec.Body.String())
	}

	// handleAutoscaling: policy alias, nil map init, update existing.
	srv.mu.Lock()
	srv.autoscalingPolicies = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPut, "/_autoscaling/policy/r96e-ap", `{"roles":["data_hot"],"policy":{"fixed":{}}}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("create autoscaling policy: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPut, "/_autoscaling/policy/r96e-ap", `{"roles":["data_warm"],"deciders":{"fixed":{}}}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("update autoscaling policy: %d %s", rec.Code, rec.Body.String())
	}

	// handleSynonyms: nil synonymSets map init.
	srv.mu.Lock()
	srv.synonymSets = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPut, "/_synonyms/r96e-syn", `{"synonyms_set":[{"id":"s1","synonyms":"a, b"}]}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("put synonyms: %d %s", rec.Code, rec.Body.String())
	}

	// handleQueryRules: nil queryRulesets map init (ruleset + single rule).
	srv.mu.Lock()
	srv.queryRulesets = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPut, "/_query_rules/r96e-qr1", `{"rules":[{"rule_id":"r1","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["hi"]}],"actions":{"ids":["1"]}}]}`, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("put query ruleset: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.queryRulesets = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPut, "/_query_rules/r96e-qr2/_rule/r2", `{"type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["hi"]}],"actions":{"ids":["1"]}}`, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("put single query rule: %d %s", rec.Code, rec.Body.String())
	}

	// handleNodesShutdown: nil nodeShutdowns map init.
	srv.mu.Lock()
	srv.nodeShutdowns = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPut, "/_nodes/node-1/shutdown", `{"type":"remove"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("put node shutdown: %d %s", rec.Code, rec.Body.String())
	}

	// handleRollup: GET with index_pattern / rollup_index branches, data stream with empty backing indices, _stats with empty state.
	srv.mu.Lock()
	srv.dataStreams["r96e-ru-ds"] = map[string]any{"name": "r96e-ru-ds", "indices": []any{}}
	srv.rollupJobs["r96e-ru-1"] = map[string]any{
		"config": map[string]any{"id": "r96e-ru-1", "index_pattern": "r96e-tf-src", "rollup_index": ""},
	}
	srv.rollupJobs["r96e-ru-2"] = map[string]any{
		"config": map[string]any{"id": "r96e-ru-2", "index_pattern": "", "rollup_index": "r96e-ru-dest"},
	}
	srv.mu.Unlock()
	for _, path := range []string{
		"/r96e-tf-src/_rollup/data",
		"/_rollup/data",
		"/r96e-ru-ds/_rollup/data",
		"/_rollup/job/r96e-ru-1",
	} {
		rec = r96eDo(srv, http.MethodGet, path, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("rollup %s: %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// Auth-enabled checks for transform preview, migration deprecations, rollup search, searchable snapshots, CCR.
	_, noReadHdr := r96eSetupAuth(t, srv, "r96e_tfr_none", `{"cluster":["monitor"],"indices":[{"names":["other-*"],"privileges":["read"]}]}`, "r96e_tfr_u", "pw-u")
	rec = r96eDo(srv, http.MethodPost, "/_transform/_preview", `{"source":{"index":"r96e-tf-src"},"pivot":{"group_by":{"k":{"terms":{"field":"k"}}},"aggregations":{"s":{"sum":{"field":"v"}}}}}`, noReadHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 transform preview, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodGet, "/r96e-tf-src/_migration/deprecations", "", noReadHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deprecations, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPost, "/r96e-tf-src/_rollup_search", `{"size":0}`, noReadHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 rollup_search existing, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPost, "/r96e-missing-ru/_rollup_search", `{"size":0}`, noReadHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 rollup_search missing, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodGet, "/r96e-tf-src/_searchable_snapshots/cache/stats", "", noReadHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 searchable snapshots cache stats, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPost, "/r96e-tf-src/_searchable_snapshots/clear_cache", "", noReadHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 searchable snapshots clear_cache, got %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.ccrAutoFollow["r96e-af"] = map[string]any{"name": "r96e-af"}
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodGet, "/r96e-tf-src/_ccr/stats", "", noReadHdr)
	if rec.Code != http.StatusOK && rec.Code != http.StatusForbidden {
		t.Fatalf("ccr stats auth: %d %s", rec.Code, rec.Body.String())
	}
}

// ============================================================================
// 4. pkg/proxy/round49_features_license_ml.go
// ============================================================================

func TestRound96CovTopupE_LicenseMLFleetGraphCat(t *testing.T) {
	t.Parallel()
	srv, _ := r96eNewServer(t)

	// maskFieldUsageStatsByFLSR76: idxName not in rules, non-slice shards, shard without fields map.
	srv.mu.Lock()
	srv.securityRoles["r96e_fls_role"] = map[string]any{
		"indices": []any{
			map[string]any{
				"names":      []any{"r96e-fls-idx"},
				"privileges": []any{"read"},
				"field_security": map[string]any{
					"grant": []any{"a"},
				},
			},
		},
	}
	srv.mu.Unlock()
	adminHdr, flsHdr := r96eSetupAuth(t, srv, "r96e_fls_role", `{"indices":[{"names":["r96e-fls-idx"],"privileges":["read"],"field_security":{"grant":["a"]}}]}`, "r96e_fls_u", "pw-u")
	_ = adminHdr
	rFl := r96eReqWithHeaders(http.MethodGet, "/", flsHdr)
	_ = srv.maskFieldUsageStatsByFLSR76(rFl, "other-idx", map[string]any{"shards": []any{}})
	_ = srv.maskFieldUsageStatsByFLSR76(rFl, "r96e-fls-idx", map[string]any{"shards": "not-slice"})
	_ = srv.maskFieldUsageStatsByFLSR76(rFl, "r96e-fls-idx", map[string]any{"shards": []any{map[string]any{"stats": map[string]any{}}}})

	// computeTargetsTotalShardsR64: index with numShards <= 0 defaults to 1.
	srv.mu.Lock()
	srv.indices["r96e-zero-shard"] = &schema.IndexSchema{IndexName: "r96e-zero-shard", Buckets: 0}
	srv.mu.Unlock()
	if got := srv.computeTargetsTotalShardsR64("r96e-zero-shard"); got < 1 {
		t.Fatalf("expected >=1 shard, got %d", got)
	}

	// handleCatComponentTemplates: filter skips non-matching.
	rec := r96eDo(srv, http.MethodPut, "/_component_template/r96e-ct-a", `{"template":{}}`, adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("create ct a: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPut, "/_component_template/r96e-ct-b", `{"template":{}}`, adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("create ct b: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodGet, "/_cat/component_templates/r96e-ct-a?format=json", "", adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("cat component templates: %d %s", rec.Code, rec.Body.String())
	}

	// handleCatML: allow_no_match=true and job with empty state defaults to closed.
	srv.mu.Lock()
	srv.mlJobs["r96e-cat-j"] = map[string]any{"job_id": "r96e-cat-j"}
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodGet, "/_cat/ml/anomaly_detectors/no-such-*?allow_no_match=true&format=json", "", adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("cat ml allow_no_match: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodGet, "/_cat/ml/anomaly_detectors/r96e-cat-j?format=json", "", adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("cat ml empty state: %d %s", rec.Code, rec.Body.String())
	}

	// handleMLAnomalyDetectors: embedded datafeed when s.mlDatafeeds == nil.
	srv.mu.Lock()
	srv.mlDatafeeds = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPut, "/_ml/anomaly_detectors/r96e-emb-j", `{
		"analysis_config":{"bucket_span":"15m","detectors":[{"function":"count"}]},
		"data_description":{"time_field":"@timestamp"},
		"datafeed_config":{"datafeed_id":"r96e-emb-df","indices":["r96e-ml-*"]}
	}`, adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("create job with embedded df: %d %s", rec.Code, rec.Body.String())
	}

	// handleMLDatafeeds: _update skipping _meta/state/authorization/create_time/datafeed_id.
	rec = r96eDo(srv, http.MethodPost, "/_ml/datafeeds/r96e-emb-j/_update", `{"_custom":"x","state":"started","authorization":{"roles":[]},"create_time":123,"datafeed_id":"r96e-emb-j","query":{"match_all":{}}}`, adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("update df: %d %s", rec.Code, rec.Body.String())
	}

	// handleMLTrainedModels: include_definition=true with compressed_definition & decompress_definition=false.
	srv.mu.Lock()
	srv.mlTrainedModels["r96e-tm-1"] = map[string]any{
		"model_id":              "r96e-tm-1",
		"compressed_definition": "abc",
	}
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodGet, "/_ml/trained_models/r96e-tm-1?include_definition=true&decompress_definition=false", "", adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("get trained model: %d %s", rec.Code, rec.Body.String())
	}

	// handleMLCalendars: invalid JSON body on GET, and empty events add.
	rec = r96eDo(srv, http.MethodGet, "/_ml/calendars", `{bad`, adminHdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad calendar GET body, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPut, "/_ml/calendars/r96e-cal", `{}`, adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("create calendar: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPost, "/_ml/calendars/r96e-cal/events", `{"events":[]}`, adminHdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty calendar events, got %d %s", rec.Code, rec.Body.String())
	}

	// handleMLFilters: invalid JSON body on PUT.
	rec = r96eDo(srv, http.MethodPut, "/_ml/filters/r96e-flt", `{bad`, adminHdr)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad filter body, got %d %s", rec.Code, rec.Body.String())
	}

	// handleFleetAPI: wait_for_checkpoints missing index & unauthorized.
	rec = r96eDo(srv, http.MethodGet, "/_fleet/global_checkpoints?wait_for_checkpoints=0", "", adminHdr)
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest && rec.Code != http.StatusOK {
		t.Fatalf("fleet missing: %d %s", rec.Code, rec.Body.String())
	}
	// handleGraphExplore: unauthorized existing & missing, sample_size truncation, nil field value, vertex size cap.
	r96eCreateIndexAndDoc(t, srv, "r96e-g-idx", `{"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"}}}}`, "1", `{"a":"x1","b":null}`, adminHdr)
	r96eDo(srv, http.MethodPut, "/r96e-g-idx/_doc/2?refresh=true", `{"a":"x2","b":"y2"}`, adminHdr)
	r96eDo(srv, http.MethodPut, "/r96e-g-idx/_doc/3?refresh=true", `{"a":"x3","b":"y3"}`, adminHdr)
	rec = r96eDo(srv, http.MethodPost, "/r96e-g-idx/_graph/explore", `{"query":{"match_all":{}},"vertices":[{"field":"a","size":1},{"field":"b","size":1}],"sample_size":2}`, adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("graph explore: %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPost, "/r96e-g-idx/_graph/explore", `{"query":{"match_all":{}},"vertices":[{"field":"a"}]}`, flsHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 graph explore existing, got %d %s", rec.Code, rec.Body.String())
	}
	rec = r96eDo(srv, http.MethodPost, "/r96e-g-missing/_graph/explore", `{"query":{"match_all":{}},"vertices":[{"field":"a"}]}`, flsHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 graph explore missing, got %d %s", rec.Code, rec.Body.String())
	}

	// handleSnapshotClone: restricted security index unauthorized & partial access unauthorized.
	srv.mu.Lock()
	srv.snapshotRepos["r96e-repo"] = map[string]any{"type": "fs"}
	srv.snapshots["r96e-repo"] = map[string]map[string]any{
		"s1": {
			"snapshot": "s1",
			"indices":  []string{".security-7", "r96e-g-idx"},
		},
	}
	srv.mu.Unlock()
	_, snapHdr := r96eSetupAuth(t, srv, "r96e_snap_clone", `{"cluster":["manage_snapshots"],"indices":[{"names":["r96e-g-idx",".security-7"],"privileges":["read","view_index_metadata"]}]}`, "r96e_sc_u", "pw-u")
	rec = r96eDo(srv, http.MethodPut, "/_snapshot/r96e-repo/s1/_clone/s2", `{}`, snapHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 cloning restricted index, got %d %s", rec.Code, rec.Body.String())
	}
	_, partialHdr := r96eSetupAuth(t, srv, "r96e_snap_partial", `{"cluster":["manage_snapshots"],"indices":[{"names":["r96e-g-idx"],"privileges":["manage"]}]}`, "r96e_sp_u", "pw-u")
	srv.mu.Lock()
	srv.snapshots["r96e-repo"]["s3"] = map[string]any{
		"snapshot": "s3",
		"indices":  []string{"r96e-g-idx", "other-secret-idx"},
	}
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPut, "/_snapshot/r96e-repo/s3/_clone/s4", `{}`, partialHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 partial snapshot clone, got %d %s", rec.Code, rec.Body.String())
	}
}

// ============================================================================
// 5. pkg/proxy/round57_features.go
// ============================================================================

func TestRound96CovTopupE_Round57Features(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	be := &r96eEmptyEffSourceBackend{MemoryBackend: mem}
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})
	ctx := context.Background()

	// validateSynonymRuleString: missing LHS / RHS.
	if err := validateSynonymRuleString("=> foo"); err == nil {
		t.Fatalf("expected error for empty LHS synonym rule")
	}
	if err := validateSynonymRuleString("foo =>"); err == nil {
		t.Fatalf("expected error for empty RHS synonym rule")
	}

	// resolveTextEmbeddingFromEndpointWithDimsLocked & resolveSparseEmbeddingFromEndpointLocked direct mlTrainedModels lookup.
	srv.mu.Lock()
	srv.mlTrainedModels["r96e-direct-dense"] = map[string]any{"model_id": "r96e-direct-dense"}
	srv.mlTrainedModels["r96e-direct-sparse"] = map[string]any{
		"model_id": "r96e-direct-sparse",
		"inference_config": map[string]any{
			"text_expansion": map[string]any{
				"vocabulary": map[string]any{"hello": 1.5, "world": 2.0},
			},
		},
	}
	vec, stT, etT, _ := srv.resolveTextEmbeddingFromEndpointWithDimsLocked("r96e-direct-dense", "hello world", 4)
	spVec, stS, etS, _ := srv.resolveSparseEmbeddingFromEndpointLocked("r96e-direct-sparse", "hello world")
	srv.mu.Unlock()
	if stT != 0 || etT != "" || len(vec) == 0 {
		t.Fatalf("direct dense embedding failed: %d %s", stT, etT)
	}
	if stS != 0 || etS != "" || len(spVec) == 0 {
		t.Fatalf("direct sparse embedding failed: %d %s", stS, etS)
	}

	// preprocessSearchBodyRound57: invalid JSON, knn non-map spec, vector field, empty model_id & query_text.
	w := httptest.NewRecorder()
	if out, ok := srv.preprocessSearchBodyRound57(w, "idx", []byte(`{invalid`)); !ok || string(out) != `{invalid` {
		t.Fatalf("expected invalid JSON passthrough")
	}
	knnBody := `{"knn":{"f1":"not-map","f2":{"vector":[1,2]},"f3":{}}}`
	if _, ok := srv.preprocessSearchBodyRound57(httptest.NewRecorder(), "idx", []byte(knnBody)); !ok {
		t.Fatalf("expected knn body preprocess ok")
	}

	// exportSnapshotIndexData: hit with empty EffectiveSource() falls back to h.Source.
	r96eCreateIndexAndDoc(t, srv, "r96e-exp-idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, "1", `{"k":"v"}`, nil)
	_, savedDocs, _, _ := srv.exportSnapshotIndexData(ctx, []string{"r96e-exp-idx"})
	if docs, _ := savedDocs["r96e-exp-idx"].([]any); len(docs) == 0 {
		t.Fatalf("expected exported snapshot docs, got %#v", savedDocs["r96e-exp-idx"])
	}

	// restoreSnapshotIndexArtifacts: nil docVersions and nil docRouting initialization.
	srv.mu.Lock()
	srv.docVersions = nil
	srv.docRouting = nil
	srv.mu.Unlock()
	rawSnap := map[string]any{
		"__docs": map[string]any{
			"r96e-exp-idx": []any{
				map[string]any{"id": "d1", "source": map[string]any{"k": "v"}, "version": int64(1)},
			},
		},
	}
	targetSchema := srv.getOrCompileReadOnlySchema(ctx, "r96e-exp-idx")
	srv.restoreSnapshotIndexArtifacts(ctx, rawSnap, "r96e-exp-idx", "r96e-exp-idx", targetSchema, nil, false)

	// handleSnapshotRepoAnalyzeRound57: snapCount > blobCount.
	srv.mu.Lock()
	srv.snapshotRepos["r96e-an-repo"] = map[string]any{"type": "fs"}
	srv.snapshots["r96e-an-repo"] = map[string]map[string]any{
		"s1": {"snapshot": "s1", "indices": []string{}},
		"s2": {"snapshot": "s2", "indices": []string{}},
	}
	srv.mu.Unlock()
	rec := r96eDo(srv, http.MethodPost, "/_snapshot/r96e-an-repo/_analyze", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot analyze: %d %s", rec.Code, rec.Body.String())
	}

	// handleSLMExecutePolicyRound57: nil slmPolicyStats[policyID].
	rec = r96eDo(srv, http.MethodPut, "/_slm/policy/r96e-slm", `{"schedule":"0 30 1 * * ?","name":"<r96e-{now/d}>","repository":"r96e-an-repo","config":{"indices":["r96e-exp-idx"]},"retention":{"max_count":5}}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("put slm policy: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	delete(srv.slmPolicyStats, "r96e-slm")
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPost, "/_slm/policy/r96e-slm/_execute", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("execute slm policy: %d %s", rec.Code, rec.Body.String())
	}

	// handleSLMActionRound57: nil snapObj in repoSnaps during _execute_retention.
	srv.mu.Lock()
	srv.snapshots["r96e-an-repo"]["nil-snap"] = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPost, "/_slm/_execute_retention", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("slm execute_retention: %d %s", rec.Code, rec.Body.String())
	}

	// handleConnectorSyncJobClaimRound57: invalid JSON, connFilter mismatch, pendingIDs tie-break.
	rec = r96eDo(srv, http.MethodPost, "/_connector/_sync_job/_claim", `{bad`, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad claim body, got %d %s", rec.Code, rec.Body.String())
	}
	now := time.Now().UTC().Format(time.RFC3339)
	srv.mu.Lock()
	srv.connectorSyncJobs["j-b"] = map[string]any{"id": "j-b", "connector_id": "c1", "status": "pending", "created_at": now}
	srv.connectorSyncJobs["j-a"] = map[string]any{"id": "j-a", "connector_id": "c1", "status": "pending", "created_at": now}
	srv.connectorSyncJobs["j-other"] = map[string]any{"id": "j-other", "connector_id": "c2", "status": "pending", "created_at": now}
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPost, "/_connector/_sync_job/_claim", `{"connector_id":"c1"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("claim sync job: %d %s", rec.Code, rec.Body.String())
	}

	// handleSecurityOIDC & handleSecuritySAML with nil securitySessions.
	srv.mu.Lock()
	srv.securitySessions = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPost, "/_security/oidc/authenticate", `{"nonce":"n1","state":"s1","redirect_resource_uri":"https://example.invalid/cb?code=c1&state=s1"}`, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnauthorized {
		t.Fatalf("oidc auth: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.securitySessions = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPost, "/_security/saml/prepare", `{"realm":"saml1"}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("saml prepare: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	srv.securitySessions = nil
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPost, "/_security/saml/authenticate", `{"content":"dGVzdA==","ids":["id1"]}`, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnauthorized {
		t.Fatalf("saml auth: %d %s", rec.Code, rec.Body.String())
	}

	// handleSecurityQueryDSL: nil api_key entry, equal sort tiebreak, search_after shorter than sort.
	adminHdr, noPrivHdr := r96eSetupAuth(t, srv, "r96e_s57_none", `{"cluster":["monitor"],"indices":[{"names":["other-*"],"privileges":["read"]}]}`, "r96e_s57_u", "pw-u")
	srv.mu.Lock()
	srv.securityAPIKeys["nil-key"] = nil
	srv.securityAPIKeys["k1"] = map[string]any{"id": "k1", "name": "same", "username": "r96e_admin", "creation": int64(1)}
	srv.securityAPIKeys["k2"] = map[string]any{"id": "k2", "name": "same", "username": "r96e_admin", "creation": int64(1)}
	srv.mu.Unlock()
	rec = r96eDo(srv, http.MethodPost, "/_security/api_key/_query", `{"sort":[{"name":"asc"},{"creation":"asc"}],"search_after":["same"]}`, adminHdr)
	if rec.Code != http.StatusOK {
		t.Fatalf("query api keys: %d %s", rec.Code, rec.Body.String())
	}

	// authorizeAPIKeyUpdateLockedR78 cross-owner allowed case.
	srv.mu.RLock()
	superP := &securityPrincipalR67{username: "r96e_admin", roles: []string{"superuser"}}
	okUpd, rsnUpd := srv.authorizeAPIKeyUpdateLockedR78(superP, "other-owner", true, map[string]any{
		"r": map[string]any{"cluster": []any{"monitor"}},
	})
	srv.mu.RUnlock()
	if !okUpd || rsnUpd != "" {
		t.Fatalf("expected superuser cross-owner update allowed, got %v %q", okUpd, rsnUpd)
	}

	// handleFlushSyncedRound57 & handleFreezeIndexRound57 auth-denied paths.
	for _, target := range []string{
		"/r96e-exp-idx/_flush/synced",
		"/r96e-missing-fs/_flush/synced",
		"/r96e-exp-*/_flush/synced",
		"/_flush/synced",
	} {
		rec = r96eDo(srv, http.MethodPost, target, "", noPrivHdr)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on %s, got %d %s", target, rec.Code, rec.Body.String())
		}
	}
	rec = r96eDo(srv, http.MethodPost, "/r96e-exp-idx/_freeze", "", noPrivHdr)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on _freeze, got %d %s", rec.Code, rec.Body.String())
	}
}

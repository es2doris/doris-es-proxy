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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound71Wave4_MLJobsDatafeedsResultsSnapshotsAndCat(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// Cluster settings for max_model_memory_limit & _ml/info & memory_stats
	doMLParityReq(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"xpack.ml.max_model_memory_limit":"512mb"}}`)
	if code, info, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/info", ``); code != http.StatusOK || info["limits"] == nil {
		t.Fatalf("GET /_ml/info failed: %d %+v", code, info)
	}
	doMLParityReq(t, s, http.MethodHead, "/_ml/info", ``)
	doMLParityReq(t, s, http.MethodGet, "/_ml/memory_stats", ``)
	doMLParityReq(t, s, http.MethodGet, "/_ml/memory/_stats", ``)
	doMLParityReq(t, s, http.MethodGet, "/_ml/memory/doris-fe-1/_stats", ``)
	doMLParityReq(t, s, http.MethodGet, "/_ml/memory/other-node/_stats", ``)

	// Filters CRUD + _update
	doMLParityReq(t, s, http.MethodPut, "/_ml/filters/w4_filt", `{"description":"d1","items":["alpha","beta"]}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/filters/w4_filt/_update", `{"add_items":["gamma"],"remove_items":["beta"],"description":""}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/filters/w4_filt/_update", `{"remove_items":["missing"]}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 removing missing filter item, got %d", code)
	}
	doMLParityReq(t, s, http.MethodGet, "/_ml/filters/w4_filt", ``)
	doMLParityReq(t, s, http.MethodGet, "/_ml/filters", ``)

	// Create source index for preview & datafeeds
	doMLParityReq(t, s, http.MethodPut, "/w4_ml_src", `{"mappings":{"properties":{"time":{"type":"date"},"rt":{"type":"double"},"svc":{"type":"keyword"},"msg":{"type":"text"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/w4_ml_src/_doc/1?refresh=true", `{"time":1700000000000,"rt":12.5,"svc":"api","msg":"err alpha timeout"}`)
	doMLParityReq(t, s, http.MethodPut, "/w4_ml_src/_doc/2?refresh=true", `{"time":1700000300000,"rt":45.0,"svc":"api","msg":"err beta crash"}`)
	doMLParityReq(t, s, http.MethodPut, "/w4_ml_src/_doc/3?refresh=true", `{"time":1700000600000,"rt":15.0,"svc":"web","msg":"ok response"}`)

	// Job validation & estimation endpoints
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/_validate/detector", `{"function":"max","field_name":"rt","by_field_name":"svc"}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/w4_bad_job", `{"analysis_config":{"bucket_span":"1h","detectors":[{"function":"max","field_name":"rt","custom_rules":[{"actions":["skip_result"],"scope":{"svc":{"filter_id":"no_such_filter"}}}]}]},"data_description":{"time_field":"time"}}`)

	// Create valid job + second lazy-open job
	code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/w4_job1", `{
		"groups": ["w4_grp"],
		"analysis_config": {
			"bucket_span": "5m",
			"categorization_field_name": "msg",
			"influencers": ["svc"],
			"detectors": [{"function": "high_mean", "field_name": "rt", "by_field_name": "svc", "custom_rules": [{"actions": ["skip_result"], "scope": {"svc": {"filter_id": "w4_filt"}}}]}]
		},
		"analysis_limits": {"model_memory_limit": "256mb"},
		"data_description": {"time_field": "time", "time_format": "epoch_ms"}
	}`)
	if code != http.StatusOK {
		t.Fatalf("PUT w4_job1 failed: %d", code)
	}
	// Reset max limit so w4_job1 opens normally, and test lazy opening when limit > 2GB
	doMLParityReq(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"xpack.ml.max_model_memory_limit":null}}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/w4_lazy_job", `{
		"allow_lazy_open": true,
		"analysis_config": {"bucket_span": "5m", "detectors": [{"function": "count"}]},
		"analysis_limits": {"model_memory_limit": "3gb"},
		"data_description": {"time_field": "time"}
	}`)
	if code, lazyResp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_lazy_job/_open", ``); code != http.StatusOK || lazyResp["node"] != "" {
		t.Fatalf("expected lazy open with empty node, got %d %+v", code, lazyResp)
	}

	// Open w4_job1, post NDJSON data, flush with skip_time, forecast, and close
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/_open", ``); code != http.StatusOK {
		t.Fatalf("open w4_job1 failed: %d", code)
	}
	ndjsonData := "{\"time\":1700000000000,\"rt\":10.0,\"svc\":\"api\",\"msg\":\"hello world\"}\n" +
		"{\"time\":1700000300000,\"rt\":95.0,\"svc\":\"api\",\"msg\":\"timeout failure\"}\n" +
		"{\"time\":1700000600000,\"rt\":12.0,\"svc\":\"web\",\"msg\":\"healthy check\"}\n"
	if code, pdResp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/_data", ndjsonData); code != http.StatusOK || pdResp["processed_record_count"] == nil {
		t.Fatalf("post_data failed: %d %+v", code, pdResp)
	}
	// Invalid reset_start & bad date record
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/_data?reset_start=not_a_date", ndjsonData)
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/_flush?skip_time=1700000600000", `{}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/_flush", `{}`)
	if code, fcResp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/_forecast", `{"duration":"1h","expires_in":"1d","max_model_memory":"10mb"}`); code != http.StatusOK || fcResp["forecast_id"] == nil {
		t.Fatalf("forecast failed: %d %+v", code, fcResp)
	}
	for _, badFC := range []string{`{"duration":"-5m"}`, `{"duration":"4000d"}`, `{"expires_in":"-1s"}`, `{"max_model_memory":"600mb"}`} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/_forecast", badFC); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad forecast %s, got %d", badFC, code)
		}
	}

	// Results routes: buckets, single bucket by ts, overall_buckets, records, influencers, categories
	s.mu.Lock()
	jobObj := s.mlJobs["w4_job1"]
	jobObj["_buckets"] = map[string]any{
		"1700000000000": map[string]any{"job_id": "w4_job1", "result_type": "bucket", "timestamp": int64(1700000000000), "anomaly_score": 82.0, "is_interim": false},
		"1700000300000": map[string]any{"job_id": "w4_job1", "result_type": "bucket", "timestamp": int64(1700000300000), "anomaly_score": 5.0, "is_interim": true},
	}
	jobObj["_snapshots"] = map[string]any{
		"snap1": map[string]any{"snapshot_id": "snap1", "job_id": "w4_job1", "description": "auto", "timestamp": int64(1700000000000)},
		"snap2": map[string]any{"snapshot_id": "snap2", "job_id": "w4_job1", "description": "corrupt"},
	}
	s.mu.Unlock()
	_ = indexMLDocument(s, ".ml-anomalies-shared", "w4_rec1", map[string]any{"job_id": "w4_job1", "result_type": "record", "timestamp": int64(1700000000000), "record_score": 82.0})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "w4_inf1", map[string]any{"job_id": "w4_job1", "result_type": "influencer", "timestamp": int64(1700000000000), "influencer_score": 77.0, "influencer_field_name": "svc", "influencer_field_value": "api"})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "w4_cat1", map[string]any{"job_id": "w4_job1", "result_type": "category", "category_id": 1, "partition_field_value": "api"})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "w4_bkt1", map[string]any{"job_id": "w4_job1", "result_type": "bucket", "timestamp": int64(1700000000000), "anomaly_score": 82.0})

	for _, resPath := range []string{
		"/_ml/anomaly_detectors/w4_job1/results/buckets?start=1699999000000&end=1800000000000&exclude_interim=true&anomaly_score=10&sort=anomaly_score&desc=true",
		"/_ml/anomaly_detectors/w4_job1/results/buckets/1700000000000",
		"/_ml/anomaly_detectors/_all/results/overall_buckets?bucket_span=2h&top_n=1&overall_score=0&exclude_interim=true",
		"/_ml/anomaly_detectors/w4_job1/results/records?record_score=10&sort=record_score&desc=false&exclude_interim=true",
		"/_ml/anomaly_detectors/w4_job1/results/influencers?influencer_score=10&sort=influencer_score&desc=false&exclude_interim=true",
		"/_ml/anomaly_detectors/w4_job1/results/categories?partition_field_value=api",
		"/_ml/anomaly_detectors/w4_job1/results/categories/1",
	} {
		if code, resp, _ := doMLParityReq(t, s, http.MethodGet, resPath, ``); code != http.StatusOK {
			t.Fatalf("GET %s failed: %d %+v", resPath, code, resp)
		}
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/_all/results/overall_buckets?bucket_span=1s", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when overall_buckets bucket_span < job span, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/w4_job1/results/categories/1?from=0&size=1", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for paginated category id lookup, got %d", code)
	}

	// Model snapshots GET, _update, _revert, _upgrade, _upgrade/_stats, HEAD, DELETE
	doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/w4_job1/model_snapshots", ``)
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/model_snapshots/snap1/_update", `{"description":"updated","retain":true}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/model_snapshots/snap1/_revert", `{}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/model_snapshots/snap1/_upgrade", `{}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/model_snapshots/snap2/_upgrade", `{}`)
	doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/w4_job1/model_snapshots/_all/_upgrade/_stats", ``)
	doMLParityReq(t, s, http.MethodHead, "/_ml/anomaly_detectors/w4_job1/model_snapshots/snap1/_upgrade/_stats", ``)
	doMLParityReq(t, s, http.MethodDelete, "/_ml/anomaly_detectors/w4_job1/model_snapshots/snap2", ``)

	// Datafeeds PUT, _update, _preview (with runtime_mappings & agg), _start, _stop, _stats, GET, DELETE
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/datafeeds/w4_df1", `{
		"job_id": "w4_job1",
		"indices": ["w4_ml_src"],
		"aggregations": {"bucket": {"date_histogram": {"field": "time", "fixed_interval": "5m"}, "aggs": {"avg_rt": {"avg": {"field": "rt"}}, "min_rt": {"min": {"field": "rt"}}, "max_rt": {"max": {"field": "rt"}}, "sum_rt": {"sum": {"field": "rt"}}, "card_svc": {"cardinality": {"field": "svc"}}}}}
	}`); code != http.StatusOK {
		t.Fatalf("PUT w4_df1 failed: %d", code)
	}
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/w4_df1/_update?ignore_throttled=true&allow_no_indices=true&ignore_unavailable=true&expand_wildcards=open", `{
		"indexes": ["w4_ml_src"],
		"max_empty_searches": -1,
		"indices_options": {"allow_no_indices": true}
	}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/w4_df1/_preview", `{}`)
	doMLParityReq(t, s, http.MethodHead, "/_ml/datafeeds/w4_df1/_preview", ``)
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/_preview", `{
		"datafeed_config": {"indices": ["w4_ml_src"], "runtime_mappings": {"rt2": {"type": "double", "script": {"source": "emit(doc['rt'].value * 2)"}}}}
	}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/_preview", `{
		"datafeed_config": {"indices": ["missing_df_idx"]}
	}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 preview missing index, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/w4_df1/_start", `{}`)
	doMLParityReq(t, s, http.MethodGet, "/_ml/datafeeds/w4_df1/_stats", ``)
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/w4_df1/_stop", `{}`)

	// Direct ML helper coverage (date math, time format, flatten, agg preview)
	for _, expr := range []string{"now-1h/h", "now+2d/d", "now-7d/y", "now/s", "now/m"} {
		if _, err := evalMLDateMathNow(expr); err != nil {
			t.Fatalf("evalMLDateMathNow(%q) failed: %v", expr, err)
		}
	}
	for _, bad := range []string{"+/", "+1x", "abc"} {
		if _, err := applyMLDateMathOps(1700000000000, bad); err == nil {
			t.Fatalf("expected error for bad date math %q", bad)
		}
	}
	_, _ = parseMLRecordTimeWithFormat(float64(1700000000), "epoch")
	_, _ = parseMLRecordTimeWithFormat(int64(1700000000), "epoch")
	_, _ = parseMLRecordTimeWithFormat(1700000000, "epoch")
	_ = evaluateMLPreviewAggsDirect(s, "w4_ml_src", httptest.NewRequest(http.MethodPost, "/_ml/datafeeds/_preview", nil), map[string]any{"match_all": map[string]any{}}, map[string]any{
		"h": map[string]any{"histogram": map[string]any{"field": "rt", "interval": 20}},
		"t": map[string]any{"terms": map[string]any{"field": "svc"}},
		"m": map[string]any{"max": map[string]any{"field": "rt"}},
		"n": map[string]any{"min": map[string]any{"field": "rt"}},
		"s": map[string]any{"sum": map[string]any{"field": "rt"}},
		"a": map[string]any{"avg": map[string]any{"field": "rt"}},
		"c": map[string]any{"cardinality": map[string]any{"field": "svc"}},
	}, nil, "time", "", "cnt")
	var flatOut []map[string]any
	flattenMLPreviewAggBuckets(map[string]any{
		"ts": map[string]any{
			"buckets": []any{
				map[string]any{"key": int64(1000), "key_as_string": "1970-01-01", "doc_count": 3, "m": map[string]any{"value": 9.5}},
			},
		},
	}, map[string]any{}, "time", "cnt", &flatOut)

	// Calendars & Events
	doMLParityReq(t, s, http.MethodPut, "/_ml/calendars/w4_cal", `{"description":"maint"}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/calendars/w4_cal/jobs/w4_job1", ``)
	doMLParityReq(t, s, http.MethodPost, "/_ml/calendars/w4_cal/events", `{"events":[{"description":"deploy","start_time":1700000000000,"end_time":1700003600000}]}`)
	doMLParityReq(t, s, http.MethodGet, "/_ml/calendars/_all/events?job_id=w4_job1&start=1699999000000&end=1800000000000", ``)
	if code, _, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/calendars/w4_cal/events?job_id=w4_job1", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 when job_id specified on concrete calendar, got %d", code)
	}

	// Data frame analytics PUT + _start + _stats + _stop + error paths
	doMLParityReq(t, s, http.MethodPut, "/_ml/data_frame/analytics/w4_dfa", `{
		"source": {"index": ["w4_ml_src"], "_source": {"includes": ["rt", "svc"], "excludes": ["msg"]}},
		"dest": {"index": "w4_ml_dest"},
		"analyzed_fields": {"includes": ["rt"], "excludes": ["msg"]},
		"analysis": {"outlier_detection": {"n_neighbors": 2, "outlier_fraction": 0.1, "feature_influence_threshold": 0.5}}
	}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4_dfa/_start", `{}`)
	doMLParityReq(t, s, http.MethodGet, "/_ml/data_frame/analytics/w4_dfa/_stats", ``)
	doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/analytics/w4_dfa/_stop", `{}`)
	for _, badDFA := range []string{
		`{"id":"other","source":{"index":"w4_ml_src"},"dest":{"index":"w4_d2"},"analysis":{"outlier_detection":{}}}`,
		`{"bad_top":1,"source":{"index":"w4_ml_src"},"dest":{"index":"w4_d2"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":""},"dest":{"index":"w4_d2"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"w4_ml_src"},"dest":{"index":"UPPER"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"w4_ml_src"},"dest":{"index":"w4_ml_src"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"w4_ml_src","_source":{"excludes":["rt"]}},"dest":{"index":"w4_d2"},"analyzed_fields":["rt"],"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"w4_ml_src"},"dest":{"index":"w4_d2"},"analysis":{"outlier_detection":{"n_neighbors":0}}}`,
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/data_frame/analytics/w4_dfa_bad", badDFA); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid DFA %s, got %d", badDFA, code)
		}
	}

	// Trained models: fill_mask validation, ensemble, stats, alias, GET flags
	doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/w4_tm_ens", `{
		"tags": ["nlp"],
		"inference_config": {"regression": {"num_top_feature_importance_values": 1}},
		"definition": {"trained_model": {"ensemble": {"feature_names": ["f1"], "target_type": "regression", "trained_models": [{"tree": {"feature_names": ["f1"], "target_type": "regression", "tree_structure": [{"node_index": 0, "split_feature": 0, "threshold": 0.5, "left_child": 1, "right_child": 2}, {"node_index": 1, "leaf_value": 1.0}, {"node_index": 2, "leaf_value": 2.0}]}}]}}}
	}`)
	doMLParityReq(t, s, http.MethodGet, "/_ml/trained_models/w4_tm_ens?include=definition&decompress_definition=true&tags=nlp", ``)
	doMLParityReq(t, s, http.MethodGet, "/_ml/trained_models/_all?exclude_generated=true&include=definition", ``)
	doMLParityReq(t, s, http.MethodGet, "/_ml/trained_models/_stats", ``)
	doMLParityReq(t, s, http.MethodPost, "/_ml/trained_models/w4_tm_ens/deployment/_start", `{}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/trained_models/w4_tm_ens/_infer", `{"docs":[{"f1":0.9}]}`)
	doMLParityReq(t, s, http.MethodGet, "/_ml/trained_models/_stats", ``)
	for _, badTM := range []string{
		`{"inference_config":{"fill_mask":{"tokenization":{"roberta":{}},"mask_token":"[MASK]"}}}`,
		`{"inference_config":{"fill_mask":{"tokenization":{"bert":{}},"mask_token":"<mask>"}}}`,
		`{"inference_config":{"text_embedding":{"vocabulary":{"x":1}}}}`,
		`{"defer_definition_decompression":true,"compressed_definition":"abc"}`,
		`{"inference_config":{"classification":{}},"definition":{"trained_model":{"tree":{"feature_names":["f1"],"target_type":"regression","tree_structure":[{"node_index":0,"leaf_value":1.0}]}}}}`,
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/w4_tm_bad", badTM); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid TM %s, got %d", badTM, code)
		}
	}

	// _cat/ml_* endpoints with short column aliases
	for _, cp := range []string{
		"/_cat/ml_anomaly_detectors?v=true&h=id,state,opened_time,data.processed_records",
		"/_cat/ml_jobs?format=json",
		"/_cat/ml_datafeeds?v=true",
		"/_cat/ml_trained_models?v=true",
		"/_cat/ml_data_frame_analytics?v=true",
		"/_cat/ml/anomaly_detectors?v=true",
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodGet, cp, ``); code != http.StatusOK {
			t.Fatalf("GET %s failed: %d", cp, code)
		}
	}

	// Cleanup
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/w4_df1/_stop", `{}`)
	doMLParityReq(t, s, http.MethodDelete, "/_ml/datafeeds/w4_df1", ``)
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/w4_job1/_close?allow_no_match=false", `{}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/no_such_job/_close?allow_no_match=bad", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad allow_no_match on _close, got %d", code)
	}
	doMLParityReq(t, s, http.MethodDelete, "/_ml/calendars/w4_cal/jobs/w4_job1", ``)
	doMLParityReq(t, s, http.MethodDelete, "/_ml/calendars/w4_cal", ``)
	doMLParityReq(t, s, http.MethodDelete, "/_ml/filters/w4_filt", ``)
	doMLParityReq(t, s, http.MethodDelete, "/_ml/data_frame/analytics/w4_dfa", ``)
	doMLParityReq(t, s, http.MethodPost, "/_ml/trained_models/w4_tm_ens/deployment/_stop", `{}`)
	doMLParityReq(t, s, http.MethodDelete, "/_ml/trained_models/w4_tm_ens", ``)
	doMLParityReq(t, s, http.MethodDelete, "/_ml/anomaly_detectors/w4_job1?force=true", ``)
}

func TestRound71Wave4_OpenSearchMLSearchAggsReindexBulk(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// 1. OpenSearch Search Pipelines & ISM conflict/lifecycle branches (round71_opensearch_wire.go)
	doMLParityReq(t, s, http.MethodPut, "/_search/pipeline/w4_sp", `{
		"request_processors": [
			{"filter_query": {"query": {"term": {"status": "ok"}}}},
			{"rename_field": {"field": "old_f", "target_field": "new_f"}}
		],
		"response_processors": [
			{"rename_field": {"field": "src_f", "target_field": "dst_f"}}
		]
	}`)
	reqOut := applySearchPipelineRequestProcessorsR71(s.getSearchPipelineCopyR71("w4_sp"), []byte(`{"query":{"term":{"old_f":"v"}},"_source":["old_f"]}`))
	if !strings.Contains(string(reqOut), `"new_f"`) {
		t.Fatalf("expected renamed field in request pipeline, got %s", string(reqOut))
	}
	respMap := map[string]any{
		"hits": map[string]any{
			"hits": []any{map[string]any{"_id": "1", "_source": map[string]any{"src_f": "val"}}},
		},
	}
	applySearchPipelineResponseProcessorsWithBodyR75([]any{map[string]any{"rename_field": map[string]any{"field": "src_f", "target_field": "dst_f"}}}, nil, respMap)

	// ISM Policy version conflicts & explain/delete
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_plugins/_ism/policies/w4_ism?if_seq_no=1", `{"policy":{"description":"d"}}`); code != http.StatusConflict {
		t.Fatalf("expected 409 on missing policy with if_seq_no, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPut, "/_plugins/_ism/policies/w4_ism", `{"policy":{"description":"d","default_state":"hot","states":[{"name":"hot","actions":[],"transitions":[]}]}}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_plugins/_ism/policies/w4_ism?if_seq_no=99", `{"policy":{"description":"d2"}}`); code != http.StatusConflict {
		t.Fatalf("expected 409 on wrong if_seq_no, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_plugins/_ism/policies/w4_ism?if_primary_term=99", `{"policy":{"description":"d2"}}`); code != http.StatusConflict {
		t.Fatalf("expected 409 on wrong if_primary_term, got %d", code)
	}
	doMLParityReq(t, s, http.MethodGet, "/_plugins/_ism/policies", ``)
	doMLParityReq(t, s, http.MethodGet, "/_plugins/_ism/policies/w4_ism", ``)
	doMLParityReq(t, s, http.MethodDelete, "/_plugins/_ism/policies/w4_ism", ``)

	// 2. ML Search Deprecation, Pipeline Aggs, LTR Rescore, FIS Profile (round71_ml_search_aggs.go)
	doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/w4_ltr_m", `{
		"inference_config": {"learning_to_rank": {"feature_extractors": [{"query_extractor": {"feature_name": "f_match", "query": {"term": {"tag": "go"}}}}]}},
		"definition": {"trained_model": {"tree": {"feature_names": ["f_match"], "target_type": "regression", "tree_structure": [{"node_index": 0, "split_feature": 0, "threshold": 0.5, "left_child": 1, "right_child": 2}, {"node_index": 1, "leaf_value": 2.0}, {"node_index": 2, "leaf_value": 5.0}]}}}
	}`)
	idxSc := schema.CompileIndexSchema("es_db", "w4_ltr_idx", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"tag": {Type: "keyword"}}})
	ltrHits := []HitRow{{Index: "w4_ltr_idx", ID: "1", Source: []byte(`{"tag":"go"}`), Score: 1.0, Schema: idxSc}}
	s.applyLTRRescoreWindowR71(esast.RescoreSpec{LearningToRank: &esast.LearningToRankRescoreSpec{ModelID: "w4_ltr_m"}}, ltrHits, 1, map[string]*schema.IndexSchema{"w4_ltr_idx": idxSc}, idxSc)
	if ltrHits[0].Score == 0 {
		t.Fatalf("expected non-zero LTR rescore score")
	}
	var srML esast.SearchRequest
	_ = json.Unmarshal([]byte(`{
		"query": {"text_expansion": {"ml_f": {"model_id": "m1", "model_text": "q"}}},
		"aggs": {
			"h": {"histogram": {"field": "n", "interval": 1}, "aggs": {"c": {"avg": {"field": "v"}}}},
			"corr": {"bucket_correlation": {"buckets_path": "h>_count", "function": {"count_correlation": {"indicator": {"expectations": [1.0, 2.0, 3.0], "doc_count": 6.0}}}}},
			"ks": {"bucket_count_ks_test": {"buckets_path": "h>_count"}},
			"cp": {"change_point": {"buckets_path": "h>c"}}
		}
	}`), &srML)
	if warns := collectMLSearchDeprecationWarningsR71(&srML); len(warns) == 0 {
		t.Fatal("expected text_expansion deprecation warning")
	}
	if msg := validateBucketsPathExistsR71(srML.Aggs, "missing>x"); msg == "" {
		t.Fatal("expected missing buckets_path error")
	}
	if msg := validateMLPipelineAggsR71("corr", srML.Aggs["corr"], srML.Aggs); msg != "" {
		t.Fatalf("unexpected pipeline agg error: %s", msg)
	}
	aggsOutML := map[string]any{
		"h": map[string]any{
			"buckets": []any{
				map[string]any{"key": 0, "doc_count": 1, "c": map[string]any{"value": 10.0}},
				map[string]any{"key": 1, "doc_count": 2, "c": map[string]any{"value": 20.0}},
				map[string]any{"key": 2, "doc_count": 3, "c": map[string]any{"value": 30.0}},
			},
		},
	}
	evaluateMLSiblingPipelineAggsR71(srML.Aggs, aggsOutML)
	if _, _, err := s.validateTSDBAndLTRConstraintsR71(nil, "w4_ltr_idx", &esast.SearchRequest{Rescore: esast.RescoreSlice{{LearningToRank: &esast.LearningToRankRescoreSpec{ModelID: "missing_ltr"}}}}); err == "" {
		t.Fatal("expected missing trained model error")
	}
	fisObj := map[string]any{}
	attachFISProfileToAggObjectR71("fis", "", map[string][]AggRow{
		"fis.__fis_profile": {{BucketKey: "__FIS_PROFILE__", DocCount: 10, Weight: 4}},
	}, fisObj)
	if fisObj["profile"] == nil {
		t.Fatal("expected attached FIS profile")
	}

	// 3. Reindex auto-create target & Bulk update paths (reindex.go + doc_crud_bulk.go)
	doMLParityReq(t, s, http.MethodPut, "/w4_reidx_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/w4_reidx_src/_doc/1?refresh=true", `{"k":"a","n":1}`)
	if code, rResp, _ := doMLParityReq(t, s, http.MethodPost, "/_reindex?wait_for_completion=true", `{"source":{"index":"w4_reidx_src"},"dest":{"index":"w4_reidx_auto_dst","op_type":"create"}}`); code != http.StatusOK || rResp["created"] != float64(1) {
		t.Fatalf("expected auto-created reindex to create 1 doc, got %d %+v", code, rResp)
	}
	bulkBody := "{\"update\":{\"_index\":\"w4_reidx_src\",\"_id\":\"1\"}}\n{\"script\":{\"source\":\"ctx.op = 'create';\"}}\n" +
		"{\"update\":{\"_index\":\"w4_reidx_src\",\"_id\":\"2\"}}\n{\"doc\":{\"k\":\"b\",\"n\":2},\"doc_as_upsert\":true}\n"
	reqB := httptest.NewRequest(http.MethodPost, "/_bulk", strings.NewReader(bulkBody))
	reqB.Header.Set("Content-Type", "application/x-ndjson")
	recB := httptest.NewRecorder()
	s.Handler().ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK || !strings.Contains(recB.Body.String(), "illegal_argument_exception") {
		t.Fatalf("expected 400 item + created item in bulk, got %d %s", recB.Code, recB.Body.String())
	}

	// Reindex error branches: closed dest & data stream without op_type=create
	doMLParityReq(t, s, http.MethodPut, "/w4_reidx_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	doMLParityReq(t, s, http.MethodPost, "/w4_reidx_closed/_close", ``)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_reindex?wait_for_completion=true", `{"source":{"index":"w4_reidx_src"},"dest":{"index":"w4_reidx_closed"}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 reindexing into closed index, got %d", code)
	}
}

func TestRound71Wave4_SearchJoiningPipelineSliceAndCatEdges(t *testing.T) {
	t.Parallel()
	// Joining & inner_hits & empty agg meta helpers (round62_search_aggs_runtime.go)
	qWrap := func(sub esast.Query) *esast.Query {
		return &esast.Query{
			Bool: &esast.BoolQuery{
				Must:    []esast.Query{sub},
				Filter:  []esast.Query{{ConstantScore: &esast.ConstantScoreQuery{Filter: sub}}},
				Should:  []esast.Query{{FunctionScore: &esast.FunctionScoreQuery{Query: &sub}}},
				MustNot: []esast.Query{{ScriptScore: &esast.ScriptScoreQuery{Query: &sub}}},
			},
		}
	}
	joinQ := qWrap(esast.Query{HasChild: &esast.HasChildQuery{InnerHits: &esast.InnerHitsSpec{Name: "hc"}, Query: esast.Query{MatchAll: map[string]any{}}}})
	if !hasJoiningQueryInSearchRequestR62Search(&esast.SearchRequest{Query: joinQ}) {
		t.Fatal("expected hasJoiningQueryInSearchRequestR62Search=true")
	}
	if !searchReqHasInnerHitsR62Search(&esast.SearchRequest{Query: joinQ}) {
		t.Fatal("expected searchReqHasInnerHitsR62Search=true")
	}
	_ = queryContainsInnerHitsR62Search(&esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{HasParent: &esast.HasParentQuery{InnerHits: &esast.InnerHitsSpec{}}}}}})
	_ = queryContainsJoiningR62Search(&esast.Query{Boosting: &esast.BoostingQuery{Positive: esast.Query{ParentID: &esast.ParentIDQuery{Type: "c", ID: "1"}}}})

	aggsOut := map[string]any{
		"t1": map[string]any{"buckets": []map[string]any{{"key": "a", "sub": map[string]any{"value": 1}}}},
		"t2": map[string]any{"buckets": []any{map[string]any{"key": "b", "sub": map[string]any{"value": 2}}}},
		"t3": map[string]any{"buckets": map[string]any{"k": map[string]any{"sub": map[string]any{"value": 3}}}},
	}
	aggSpecs := map[string]esast.AggSpec{
		"t1": {Meta: map[string]any{"m": 1}, Aggs: map[string]esast.AggSpec{"sub": {Meta: map[string]any{"s": 1}}}},
		"t2": {Meta: map[string]any{"m": 2}, Aggs: map[string]esast.AggSpec{"sub": {Meta: map[string]any{"s": 2}}}},
		"t3": {Meta: map[string]any{"m": 3}, Aggs: map[string]esast.AggSpec{"sub": {Meta: map[string]any{"s": 3}}}},
	}
	attachEmptyAggMetasR62Search(aggsOut, aggSpecs)

	// Slice validation & JSON key ordering (round61_tasks_ingest.go)
	for _, sl := range []any{
		"bad",
		map[string]any{"unknown": 1},
		map[string]any{"id": "x", "max": 2},
		map[string]any{"id": 0, "max": 1},
		map[string]any{"id": 3, "max": 2},
	} {
		if st, _, _ := validateManualSliceObjectRound61(sl, 1, false); st != http.StatusBadRequest {
			t.Fatalf("expected 400 for manual slice %#v, got %d", sl, st)
		}
	}
	if st, _, _ := validateManualSliceObjectRound61(map[string]any{"id": 0, "max": 2}, 2, false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 when slices and slice both set")
	}
	if st, _, _ := validateManualSliceObjectRound61(map[string]any{"id": 0, "max": 2}, 1, false); st != 0 {
		t.Fatalf("expected 0 for valid manual slice, got %d", st)
	}
	_ = extractNestedJSONObjectKeysOrderedRound62([]byte(`{"other":1,"source":{"query":{"z":1,"a":2}}}`), "source", "query")

	// Pipeline re-evaluation tree with percentiles + moving_fn (round61_server_search.go)
	zeroShift := 0
	pipeSpecs := map[string]esast.AggSpec{
		"dh": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day"},
			Aggs: map[string]esast.AggSpec{
				"p":  {Percentiles: &esast.PercentilesAggSpec{Field: "v"}},
				"mf": {MovingFn: &esast.MovingAvgAggSpec{BucketsPath: "p.50.0", Window: 2, Shift: &zeroShift, GapPolicy: "insert_zeros", Script: "MovingFunctions.sum(values)"}},
			},
		},
	}
	pipeOut := map[string]any{
		"dh": map[string]any{
			"buckets": []any{
				map[string]any{"key": 1, "p": map[string]any{"values": map[string]any{"50.0": 10.0}}},
				map[string]any{"key": 2, "p": map[string]any{"values": map[string]any{"50.0": 20.0}}},
			},
		},
	}
	_ = reEvaluatePipelineAggsTreeR61Search(pipeSpecs, pipeOut)
}

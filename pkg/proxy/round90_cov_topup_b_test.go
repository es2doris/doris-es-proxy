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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r90bNewServer(t *testing.T, db string) (*Server, http.Handler, *MemoryBackend) {
	t.Helper()
	mem := NewMemoryBackend(false)
	srv := NewServer(db, mem, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv, srv.Handler(), mem
}

func r90bReq(t *testing.T, h http.Handler, method, target, body, user, pass string) (int, string) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func r90bSetupAuth(t *testing.T, srv *Server, h http.Handler) {
	t.Helper()
	srv.mu.Lock()
	srv.securityUsers["elastic"] = map[string]any{
		"username":          "elastic",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Admin90b!"),
	}
	srv.mu.Unlock()
	code, body := r90bReq(t, h, http.MethodPut, "/_security/role/r90b_limited",
		`{"indices":[{"names":["r90b_allowed*"],"privileges":["read","write","view_index_metadata","manage"]}]}`,
		"elastic", "Admin90b!")
	if code != http.StatusOK {
		t.Fatalf("create role failed: %d %s", code, body)
	}
	code, body = r90bReq(t, h, http.MethodPut, "/_security/user/r90b_user",
		`{"password":"User90b!","roles":["r90b_limited"]}`,
		"elastic", "Admin90b!")
	if code != http.StatusOK {
		t.Fatalf("create user failed: %d %s", code, body)
	}
}

type r90bErrReader struct{ err error }

func (e r90bErrReader) Read([]byte) (int, error) { return 0, e.err }

func TestRound90CovTopupB_AggsResponse(t *testing.T) {
	t.Parallel()

	t.Run("child_pipeline_derivative_unit_and_moving_fn_null", func(t *testing.T) {
		t.Parallel()
		buckets := []map[string]any{
			{"key": float64(1000), "doc_count": int64(1), "s": map[string]any{"value": float64(10)}},
			{"key": float64(3000), "doc_count": int64(1), "s": map[string]any{"value": float64(30)}},
			{"key": float64(5000), "doc_count": int64(1), "s": map[string]any{"value": float64(50)}},
		}
		subAggs := map[string]esast.AggSpec{
			"s": {Sum: &esast.MetricAggSpec{Field: "v"}},
			"d_dur": {Derivative: &esast.PipelineAggSpec{
				BucketsPath: "s",
				Unit:        "1s",
				Format:      "0.00",
			}},
			"d_num": {Derivative: &esast.PipelineAggSpec{
				BucketsPath: "s",
				Unit:        "1000",
				Format:      "0.0",
			}},
			"mf_null": {MovingFn: &esast.MovingAvgAggSpec{
				BucketsPath: "s",
				Window:      2,
				Script:      "return null",
			}},
		}
		out := evaluateChildPipelineAggsWithoutBucketSort(buckets, subAggs)
		if len(out) != 3 {
			t.Fatalf("expected 3 buckets, got %d", len(out))
		}
		dDur, ok := out[1]["d_dur"].(map[string]any)
		if !ok || dDur["normalized_value"] == nil || dDur["normalized_value_as_string"] == nil {
			t.Fatalf("expected normalized derivative with unit=1s and format, got %#v", out[1]["d_dur"])
		}
		dNum, ok := out[1]["d_num"].(map[string]any)
		if !ok || dNum["normalized_value"] == nil {
			t.Fatalf("expected normalized derivative with numeric unit, got %#v", out[1]["d_num"])
		}
		if mf, ok := out[2]["mf_null"].(map[string]any); !ok || mf["value"] != nil {
			t.Fatalf("expected moving_fn returning null to emit nil value, got %#v", out[2]["mf_null"])
		}
	})

	t.Run("validate_pipeline_aggs_and_top_hits_named_query", func(t *testing.T) {
		t.Parallel()
		errMsg := validatePipelineAggs(map[string]esast.AggSpec{
			"f": {
				Filters: &esast.FiltersAggSpec{
					Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}},
				},
				Aggs: map[string]esast.AggSpec{
					"sub": {Terms: &esast.TermsAggSpec{Field: "k"}},
				},
			},
			"p1": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "f.a.missing_leaf"}},
			"p2": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "f.unknown.sub"}},
			"p3": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "f.a"}},
		})
		if errMsg == "" {
			t.Fatal("expected pipeline agg validation error")
		}

		// Multi-bucket child agg referencing nested sub-agg with non-matching leaf (2732-2736).
		errMsg2 := validatePipelineAggs(map[string]esast.AggSpec{
			"f": {
				Filters: &esast.FiltersAggSpec{
					Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}},
				},
				Aggs: map[string]esast.AggSpec{
					"t": {Terms: &esast.TermsAggSpec{Field: "k"}},
				},
			},
			"p": {SumBucket: &esast.PipelineAggSpec{BucketsPath: "f.t"}},
		})
		if errMsg2 == "" {
			t.Fatal("expected pipeline agg validation error for bucket target")
		}

		// buildTopHitsList with matched_queries and empty/non-JSON source (6102-6110).
		sc := schema.CompileIndexSchema("es_r90b_agg2", "idx", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"tag": {Type: "keyword"},
			},
		})
		sz1 := 2
		namedQ := &esast.Query{
			Term: map[string]esast.TermEntry{"tag": {Value: "a", Name: "nq1"}},
			Name: "nq1",
		}
		h := HitRow{ID: "doc1", Index: "idx", Source: json.RawMessage(`{"tag":"a"}`), Schema: sc, Query: namedQ}
		hEmpty := HitRow{ID: "doc2", Index: "idx", Source: nil, Schema: sc, Query: namedQ}
		lookup := func(id string) *HitRow {
			switch id {
			case "doc1":
				return &h
			case "doc2":
				return &hEmpty
			default:
				return nil
			}
		}
		th := buildTopHitsList(
			"idx",
			[]AggRow{{BucketKey: "doc1"}, {BucketKey: "doc2"}},
			&esast.TopHitsAggSpec{Size: &sz1, Fields: []esast.FieldRequestSpec{{Field: "tag"}}},
			lookup,
		)
		if len(th) != 2 {
			t.Fatalf("expected 2 top_hits, got %d", len(th))
		}
	})
}

func TestRound90CovTopupB_DocCrudBulk(t *testing.T) {
	t.Parallel()

	t.Run("put_doc_mget_and_by_query_validation_errors", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r90bNewServer(t, "es_r90b_dcb_val")

		// Create index + close index for closed by_query validation (2465-2468, 3430-3433).
		code, body := r90bReq(t, h, http.MethodPut, "/r90b_closed",
			`{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create closed idx failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPost, "/r90b_closed/_close", "", "", "")
		if code != http.StatusOK {
			t.Fatalf("close idx failed: %d %s", code, body)
		}

		// handleUpdateByQuery validation errors (2392-2395, 2412-2416, 2465-2468, 2536-2539).
		for _, tc := range []struct {
			path string
			body string
		}{
			{"/r90b_closed/_update_by_query?slices=0", `{"query":{"match_all":{}}}`},
			{"/r90b_closed/_update_by_query?conflicts=bogus", `{"query":{"match_all":{}}}`},
			{"/r90b_closed/_update_by_query", `{"query":{"match_all":{}}}`},
			{"/r90b_closed/_update_by_query?max_docs=1&slices=2", `{"query":{"match_all":{}}}`},
		} {
			c, b := r90bReq(t, h, http.MethodPost, tc.path, tc.body, "", "")
			if c != http.StatusBadRequest {
				t.Fatalf("ubq %s expected 400, got %d %s", tc.path, c, b)
			}
		}

		// handleDeleteByQuery validation errors (3361-3364, 3381-3385, 3430-3433, 3486-3489).
		for _, tc := range []struct {
			path string
			body string
		}{
			{"/r90b_closed/_delete_by_query?slices=0", `{"query":{"match_all":{}}}`},
			{"/r90b_closed/_delete_by_query?conflicts=bogus", `{"query":{"match_all":{}}}`},
			{"/r90b_closed/_delete_by_query", `{"query":{"match_all":{}}}`},
			{"/r90b_closed/_delete_by_query?max_docs=1&slices=2", `{"query":{"match_all":{}}}`},
		} {
			c, b := r90bReq(t, h, http.MethodPost, tc.path, tc.body, "", "")
			if c != http.StatusBadRequest {
				t.Fatalf("dbq %s expected 400, got %d %s", tc.path, c, b)
			}
		}

		// handleMGet validation errors (1069-1072, 1104-1107).
		code, _ = r90bReq(t, h, http.MethodPost, "/_mget?force_synthetic_source=maybe", `{"ids":["1"]}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid force_synthetic_source, got %d", code)
		}
		code, _ = r90bReq(t, h, http.MethodPost, "/_mget", `{"docs":"not-an-array"}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for malformed _mget body, got %d", code)
		}

		// Create open index for max_docs < slices after target resolution (2536-2539, 3486-3489).
		code, body = r90bReq(t, h, http.MethodPut, "/r90b_open_bq",
			`{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create open_bq failed: %d %s", code, body)
		}
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b_open_bq/_update_by_query?max_docs=1&slices=2", `{"query":{"match_all":{}}}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for ubq max_docs < slices, got %d", code)
		}
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b_open_bq/_delete_by_query?max_docs=1&slices=2", `{"query":{"match_all":{}}}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for dbq max_docs < slices, got %d", code)
		}

		// Create data stream to hit handlePutDoc explicit ID error (259-262) and bulk explicit index op error (4637-4639).
		tpl := `{
			"index_patterns": ["r90b-ds-dcb*"],
			"data_stream": {},
			"priority": 500,
			"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "vec": {"type": "dense_vector", "dims": 2}}}}
		}`
		code, body = r90bReq(t, h, http.MethodPut, "/_index_template/r90b_ds_dcb_tpl", tpl, "", "")
		if code != http.StatusOK {
			t.Fatalf("create ds template failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPut, "/_data_stream/r90b-ds-dcb", "", "", "")
		if code != http.StatusOK {
			t.Fatalf("create ds failed: %d %s", code, body)
		}
		code, _ = r90bReq(t, h, http.MethodPut, "/r90b-ds-dcb/_doc/explicit1", `{"@timestamp":"2026-01-01T00:00:00Z"}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 for explicit index op on data stream, got %d", code)
		}
		// Data stream shred error (dense_vector wrong dim) -> 400 (330-336).
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b-ds-dcb/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","vec":[1,2,3]}`, "", "")
		if code != http.StatusBadRequest && code != http.StatusCreated {
			t.Fatalf("expected 400 or failure-store 201 for bad ds dense_vector, got %d", code)
		}
		// Bulk explicit index op on data stream (4637-4639).
		code, body = r90bReq(t, h, http.MethodPost, "/_bulk",
			"{\"index\":{\"_index\":\"r90b-ds-dcb\",\"_id\":\"e1\"}}\n{\"@timestamp\":\"2026-01-01T00:00:00Z\"}\n", "", "")
		if code != http.StatusOK || !strings.Contains(body, `"errors":true`) {
			t.Fatalf("expected bulk errors:true on ds explicit index, got %d %s", code, body)
		}

		// parseBulkRequestPayloadR74 error branches (5909-5916).
		reqBad := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_bulk", r90bErrReader{err: errors.New("boom")})
		recBad := httptest.NewRecorder()
		_, _, _, ok := srv.parseBulkRequestPayloadR74(recBad, reqBad, "")
		if ok || recBad.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 from err reader, got ok=%v code=%d", ok, recBad.Code)
		}
		reqMax := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_bulk", r90bErrReader{err: &http.MaxBytesError{Limit: 10}})
		recMax := httptest.NewRecorder()
		_, _, _, ok = srv.parseBulkRequestPayloadR74(recMax, reqMax, "")
		if ok || recMax.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 from MaxBytesError, got ok=%v code=%d", ok, recMax.Code)
		}

		// handleUpdateByQuery ctx.op='create' on existing doc is rejected as invalid op type.
		code, body = r90bReq(t, h, http.MethodPut, "/r90b_open_bq/_doc/e1?refresh=true", `{"k":"a"}`, "", "")
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("seed open_bq doc failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPost, "/r90b_open_bq/_update_by_query?conflicts=proceed",
			`{"query":{"term":{"k":"a"}},"script":{"source":"ctx.op = 'create'"}}`, "", "")
		if code != http.StatusBadRequest || !strings.Contains(body, "not allowed") {
			t.Fatalf("expected 400 rejecting ctx.op=create in ubq, got %d %s", code, body)
		}
	})

	t.Run("bulk_require_alias_routing_missing_and_pipeline_errors", func(t *testing.T) {
		t.Parallel()
		_, h, _ := r90bNewServer(t, "es_r90b_dcb_bulk")
		code, body := r90bReq(t, h, http.MethodPut, "/_ingest/pipeline/r90b_upd_pipe",
			`{"processors":[{"set":{"field":"stamped","value":"yes"}}]}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create pipeline failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPut, "/_ingest/pipeline/r90b_fail_pipe",
			`{"processors":[{"fail":{"message":"forced failure"}}]}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create fail pipeline failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPut, "/r90b_dcb",
			`{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"stamped":{"type":"keyword"}}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create index failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPut, "/r90b_dcb/_doc/1?routing=r1&refresh=true", `{"k":"a","n":1}`, "", "")
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index doc failed: %d %s", code, body)
		}

		// Noop update with pipeline modifying doc (1950-1975).
		code, body = r90bReq(t, h, http.MethodPost, "/r90b_dcb/_update/1?routing=r1&pipeline=r90b_upd_pipe&refresh=true",
			`{"doc":{"k":"a"}}`, "", "")
		if code != http.StatusOK || !strings.Contains(body, `"result":"updated"`) {
			t.Fatalf("expected noop+pipeline to become updated, got %d %s", code, body)
		}

		// Noop update with failing pipeline -> 400 (1959-1962).
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b_dcb/_update/1?routing=r1&pipeline=r90b_fail_pipe",
			`{"doc":{"k":"a"}}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on noop update with fail pipeline, got %d", code)
		}

		// Bulk with require_alias=true failure (4542-4544), missing doc update (5012-5014),
		// missing routing (5413-5415), invalid write index (4609-4611).
		bulkBody := strings.Join([]string{
			`{"index":{"_index":"r90b_dcb","_id":"ra1","routing":"r1","require_alias":true}}`,
			`{"k":"x","n":2}`,
			`{"update":{"_index":"r90b_dcb","_id":"missing_doc","routing":"r1"}}`,
			`{"doc":{"k":"a"}}`,
			`{"index":{"_index":"r90b_dcb","_id":"no_rt"}}`,
			`{"k":"z"}`,
			`{"index":{"_index":"r90b_missing_alias_star*","_id":"bad1"}}`,
			`{"k":"z"}`,
		}, "\n") + "\n"
		code, body = r90bReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulkBody, "", "")
		if code != http.StatusOK || !strings.Contains(body, `"errors":true`) {
			t.Fatalf("expected bulk errors:true, got %d %s", code, body)
		}

		// Bulk with fail pipeline (4597-4599).
		code, body = r90bReq(t, h, http.MethodPost, "/_bulk?pipeline=r90b_fail_pipe",
			"{\"index\":{\"_index\":\"r90b_dcb\",\"_id\":\"pf1\",\"routing\":\"r1\"}}\n{\"k\":\"b\"}\n", "", "")
		if code != http.StatusOK || !strings.Contains(body, `"errors":true`) {
			t.Fatalf("expected bulk errors:true for fail pipeline, got %d %s", code, body)
		}
	})

	t.Run("bulk_tsdb_write_and_conflict", func(t *testing.T) {
		t.Parallel()
		_, h, _ := r90bNewServer(t, "es_r90b_dcb_ts")
		code, body := r90bReq(t, h, http.MethodPut, "/r90b_tsdb", `{
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}}
		}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create tsdb failed: %d %s", code, body)
		}
		// Seed a doc first so the second bulk create triggers GetDocByID + conflict (5396-5407).
		code, body = r90bReq(t, h, http.MethodPost, "/r90b_tsdb/_doc?refresh=true",
			`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`, "", "")
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("seed tsdb doc failed: %d %s", code, body)
		}
		bulk := strings.Join([]string{
			`{"create":{"_index":"r90b_tsdb"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.8}`,
			`{"create":{"_index":"r90b_tsdb"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","cpu":0.9}`,
		}, "\n") + "\n"
		code, body = r90bReq(t, h, http.MethodPost, "/_bulk?refresh=true", bulk, "", "")
		if code != http.StatusOK || !strings.Contains(body, `"errors":true`) {
			t.Fatalf("expected tsdb bulk errors on duplicate/missing dim, got %d %s", code, body)
		}
	})
}

func TestRound90CovTopupB_Features(t *testing.T) {
	t.Parallel()

	t.Run("enrich_policy_execute_and_simulate_with_fls", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r90bNewServer(t, "es_r90b_feat_enr")
		r90bSetupAuth(t, srv, h)

		for _, idx := range []string{"r90b_allowed_src", "r90b_denied_src"} {
			code, body := r90bReq(t, h, http.MethodPut, "/"+idx,
				`{"mappings":{"properties":{"k":{"type":"keyword"},"val":{"type":"keyword"},"secret":{"type":"keyword"},"ip_rng":{"type":"ip_range"},"loc":{"type":"geo_shape"}}}}`,
				"elastic", "Admin90b!")
			if code != http.StatusOK {
				t.Fatalf("create %s failed: %d %s", idx, code, body)
			}
			code, body = r90bReq(t, h, http.MethodPut, "/"+idx+"/_doc/1?refresh=true",
				`{"k":"u1","val":"gold","secret":"masked","ip_rng":"10.0.0.0/8","loc":{"type":"Point","coordinates":[-122.4,37.7]}}`,
				"elastic", "Admin90b!")
			if code != http.StatusCreated && code != http.StatusOK {
				t.Fatalf("index %s doc failed: %d %s", idx, code, body)
			}
			code, body = r90bReq(t, h, http.MethodPut, "/"+idx+"/_doc/2?refresh=true",
				`{"k":"u1","val":"silver","secret":"masked2","ip_rng":"10.0.0.0/8","loc":{"type":"Point","coordinates":[-122.4,37.7]}}`,
				"elastic", "Admin90b!")
			if code != http.StatusCreated && code != http.StatusOK {
				t.Fatalf("index %s doc 2 failed: %d %s", idx, code, body)
			}
		}

		// Create FLS role & user with cluster privilege to run _ingest/pipeline/_simulate.
		code, body := r90bReq(t, h, http.MethodPut, "/_security/role/r90b_fls_role",
			`{"cluster":["manage_ingest_pipelines"],"indices":[{"names":["r90b_allowed_src"],"privileges":["read","write"],"field_security":{"except":["secret"]}}]}`,
			"elastic", "Admin90b!")
		if code != http.StatusOK {
			t.Fatalf("create fls role failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPut, "/_security/user/r90b_fls_user",
			`{"password":"Fls90b!","roles":["r90b_fls_role"]}`,
			"elastic", "Admin90b!")
		if code != http.StatusOK {
			t.Fatalf("create fls user failed: %d %s", code, body)
		}

		// Create & execute exact, range, geo_match, and denied policies.
		for _, tc := range []struct {
			name string
			body string
		}{
			{"r90b_pol_exact", `{"match":{"indices":"r90b_allowed_src","match_field":"k","enrich_fields":["val","secret"]}}`},
			{"r90b_pol_range", `{"range":{"indices":"r90b_allowed_src","match_field":"ip_rng","enrich_fields":["val","secret"]}}`},
			{"r90b_pol_geo", `{"geo_match":{"indices":"r90b_allowed_src","match_field":"loc","enrich_fields":["val","secret"]}}`},
			{"r90b_pol_denied", `{"match":{"indices":"r90b_denied_src","match_field":"k","enrich_fields":["val"]}}`},
		} {
			c, b := r90bReq(t, h, http.MethodPut, "/_enrich/policy/"+tc.name, tc.body, "elastic", "Admin90b!")
			if c != http.StatusOK {
				t.Fatalf("create policy %s failed: %d %s", tc.name, c, b)
			}
			c, b = r90bReq(t, h, http.MethodPost, "/_enrich/policy/"+tc.name+"/_execute", "", "elastic", "Admin90b!")
			if c != http.StatusOK {
				t.Fatalf("execute policy %s failed: %d %s", tc.name, c, b)
			}
		}

		// Denied execute & simulate via limited user (5035-5044, 5749-5751).
		code, _ = r90bReq(t, h, http.MethodPost, "/_enrich/policy/r90b_pol_denied/_execute", "", "r90b_user", "User90b!")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 executing denied policy, got %d", code)
		}

		// Simulate enrich pipeline through HTTP handler middleware so principal is attached to request context!
		for _, simBody := range []string{
			`{"pipeline":{"processors":[{"enrich":{"policy_name":"r90b_pol_exact","field":"k","target_field":"enr","max_matches":1}}]},"docs":[{"_source":{"k":"u1"}}]}`,
			`{"pipeline":{"processors":[{"enrich":{"policy_name":"r90b_pol_range","field":"ip","target_field":"enr","max_matches":1}}]},"docs":[{"_source":{"ip":"10.1.2.3"}}]}`,
			`{"pipeline":{"processors":[{"enrich":{"policy_name":"r90b_pol_geo","field":"loc","target_field":"enr","max_matches":1}}]},"docs":[{"_source":{"loc":{"type":"Point","coordinates":[-122.4,37.7]}}}]}`,
		} {
			c, b := r90bReq(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", simBody, "r90b_fls_user", "Fls90b!")
			if c != http.StatusOK {
				t.Fatalf("simulate enrich with FLS failed: %d %s", c, b)
			}
		}

		// _clone with unauthorized alias (6083-6087).
		code, _ = r90bReq(t, h, http.MethodPut, "/r90b_allowed_clonesrc", `{"settings":{"index.blocks.write":true}}`, "elastic", "Admin90b!")
		if code != http.StatusOK {
			t.Fatalf("create clonesrc failed: %d", code)
		}
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b_allowed_clonesrc/_clone/r90b_allowed_clonedst",
			`{"aliases":{"r90b_denied_alias":{}}}`, "r90b_user", "User90b!")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 on unauthorized _clone alias, got %d", code)
		}

		// Unauthorized _upgrade & get _upgrade on nonexistent wildcard (2142-2146, 2206-2210).
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b_denied_star*/_upgrade", "", "r90b_user", "User90b!")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 on unauthorized _upgrade, got %d", code)
		}
		code, _ = r90bReq(t, h, http.MethodGet, "/r90b_denied_star*/_upgrade", "", "r90b_user", "User90b!")
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 on unauthorized get _upgrade, got %d", code)
		}

		// Enrich policy with empty string in policyIndices & nil enrichPolicies init (5218-5220, 5746-5747, 5808-5809, 5979-5980).
		srv.mu.Lock()
		srv.enrichPolicies["r90b_pol_edge"] = map[string]any{
			"match": map[string]any{
				"indices":       []any{"", "r90b_nonexistent_enr"},
				"match_field":   "k",
				"enrich_fields": []any{"", "val"},
			},
			"__executed":      true,
			"__snapshot_docs": []map[string]any{{"k": "miss", "val": "x"}},
		}
		srv.mu.Unlock()
		edgeSim := `{"pipeline":{"processors":[{"enrich":{"policy_name":"r90b_pol_edge","field":"k","target_field":"enr"}}]},"docs":[{"_source":{"k":"u1"}}]}`
		c, b := r90bReq(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", edgeSim, "r90b_fls_user", "Fls90b!")
		if c != http.StatusOK && c != http.StatusForbidden {
			t.Fatalf("unexpected simulate edge status: %d %s", c, b)
		}
	})

	t.Run("explain_doc_data_stream_rollover_and_terms_enum", func(t *testing.T) {
		t.Parallel()
		_, h, _ := r90bNewServer(t, "es_r90b_feat_misc")
		code, body := r90bReq(t, h, http.MethodPut, "/r90b_exp",
			`{"mappings":{"properties":{"tag":{"type":"keyword"},"val":{"type":"long"},"meta":{"type":"flattened"}}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create exp index failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPut, "/r90b_exp/_doc/1?refresh=true", `{"tag":"alpha","val":10,"meta":{"env":"prod"}}`, "", "")
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index exp doc failed: %d %s", code, body)
		}

		// script_score min_score, function_score min_score, failing script filter (4217-4259).
		for _, q := range []string{
			`{"query":{"script_score":{"query":{"term":{"tag":"alpha"}},"min_score":100,"script":{"source":"doc['val'].value"}}}}`,
			`{"query":{"function_score":{"query":{"term":{"tag":"alpha"}},"min_score":50,"weight":2}}}`,
			`{"query":{"bool":{"filter":[{"script":{"script":{"source":"doc['val'].value > 999"}}}]}}}`,
		} {
			c, b := r90bReq(t, h, http.MethodPost, "/r90b_exp/_explain/1", q, "", "")
			if c != http.StatusOK || !strings.Contains(b, `"matched":false`) {
				t.Fatalf("expected matched:false for %s, got %d %s", q, c, b)
			}
		}

		// _terms_enum on flattened ancestor field (3751-3753).
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b_exp/_terms_enum", `{"field":"meta.env","string":"p"}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("expected 200 on flattened _terms_enum, got %d", code)
		}

		// Data stream rollover inheriting template pipelines, aliases, and custom settings (3369-3429).
		_, _ = r90bReq(t, h, http.MethodPut, "/_ingest/pipeline/r90b_def_pipe", `{"processors":[{"set":{"field":"p","value":"def"}}]}`, "", "")
		_, _ = r90bReq(t, h, http.MethodPut, "/_ingest/pipeline/r90b_fin_pipe", `{"processors":[{"set":{"field":"pf","value":"fin"}}]}`, "", "")
		tpl := `{
			"index_patterns": ["r90b-ds*"],
			"data_stream": {},
			"priority": 500,
			"template": {
				"settings": {
					"index.default_pipeline": "r90b_def_pipe",
					"index.final_pipeline": "r90b_fin_pipe",
					"index.refresh_interval": "5s"
				},
				"aliases": {"r90b_ds_alias": {}},
				"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}
			}
		}`
		code, body = r90bReq(t, h, http.MethodPut, "/_index_template/r90b_ds_tpl", tpl, "", "")
		if code != http.StatusOK {
			t.Fatalf("create template failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPut, "/_data_stream/r90b-ds", "", "", "")
		if code != http.StatusOK {
			t.Fatalf("create data stream failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPost, "/r90b-ds/_rollover", `{}`, "", "")
		if code != http.StatusOK || !strings.Contains(body, `"rolled_over":true`) {
			t.Fatalf("expected data stream rollover success, got %d %s", code, body)
		}

		// writeYAMLValueWireR64 default fallback with unmarshaled custom type.
		var sb strings.Builder
		writeYAMLValueWireR64(&sb, struct{ A string }{A: "v"}, 0, false)
		if sb.Len() == 0 {
			t.Fatal("expected non-empty YAML output")
		}
	})
}

func TestRound90CovTopupB_SearchExec(t *testing.T) {
	t.Parallel()

	t.Run("search_explain_errors_msearch_rbac_and_merge", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r90bNewServer(t, "es_r90b_se_all")
		r90bSetupAuth(t, srv, h)

		_, _ = r90bReq(t, h, http.MethodPut, "/r90b_allowed_1",
			`{"mappings":{"properties":{"tag":{"type":"keyword"},"val":{"type":"long"},"ts":{"type":"date"},"sg":{"type":"completion"}}}}`,
			"elastic", "Admin90b!")
		_, _ = r90bReq(t, h, http.MethodPut, "/r90b_allowed_2",
			`{"mappings":{"properties":{"tag":{"type":"keyword"},"val":{"type":"keyword"},"ts":{"type":"date"}}}}`,
			"elastic", "Admin90b!")
		_, _ = r90bReq(t, h, http.MethodPut, "/r90b_denied_1",
			`{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`,
			"elastic", "Admin90b!")
		_, _ = r90bReq(t, h, http.MethodPut, "/r90b_allowed_1/_doc/1?refresh=true",
			`{"tag":"a","val":10,"ts":"2026-01-01T00:00:00Z","sg":{"input":["alpha","alpine"]}}`,
			"elastic", "Admin90b!")
		_, _ = r90bReq(t, h, http.MethodPut, "/r90b_allowed_2/_doc/1?refresh=true",
			`{"tag":"a","val":"str","ts":"2026-01-01T00:00:00Z"}`,
			"elastic", "Admin90b!")

		// action_request_validation_exception & parse_exception in handleSearch & handleDorisExplain (156-167, 636-647).
		for _, body := range []string{`{"from":-1}`, `{"sort":[{"_score":{"order":"bad"}}]}`} {
			c, _ := r90bReq(t, h, http.MethodPost, "/r90b_allowed_1/_search", body, "elastic", "Admin90b!")
			if c != http.StatusBadRequest {
				t.Fatalf("expected 400 search %s, got %d", body, c)
			}
			c, _ = r90bReq(t, h, http.MethodPost, "/r90b_allowed_1/_search?doris_explain=true", body, "elastic", "Admin90b!")
			if c != http.StatusBadRequest {
				t.Fatalf("expected 400 explain %s, got %d", body, c)
			}
		}

		// Two-phase auto_date_histogram (1997-2000).
		code, _ := r90bReq(t, h, http.MethodPost, "/r90b_allowed_1/_search",
			`{"size":0,"aggs":{"h":{"auto_date_histogram":{"field":"ts","buckets":5}}}}`, "elastic", "Admin90b!")
		if code != http.StatusOK {
			t.Fatalf("expected 200 auto_date_histogram, got %d", code)
		}

		// Runtime mapping invalid on_script_error (2096-2097).
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b_allowed_1/_search",
			`{"runtime_mappings":{"bad_rt":{"type":"keyword","on_script_error":"bogus","script":{"source":"emit('x')"}}}}`,
			"elastic", "Admin90b!")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid runtime mapping, got %d", code)
		}

		// Cross-index terms value-type mismatch with allow_partial_search_results=true (3652-3655).
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b_allowed_1,r90b_allowed_2/_search?allow_partial_search_results=true",
			`{"size":0,"aggs":{"vt":{"terms":{"field":"val"}}}}`, "elastic", "Admin90b!")
		if code != http.StatusOK && code != http.StatusBadRequest {
			t.Fatalf("unexpected cross-index terms code %d", code)
		}

		// Query cache hit with ?pretty=true (454-459).
		srv.queryCache.Configure(5*time.Minute, 100)
		_, _ = r90bReq(t, h, http.MethodPost, "/r90b_allowed_1/_search", `{"query":{"match_all":{}}}`, "elastic", "Admin90b!")
		code, _ = r90bReq(t, h, http.MethodPost, "/r90b_allowed_1/_search?pretty=true", `{"query":{"match_all":{}}}`, "elastic", "Admin90b!")
		if code != http.StatusOK {
			t.Fatalf("expected 200 cached pretty search, got %d", code)
		}

		// _msearch: invalid knn (1113-1115), unauthorized PIT (1179-1181), wildcard partial unauthorized (1234-1236).
		code, pitBody := r90bReq(t, h, http.MethodPost, "/r90b_denied_1/_pit?keep_alive=1m", "", "elastic", "Admin90b!")
		if code != http.StatusOK {
			t.Fatalf("open pit failed: %d %s", code, pitBody)
		}
		var pitResp map[string]any
		_ = json.Unmarshal([]byte(pitBody), &pitResp)
		pitID, _ := pitResp["id"].(string)
		mbody := strings.Join([]string{
			`{"index":"r90b_allowed_1"}`,
			`{"knn":{"field":"val","query_vector":[1,2],"k":0,"num_candidates":1}}`,
			`{}`,
			`{"pit":{"id":"` + pitID + `","keep_alive":"1m"}}`,
			`{"index":"r90b_*","expand_wildcards":"open"}`,
			`{"query":{"match_all":{}}}`,
		}, "\n") + "\n"
		code, body := r90bReq(t, h, http.MethodPost, "/_msearch", mbody, "r90b_user", "User90b!")
		if code != http.StatusOK || !strings.Contains(body, `"responses"`) {
			t.Fatalf("expected 200 msearch responses, got %d %s", code, body)
		}

		// mergeMultiIndexAggRows avg without _avg_weight and zero DocCount/Weight (5176-5179).
		merged := mergeMultiIndexAggRows([]AggRow{
			{AggName: "avg_v", BucketKey: "", DocCount: 0, Value: 10, Weight: -1},
			{AggName: "avg_v", BucketKey: "", DocCount: 0, Value: 20, Weight: -1},
		}, 4, 4, map[string]esast.AggSpec{
			"avg_v": {Avg: &esast.MetricAggSpec{Field: "v"}},
		})
		if len(merged) == 0 {
			t.Fatal("expected merged avg row")
		}
	})

	t.Run("nested_inner_hits_script_filter_and_percolate", func(t *testing.T) {
		t.Parallel()
		nSchema := schema.CompileIndexSchema("es_r90b_se2", "r90b_nest", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"items": {Type: "nested", Properties: map[string]esast.FieldProperty{
					"k": {Type: "keyword"},
					"v": {Type: "long"},
				}},
			},
		})
		nh := HitRow{ID: "n1", Index: "r90b_nest", Source: json.RawMessage(`{"items":[{"k":"a","v":1},{"k":"b","v":10}]}`)}
		ihEnv := buildNestedInnerHitsForHitWithOpts(nh, "r90b_nest", nSchema, &esast.NestedQuery{
			Path: "items",
			Query: esast.Query{
				Bool: &esast.BoolQuery{
					Filter: []esast.Query{{Script: &esast.ScriptQuery{Script: esast.ScriptSpec{Source: "doc['items.v'].value > 5"}}}},
				},
			},
			InnerHits: &esast.InnerHitsSpec{Name: "items_ih"},
		}, false)
		if ihEnv == nil {
			t.Fatal("expected nested inner_hits envelope")
		}
		ihNilSchema := buildNestedInnerHitsForHitWithOpts(nh, "r90b_nest", nil, &esast.NestedQuery{
			Path:      "items",
			Query:     esast.Query{MatchAll: map[string]any{}},
			InnerHits: &esast.InnerHitsSpec{Name: "items_ih_nil"},
		}, false)
		if ihNilSchema == nil {
			t.Fatal("expected nested inner_hits envelope with nil schema")
		}

		// Percolate single-doc matched_queries branch in buildESResponseWithSchemasAndBudgetR67 (6011-6024).
		percSchema := schema.CompileIndexSchema("es_r90b_se2", "r90b_perc", &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"q":   {Type: "percolator"},
				"msg": {Type: "keyword"},
			},
		})
		percReq := &esast.SearchRequest{
			Query: &esast.Query{
				Percolate: &esast.PercolateQuery{
					Field:    "q",
					Document: map[string]any{"msg": "hit"},
					Name:     "single_mq",
				},
			},
		}
		percHits := []HitRow{{ID: "p1", Index: "r90b_perc", Source: json.RawMessage(`{"q":{"term":{"msg":"hit"}}}`)}}
		resp := buildESResponse("r90b_perc", percSchema, percReq, percHits, nil, 1, nil)
		if resp == nil {
			t.Fatal("expected percolate response")
		}
	})
}

func TestRound90CovTopupB_Round61ServerCrudIndices(t *testing.T) {
	t.Parallel()

	t.Run("get_mapping_missing_and_put_mapping_validation_errors", func(t *testing.T) {
		t.Parallel()
		_, h, _ := r90bNewServer(t, "es_r90b_r61_map")

		// Missing wildcard index GET _mapping?allow_no_indices=false (1757-1758).
		code, _ := r90bReq(t, h, http.MethodGet, "/r90b_does_not_exist_*/_mapping?allow_no_indices=false", "", "", "")
		if code != http.StatusNotFound {
			t.Fatalf("expected 404 for missing wildcard _mapping, got %d", code)
		}

		code, body := r90bReq(t, h, http.MethodPut, "/r90b_tsdb_map", `{
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}}
		}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create tsdb failed: %d %s", code, body)
		}

		// TSDB runtime shadowing a non-routing-path metric field (2143-2148).
		code, _ = r90bReq(t, h, http.MethodPut, "/r90b_tsdb_map/_mapping",
			`{"runtime":{"cpu":{"type":"double","script":{"source":"emit(1.0)"}}}}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on TSDB runtime shadowing metric, got %d", code)
		}

		// Invalid alias field & invalid synthetic source mapping (2152-2162).
		code, body = r90bReq(t, h, http.MethodPut, "/r90b_alias_map", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create alias_map failed: %d %s", code, body)
		}
		code, _ = r90bReq(t, h, http.MethodPut, "/r90b_alias_map/_mapping",
			`{"properties":{"bad_alias":{"type":"alias","path":"does_not_exist"}}}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid alias field mapping, got %d", code)
		}
		code, _ = r90bReq(t, h, http.MethodPut, "/r90b_alias_map/_mapping",
			`{"_source":{"mode":"synthetic","synthetic_invalid_field":true}}`, "", "")
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid synthetic source mapping, got %d", code)
		}
	})

	t.Run("ensure_writable_existing_and_apply_update_create", func(t *testing.T) {
		t.Parallel()
		srv, h, _ := r90bNewServer(t, "es_r90b_r61_wr")
		code, body := r90bReq(t, h, http.MethodPut, "/r90b_wr_base", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create base index failed: %d %s", code, body)
		}
		code, body = r90bReq(t, h, http.MethodPut, "/r90b_wr_base/_alias/r90b_wr_alias", `{}`, "", "")
		if code != http.StatusOK {
			t.Fatalf("create alias failed: %d %s", code, body)
		}
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r90b_wr_alias/_doc/1", nil)
		sc, err := srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), req, "r90b_wr_alias", []json.RawMessage{json.RawMessage(`{"a":"v"}`)})
		if err != nil || sc == nil {
			t.Fatalf("expected alias schema resolution success, got sc=%v err=%v", sc, err)
		}

		// applyUpdateDocWithFieldsAPIR61CRUD: mutated _id error & invalid ctx.op [create] validation.
		_, _, err = applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"x":0}`), &painless.UpdateRequest{
			MetaID: "id1",
			Script: &painless.ScriptSpec{Source: "ctx._id = 'other_id';"},
		}, true, false, false, true)
		if err == nil {
			t.Fatal("expected error modifying _id in non-UBQ update script")
		}
		_, _, err = applyUpdateDocWithFieldsAPIR61CRUD(json.RawMessage(`{"x":0}`), &painless.UpdateRequest{
			MetaID: "id1",
			Script: &painless.ScriptSpec{Source: "ctx.op = 'create'; ctx._source.x = 1;"},
		}, true, false, false, true)
		if err == nil || !strings.Contains(err.Error(), "Invalid ctx.op [create]") {
			t.Fatalf("expected invalid ctx.op [create] error, got err=%v", err)
		}
	})
}

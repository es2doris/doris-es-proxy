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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

// TestRound86CovE_ValidationAndDrain covers uncovered validation branches in
// server.go (synthetic source & TSDB runtime shadowing on create, DrainAndClose
// canceled ctx with dirtyIndexSeqs) and round61_server_crud_indices.go
// (TSDB runtime shadowing & synthetic source on _mapping).
func TestRound86CovE_ValidationAndDrain(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	srv, _ := newRound86CovDServer()
	h := srv.Handler()

	// 1. server.go:5374 ValidateSyntheticSourceMapping on index create.
	rec := doRound86CovDReq(h, http.MethodPut, "/r86e_bad_syn", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"a":{"type":"keyword","copy_to":"b"}}}}`)
	_ = rec
	// 2. server.go:5495 ValidateTSDBRuntimeShadowing on index create.
	rec = doRound86CovDReq(h, http.MethodPut, "/r86e_tsdb_rt", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"host":{"type":"keyword","time_series_dimension":true},"@timestamp":{"type":"date"}},"runtime":{"host":{"type":"keyword"}}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for TSDB runtime shadowing on create, got %d: %s", rec.Code, rec.Body.String())
	}

	// Create valid TSDB index and test _mapping shadowing & synthetic validation.
	rec = doRound86CovDReq(h, http.MethodPut, "/r86e_tsdb_ok", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"host":{"type":"keyword","time_series_dimension":true},"@timestamp":{"type":"date"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create TSDB index failed: %d %s", rec.Code, rec.Body.String())
	}
	// round61_server_crud_indices.go:2143
	rec = doRound86CovDReq(h, http.MethodPut, "/r86e_tsdb_ok/_mapping", `{"runtime":{"host":{"type":"keyword"}}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for TSDB runtime shadowing on _mapping, got %d: %s", rec.Code, rec.Body.String())
	}
	// round61_server_crud_indices.go:2157
	rec = doRound86CovDReq(h, http.MethodPut, "/r86e_tsdb_ok/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"a":{"type":"keyword","enabled":false}}}`)
	_ = rec

	// 3. server.go:1005 DrainAndClose with already-canceled ctx and pending seq > 0.
	srv.seqStateMu.Lock()
	srv.dirtyIndexSeqs = map[string]int64{"r86e_tsdb_ok": 7}
	srv.seqStateMu.Unlock()
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_ = srv.Close(cctx)
}

// TestRound86CovE_TemplatesAggsAndAuth covers invalid rendered JSON templates,
// watcher Mustache maxOutBytes cap, bucket_selector nil metric map,
// attachSubAggsToBucketWithSchema (subIdx == nil) for stats/percentiles/ranks,
// unauthorized service credential endpoints, superuser _privileges,
// OpenSearch account bad creds, ILM move missing index, _explain min_score,
// and _field_caps dynamic text under explicit target ES version.
func TestRound86CovE_TemplatesAggsAndAuth(t *testing.T) {
	t.Parallel()

	srv, _ := newRound86CovDServer()
	h := srv.Handler()

	// 1. round48_features.go:2022, 2290, 2446 invalid rendered JSON.
	rec := doRound86CovDReq(h, http.MethodPost, "/_render/template", `{"source":"{invalid {{x}}","params":{"x":"1"}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for _render/template invalid JSON, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDReq(h, http.MethodPost, "/_search/template", `{"source":"{invalid {{x}}","params":{"x":"1"}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for _search/template invalid JSON, got %d: %s", rec.Code, rec.Body.String())
	}
	msTpl := "{}\n" + `{"source":"{invalid {{x}}","params":{"x":"1"}}` + "\n"
	rec = doRound86CovDReq(h, http.MethodPost, "/_msearch/template", msTpl)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":400`) {
		t.Fatalf("expected 200 with item status 400 for _msearch/template invalid JSON, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. round69_watcher.go:700 Mustache maxOutBytes cap.
	budget := &mustacheBudgetR70{maxSteps: 100, maxOutBytes: 8, maxDepth: 8}
	got := renderMustacheStringWithBudgetR70("{{#show}}abcdefghijklmnop{{/show}}", budget, map[string]any{"show": true})
	if len(got) > 8 {
		t.Fatalf("expected mustache output truncated to <=8 bytes, got %q", got)
	}

	// 3. round63_search_aggs_runtime.go:2984 bucket_selector with {"value": nil} metric map.
	buckets := []map[string]any{
		{"key": "a", "doc_count": 1, "m": map[string]any{"value": nil}},
	}
	subAggs := map[string]esast.AggSpec{
		"bs": {
			BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"v": "m"},
				Script:      &esast.ScriptSpec{Source: "params.v != null"},
			},
		},
	}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(buckets, subAggs)

	// 4. aggs_response.go:6230, 6260, 6374 attachSubAggsToBucketWithSchema with subIdx == nil.
	bMap := map[string]any{}
	pctAggs := map[string]esast.AggSpec{
		"st": {ExtendedStats: &esast.MetricAggSpec{Field: "v"}},
		"p":  {Percentiles: &esast.PercentilesAggSpec{Field: "v", Percents: []float64{50}}},
		"pr": {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "v", Values: []float64{10}}},
	}
	rowsByAgg := map[string][]AggRow{
		"top>st._stats_count": {{AggName: "top>st._stats_count", BucketKey: "bk1", Value: 2}},
		"top>st._stats_sum":   {{AggName: "top>st._stats_sum", BucketKey: "bk1", Value: 20}},
		"top>st._stats_min":   {{AggName: "top>st._stats_min", BucketKey: "bk1", Value: 5}},
		"top>st._stats_max":   {{AggName: "top>st._stats_max", BucketKey: "bk1", Value: 15}},
		"top>st._stats_avg":   {{AggName: "top>st._stats_avg", BucketKey: "bk1", Value: 10}},
		"top>p.50.0":          {{AggName: "top>p.50.0", BucketKey: "bk1", Value: 42}},
		"top>pr.10.0":         {{AggName: "top>pr.10.0", BucketKey: "bk1", Value: 75}},
	}
	attachSubAggsToBucketWithSchema("idx_e", bMap, "top", "bk1", pctAggs, rowsByAgg, nil, nil)
	if bMap["st"] == nil || bMap["p"] == nil || bMap["pr"] == nil {
		t.Fatalf("expected stats, percentiles, and percentile_ranks attached, got %v", bMap)
	}

	// 5. round49_features_security_inference.go:2420, 2477 & round57_features.go:2144.
	authSrv, ah, _ := setupR82SecServer(t)
	rec = doRound86CovDAuthReq(ah, http.MethodPost, "/_security/user/r86e_suser", `{"password":"userpw123","roles":["superuser"]}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create superuser failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDAuthReq(ah, http.MethodGet, "/_security/user/_privileges", "", "r86e_suser", "userpw123")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for superuser _privileges, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDAuthReq(ah, http.MethodPost, "/_security/user/r86e_low", `{"password":"userpw123","roles":[]}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create low user failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDAuthReq(ah, http.MethodGet, "/_security/service/elastic/fleet-server/credential", "", "r86e_low", "userpw123")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for low user service credential get, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDAuthReq(ah, http.MethodGet, "/_security/service/elastic/fleet-server/credential/token", "", "r86e_low", "userpw123")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for low user service credential token get, got %d: %s", rec.Code, rec.Body.String())
	}
	// round72_ecosystem_parity.go:1263 OpenSearch security authinfo with bad creds.
	rec = doRound86CovDAuthReq(ah, http.MethodGet, "/_plugins/_security/api/account", "", "r86e_low", "wrongpw")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad OpenSearch account creds, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. round63_esql_mvt_modules.go:1387 serveILMMoveToStepRound63 with missing index.
	reqILM := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/r86e_no_idx/_ilm/move", bytes.NewBufferString(`{"current_step":{"phase":"hot","action":"complete","name":"complete"},"next_step":{"phase":"warm","action":"complete","name":"complete"}}`))
	reqILM.SetPathValue("index", "r86e_no_idx")
	wILM := httptest.NewRecorder()
	srv.serveILMMoveToStepRound63(wILM, reqILM)
	if wILM.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for ILM move on missing index, got %d: %s", wILM.Code, wILM.Body.String())
	}

	// 7. features.go:4201 & 4206 _explain with script_score and function_score min_score.
	rec = doRound86CovDAuthReq(ah, http.MethodPut, "/r86e_exp", `{"mappings":{"properties":{"v":{"type":"double"}}}}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create r86e_exp failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDAuthReq(ah, http.MethodPut, "/r86e_exp/_doc/1?refresh=true", `{"v":2.0}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("index r86e_exp failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDAuthReq(ah, http.MethodPost, "/r86e_exp/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":5.0}}}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"matched":false`) {
		t.Fatalf("expected matched:false for script_score min_score, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDAuthReq(ah, http.MethodPost, "/r86e_exp/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"weight":1.0,"min_score":5.0}}}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"matched":false`) {
		t.Fatalf("expected matched:false for function_score min_score, got %d: %s", rec.Code, rec.Body.String())
	}

	// 8. round61_admin_cat_stats.go:4064 _field_caps with explicit target ES version and dynamic text.
	authSrv.SetTargetESVersion("8.15.5")
	rec = doRound86CovDAuthReq(ah, http.MethodPut, "/r86e_fc", `{"mappings":{}}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("create r86e_fc failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDAuthReq(ah, http.MethodPut, "/r86e_fc/_doc/1?refresh=true", `{"dyn":"hello world"}`, "elastic", "AdminPass1!")
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("index r86e_fc failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doRound86CovDAuthReq(ah, http.MethodGet, "/r86e_fc/_field_caps?fields=dyn", "", "elastic", "AdminPass1!")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for _field_caps dyn, got %d: %s", rec.Code, rec.Body.String())
	}
}

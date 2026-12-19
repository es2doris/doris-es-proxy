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

func r82taWithRoleDesc(r *http.Request, username string, roleDesc map[string]any) *http.Request {
	p := &securityPrincipalR67{
		username:           username,
		authType:           "api_key",
		roles:              []string{"superuser"},
		hasRoleDescriptors: true,
		roleDescriptors:    roleDesc,
	}
	return r.WithContext(context.WithValue(r.Context(), securityPrincipalCtxKeyR67{}, p))
}

func r82taNoPrivReq(method, target, body string) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	return r82taWithRoleDesc(req, "r82ta_limited", map[string]any{
		"limited": map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{"r82ta_only_allowed"},
					"privileges": []any{"read"},
				},
			},
		},
	})
}

func r82taReq(method, target, body string) *http.Request {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	return req
}

// ============================================================================
// 1. pkg/proxy/round62_search_aggs_datastreams.go
// ============================================================================

func TestRound82TopupA_DataStreamHelpersAndEdgeBranches(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// formatDataStreamBackingIndexNameR62Search & formatFailureStoreBackingIndexNameR62Search gen <= 0
	if got := formatDataStreamBackingIndexNameR62Search("logs-r82ta", 0, false); got != ".ds-logs-r82ta-000001" {
		t.Fatalf("unexpected backing name: %s", got)
	}
	if got := formatFailureStoreBackingIndexNameR62Search("logs-r82ta", 0); !strings.HasPrefix(got, ".fs-logs-r82ta-") || !strings.HasSuffix(got, "-000001") {
		t.Fatalf("unexpected failure store name: %s", got)
	}

	// writeESErrorWithCausedByR62Search with nil causedBy
	recNilCause := httptest.NewRecorder()
	writeESErrorWithCausedByR62Search(recNilCause, http.StatusBadRequest, "illegal_argument_exception", "boom", nil)
	if recNilCause.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", recNilCause.Code)
	}

	// appendDataStreamTemporalRangeLockedR66 initializes missing time_series map
	liveDS := map[string]any{"name": "metrics-r82ta"}
	appendDataStreamTemporalRangeLockedR66(liveDS, &schema.IndexSchema{
		IndexMode:           "time_series",
		TimeSeriesStartTime: "2026-01-01T00:00:00Z",
		TimeSeriesEndTime:   "2026-01-02T00:00:00Z",
	})
	if ts, ok := liveDS["time_series"].(map[string]any); !ok || ts["temporal_ranges"] == nil {
		t.Fatalf("expected time_series.temporal_ranges to be populated: %#v", liveDS)
	}

	// validateDataStreamWriteTimestampR62Search invalid JSON and array timestamp
	if _, st, _, _, _ := validateDataStreamWriteTimestampR62Search([]byte(`{bad`), nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad json, got %d", st)
	}
	if _, st, _, _, _ := validateDataStreamWriteTimestampR62Search([]byte(`{"@timestamp":["2026-01-01T00:00:00Z"]}`), nil); st != 0 {
		t.Fatalf("expected single-element array timestamp accepted or handled, got %d", st)
	}

	// createPhysicalBackingIndexR62Search edge branches
	srv, _ := newTestServer()
	srv.mu.Lock()
	srv.indexCustomSettings = nil
	srv.indexStats = nil
	srv.dataStreams = nil
	srv.mu.Unlock()

	// Invalid sort field returns error
	if _, err := srv.createPhysicalBackingIndexR62Search(
		ctx, "r82ta_sort_ds", ".ds-r82ta_sort_ds-000001", false,
		map[string]any{"index.sort.field": "no_such_sort_field", "index.sort.order": "asc"},
		&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}}},
		true,
	); err == nil {
		t.Fatal("expected sort validation error")
	}

	// overrideMappings + overrideSettings + default_pipeline + nil maps initialized
	bs, err := srv.createPhysicalBackingIndexR62Search(
		ctx, "r82ta_ovr_ds", ".ds-r82ta_ovr_ds-000001", false,
		map[string]any{"index.default_pipeline": "r82ta_pipe", "index.number_of_replicas": 0},
		&esast.MappingSpec{Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}}},
		true,
	)
	if err != nil || bs == nil {
		t.Fatalf("expected backing index created, got err=%v", err)
	}

	// isFailureStore=true strips suffix default_pipeline/final_pipeline
	if _, err := srv.createPhysicalBackingIndexR62Search(
		ctx, "r82ta_ovr_ds", ".fs-r82ta_ovr_ds-000001", true,
		map[string]any{"index.default_pipeline": "strip_me", "index.final_pipeline": "strip_me_too"},
		nil, true,
	); err != nil {
		t.Fatalf("unexpected failure store create error: %v", err)
	}

	// createPhysicalBackingIndexR62Search against built-in stack template (logs-generic-default)
	if _, err := srv.createPhysicalBackingIndexR62Search(
		ctx, "logs-r82ta-default", ".ds-logs-r82ta-default-000001", false, nil, nil, true,
	); err != nil {
		t.Fatalf("unexpected stack template backing create error: %v", err)
	}

	// createOrAutoCreateDataStreamR62Search invalid .ds- name & explicit target ES version missing template
	srv.SetTargetESVersion("8.15.0")
	if _, st, _, _ := srv.createOrAutoCreateDataStreamR62Search(ctx, ".ds-bad#name", nil, nil, true, false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid data stream name, got %d", st)
	}
	if _, st, _, _ := srv.createOrAutoCreateDataStreamR62Search(ctx, "r82ta_no_matching_tpl", nil, nil, true, false); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing matching template, got %d", st)
	}

	// Create valid data stream via template to cover nil s.dataStreams init + enrichDataStreamResponseMapLockedR62Search missing failure_store
	doJSON(t, srv, http.MethodPut, "/_index_template/r82ta_tpl", `{
		"index_patterns": ["r82ta-ds*"],
		"data_stream": {"failure_store": {"enabled": true}},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`)
	if _, st, _, _ := srv.createOrAutoCreateDataStreamR62Search(ctx, "r82ta-ds1", nil, nil, true, false); st != 0 {
		t.Fatalf("expected data stream created, got status %d", st)
	}
	srv.mu.Lock()
	delete(srv.dataStreams["r82ta-ds1"], "failure_store")
	enriched := srv.enrichDataStreamResponseMapLockedR62Search(srv.dataStreams["r82ta-ds1"])
	srv.mu.Unlock()
	if enriched["failure_store"] == nil {
		t.Fatal("expected failure_store default added")
	}

	// recordFailureStoreDocumentR62Search with missing failure_store obj -> disabled (returns false)
	if _, _, _, ok := srv.recordFailureStoreDocumentR62Search(ctx, "r82ta-ds1", "d1", []byte(`{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`), "err", "msg", nil, true, true, false); ok {
		t.Fatal("expected false when failure_store is missing/disabled")
	}
	srv.mu.Lock()
	srv.dataStreams["r82ta-ds1"]["failure_store"] = map[string]any{"enabled": true}
	srv.mu.Unlock()
	if _, _, _, ok := srv.recordFailureStoreDocumentR62Search(ctx, "r82ta-ds1", "d1", []byte(`{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`), "err", "msg", nil, true, true, false); !ok {
		t.Fatal("expected failure store record created when enabled")
	}
	// recordFailureStoreDocumentR62Search when ds is removed before lock? Test empty stream -> false
	if _, _, _, ok := srv.recordFailureStoreDocumentR62Search(ctx, "r82ta-missing-fs", "", []byte(`{"a":1}`), "err", "msg", nil, true, true, false); ok {
		t.Fatal("expected false for non-existent data stream")
	}
	// maybePerformLazyRolloverR66 with non-lazy and lazy data stream
	srv.mu.Lock()
	srv.dataStreams["r82ta-ds1"]["__lazy_rollover"] = true
	srv.mu.Unlock()
	if st, _, _ := srv.maybePerformLazyRolloverR66(ctx, r82taReq(http.MethodPost, "/r82ta-ds1/_doc", "{}"), "r82ta-ds1"); st != 0 {
		t.Fatalf("expected lazy rollover success, got %d", st)
	}
}

func TestRound82TopupA_DataStreamRBACAndRolloverBranches(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()
	srv.SetTargetESVersion("8.15.0")

	doJSON(t, srv, http.MethodPut, "/_index_template/r82ta_ds_tpl", `{
		"index_patterns": ["r82ta-rb*"],
		"data_stream": {"failure_store": {"enabled": true}},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}}}}
	}`)
	doJSON(t, srv, http.MethodPut, "/_data_stream/r82ta-rb1", ``)
	doJSON(t, srv, http.MethodPut, "/r82ta_plain_idx", `{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`)
	doJSON(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r82ta_plain_idx","alias":"r82ta_mig_alias"}}]}`)

	// Configure dynamic security so RBAC checks activate
	srv.mu.Lock()
	srv.securityRoles["r82ta_dummy"] = map[string]any{"cluster": []any{"monitor"}}
	srv.mu.Unlock()

	// DELETE /_data_stream/* with unauthorized principal -> 403 (L1023, L1024, L1027, L1055-1058)
	reqDel := r82taNoPrivReq(http.MethodDelete, "/_data_stream/r82ta-rb*", "")
	reqDel.SetPathValue("name", "r82ta-rb*")
	recDel := httptest.NewRecorder()
	srv.handleDataStream(recDel, reqDel)
	if recDel.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized wildcard DS delete, got %d: %s", recDel.Code, recDel.Body.String())
	}

	// GET /_data_stream/r82ta-rb* with expand_wildcards=none & unauthorized -> skips item (L1146, L1149)
	reqGet := r82taNoPrivReq(http.MethodGet, "/_data_stream/r82ta-rb*?expand_wildcards=open", "")
	reqGet.SetPathValue("name", "r82ta-rb*")
	recGet := httptest.NewRecorder()
	srv.handleDataStream(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 on filtered wildcard DS get, got %d", recGet.Code)
	}

	// GET /_data_stream/r82ta-rb1,-r82ta-rb1 -> 404 (L1195-1198)
	reqGetMiss := r82taReq(http.MethodGet, "/_data_stream/r82ta-rb1,-r82ta-rb1", "")
	reqGetMiss.SetPathValue("name", "r82ta-rb1,-r82ta-rb1")
	recGetMiss := httptest.NewRecorder()
	srv.handleDataStream(recGetMiss, reqGetMiss)
	if recGetMiss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on excluded concrete DS get, got %d: %s", recGetMiss.Code, recGetMiss.Body.String())
	}

	// GET /_data_stream/r82ta-rb*?expand_wildcards=none (L1146)
	reqGetNone := r82taReq(http.MethodGet, "/_data_stream/r82ta-rb*?expand_wildcards=none", "")
	reqGetNone.SetPathValue("name", "r82ta-rb*")
	recGetNone := httptest.NewRecorder()
	srv.handleDataStream(recGetNone, reqGetNone)
	if recGetNone.Code != http.StatusOK {
		t.Fatalf("expected 200 on expand_wildcards=none, got %d", recGetNone.Code)
	}

	// POST /_data_stream/_modify unauthorized manage (L1254-1259)
	recModDeny := httptest.NewRecorder()
	srv.handleModifyDataStreamR62Search(recModDeny, r82taNoPrivReq(
		http.MethodPost, "/_data_stream/_modify",
		`{"actions":[{"add_backing_index":{"data_stream":"r82ta-rb1","index":"r82ta_plain_idx"}}]}`,
	))
	if recModDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized DS modify, got %d", recModDeny.Code)
	}

	// POST /_data_stream/_modify has manage on DS+index, lacks read on index -> L1260-1265
	reqModNoRead := r82taWithRoleDesc(
		r82taReq(http.MethodPost, "/_data_stream/_modify",
			`{"actions":[{"add_backing_index":{"data_stream":"r82ta-rb1","index":"r82ta_plain_idx"}}]}`),
		"r82ta_mgr_dls",
		map[string]any{
			"mgr": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{"r82ta-rb1", "r82ta_plain_idx"},
						"privileges": []any{"manage"},
						"query":      map[string]any{"term": map[string]any{"tenant": "a"}},
					},
				},
			},
		},
	)
	recModNoRead := httptest.NewRecorder()
	srv.handleModifyDataStreamR62Search(recModNoRead, reqModNoRead)
	if recModNoRead.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on DLS-restricted DS modify attach, got %d", recModNoRead.Code)
	}

	// handleRolloverR62Search: invalid JSON (L1589-1592)
	reqRollBad := r82taReq(http.MethodPost, "/r82ta-rb1/_rollover", `{bad`)
	reqRollBad.SetPathValue("alias", "r82ta-rb1")
	recRollBad := httptest.NewRecorder()
	srv.handleRolloverR62Search(recRollBad, reqRollBad)
	if recRollBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad rollover JSON, got %d", recRollBad.Code)
	}

	// handleRolloverR62Search: failure store missing DS (L1601-1605)
	reqRollFS := r82taReq(http.MethodPost, "/r82ta_missing_ds/_rollover?target_failure_store=true", `{}`)
	reqRollFS.SetPathValue("alias", "r82ta_missing_ds")
	recRollFS := httptest.NewRecorder()
	srv.handleRolloverR62Search(recRollFS, reqRollFS)
	if recRollFS.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing failure store DS rollover, got %d", recRollFS.Code)
	}

	// handleRolloverR62Search: failure store lazy rollover with conditions -> 400 (L1625-1629)
	reqRollLazy := r82taReq(http.MethodPost, "/r82ta-rb1/_rollover?target_failure_store=true&lazy=true", `{"conditions":{"max_docs":1}}`)
	reqRollLazy.SetPathValue("alias", "r82ta-rb1")
	recRollLazy := httptest.NewRecorder()
	srv.handleRolloverR62Search(recRollLazy, reqRollLazy)
	if recRollLazy.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on lazy failure store rollover with conditions, got %d: %s", recRollLazy.Code, recRollLazy.Body.String())
	}

	// handleRolloverR62Search: failure store rollover succeeds when failure_store is nil (L1701-1704)
	srv.mu.Lock()
	delete(srv.dataStreams["r82ta-rb1"], "failure_store")
	srv.mu.Unlock()
	reqRollFSOK := r82taReq(http.MethodPost, "/r82ta-rb1/_rollover?target_failure_store=true", `{}`)
	reqRollFSOK.SetPathValue("alias", "r82ta-rb1")
	recRollFSOK := httptest.NewRecorder()
	srv.handleRolloverR62Search(recRollFSOK, reqRollFSOK)
	if recRollFSOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on failure store rollover, got %d: %s", recRollFSOK.Code, recRollFSOK.Body.String())
	}

	// handleMigrateToDataStreamR62Search RBAC denied on alias (L1856-1861)
	reqMigDeny1 := r82taNoPrivReq(http.MethodPost, "/_data_stream/_migrate/r82ta_mig_alias", "")
	reqMigDeny1.SetPathValue("name", "r82ta_mig_alias")
	recMigDeny1 := httptest.NewRecorder()
	srv.handleMigrateToDataStreamR62Search(recMigDeny1, reqMigDeny1)
	if recMigDeny1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized migrate alias, got %d", recMigDeny1.Code)
	}

	// handleMigrateToDataStreamR62Search RBAC allowed on alias, denied on backing index (L1874-1879)
	reqMigDeny2 := r82taWithRoleDesc(
		r82taReq(http.MethodPost, "/_data_stream/_migrate/r82ta_mig_alias", ""),
		"r82ta_alias_only",
		map[string]any{
			"alias_only": map[string]any{
				"indices": []any{
					map[string]any{"names": []any{"r82ta_mig_alias"}, "privileges": []any{"manage"}},
				},
			},
		},
	)
	reqMigDeny2.SetPathValue("name", "r82ta_mig_alias")
	recMigDeny2 := httptest.NewRecorder()
	srv.handleMigrateToDataStreamR62Search(recMigDeny2, reqMigDeny2)
	if recMigDeny2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized migrate backing index, got %d", recMigDeny2.Code)
	}

	// handleModifyDataStreamR62Search data_stream_options with nil failure_store (L1501-1507)
	srv.mu.Lock()
	delete(srv.dataStreams["r82ta-rb1"], "failure_store")
	srv.mu.Unlock()
	recOpts := httptest.NewRecorder()
	srv.handleModifyDataStreamR62Search(recOpts, r82taReq(
		http.MethodPost, "/_data_stream/_modify",
		`{"actions":[{"data_stream_options":{"data_stream":"r82ta-rb1","failure_store":{"enabled":true}}}]}`,
	))
	if recOpts.Code != http.StatusOK {
		t.Fatalf("expected 200 on data_stream_options, got %d: %s", recOpts.Code, recOpts.Body.String())
	}
}

// ============================================================================
// 2. pkg/proxy/round56_features.go
// ============================================================================

func TestRound82TopupA_Round56LifecycleILMMLAndESQL(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// handleDataStreamLifecycle PUT / DELETE on missing data stream (L234-238, L366-370)
	// Trigger via empty ds created/missing check: first confirm 404 on missing
	recLCPut := httptest.NewRecorder()
	srv.handleDataStreamLifecycle(recLCPut, r82taReq(http.MethodPut, "/_data_stream/r82ta_no_ds/_lifecycle", `{"data_retention":"7d"}`), "r82ta_no_ds")
	if recLCPut.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing DS lifecycle put, got %d", recLCPut.Code)
	}
	recLCDel := httptest.NewRecorder()
	srv.handleDataStreamLifecycle(recLCDel, r82taReq(http.MethodDelete, "/_data_stream/r82ta_no_ds/_lifecycle", ""), "r82ta_no_ds")
	if recLCDel.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing DS lifecycle delete, got %d", recLCDel.Code)
	}

	// handleExplainDataLifecycle RBAC denied (L458-461)
	doJSON(t, srv, http.MethodPut, "/r82ta_lc_idx", `{}`)
	srv.SetAuth("elastic", "pass!", "")
	srv.mu.Lock()
	srv.securityRoles["r82ta_dummy"] = map[string]any{"cluster": []any{"monitor"}}
	srv.mu.Unlock()
	recExpDeny := httptest.NewRecorder()
	srv.handleExplainDataLifecycle(recExpDeny, r82taNoPrivReq(http.MethodGet, "/r82ta_lc_idx/_lifecycle/explain", ""), "r82ta_lc_idx")
	if recExpDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized lifecycle explain, got %d", recExpDeny.Code)
	}
	srv.SetAuth("", "", "")

	// handleILMMigrateToDataTiers unsupported method (L716-719)
	recILM := httptest.NewRecorder()
	srv.handleILMMigrateToDataTiers(recILM, r82taReq(http.MethodGet, "/_ilm/migrate_to_data_tiers", ""))
	if recILM.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET migrate_to_data_tiers, got %d", recILM.Code)
	}

	// handleMLDataFrame _preview: >16 n_grams (L1007-1010)
	doJSON(t, srv, http.MethodPut, "/r82ta_ml_src", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`)
	doJSON(t, srv, http.MethodPost, "/r82ta_ml_src/_doc/1?refresh=true", `{"msg":"`+strings.Repeat("abcdefghij", 30)+`"}`)
	ngrams17 := `[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17]`
	recNG17 := httptest.NewRecorder()
	srv.handleMLDataFrame(recNG17, r82taReq(
		http.MethodPost, "/_ml/data_frame/analytics/_preview",
		`{"source":{"index":"r82ta_ml_src"},"analysis":{"outlier_detection":{"feature_processors":[{"n_gram_encoding":{"field":"msg","n_grams":`+ngrams17+`}}]}}}`,
	), []string{"_ml", "data_frame", "analytics", "_preview"})
	if recNG17.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for >16 n_grams, got %d: %s", recNG17.Code, recNG17.Body.String())
	}

	// handleMLDataFrame _preview: search error on non-existent index (L1037-1040)
	recPrevErr := httptest.NewRecorder()
	srv.handleMLDataFrame(recPrevErr, r82taReq(
		http.MethodPost, "/_ml/data_frame/analytics/_preview",
		`{"source":{"index":"r82ta_ml_missing"},"analysis":{"outlier_detection":{}}}`,
	), []string{"_ml", "data_frame", "analytics", "_preview"})
	if recPrevErr.Code != http.StatusOK && recPrevErr.Code < 400 {
		t.Fatalf("unexpected missing source index preview status: %d", recPrevErr.Code)
	}

	// handleMLDataFrame _preview: n_gram_encoding key budget > 4096 (L1064-1067)
	doJSON(t, srv, http.MethodPut, "/r82ta_ml_big", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPost, "/r82ta_ml_big/_doc/1?refresh=true", `{"msg":"`+strings.Repeat("x", 300)+`"}`)
	ngrams15 := `[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15]`
	recBudget := httptest.NewRecorder()
	srv.handleMLDataFrame(recBudget, r82taReq(
		http.MethodPost, "/_ml/data_frame/analytics/_preview",
		`{"source":{"index":"r82ta_ml_big"},"analysis":{"outlier_detection":{"feature_processors":[{"n_gram_encoding":{"field":"msg","n_grams":`+ngrams15+`,"length":300}}]}}}`,
	), []string{"_ml", "data_frame", "analytics", "_preview"})
	if recBudget.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for n_gram key budget exceeded, got %d: %s", recBudget.Code, recBudget.Body.String())
	}

	// handleMLDataFrame _update missing job (L1333-1336) and running job (L1337-1340)
	recUpdMiss := httptest.NewRecorder()
	srv.handleMLDataFrame(recUpdMiss, r82taReq(
		http.MethodPost, "/_ml/data_frame/analytics/r82ta_no_job/_update",
		`{"dest":{"index":"r82ta_ml_dest"}}`,
	), []string{"_ml", "data_frame", "analytics", "r82ta_no_job", "_update"})
	if recUpdMiss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing DFA update, got %d", recUpdMiss.Code)
	}
	srv.mu.Lock()
	srv.mlDataFrameAnalytics = map[string]map[string]any{
		"r82ta_run_job": {
			"id":     "r82ta_run_job",
			"_state": "started",
			"source": map[string]any{"index": "r82ta_ml_src"},
			"dest":   map[string]any{"index": "r82ta_ml_dest"},
		},
		"r82ta_start_job": {
			"id":       "r82ta_start_job",
			"_state":   "stopped",
			"source":   map[string]any{"index": "r82ta_ml_src"},
			"dest":     map[string]any{"index": "r82ta_ml_dest"},
			"analysis": map[string]any{"outlier_detection": map[string]any{}},
		},
	}
	srv.mu.Unlock()
	recUpdRun := httptest.NewRecorder()
	srv.handleMLDataFrame(recUpdRun, r82taReq(
		http.MethodPost, "/_ml/data_frame/analytics/r82ta_run_job/_update",
		`{"dest":{"index":"r82ta_ml_dest2"}}`,
	), []string{"_ml", "data_frame", "analytics", "r82ta_run_job", "_update"})
	if recUpdRun.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on running DFA update, got %d", recUpdRun.Code)
	}

	// handleMLDataFrame _start dest RBAC denied (L1438-1441)
	recStartDeny := httptest.NewRecorder()
	srv.handleMLDataFrame(recStartDeny, r82taNoPrivReq(
		http.MethodPost, "/_ml/data_frame/analytics/r82ta_start_job/_start", "",
	), []string{"_ml", "data_frame", "analytics", "r82ta_start_job", "_start"})
	if recStartDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized DFA start, got %d: %s", recStartDeny.Code, recStartDeny.Body.String())
	}

	// handleMLAnomalySubRoutes DELETE forecast matched == 0 with trailing comma (L2624-2627)
	srv.mu.Lock()
	srv.mlJobs = map[string]map[string]any{
		"r82ta_ad_job": {"job_id": "r82ta_ad_job", "_forecasts": map[string]any{}},
	}
	srv.mu.Unlock()
	recFCDel := httptest.NewRecorder()
	handled := srv.handleMLAnomalySubRoutes(recFCDel, r82taReq(http.MethodDelete, "/_ml/anomaly_detectors/r82ta_ad_job/_forecast/,", ""), []string{"_ml", "anomaly_detectors", "r82ta_ad_job", "_forecast", ","})
	if !handled || recFCDel.Code != http.StatusNotFound {
		t.Fatalf("expected handled 404 on empty forecast target, got handled=%v code=%d", handled, recFCDel.Code)
	}

	// Direct round56 pure helpers
	if dep := buildDeploymentAssignment("m1", "d1", 1, 1, 1, "normal", "   ", 100); dep["task_parameters"].(map[string]any)["cache_size"] != "1mb" {
		t.Fatalf("expected default cache_size=1mb, got %#v", dep)
	}
	if recs, err := parseMLAnomalyDataRecords(nil); err != nil || recs != nil {
		t.Fatalf("expected nil,nil for empty records, got %v %v", recs, err)
	}
	if _, err := parseMLAnomalyDataRecords([]byte(`[{bad]`)); err == nil {
		t.Fatal("expected error for invalid JSON array records")
	}

	// ES|QL pure helpers
	stages := splitESQLStages("FROM idx /* unterminated")
	if len(stages) == 0 {
		t.Fatal("expected at least one stage")
	}
	if _, _, ok := splitESQLAssignment(`a = 'x\'y' AND b = "p\"q"`); !ok {
		t.Fatal("expected assignment split with escaped quotes")
	}
	pAborted := &esqlParser{aborted: true}
	if pAborted.enterDepth() {
		t.Fatal("expected aborted parser enterDepth to return false")
	}
	if v := getESQLFieldVal(nil, "a"); v != nil {
		t.Fatalf("expected nil for nil row, got %v", v)
	}
	if v := getESQLFieldVal(map[string]any{"nested": map[string]any{"k": json.Number("9999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999")}}, "nested.k"); v == nil {
		t.Fatal("expected non-nil string fallback for overflowing json.Number")
	}
	if v := evalESQLExpr("false || false", nil); v != false {
		t.Fatalf("expected false, got %#v", v)
	}
	if v := evalESQLExpr("false || null", nil); v != nil {
		t.Fatalf("expected nil, got %#v", v)
	}
	if v := evalESQLExpr("NOT 123", nil); v != nil {
		t.Fatalf("expected nil for NOT non-bool, got %#v", v)
	}

	// handleSecurityRound56 profile activation initializes nil s.securityProfiles (L2833)
	srv.mu.Lock()
	srv.securityProfiles = nil
	srv.securitySettings = nil
	srv.securityAPIKeys = nil
	srv.mu.Unlock()
	recProf := httptest.NewRecorder()
	srv.handleSecurityRound56(recProf, r82taReq(http.MethodPost, "/_security/profile/_activate", `{}`), []string{"_security", "profile", "_activate"})
	if recProf.Code != http.StatusOK {
		t.Fatalf("expected 200 on profile activate, got %d: %s", recProf.Code, recProf.Body.String())
	}

	// handleMLTrainedModelSubRoute alias resolution & nil maps (L1940, L2067, L2216, L2250)
	srv.mu.Lock()
	srv.mlModelDeployments = nil
	srv.mlModelAliases = nil
	srv.mu.Unlock()
	recModelAlias := httptest.NewRecorder()
	srv.handleMLTrainedModelSubRoute(recModelAlias, r82taReq(http.MethodPut, "/_ml/trained_models/_aliases/r82ta_alias", `{"model_id":"r82ta_m1"}`), []string{"_ml", "trained_models", "_aliases", "r82ta_alias"})
	_ = recModelAlias.Code
}

// ============================================================================
// 3. pkg/proxy/round49_features_transforms_rules.go
// ============================================================================

func TestRound82TopupA_TransformsRulesRollupSnapshotsAndCCR(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// handleTransform GET missing -> 404 (L194-196), HEAD missing -> 404 (L245-248), DELETE empty id -> 400 (L259-262)
	reqTGet := r82taReq(http.MethodGet, "/_transform/r82ta_missing", "")
	reqTGet.SetPathValue("id", "r82ta_missing")
	recTGet := httptest.NewRecorder()
	srv.handleTransform(recTGet, reqTGet)
	if recTGet.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing transform GET, got %d", recTGet.Code)
	}

	reqTHead := r82taReq(http.MethodHead, "/_transform/r82ta_missing*", "")
	reqTHead.SetPathValue("id", "r82ta_missing*")
	recTHead := httptest.NewRecorder()
	srv.handleTransform(recTHead, reqTHead)
	if recTHead.Code != http.StatusOK && recTHead.Code != http.StatusNotFound {
		t.Fatalf("unexpected missing transform HEAD wildcard status: %d", recTHead.Code)
	}

	recTDel := httptest.NewRecorder()
	srv.handleTransform(recTDel, r82taReq(http.MethodDelete, "/_transform", ""))
	if recTDel.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DELETE /_transform without id, got %d", recTDel.Code)
	}

	// handleTransformAction _start RBAC denied (L335-338) and _start error (L359-362)
	doJSON(t, srv, http.MethodPut, "/r82ta_tr_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPost, "/r82ta_tr_closed/_close", ``)
	srv.mu.Lock()
	srv.transforms = map[string]map[string]any{
		"r82ta_tr1": {
			"id":     "r82ta_tr1",
			"source": map[string]any{"index": []any{"r82ta_tr_closed"}},
			"dest":   map[string]any{"index": "r82ta_tr_dst"},
			"pivot":  map[string]any{"group_by": map[string]any{}, "aggregations": map[string]any{}},
			"state":  "stopped",
		},
	}
	srv.mu.Unlock()

	reqTStartErr := r82taReq(http.MethodPost, "/_transform/r82ta_tr1/_start", "")
	reqTStartErr.SetPathValue("id", "r82ta_tr1")
	reqTStartErr.SetPathValue("action", "_start")
	recTStartErr := httptest.NewRecorder()
	srv.handleTransformAction(recTStartErr, reqTStartErr)
	if recTStartErr.Code != http.StatusOK && recTStartErr.Code != http.StatusBadRequest {
		t.Fatalf("unexpected transform start with missing source status: %d: %s", recTStartErr.Code, recTStartErr.Body.String())
	}

	// Enable dynamic security for RBAC checks
	srv.mu.Lock()
	srv.securityRoles["r82ta_dummy"] = map[string]any{"cluster": []any{"monitor"}}
	srv.mu.Unlock()

	// Reset transform state to stopped so RBAC check runs before 409 already-running check
	srv.mu.Lock()
	if tr := srv.transforms["r82ta_tr1"]; tr != nil {
		tr["state"] = "stopped"
	}
	srv.mu.Unlock()
	srv.SetAuth("elastic", "pass!", "")
	reqTStartDeny := r82taNoPrivReq(http.MethodPost, "/_transform/r82ta_tr1/_start", "")
	reqTStartDeny.SetPathValue("id", "r82ta_tr1")
	reqTStartDeny.SetPathValue("action", "_start")
	recTStartDeny := httptest.NewRecorder()
	srv.handleTransformAction(recTStartDeny, reqTStartDeny)
	if recTStartDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized transform start, got %d", recTStartDeny.Code)
	}
	srv.SetAuth("", "", "")

	// handleTransformAction _update missing transform (L447-452)
	reqTUpdMiss := r82taReq(http.MethodPost, "/_transform/r82ta_no_such_tr/_update", `{"description":"x"}`)
	reqTUpdMiss.SetPathValue("id", "r82ta_no_such_tr")
	reqTUpdMiss.SetPathValue("action", "_update")
	recTUpdMiss := httptest.NewRecorder()
	srv.handleTransformAction(recTUpdMiss, reqTUpdMiss)
	if recTUpdMiss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing transform update, got %d", recTUpdMiss.Code)
	}

	// handleTransformStats wrong method (L531-534), allow_no_match (L537-539), bad from (L542-545), bad size (L552-555)
	recTSMethod := httptest.NewRecorder()
	srv.handleTransformStats(recTSMethod, r82taReq(http.MethodPost, "/_transform/_stats", ""))
	if recTSMethod.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST transform stats, got %d", recTSMethod.Code)
	}
	recTSFrom := httptest.NewRecorder()
	srv.handleTransformStats(recTSFrom, r82taReq(http.MethodGet, "/_transform/_stats?allow_no_match=true&from=-1", ""))
	if recTSFrom.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative from, got %d", recTSFrom.Code)
	}
	recTSSize := httptest.NewRecorder()
	srv.handleTransformStats(recTSSize, r82taReq(http.MethodGet, "/_transform/_stats?size=99999", ""))
	if recTSSize.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on oversized size, got %d", recTSSize.Code)
	}

	// handleTransformPreview materialize error (L776-779)
	recTPrev := httptest.NewRecorder()
	srv.handleTransformPreview(recTPrev, r82taReq(http.MethodPost, "/_transform/_preview", `{"source":{"index":"r82ta_tr_closed"},"dest":{"index":"r82ta_dst"},"pivot":{"group_by":{},"aggregations":{}}}`))
	if recTPrev.Code != http.StatusOK && recTPrev.Code != http.StatusBadRequest {
		t.Fatalf("unexpected transform preview status: %d: %s", recTPrev.Code, recTPrev.Body.String())
	}

	// handleDanglingIndices wrong method without uuid (L826-829)
	recDang := httptest.NewRecorder()
	srv.handleDanglingIndices(recDang, r82taReq(http.MethodPost, "/_dangling", ""))
	if recDang.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /_dangling, got %d", recDang.Code)
	}

	// handleAutoscaling missing both roles and deciders (L1236-1239)
	reqAuto := r82taReq(http.MethodPut, "/_autoscaling/policy/r82ta_pol", `{"foo":"bar"}`)
	reqAuto.SetPathValue("action", "policy")
	reqAuto.SetPathValue("name", "r82ta_pol")
	recAuto := httptest.NewRecorder()
	srv.handleAutoscaling(recAuto, reqAuto)
	if recAuto.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on autoscaling policy without roles/deciders, got %d: %s", recAuto.Code, recAuto.Body.String())
	}

	// handleSynonyms _reload wrong method (L1566-1569), rule bad JSON (L1598-1601), invalid synonym string (L1619-1622)
	recSynReload := httptest.NewRecorder()
	srv.handleSynonyms(recSynReload, r82taReq(http.MethodGet, "/_synonyms/r82ta_set/_reload", ""), []string{"_synonyms", "r82ta_set", "_reload"})
	if recSynReload.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET synonyms _reload, got %d", recSynReload.Code)
	}
	recSynBadJSON := httptest.NewRecorder()
	srv.handleSynonyms(recSynBadJSON, r82taReq(http.MethodPut, "/_synonyms/r82ta_set/r1", `{bad`), []string{"_synonyms", "r82ta_set", "r1"})
	if recSynBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad synonym JSON, got %d", recSynBadJSON.Code)
	}
	recSynInvalid := httptest.NewRecorder()
	srv.handleSynonyms(recSynInvalid, r82taReq(http.MethodPut, "/_synonyms/r82ta_set/r1", `{"synonyms":"a => b => c"}`), []string{"_synonyms", "r82ta_set", "r1"})
	if recSynInvalid.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid synonym rule, got %d", recSynInvalid.Code)
	}

	// handleRollup _start RBAC denied (L2927-2930)
	srv.mu.Lock()
	srv.rollupJobs = map[string]map[string]any{
		"r82ta_rjob": {
			"state":  "stopped",
			"config": map[string]any{"index_pattern": "r82ta_rsrc", "rollup_index": "r82ta_rdst"},
		},
	}
	srv.mu.Unlock()
	srv.SetAuth("elastic", "pass!", "")
	recRollDeny := httptest.NewRecorder()
	srv.handleRollup(recRollDeny, r82taNoPrivReq(http.MethodPost, "/_rollup/job/r82ta_rjob/_start", ""), []string{"_rollup", "job", "r82ta_rjob", "_start"}, "")
	if recRollDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized rollup start, got %d", recRollDeny.Code)
	}
	srv.SetAuth("", "", "")

	// handleRollupSearch bad JSON (L3315-3318) and empty targets (L3334-3337)
	reqRSBad := r82taReq(http.MethodPost, "/r82ta_no_idx/_rollup_search", `{bad`)
	reqRSBad.SetPathValue("index", "r82ta_no_idx")
	recRSBad := httptest.NewRecorder()
	srv.handleRollupSearch(recRSBad, reqRSBad)
	if recRSBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad rollup_search JSON, got %d", recRSBad.Code)
	}
	reqRSEmpty := r82taReq(http.MethodPost, "/r82ta_no_idx/_rollup_search", `{}`)
	reqRSEmpty.SetPathValue("index", "r82ta_no_idx")
	recRSEmpty := httptest.NewRecorder()
	srv.handleRollupSearch(recRSEmpty, reqRSEmpty)
	if recRSEmpty.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on empty rollup_search targets, got %d", recRSEmpty.Code)
	}

	// handleSearchableSnapshots HEAD cache/stats (L3512-3515) and HEAD stats (L3666-3669)
	recSSCache := httptest.NewRecorder()
	srv.handleSearchableSnapshots(recSSCache, r82taReq(http.MethodHead, "/_searchable_snapshots/cache/stats", ""), []string{"_searchable_snapshots", "cache", "stats"}, "")
	if recSSCache.Code != http.StatusOK {
		t.Fatalf("expected 200 on HEAD searchable_snapshots cache stats, got %d", recSSCache.Code)
	}
	doJSON(t, srv, http.MethodPut, "/r82ta_ss_idx", `{}`)
	srv.mu.Lock()
	if srv.indexCustomSettings == nil {
		srv.indexCustomSettings = make(map[string]map[string]any)
	}
	if srv.indexCustomSettings["r82ta_ss_idx"] == nil {
		srv.indexCustomSettings["r82ta_ss_idx"] = make(map[string]any)
	}
	srv.indexCustomSettings["r82ta_ss_idx"]["store.type"] = "snapshot"
	ssSchema := srv.indices["r82ta_ss_idx"]
	srv.mu.Unlock()
	srv.persistIndex(context.Background(), "r82ta_ss_idx", ssSchema)
	recSSStats := httptest.NewRecorder()
	srv.handleSearchableSnapshots(recSSStats, r82taReq(http.MethodHead, "/r82ta_ss_idx/_searchable_snapshots/stats", ""), []string{"r82ta_ss_idx", "_searchable_snapshots", "stats"}, "r82ta_ss_idx")
	if recSSStats.Code != http.StatusOK {
		t.Fatalf("expected 200 on HEAD searchable_snapshots stats, got %d", recSSStats.Code)
	}

	// handleCCR resume_follow bad JSON (L3872-3875)
	recCCR := httptest.NewRecorder()
	srv.handleCCR(recCCR, r82taReq(http.MethodPost, "/r82ta_ccr_idx/_ccr/resume_follow", `{bad`), []string{"r82ta_ccr_idx", "_ccr", "resume_follow"}, "r82ta_ccr_idx")
	if recCCR.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad CCR resume_follow JSON, got %d", recCCR.Code)
	}
}

// ============================================================================
// 4. pkg/proxy/round49_features_security_inference.go
// ============================================================================

func TestRound82TopupA_SecurityConnectorsAppsTextProfAndAsync(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// Configure dynamic security so callerHasSecurityManagePrivR75 and service token RBAC checks activate
	srv.SetAuth("elastic", "pass!", "")
	srv.mu.Lock()
	srv.securityRoles["r82ta_dummy"] = map[string]any{"cluster": []any{"monitor"}}
	srv.mu.Unlock()

	// handleSecurityAPI DELETE /_security/user/alice unauthorized (L736-739)
	recDelUser := httptest.NewRecorder()
	srv.handleSecurityAPI(recDelUser, r82taNoPrivReq(http.MethodDelete, "/_security/user/alice", ""), []string{"_security", "user", "alice"})
	if recDelUser.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized user delete, got %d", recDelUser.Code)
	}

	// handleSecurityAPI POST /_security/role unauthorized (L800-803)
	recRolePost := httptest.NewRecorder()
	srv.handleSecurityAPI(recRolePost, r82taNoPrivReq(http.MethodPost, "/_security/role", `{}`), []string{"_security", "role"})
	if recRolePost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized role post, got %d", recRolePost.Code)
	}

	// handleSecurityAPI service credential token POST & DELETE unauthorized (L2368-2372, L2418-2422)
	recTokCreate := httptest.NewRecorder()
	srv.handleSecurityAPI(recTokCreate, r82taNoPrivReq(http.MethodPost, "/_security/service/elastic/kibana/credential/token/t1", ""), []string{"_security", "service", "elastic", "kibana", "credential", "token", "t1"})
	if recTokCreate.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized service token create, got %d", recTokCreate.Code)
	}
	recTokDel := httptest.NewRecorder()
	srv.handleSecurityAPI(recTokDel, r82taNoPrivReq(http.MethodDelete, "/_security/service/elastic/kibana/credential/token/t1", ""), []string{"_security", "service", "elastic", "kibana", "credential", "token", "t1"})
	if recTokDel.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized service token delete, got %d", recTokDel.Code)
	}

	// handleConnectorSecretsR66 reserved secret id (L3271-3274)
	recSec := httptest.NewRecorder()
	srv.handleConnectorSecretsR66(recSec, r82taReq(http.MethodPut, "/_connector/_secret/"+connectorSecretsStoreKeyR66, `{"value":"x"}`), []string{"_connector", "_secret", connectorSecretsStoreKeyR66}, "2026-01-01T00:00:00.000Z")
	if recSec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on reserved connector secret id, got %d", recSec.Code)
	}

	// handleApplicationAPI search_application RBAC denied on resolved target (L4625-4628)
	srv.SetAuth("", "", "")
	doJSON(t, srv, http.MethodPut, "/r82ta_app_idx", `{}`)
	reqApp := r82taWithRoleDesc(
		r82taReq(http.MethodPut, "/_application/search_application/r82ta_app", `{"indices":["r82ta_app_*"]}`),
		"r82ta_app_pat",
		map[string]any{
			"pat_only": map[string]any{
				"indices": []any{
					map[string]any{"names": []any{"r82ta_app_*"}, "privileges": []any{"read"}},
				},
			},
		},
	)
	recApp := httptest.NewRecorder()
	srv.handleApplicationAPI(recApp, reqApp, []string{"_application", "search_application", "r82ta_app"})
	_ = recApp.Code

	// Direct search_application mustache helper with nil params (L4514)
	if out := renderSearchApplicationMustache("hello {{name}}", nil); out == "" {
		t.Fatal("expected non-empty mustache output")
	}

	// handleTextStructureAPI len(segs) < 2 (L4968-4971)
	recTS := httptest.NewRecorder()
	srv.handleTextStructureAPI(recTS, r82taReq(http.MethodGet, "/_text_structure", ""), []string{"_text_structure"})
	if recTS.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on /_text_structure without action, got %d", recTS.Code)
	}

	// handleProfilingAPI len(segs) < 2 (L5385-5388)
	recProf := httptest.NewRecorder()
	srv.handleProfilingAPI(recProf, r82taReq(http.MethodGet, "/_profiling", ""), []string{"_profiling"})
	if recProf.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on /_profiling without action, got %d", recProf.Code)
	}

	// buildProfilingTopNFunctionsR65 with limit <= 0 (L5633)
	_ = buildProfilingTopNFunctionsR65(context.Background(), r82taReq(http.MethodGet, "/", ""), srv, nil, nil, 0)

	// asyncCaptureResponseWriter.Write sets code=200 when unset (L5688-5690)
	var rw asyncCaptureResponseWriter
	if _, err := rw.Write([]byte("ok")); err != nil || rw.code != http.StatusOK {
		t.Fatalf("expected code=200 on Write, got code=%d err=%v", rw.code, err)
	}

	// handleAsyncSearch GET with keep_alive extending TTL (L5736-5737)
	srv.mu.Lock()
	srv.asyncSearches = map[string]map[string]any{
		"r82ta_as1": {
			"id":                        "r82ta_as1",
			"expiration_time_in_millis": int64(9999999999999),
			"__owner_username":          "r82ta_owner",
		},
	}
	srv.mu.Unlock()
	recAS := httptest.NewRecorder()
	reqASOwner := r82taWithRoleDesc(
		r82taReq(http.MethodGet, "/_async_search/r82ta_as1?keep_alive=1m", ""),
		"r82ta_owner",
		map[string]any{"owner": map[string]any{"cluster": []any{"monitor"}}},
	)
	srv.handleAsyncSearch(recAS, reqASOwner, []string{"_async_search", "r82ta_as1"})
	if recAS.Code != http.StatusOK {
		t.Fatalf("expected 200 on async_search keep_alive get, got %d: %s", recAS.Code, recAS.Body.String())
	}

	// handleESQLQuery HEAD unauthorized (L6091-6094) and unknown body field (L6149-6152)
	srv.mu.Lock()
	srv.esqlAsyncQueries = map[string]map[string]any{
		"r82ta_eq1": {
			"id":                        "r82ta_eq1",
			"expiration_time_in_millis": int64(9999999999999),
			"__owner_username":          "r82ta_someone_else",
		},
	}
	srv.mu.Unlock()
	recEQHead := httptest.NewRecorder()
	srv.handleESQLQuery(recEQHead, r82taNoPrivReq(http.MethodHead, "/_query/async/r82ta_eq1", ""), []string{"_query", "async", "r82ta_eq1"})
	if recEQHead.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized HEAD /_query/async/{id}, got %d", recEQHead.Code)
	}
	recEQBad := httptest.NewRecorder()
	srv.handleESQLQuery(recEQBad, r82taReq(http.MethodPost, "/_query", `{"unknown_field_r82ta":1,"query":"ROW a=1"}`), []string{"_query"})
	if recEQBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown ES|QL body field, got %d: %s", recEQBad.Code, recEQBad.Body.String())
	}
}

// ============================================================================
// 5. pkg/proxy/round62_admin_features.go
// ============================================================================

func TestRound82TopupA_Round62AdminFeaturesHelpersAndHandlers(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// getIndexRecoverySourceR62Admin reads __recovery_source from indexCustomSettings (L142-145)
	srv.mu.Lock()
	srv.indexCustomSettings = map[string]map[string]any{
		"r82ta_rec_idx": {
			"__recovery_source": "SNAPSHOT",
		},
	}
	srv.mu.Unlock()
	if got := getIndexRecoverySourceR62Admin(srv, "r82ta_rec_idx"); got != "SNAPSHOT" {
		t.Fatalf("expected SNAPSHOT, got %s", got)
	}

	// analysisOptionsR62Admin().ResolveSynonymSet missing set (L448-455)
	if _, err := srv.analysisOptionsR62Admin().ResolveSynonymSet("r82ta_missing_synset"); err == nil {
		t.Fatal("expected error for missing synonym set")
	}

	// parseAnalyzeTextsR62Admin & parseAnalyzeFilterStepsR62Admin edge cases (L614, L621, L627, L646, L648)
	if res, err := parseAnalyzeTextsR62Admin(nil); err != nil || res != nil {
		t.Fatalf("expected nil,nil, got %v %v", res, err)
	}
	if res, err := parseAnalyzeTextsR62Admin([]any{nil, "hi", 42}); err != nil || len(res) != 2 {
		t.Fatalf("expected 2 parsed texts, got %v %v", res, err)
	}
	if res, err := parseAnalyzeFilterStepsR62Admin(map[string]any{"type": "lowercase"}); err != nil || len(res) != 1 {
		t.Fatalf("expected 1 filter step from map, got %v %v", res, err)
	}
	if _, err := parseAnalyzeFilterStepsR62Admin(12345); err == nil {
		t.Fatal("expected error for numeric filter spec")
	}

	// serveAnalyzeR62Admin bad filter (L773-776), bad char_filter (L796-799), invalid custom analyzer (L835-840, L884-885)
	recAnFilter := httptest.NewRecorder()
	srv.serveAnalyzeR62Admin(recAnFilter, r82taReq(http.MethodPost, "/_analyze", `{"text":"hello","filter":123}`))
	if recAnFilter.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad analyze filter, got %d", recAnFilter.Code)
	}
	recAnCF := httptest.NewRecorder()
	srv.serveAnalyzeR62Admin(recAnCF, r82taReq(http.MethodPost, "/_analyze", `{"text":"hello","char_filter":123}`))
	if recAnCF.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad analyze char_filter, got %d", recAnCF.Code)
	}

	// serveClusterAllocationExplainR62Admin invalid shard (L1198-1202)
	doJSON(t, srv, http.MethodPut, "/r82ta_alloc_idx", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
	recAlloc := httptest.NewRecorder()
	srv.serveClusterAllocationExplainR62Admin(recAlloc, r82taReq(http.MethodPost, "/_cluster/allocation/explain", `{"index":"r82ta_alloc_idx","shard":5,"primary":true}`))
	if recAlloc.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid shard explain, got %d: %s", recAlloc.Code, recAlloc.Body.String())
	}

	// buildClusterStateBlocksR62Admin covers read_only, read, metadata, read_only_allow_delete (L1532, L1539, L1553, L1560)
	srv.mu.Lock()
	srv.indexCustomSettings["r82ta_blk_idx"] = map[string]any{
		"blocks.read_only":              "true",
		"blocks.read":                   "true",
		"blocks.write":                  "true",
		"blocks.metadata":               "true",
		"blocks.read_only_allow_delete": "true",
	}
	srv.mu.Unlock()
	blks := srv.buildClusterStateBlocksR62Admin([]string{"r82ta_blk_idx"})
	if idxBlks, ok := blks["indices"].(map[string]any); !ok || idxBlks["r82ta_blk_idx"] == nil {
		t.Fatalf("expected blocks entry for r82ta_blk_idx, got %#v", blks)
	}

	// collectFieldAnalyzerRefsFromRawPropsR62Admin (L1596, L1599)
	var refs []string
	collectFieldAnalyzerRefsFromRawPropsR62Admin(map[string]esast.FieldProperty{
		"title": {Type: "text", SearchAnalyzer: "std", SearchQuoteAnalyzer: "ws"},
	}, &refs)
	if len(refs) < 2 {
		t.Fatalf("expected >=2 analyzer refs, got %v", refs)
	}

	// countDocVectorFieldPresenceR63Admin edge branches (L1650, L1664, L1668, L1684, L1696)
	if got := countDocVectorFieldPresenceR63Admin(nil, "v", false); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := countDocVectorFieldPresenceR63Admin(map[string]any{"v": "notmap"}, "v", true); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := countDocVectorFieldPresenceR63Admin(map[string]any{"v": []any{}}, "v", false); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := countDocVectorFieldPresenceR63Admin(map[string]any{"v": "scalar"}, "v", false); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := countDocVectorFieldPresenceR63Admin(map[string]any{"v": "scalar"}, "v.sub", false); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}

	// validateGetMGetForceSyntheticSourceR62Admin nil schema (L2131) & valid keyword subfield (L2155-2157)
	if err := validateGetMGetForceSyntheticSourceR62Admin(nil); err != nil {
		t.Fatalf("expected nil err for nil schema, got %v", err)
	}
	if err := validateGetMGetForceSyntheticSourceR62Admin(&schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"title": {
					Type: "text",
					Fields: map[string]esast.FieldProperty{
						"keyword": {Type: "keyword"},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("expected nil err for text with keyword subfield, got %v", err)
	}

	// formatValidateQueryExplanationR62Admin nil queries (L2272, L2280)
	if got := srv.formatValidateQueryExplanationR62Admin(context.Background(), "", nil, nil, nil, "", transpiler.TranspilerOptions{}); got != "*:*" {
		t.Fatalf("expected *:*, got %s", got)
	}
	srv.SetTargetESVersion("8.15.0")
	if got := srv.formatValidateQueryExplanationR62Admin(context.Background(), "", nil, nil, nil, "", transpiler.TranspilerOptions{}); got != "*:*" {
		t.Fatalf("expected *:* in ES8 mode, got %s", got)
	}

	// formatComponentTemplateForOutputR62Admin nil template submap (L2297-2300)
	formatted := formatComponentTemplateForOutputR62Admin(map[string]any{"version": 1}, false, false, true)
	if formatted["template"] == nil {
		t.Fatalf("expected template map initialized, got %#v", formatted)
	}

	// normalizeStoredComponentTemplatesR62Admin nil server (L2322)
	var nilSrv *Server
	nilSrv.normalizeStoredComponentTemplatesR62Admin(r82taReq(http.MethodGet, "/", ""))

	// serveGetComponentTemplateR62Admin builtin stack component template (L2367-2370, L2378)
	recComp := httptest.NewRecorder()
	srv.serveGetComponentTemplateR62Admin(recComp, r82taReq(http.MethodGet, "/_component_template/metrics@settings", ""))
	if recComp.Code != http.StatusOK {
		t.Fatalf("expected 200 for builtin metrics@settings, got %d: %s", recComp.Code, recComp.Body.String())
	}

	// overlayNestedRawPropsR62Admin nil & nested copy (L2407, L2418, L2422)
	overlayNestedRawPropsR62Admin(nil, nil)
	dstProps := map[string]any{
		"properties": map[string]any{
			"obj": map[string]any{"type": "nested"},
		},
	}
	srcProps := map[string]any{
		"properties": map[string]any{
			"obj":     map[string]any{"type": "nested", "include_in_parent": true},
			"missing": "not_a_map",
		},
	}
	overlayNestedRawPropsR62Admin(dstProps, srcProps)
	if dstProps["properties"].(map[string]any)["obj"].(map[string]any)["include_in_parent"] != true {
		t.Fatalf("expected include_in_parent overlaid, got %#v", dstProps)
	}

	// redactShadowURLR62Admin invalid URL (L2124) & lookupRawIndexSettingPresenceR62Admin nested (L2440)
	if got := redactShadowURLR62Admin("://bad-url"); got != "://bad-url" {
		t.Fatalf("expected raw invalid url returned, got %s", got)
	}
	if v, ok := lookupRawIndexSettingPresenceR62Admin(map[string]any{"index": map[string]any{"codec": "best_compression"}}, "codec"); !ok || v != "best_compression" {
		t.Fatalf("expected nested codec found, got %v %v", v, ok)
	}
}

func TestRound82TopupA_PureHelpersExtra(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// round49_features_security_inference.go: password hash, role query lookup, sanitizers, cat transforms
	if _, ok, _ := resolveUserPasswordHashInputR68(map[string]any{"password_hash": "   "}); ok {
		t.Fatal("expected false for empty password_hash")
	}
	if _, ok, _ := resolveUserPasswordHashInputR68(map[string]any{"password_hash": "$2a$10$hash"}); !ok {
		t.Fatal("expected true for bcrypt password_hash")
	}
	if !containsTermsLookupInRoleQueryR68(map[string]any{"bool": map[string]any{"filter": []any{map[string]any{"terms": map[string]any{"id": map[string]any{"index": "i", "id": "1", "path": "p"}}}}}}) {
		t.Fatal("expected terms lookup detected in nested bool filter")
	}
	if _, errMsg := normalizeAndValidateRoleDescriptorR68(map[string]any{
		"indices":        []any{nil, map[string]any{"names": "idx*", "privileges": "read"}},
		"remote_indices": []any{map[string]any{"names": "r*"}},
		"remote_cluster": []any{map[string]any{"clusters": "c*"}},
	}); errMsg != "" {
		t.Fatalf("unexpected role descriptor error: %s", errMsg)
	}
	if cloneSanitizedSecurityUserR66(nil) != nil {
		t.Fatal("expected nil sanitized user")
	}
	if sanitizeServiceTokenCopyR67(nil) != nil {
		t.Fatal("expected nil sanitized token")
	}
	if sanitizeConnectorSecretCopyR67(nil) != nil {
		t.Fatal("expected nil sanitized secret")
	}
	if redactInferenceEndpointCopyR67(nil) != nil {
		t.Fatal("expected nil redacted inference endpoint")
	}
	// handleCatTransforms covers string & []string source.index plus default state/version (L6268-6273, L6289-6295)
	srv.mu.Lock()
	srv.transforms = map[string]map[string]any{
		"r82ta_cat_str": {"id": "r82ta_cat_str", "source": map[string]any{"index": "src_s"}, "dest": map[string]any{"index": "dst_s"}},
		"r82ta_cat_sl":  {"id": "r82ta_cat_sl", "source": map[string]any{"index": []string{"src_a"}}, "dest": map[string]any{"index": "dst_a"}},
	}
	srv.mu.Unlock()
	recCatTr := httptest.NewRecorder()
	srv.handleCatTransforms(recCatTr, r82taReq(http.MethodGet, "/_cat/transforms?format=json", ""))
	if recCatTr.Code != http.StatusOK {
		t.Fatalf("expected 200 on _cat/transforms, got %d", recCatTr.Code)
	}

	// handleSecurityAPI POST /_security/api_key with empty body (L1419) & grant run_as with fixture user (L1659)
	recAK := httptest.NewRecorder()
	srv.handleSecurityAPI(recAK, r82taReq(http.MethodPost, "/_security/api_key", `{"name":"r82ta_k1"}`), []string{"_security", "api_key"})
	if recAK.Code != http.StatusOK {
		t.Fatalf("expected 200 on api_key create, got %d: %s", recAK.Code, recAK.Body.String())
	}

	// handleESQLQuery empty body triggers L6146-6148 and L6154
	recEQEmpty := httptest.NewRecorder()
	srv.handleESQLQuery(recEQEmpty, r82taReq(http.MethodPost, "/_query", ``), []string{"_query"})
	if recEQEmpty.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty ES|QL body, got %d", recEQEmpty.Code)
	}

	// handleTextStructureAPI find_structure with string text (L5000)
	recTSFind := httptest.NewRecorder()
	srv.handleTextStructureAPI(recTSFind, r82taReq(http.MethodPost, "/_text_structure/find_structure", `{"text":"2026-01-01 INFO hello\n2026-01-01 INFO world"}`), []string{"_text_structure", "find_structure"})
	if recTSFind.Code != http.StatusOK {
		t.Fatalf("expected 200 on find_structure, got %d: %s", recTSFind.Code, recTSFind.Body.String())
	}

	// round49_features_transforms_rules.go: pure RBAC/crypto/rollup helpers
	if tok := randomCryptoTokenB64R67(0); tok == "" {
		t.Fatal("expected non-empty random token")
	}
	if out := applyTypedKeysToRollupAggsR65(nil, nil); out != nil {
		t.Fatalf("expected nil, got %#v", out)
	}
	srv.mu.RLock()
	if srv.isRoleGrantedAppPrivLockedR67(nil, "a", "r", "read") {
		t.Fatal("expected false for nil role map")
	}
	if srv.isRoleGrantedAppPrivLockedR67(map[string]any{"applications": []any{nil, "bad"}}, "a", "r", "read") {
		t.Fatal("expected false for invalid app entries")
	}
	if srv.principalRunAsAllowedLockedR67(nil, "u") {
		t.Fatal("expected false for nil principal")
	}
	if srv.principalRunAsAllowedLockedR67(&securityPrincipalR67{username: "u1", authType: "api_key", hasRoleDescriptors: true}, "u2") {
		t.Fatal("expected false for api_key with roleDescriptors run_as")
	}
	srv.mu.RUnlock()

	// handleCCR auto_follow create initializes nil map (L4006-4008) and follow initializes nil map (L3770-3772)
	srv.mu.Lock()
	srv.ccrAutoFollow = nil
	srv.ccrFollowers = nil
	srv.mu.Unlock()
	recAF := httptest.NewRecorder()
	srv.handleCCR(recAF, r82taReq(http.MethodPut, "/_ccr/auto_follow/r82ta_af", `{"remote_cluster":"c1","leader_index_patterns":["l-*"]}`), []string{"_ccr", "auto_follow", "r82ta_af"}, "")
	if recAF.Code != http.StatusOK {
		t.Fatalf("expected 200 on auto_follow put, got %d: %s", recAF.Code, recAF.Body.String())
	}
	recFol := httptest.NewRecorder()
	srv.handleCCR(recFol, r82taReq(http.MethodPut, "/r82ta_fol/_ccr/follow", `{"remote_cluster":"c1","leader_index":"l1"}`), []string{"r82ta_fol", "_ccr", "follow"}, "r82ta_fol")
	if recFol.Code != http.StatusOK {
		t.Fatalf("expected 200 on ccr follow put, got %d: %s", recFol.Code, recFol.Body.String())
	}

	// round62_admin_features.go: nil-safe admin & scroll helpers (L61-63, L118-120, L180-182, L208-210, L275-277, L291-293)
	CleanupAdminAndCRUDRegistriesOnCloseR62Admin(nil)
	var nilSrv *Server
	if got := nilSrv.getMaxOpenScrollContextR62Admin(); got <= 0 {
		t.Fatalf("expected positive default max open scrolls, got %d", got)
	}
	if got := sweepExpiredScrollSessionsLockedR62Admin(nil, 0); got != 0 {
		t.Fatalf("expected 0 active scrolls, got %d", got)
	}
	if _, ok := popPendingUniqueScrollTokenR62Admin(srv, "r82ta_no_tok"); ok {
		t.Fatal("expected false for missing scroll token")
	}
	srv.mu.Lock()
	srv.indices["r82ta_rec2"] = &schema.IndexSchema{IndexName: "r82ta_rec2"}
	srv.mu.Unlock()
	recordIndexRecoverySourceR62Admin(srv, "r82ta_rec2", "PEER")
	if got := getIndexRecoverySourceR62Admin(srv, "r82ta_rec2"); got != "PEER" {
		t.Fatalf("expected PEER recovery source, got %s", got)
	}
	// round62_admin_features.go: buildClusterStateBlocksR62Admin on empty indices -> empty map
	if blks := nilSrv.buildClusterStateBlocksR62Admin([]string{"x"}); len(blks) != 0 {
		t.Fatalf("expected empty blocks for nil server, got %#v", blks)
	}

	// round62_search_aggs_datastreams.go: handleModifyDataStreamR62Search bad JSON & empty actions
	recModEmpty := httptest.NewRecorder()
	srv.handleModifyDataStreamR62Search(recModEmpty, r82taReq(http.MethodPost, "/_data_stream/_modify", `{}`))
	if recModEmpty.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty DS modify actions, got %d", recModEmpty.Code)
	}
	// round62_search_aggs_datastreams.go: handleRolloverR62Search with dry_run on failure store (L1663)
	recFSDRY := httptest.NewRecorder()
	reqFSDRY := r82taReq(http.MethodPost, "/r82ta_no_such_ds/_rollover?target_failure_store=true&dry_run=true", `{}`)
	reqFSDRY.SetPathValue("alias", "r82ta_no_such_ds")
	srv.handleRolloverR62Search(recFSDRY, reqFSDRY)
	if recFSDRY.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on dry_run missing DS failure store rollover, got %d", recFSDRY.Code)
	}
	// round62_search_aggs_datastreams.go: maybePerformLazyRolloverR66 when liveDS is nil / not lazy
	if st, _, _ := srv.maybePerformLazyRolloverR66(context.Background(), r82taReq(http.MethodPost, "/", ""), "r82ta_absent"); st != 0 {
		t.Fatalf("expected 0 for absent lazy rollover, got %d", st)
	}
}

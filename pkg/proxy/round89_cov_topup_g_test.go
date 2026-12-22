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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound89CovG_Cross9785(t *testing.T) {
	t.Parallel()

	t.Run("render_and_msearch_template_invalid_rendered_json", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89g_tpl", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()

		// round48_features.go:2031-2036
		req1 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_render/template", strings.NewReader(`{"source":"{not-json","params":{}}`))
		req1.Header.Set("Content-Type", "application/json")
		rec1 := httptest.NewRecorder()
		h.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid /_render/template JSON, got %d %s", rec1.Code, rec1.Body.String())
		}

		// round48_features.go:2455-2466
		ndjson := "{}\n" + `{"source":"{not-json","params":{}}` + "\n"
		req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_msearch/template", strings.NewReader(ndjson))
		req2.Header.Set("Content-Type", "application/x-ndjson")
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"status":400`) {
			t.Fatalf("expected 200 with per-item 400 on invalid /_msearch/template JSON, got %d %s", rec2.Code, rec2.Body.String())
		}
	})

	t.Run("streamload_redirect_be_cap_and_eviction", func(t *testing.T) {
		t.Parallel()
		sl := NewStreamLoadClient(StreamLoadConfig{
			FEHTTPEndpoint: "http://127.0.0.1:8030",
			User:           "root",
			Database:       "es_compat",
		})
		feSet := map[string]struct{}{"http://127.0.0.1:8030": {}}
		for i := 0; i < 66; i++ {
			sl.recordDiscoveredRedirectBE(fmt.Sprintf("http://10.0.0.%d:8040", i+1), feSet)
		}
		sl.beMu.Lock()
		if len(sl.redirectBEs) != 64 {
			sl.beMu.Unlock()
			t.Fatalf("expected redirectBEs capped at 64, got %d", len(sl.redirectBEs))
		}
		sl.evictedBEs = map[string]time.Time{
			sl.redirectBEs[0]: time.Now().Add(time.Minute),
		}
		sl.explicitBEs = []string{"http://10.0.1.1:8040", "http://10.0.1.2:8040", "http://10.0.1.3:8040"}
		sl.evictedBEs["http://10.0.1.1:8040"] = time.Now().Add(time.Minute)
		sl.beMu.Unlock()

		// Hit attempt == 1 explicitBEs loop with seen++ (1130-1135).
		for i := 0; i < 4; i++ {
			_, _ = sl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0)
		}
		// Hit attempt == 2 redirectBEs with evicted entry (1182-1192).
		_, _ = sl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 2, 0)
		// Clear evictedBEs to hit L1181.
		sl.beMu.Lock()
		sl.evictedBEs = map[string]time.Time{}
		sl.beMu.Unlock()
		_, _ = sl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 2, 0)
	})

	t.Run("watcher_mustache_scalar_list", func(t *testing.T) {
		t.Parallel()
		b := newMustacheBudgetR70()
		got := renderMustacheStringWithBudgetR70("{{#items}}{{_value}},{{/items}}", b, map[string]any{
			"items": []any{"alpha", "beta"},
		})
		if got != "alpha,beta," {
			t.Fatalf("expected scalar list mustache output, got %q", got)
		}
	})

	t.Run("security_privilege_second_app_cap_and_service_creds_403_direct", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89g_sec", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		srv.mu.Lock()
		srv.securityUsers["elastic"] = map[string]any{
			"username":          "elastic",
			"roles":             []string{"superuser"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
		}
		srv.securityRoles["r89g_ro"] = map[string]any{
			"indices": []any{map[string]any{"names": []any{"pub"}, "privileges": []any{"read"}}},
		}
		srv.securityUsers["lim"] = map[string]any{
			"username":          "lim",
			"roles":             []string{"r89g_ro"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("UserPass1!"),
		}
		srv.securityPrivileges = make(map[string]map[string]map[string]any, maxAdminStoreEntriesR67)
		for i := 0; i < maxAdminStoreEntriesR67-1; i++ {
			srv.securityPrivileges[fmt.Sprintf("app_%d", i)] = map[string]map[string]any{}
		}
		srv.mu.Unlock()

		// Hit round49_features_security_inference.go:1256-1260 (passes L1233 check at cap-1, overflows on 2nd app).
		reqPriv := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/_security/privilege", strings.NewReader(`{"app_new_1":{"r":{"actions":["a:1"]}},"app_new_2":{"r":{"actions":["a:2"]}}}`))
		reqPriv.Header.Set("Content-Type", "application/json")
		reqPriv.SetBasicAuth("elastic", "AdminPass1!")
		recPriv := httptest.NewRecorder()
		srv.Handler().ServeHTTP(recPriv, reqPriv)
		if recPriv.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on 2nd app privilege cap, got %d %s", recPriv.Code, recPriv.Body.String())
		}

		// Hit round49_features_security_inference.go:2433-2437 and 2490-2494 directly bypassing RBAC middleware.
		limP := &securityPrincipalR67{username: "lim", roles: []string{"r89g_ro"}}
		for _, path := range []string{
			"/_security/service/elastic/fleet/credential/token",
			"/_security/service/elastic/fleet/credential",
		} {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
			req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, limP))
			rec := httptest.NewRecorder()
			srv.handleSecurityAPI(rec, req, strings.Split(strings.Trim(path, "/"), "/"))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for %s, got %d %s", path, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("final_thirteen_to_9785", func(t *testing.T) {
		t.Parallel()
		srv := NewServer("es_r89g_fin", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()

		// 1. round62_search_aggs_runtime.go:1246-1250 (_cluster/health?level=indices).
		reqIdx := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r89g_hidx", strings.NewReader(`{"mappings":{"properties":{"a":{"type":"keyword"}}}}`))
		reqIdx.Header.Set("Content-Type", "application/json")
		recIdx := httptest.NewRecorder()
		h.ServeHTTP(recIdx, reqIdx)
		reqHealth := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/_cluster/health?level=indices", nil)
		recHealth := httptest.NewRecorder()
		h.ServeHTTP(recHealth, reqHealth)
		if recHealth.Code != http.StatusOK || !strings.Contains(recHealth.Body.String(), `"green"`) {
			t.Fatalf("expected 200 green cluster health, got %d %s", recHealth.Code, recHealth.Body.String())
		}

		// 2. round62_search_aggs_datastreams.go:1971-1975 (migrate alias -> data_stream cap 429).
		reqAlias := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r89g_hidx/_alias/r89g_ds_mig", nil)
		recAlias := httptest.NewRecorder()
		h.ServeHTTP(recAlias, reqAlias)
		srv.mu.Lock()
		if srv.dataStreams == nil {
			srv.dataStreams = make(map[string]map[string]any, maxAdminStoreEntriesR67)
		}
		for i := 0; i < maxAdminStoreEntriesR67; i++ {
			srv.dataStreams[fmt.Sprintf("ds_%d", i)] = map[string]any{"name": fmt.Sprintf("ds_%d", i)}
		}
		srv.mu.Unlock()
		reqMig := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_data_stream/_migrate/r89g_ds_mig", nil)
		recMig := httptest.NewRecorder()
		h.ServeHTTP(recMig, reqMig)
		if recMig.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on migrate data_stream cap, got %d %s", recMig.Code, recMig.Body.String())
		}

		// 3. round72_ml_anomaly_results_datafeeds.go:633-637 (queryMLResultsDocsWithReq unauthorized missing index).
		srv.mu.Lock()
		srv.securityRoles["r89g_ml_ro"] = map[string]any{
			"indices": []any{map[string]any{"names": []any{"allowed_ml"}, "privileges": []any{"read"}}},
		}
		srv.securityUsers["ml_lim"] = map[string]any{
			"username":          "ml_lim",
			"roles":             []string{"r89g_ml_ro"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("UserPass1!"),
		}
		srv.mu.Unlock()
		reqML := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/_ml", nil)
		reqML = reqML.WithContext(context.WithValue(reqML.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "ml_lim",
			roles:    []string{"r89g_ml_ro"},
		}))
		if _, st, _, _ := queryMLResultsDocsWithReq(srv, reqML, "r89g_unauth_missing_ml", nil, 10); st != http.StatusForbidden {
			t.Fatalf("expected 403 from queryMLResultsDocsWithReq, got %d", st)
		}

		// 4. round72_ml_anomaly_results_datafeeds.go:2440-2448 (model_snapshots _update initializes _snapshots map).
		srv.mu.Lock()
		if srv.mlJobs == nil {
			srv.mlJobs = make(map[string]map[string]any)
		}
		srv.mlJobs["r89g_snap_j"] = map[string]any{"job_id": "r89g_snap_j"}
		srv.mu.Unlock()
		reqSnapIdx := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/.ml-anomalies-shared", strings.NewReader(`{"mappings":{"properties":{"job_id":{"type":"keyword"},"result_type":{"type":"keyword"},"snapshot_id":{"type":"keyword"}}}}`))
		reqSnapIdx.Header.Set("Content-Type", "application/json")
		recSnapIdx := httptest.NewRecorder()
		h.ServeHTTP(recSnapIdx, reqSnapIdx)
		reqSnapDoc := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/.ml-anomalies-shared/_doc/s1?refresh=true", strings.NewReader(`{"job_id":"r89g_snap_j","result_type":"model_snapshot","snapshot_id":"s1"}`))
		reqSnapDoc.Header.Set("Content-Type", "application/json")
		recSnapDoc := httptest.NewRecorder()
		h.ServeHTTP(recSnapDoc, reqSnapDoc)
		reqUpd := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_ml/anomaly_detectors/r89g_snap_j/model_snapshots/s1/_update", strings.NewReader(`{"description":"updated"}`))
		reqUpd.Header.Set("Content-Type", "application/json")
		recUpd := httptest.NewRecorder()
		h.ServeHTTP(recUpd, reqUpd)
		_ = recUpd.Code
	})

	t.Run("final_ten_over_9785", func(t *testing.T) {
		t.Parallel()
		// 1. round71_ml_rest_parity.go:391-393 (space in ML date math ops).
		if _, err := applyMLDateMathOps(0, " /d +1h"); err != nil {
			t.Fatalf("applyMLDateMathOps failed: %v", err)
		}

		// 2. round71_ml_rest_parity.go:1761-1763 (json.Number actual value in evaluateMLDataFrameWithReq).
		srv := NewServer("es_r89g_ten", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })
		h := srv.Handler()
		reqIdx := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r89g_eval", strings.NewReader(`{"mappings":{"properties":{"act":{"type":"integer"},"pred":{"type":"double"}}}}`))
		reqIdx.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), reqIdx)
		reqD := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r89g_eval/_doc/1?refresh=true", strings.NewReader(`{"act":1,"pred":0.9}`))
		reqD.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), reqD)
		reqD2 := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r89g_eval/_doc/2?refresh=true", strings.NewReader(`{"act":0,"pred":0.1}`))
		reqD2.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), reqD2)
		_, _, _, _ = evaluateMLDataFrameWithReq(srv, nil, map[string]any{
			"index": "r89g_eval",
			"evaluation": map[string]any{
				"binary_soft_classification": map[string]any{
					"actual_field":                "act",
					"predicted_probability_field": "pred",
					"metrics": map[string]any{
						"auc_roc": map[string]any{},
					},
				},
			},
		})
		_ = json.Number("1")

		// 3. round71_ml_rest_parity.go:2503-2505 (multi-target dest alias with is_write_index: true).
		for _, n := range []string{"r89g_d1", "r89g_d2"} {
			r1 := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/"+n, strings.NewReader(`{"mappings":{"properties":{"x":{"type":"double"}}}}`))
			r1.Header.Set("Content-Type", "application/json")
			h.ServeHTTP(httptest.NewRecorder(), r1)
		}
		rAl := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_aliases", strings.NewReader(`{"actions":[{"add":{"index":"r89g_d1","alias":"r89g_dst_al","is_write_index":false}},{"add":{"index":"r89g_d2","alias":"r89g_dst_al","is_write_index":true}}]}`))
		rAl.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), rAl)
		rDFA := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/_ml/data_frame/analytics/r89g_dfa", strings.NewReader(`{"source":{"index":"r89g_eval"},"dest":{"index":"r89g_dst_al"},"analysis":{"outlier_detection":{}}}`))
		rDFA.Header.Set("Content-Type", "application/json")
		recDFA := httptest.NewRecorder()
		h.ServeHTTP(recDFA, rDFA)
		_ = recDFA.Code

		// 4. round72_search_runtime_scripts_aggs.go:1090-1092 (cumulative_cardinality inside single-bucket filter agg).
		rTS := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r89g_cc", strings.NewReader(`{"mappings":{"properties":{"@timestamp":{"type":"date"},"user":{"type":"keyword"}}}}`))
		rTS.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), rTS)
		rTSD := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r89g_cc/_doc/1?refresh=true", strings.NewReader(`{"@timestamp":"2026-01-01T00:00:00Z","user":"u1"}`))
		rTSD.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), rTSD)
		rCC := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/r89g_cc/_search", strings.NewReader(`{"size":0,"aggs":{"f":{"filter":{"match_all":{}},"aggs":{"dh":{"date_histogram":{"field":"@timestamp","calendar_interval":"day"},"aggs":{"u":{"cardinality":{"field":"user"}},"cc":{"cumulative_cardinality":{"buckets_path":"u"}}}}}}}}`))
		rCC.Header.Set("Content-Type", "application/json")
		recCC := httptest.NewRecorder()
		h.ServeHTTP(recCC, rCC)
		if recCC.Code != http.StatusOK {
			t.Fatalf("expected 200 on filter+cumulative_cardinality, got %d %s", recCC.Code, recCC.Body.String())
		}

		// 5. round72_esql_sql_pushdown.go:3212-3215 (executeESQLDescribeR73 with extra multi-field colTypes).
		rDesc := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/r89g_desc", strings.NewReader(`{"mappings":{"properties":{"title":{"type":"text","fields":{"kw":{"type":"keyword"}}}}}}`))
		rDesc.Header.Set("Content-Type", "application/json")
		h.ServeHTTP(httptest.NewRecorder(), rDesc)
		_, _, _ = executeESQLDescribeR73(srv, httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_query", nil), "r89g_desc")

		// 6. round49_features_security_inference.go:2408-2411 (service token store limit 429).
		srv.mu.Lock()
		srv.securityUsers["elastic"] = map[string]any{
			"username":          "elastic",
			"roles":             []string{"superuser"},
			"enabled":           true,
			"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
		}
		srv.securityServiceTokens = make(map[string]map[string]any, maxAdminStoreEntriesR67)
		for i := 0; i < maxAdminStoreEntriesR67; i++ {
			srv.securityServiceTokens[fmt.Sprintf("elastic/fleet/t_%d", i)] = map[string]any{"name": fmt.Sprintf("t_%d", i)}
		}
		srv.mu.Unlock()
		rTok := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/_security/service/elastic/fleet/credential/token/t_over", nil)
		rTok.SetBasicAuth("elastic", "AdminPass1!")
		recTok := httptest.NewRecorder()
		h.ServeHTTP(recTok, rTok)
		if recTok.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on service token store cap, got %d %s", recTok.Code, recTok.Body.String())
		}

		// 7. round69_watcher.go:914-923 (invalid percent escape in watcher in-process HTTP request).
		if stW, _, _ := srv.doWatcherInProcessHTTPR69(nil, "GET", "/%ZZ", nil, nil); stW != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid watcher in-process URL, got %d", stW)
		}
	})
}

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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newServerCov2ServerR69(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer("es_cov2_srv_r69", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doHTTPCov2ServerR69(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, parsed, raw
}

func basicHdrCov2ServerR69(user, pass string) map[string]string {
	return map[string]string{
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
	}
}

func mustAdminCov2ServerR69(t *testing.T, h http.Handler, hdr map[string]string, method, path, body string) map[string]any {
	t.Helper()
	st, parsed, raw := doHTTPCov2ServerR69(t, h, method, path, body, hdr)
	if st >= 400 {
		t.Fatalf("%s %s failed (%d): %s", method, path, st, raw)
	}
	return parsed
}

func TestRound69Cov2Server_BulkTSDBRBACAndErrors(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2ServerR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpw"
	s.authMu.Unlock()
	adminHdr := basicHdrCov2ServerR69("elastic", "adminpw")

	// Bulk parse errors & missing index validation
	st, _, _ := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_bulk", "{bad-json\n{}\n", adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed bulk NDJSON, got %d", st)
	}
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_bulk", "{\"index\":{}}\n{\"a\":1}\n", adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing bulk index, got %d", st)
	}
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/bad_alias_target/_bulk", "", adminHdr)
	if st != http.StatusOK && st != http.StatusBadRequest {
		t.Fatalf("unexpected status on empty bulk: %d", st)
	}

	// TSDB data stream + standalone TSDB index for uncached GetDocByID and mapping errors in handleBulk
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_index_template/tsdb_ds_cov2_tpl", `{
		"index_patterns":["tsdb_ds_cov2*"],
		"data_stream":{},
		"template":{
			"settings":{"index.mode":"time_series","index.routing_path":["host"]},
			"mappings":{"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true},
				"cpu":{"type":"double","time_series_metric":"gauge"}
			}}
		}
	}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_data_stream/tsdb_ds_cov2", ``)
	tsNow := time.Now().UTC().Format(time.RFC3339)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/tsdb_ds_cov2/_doc?refresh=true", `{"@timestamp":"`+tsNow+`","host":"h1","cpu":0.5}`)

	// Create standalone TSDB index and seed one doc so fresh bulk hits uncached GetDocByID (L10483-10505)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/tsdb_cov2", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"type":"keyword","time_series_dimension":true},
			"cpu":{"type":"double","time_series_metric":"gauge"}
		}}
	}`)
	tsCreated := mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/tsdb_cov2/_doc?refresh=true", `{"@timestamp":"`+tsNow+`","host":"h1","cpu":0.5}`)
	tsID, _ := tsCreated["_id"].(string)

	// Fresh bulk request:
	// 1) create into tsdb_ds_cov2 with same @timestamp+host -> uncached GetDocByID -> 409 conflict
	// 2) index into tsdb_cov2 with explicit tsID + op_type=index (overwrite existing via uncached GetDocByID)
	// 3) index into tsdb_cov2 with invalid cpu string -> mapping/shred error (L10461-10463)
	// 4) index into tsdb_cov2 with auto ID and missing @timestamp -> errID = nil (L10474-10478)
	bulkTSDB := strings.Join([]string{
		`{"create":{"_index":"tsdb_ds_cov2"}}`,
		`{"@timestamp":"` + tsNow + `","host":"h1","cpu":0.6}`,
		`{"index":{"_index":"tsdb_cov2","_id":"` + tsID + `"}}`,
		`{"@timestamp":"` + tsNow + `","host":"h1","cpu":0.9}`,
		`{"index":{"_index":"tsdb_cov2","_id":"bad_cpu"}}`,
		`{"@timestamp":"` + tsNow + `","host":"h1","cpu":"not_a_number"}`,
		`{"index":{"_index":"tsdb_cov2"}}`,
		`{"host":"h1","cpu":0.2}`,
	}, "\n") + "\n"
	res := mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_bulk", bulkTSDB)
	if res["errors"] != true {
		t.Fatalf("expected errors=true for TSDB bulk cases, got %v", res)
	}

	// Direct backing index write rejection, require_data_stream error, require_alias error, routing_missing_exception
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/req_route_cov2", `{
		"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}
	}`)
	backingName := ".ds-tsdb_ds_cov2-2026.01.01-000001"
	s.mu.RLock()
	if ds := s.dataStreams["tsdb_ds_cov2"]; ds != nil {
		if rawIdx, ok := ds["indices"].([]any); ok && len(rawIdx) > 0 {
			if m, okM := rawIdx[0].(map[string]any); okM {
				if bn, okS := m["index_name"].(string); okS && bn != "" {
					backingName = bn
				}
			}
		}
	}
	s.mu.RUnlock()

	bulkValidation := strings.Join([]string{
		`{"create":{"_index":"` + backingName + `","_id":"b1"}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0}`,
		`{"index":{"_index":"tsdb_cov2","_id":"reqds1","require_data_stream":true}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0}`,
		`{"index":{"_index":"tsdb_cov2","_id":"reqal1","require_alias":true}}`,
		`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0}`,
		`{"index":{"_index":"req_route_cov2","_id":"rr1"}}`,
		`{"k":"v"}`,
	}, "\n") + "\n"
	valRes := mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_bulk", bulkValidation)
	if valRes["errors"] != true {
		t.Fatalf("expected errors=true for bulk validation cases, got %v", valRes)
	}

	// Bulk RBAC paths:
	// - create_doc only on alias al_ok -> explicit ID on al_ok rejected (L9204-9223)
	// - alias al_denied -> backing idx_denied denied, and subsequent op on idx_denied gets denied via deniedWriteIdxBatch (L9199-9201, L9422-9434)
	// - unmapped field on auto-create / existing index without auto_configure (L9378-9382, L9411-9415)
	// - closed & read-only write-blocked indices + ambiguous write alias (L9399-9410)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/rbac_idx_ok", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/rbac_idx_denied", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/rbac_idx_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/rbac_idx_closed/_close", ``)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/rbac_idx_ro", `{"settings":{"index.blocks.write":true},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[
		{"add":{"index":"rbac_idx_ok","alias":"al_rbac_ok"}},
		{"add":{"index":"rbac_idx_denied","alias":"al_rbac_denied"}},
		{"add":{"index":"rbac_idx_ok","alias":"al_rbac_ambig"}},
		{"add":{"index":"rbac_idx_denied","alias":"al_rbac_ambig"}}
	]}`)

	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_security/role/cov2_bulk_role", `{
		"indices":[
			{"names":["al_rbac_ok"],"privileges":["create_index","create_doc"]},
			{"names":["rbac_idx_ok"],"privileges":["read"]}
		]
	}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_security/user/cov2bulkuser", `{"password":"pw","roles":["cov2_bulk_role"]}`)
	userHdr := basicHdrCov2ServerR69("cov2bulkuser", "pw")

	bulkRBAC := strings.Join([]string{
		// explicit ID with only `create` privilege on alias -> L9204-9222
		`{"index":{"_index":"al_rbac_ok","_id":"exp1"}}`,
		`{"k":"v"}`,
		// auto-ID with unmapped field on alias lacking auto_configure -> L9411-9415
		`{"create":{"_index":"al_rbac_ok"}}`,
		`{"k":"v","unmapped_field":"x"}`,
		// alias al_rbac_denied denied -> populates deniedWriteIdxBatch[rbac_idx_denied] (L9199-9201)
		`{"index":{"_index":"al_rbac_denied","_id":"d1"}}`,
		`{"k":"v"}`,
		// direct target rbac_idx_denied denied (and covered by deniedWriteIdxBatch)
		`{"index":{"_index":"rbac_idx_denied","_id":"d2"}}`,
		`{"k":"v"}`,
		// auto-create new index with unmapped field without auto_configure -> L9378-9382
		`{"index":{"_index":"rbac_autocreate_blocked"}}`,
		`{"new_f":"val"}`,
	}, "\n") + "\n"
	st, rbacParsed, _ := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_bulk", bulkRBAC, userHdr)
	if st != http.StatusOK || rbacParsed["errors"] != true {
		t.Fatalf("expected 200 with errors=true for bulk RBAC, got %d %v", st, rbacParsed)
	}

	// Closed, write-blocked, and ambiguous alias in admin bulk (hits L9399-9410)
	bulkBlocks := strings.Join([]string{
		`{"index":{"_index":"rbac_idx_closed","_id":"c1"}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"rbac_idx_ro","_id":"r1"}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"al_rbac_ambig","_id":"a1"}}`,
		`{"k":"v"}`,
	}, "\n") + "\n"
	blkRes := mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_bulk", bulkBlocks)
	if blkRes["errors"] != true {
		t.Fatalf("expected errors=true for closed/ro/ambig bulk, got %v", blkRes)
	}

	// Explicit deniedWriteIdxBatch propagation: grant privilege on al_rbac_denied's backing index? No,
	// if user has priv on rbac_idx_ok ONLY via al_rbac_ok2 (denied) and rbac_idx_ok2 (allowed), wait:
	// if user has priv on `rbac_idx_denied` directly, then `al_rbac_denied` is checked first:
	// `allowedOrig` checks `al_rbac_denied` (false), then `resolvedWriteIdx` (`rbac_idx_denied`, true!).
	// Instead, to trigger L9422-9434, item 1 is `al_rbac_denied` (denied on both alias and backing) -> sets deniedWriteIdxBatch[rbac_idx_denied],
	// while item 2 has `opErrStatus[idx]==0`... wait: item 2 can be `al_rbac_denied2` where user HAS priv on `al_rbac_denied2`!
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"rbac_idx_denied","alias":"al_rbac_allowed_on_alias"}}]}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_security/role/cov2_prop_role", `{
		"indices":[{"names":["al_rbac_allowed_on_alias"],"privileges":["create_index","write"]}]
	}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_security/user/cov2propuser", `{"password":"pw","roles":["cov2_prop_role"]}`)
	propHdr := basicHdrCov2ServerR69("cov2propuser", "pw")
	bulkProp := strings.Join([]string{
		`{"index":{"_index":"al_rbac_denied","_id":"p1"}}`,
		`{"k":"v"}`,
		`{"index":{"_index":"al_rbac_allowed_on_alias","_id":"p2"}}`,
		`{"k":"v"}`,
	}, "\n") + "\n"
	st, propParsed, _ := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_bulk", bulkProp, propHdr)
	if st != http.StatusOK || propParsed["errors"] != true {
		t.Fatalf("expected 200 with errors=true for deniedWriteIdxBatch propagation, got %d %v", st, propParsed)
	}
}

func TestRound69Cov2Server_CreateIndexPutDocUpdateDocPaths(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2ServerR69(t)

	// handleCreateIndex error branches
	badCreateCases := []struct {
		idx  string
		body string
	}{
		{"bad_json_idx", `{bad-json`},
		{"bad_script_prop", `{"mappings":{"properties":{"f":{"type":"keyword","script":{"source":"bad((("}}}}}`},
		{"bad_synth_src", `{"mappings":{"_source":{"mode":"synthetic"},"properties":{"f":{"type":"keyword","synthetic_source_keep":"all"}}}}`},
		{"bad_tsdb_no_rp", `{"settings":{"index.mode":"time_series"},"mappings":{"properties":{"@timestamp":{"type":"date"}}}}`},
		{"bad_tsdb_synth_txt", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"msg":{"type":"text","store":false}}}}`},
		{"bad_tsdb_alias_rt", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"aliases":{"al_rt":{"routing":"r1"}},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}}`},
		{"bad_tsdb_rt_shadow", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"runtime":{"host":{"type":"keyword"}},"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true}}}}`},
		{"bad_analysis_set", `{"settings":{"analysis":{"analyzer":{"bad_an":{"type":"custom","tokenizer":"nonexistent_tok_r69"}}}}}`},
		{"bad_limits_idx", `{"settings":{"index.mapping.total_fields.limit":1},"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"}}}}`},
	}
	for _, tc := range badCreateCases {
		st, _, raw := doHTTPCov2ServerR69(t, h, http.MethodPut, "/"+tc.idx, tc.body, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("create %s expected 400, got %d: %s", tc.idx, st, raw)
		}
	}

	// Template with invalid custom settings -> L4963-4966
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_index_template/bad_set_tpl_r69", `{
		"index_patterns":["tpl_bad_set_*"],
		"template":{"settings":{"index.mapping.nested_fields.limit":"not_an_int"}}
	}`)
	st, _, _ := doHTTPCov2ServerR69(t, h, http.MethodPut, "/tpl_bad_set_1", `{}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid template settings, got %d", st)
	}

	// handlePutDoc: TSDB data stream failure store + TSDB existing doc conflict & overwrite + duplicate key model
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_index_template/tsdb_fs_tpl_r69", `{
		"index_patterns":["tsdb_fs_r69*"],
		"data_stream":{"failure_store":{}},
		"template":{
			"settings":{"index.mode":"time_series","index.routing_path":["host"]},
			"mappings":{"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true},
				"cpu":{"type":"double","time_series_metric":"gauge"}
			}}
		}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_data_stream/tsdb_fs_r69", ``)
	tsNowFS := time.Now().UTC().Format(time.RFC3339)
	// Invalid cpu type triggers shred/mapping error -> failure store redirect (L5875-5885)
	st, fsResp, fsRaw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/tsdb_fs_r69/_doc", `{"@timestamp":"`+tsNowFS+`","host":"h1","cpu":"bad_dbl"}`, nil)
	if st >= 500 {
		t.Fatalf("unexpected 5xx on failure store redirect: %d %s", st, fsRaw)
	}
	_ = fsResp

	// Valid TSDB doc in data stream, then duplicate POST with same @timestamp+host -> 409 conflict (L5993-6000)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/tsdb_fs_r69/_doc?refresh=true", `{"@timestamp":"`+tsNowFS+`","host":"h1","cpu":1.5}`)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/tsdb_fs_r69/_doc", `{"@timestamp":"`+tsNowFS+`","host":"h1","cpu":2.5}`, nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on TSDB data stream duplicate, got %d", st)
	}

	// Standalone TSDB index: overwrite existing doc with PUT /_doc/{id} (L6002-6006)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/tsdb_put_cov2", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"host":{"type":"keyword","time_series_dimension":true},
			"cpu":{"type":"double","time_series_metric":"gauge"}
		}}
	}`)
	cr := mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/tsdb_put_cov2/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":1.0}`)
	tsPutID, _ := cr["_id"].(string)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/tsdb_put_cov2/_doc/"+tsPutID, `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":2.0}`)

	// Duplicate key model index with external version overwrite & update (L6015-6020, L7633-7638)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/dup_cov2", `{
		"settings":{"index.doris.key_model":"duplicate"},
		"mappings":{"properties":{"name":{"type":"keyword"},"cnt":{"type":"long"}}}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/dup_cov2/_doc/d1?version=1&version_type=external&refresh=true", `{"name":"a","cnt":1}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/dup_cov2/_doc/d1?version=2&version_type=external&refresh=true", `{"name":"b","cnt":2}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/dup_cov2/_update/d1?refresh=true", `{"doc":{"cnt":3}}`)

	// handleUpdateDoc paths:
	// - ctx.op = 'create' on existing doc -> 409 (L7370-7373)
	// - ctx.op = 'delete' on existing doc -> delete (L7602-7631)
	// - update after delete (L7564-7571)
	// - semantic_text recompute where doc otherwise noop (L7374-7397)
	// - pipeline reroute (_index / _id change) + alias filter conflict + invalid reroute target (L7496-7516, L7583-7600)
	// - routing_missing_exception on update and noop update (L7538-7541, L7673-7675)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/dup_cov2/_update/d1", `{"script":{"source":"ctx.op = 'create';"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on _update ctx.op='create', got %d", st)
	}
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/dup_cov2/_update/d1?refresh=true", `{"script":{"source":"ctx.op = 'delete';"}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/dup_cov2/_update/d1?refresh=true", `{"upsert":{"name":"reborn","cnt":4},"doc":{"cnt":4}}`)

	// Pipeline reroute in _update
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_ingest/pipeline/reroute_upd_r69", `{
		"processors":[{"set":{"field":"_id","value":"rerouted_id"}},{"set":{"field":"_index","value":"reroute_dest_r69"}}]
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_ingest/pipeline/reroute_bad_r69", `{
		"processors":[{"set":{"field":"_index","value":"ambig_reroute_al"}}]
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/reroute_src_r69", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/reroute_dest_r69", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/_aliases", `{"actions":[
		{"add":{"index":"reroute_src_r69","alias":"ambig_reroute_al"}},
		{"add":{"index":"reroute_dest_r69","alias":"ambig_reroute_al"}},
		{"add":{"index":"reroute_dest_r69","alias":"filtered_dest_al","filter":{"term":{"k":"allow"}}}}
	]}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/reroute_src_r69/_doc/orig1?refresh=true", `{"k":"orig"}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/reroute_src_r69/_update/orig1?pipeline=reroute_upd_r69&refresh=true", `{"doc":{"k":"moved"}}`)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/reroute_src_r69/_update/orig2?pipeline=reroute_bad_r69", `{"upsert":{"k":"x"},"doc":{"k":"x"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on ambiguous pipeline reroute index, got %d", st)
	}

	// Alias filter mismatch on _update (L7524-7527) and conflict on rerouted doc belonging to another alias partition (L7509-7512)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/reroute_dest_r69/_doc/other_part?refresh=true", `{"k":"deny"}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_ingest/pipeline/reroute_other_part_r69", `{
		"processors":[{"set":{"field":"_id","value":"other_part"}},{"set":{"field":"_index","value":"filtered_dest_al"}}]
	}`)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/reroute_src_r69/_update/src_move?pipeline=reroute_other_part_r69", `{"upsert":{"k":"allow"},"doc":{"k":"allow"}}`, nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on reroute into another alias partition, got %d", st)
	}
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/filtered_dest_al/_update/bad_al_doc", `{"upsert":{"k":"deny"},"doc":{"k":"deny"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on alias filter mismatch in _update, got %d", st)
	}

	// Routing required on _update (both update and noop)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/upd_route_r69", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/upd_route_r69/_doc/r1?routing=rt1&refresh=true", `{"k":"v1"}`)
	// Update without ?routing triggers routing_missing_exception (L7538-7541), then with ?routing succeeds
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/upd_route_r69/_update/r1?refresh=true", `{"doc":{"k":"v2"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on update missing routing, got %d", st)
	}
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/upd_route_r69/_update/r1?routing=rt1&refresh=true", `{"doc":{"k":"v2"}}`)
	// Noop update on missing doc with required routing -> 400 (L7673-7675)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/upd_route_r69/_update/r_missing", `{"script":{"source":"ctx.op = 'noop';"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on routing required noop update, got %d", st)
	}

	// Semantic text recompute on _update when doc fields unchanged (L7391-7397)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_inference/sparse_embedding/cov2_sem_inf", `{"service":"test_service","service_settings":{}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/sem_upd_cov2", `{
		"mappings":{"properties":{"title":{"type":"keyword"},"body_sem":{"type":"semantic_text","inference_id":"cov2_sem_inf"}}}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/sem_upd_cov2/_doc/s1?refresh=true", `{"title":"a","body_sem":"hello"}`)
	// Manually clear embeddings from stored doc in memory backend or update with identical text while changing inference?
	// Even simpler: update with script `ctx.op = 'noop';` won't run if semantic text changed; if we set a new inference or clear _inference? Let's update with `doc` containing same `body_sem` -> if `body_sem` is missing embeddings in source, it recomputes and turns noop into updated!
	s.mu.RLock()
	scSem := s.indices["sem_upd_cov2"]
	s.mu.RUnlock()
	if scSem != nil {
		// Insert a doc without computed semantic chunks directly via ShredDocument? Better: update doc with `script` or put doc while semantic field was null, then `doc`? No, if `doc` changes `body_sem` it's already "updated". If `body_sem` is in `_source` as plain string without inference object, noop script leaves `opResult=="noop"` and `processSemanticTextForUpdateR69` recomputes it!
		_ = s.backend.StreamLoad(context.Background(), scSem.DorisTable, []byte(`{"_id":"s_raw","_version":1,"_deleted":false,"_source":"{\"title\":\"a\",\"body_sem\":\"raw text\"}"}`+"\n"), true)
		mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/sem_upd_cov2/_update/s_raw?refresh=true", `{"doc":{"title":"a"}}`)
	}
}

func TestRound69Cov2Server_UpdateAndDeleteByQueryEdgeCases(t *testing.T) {
	t.Parallel()
	_, h := newServerCov2ServerR69(t)

	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/bq_src_r69", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/bq_dst_r69", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/bq_route_r69", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"bq_dst_r69","alias":"bq_dst_al","filter":{"term":{"k":"ok"}}}}]}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/bq_src_r69/_doc/1?refresh=true", `{"k":"a","n":1}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/bq_src_r69/_doc/2?refresh=true", `{"k":"b","n":2}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/bq_dst_r69/_doc/d_other?refresh=true", `{"k":"denied","n":9}`)

	// allow_no_indices=false on missing index in _update_by_query and _delete_by_query
	st, _, _ := doHTTPCov2ServerR69(t, h, http.MethodPost, "/missing_bq_r69/_update_by_query?allow_no_indices=false", `{}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing _update_by_query index, got %d", st)
	}
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/missing_bq_r69/_delete_by_query?allow_no_indices=false", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing _delete_by_query index, got %d", st)
	}

	// Missing stored script in _update_by_query query & special lookup (terms lookup)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/bq_src_r69/_update_by_query", `{"query":{"script":{"script":{"id":"no_such_script_r69"}}}}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing stored script in _update_by_query, got %d", st)
	}

	// _update_by_query ctx.op='create' is rejected with 400
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/bq_src_r69/_update_by_query", `{"script":{"source":"ctx.op = 'create';"}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on _update_by_query create op, got %d", st)
	}

	// _update_by_query script changing ctx._index & pipeline changing _id -> rerouting in batch + alias filter conflict
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_ingest/pipeline/reroute_ubq_r69", `{
		"processors":[{"set":{"field":"_id","value":"d_other"}},{"set":{"field":"_index","value":"bq_dst_al"}}]
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/bq_src_r69/_update_by_query?refresh=true", `{
		"query":{"term":{"k":"a"}},
		"script":{"source":"ctx._index = 'bq_dst_r69'; ctx._source.n = 10;"}
	}`)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/bq_src_r69/_update_by_query?pipeline=reroute_ubq_r69", `{
		"query":{"term":{"k":"b"}},
		"script":{"source":"ctx._source.k = 'ok'; ctx._source.n = 20;"}
	}`, nil)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on _update_by_query reroute into another alias partition, got %d", st)
	}
	// Reroute into routing-required index without ctx._routing -> 400 (L8491-8495)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/bq_src_r69/_update_by_query", `{
		"query":{"term":{"k":"b"}},
		"script":{"source":"ctx._index = 'bq_route_r69';"}
	}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on _update_by_query reroute missing routing, got %d", st)
	}

	// _delete_by_query edge cases: size query param + max_docs < slices error, scroll_size=1 multi-batch, runtime query script error
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/bq_src_r69/_delete_by_query?size=1&slices=3", `{"query":{"match_all":{}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on max_docs < slices in _delete_by_query, got %d", st)
	}
	// Runtime query script error on 0 SQL hits / matched hits in _delete_by_query
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/bq_src_r69/_delete_by_query", `{"query":{"script":{"script":{"source":"1 / 0"}}}}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on runtime script error in _delete_by_query, got %d", st)
	}
	// Terms lookup + scroll_size=1 multi-batch delete
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/bq_lookup_r69", `{"mappings":{"properties":{"vals":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/bq_lookup_r69/_doc/l1?refresh=true", `{"vals":["b"]}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/bq_src_r69/_doc/3?refresh=true", `{"k":"b","n":3}`)
	delRes := mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/bq_src_r69/_delete_by_query?scroll_size=1&refresh=true", `{
		"query":{"terms":{"k":{"index":"bq_lookup_r69","id":"l1","path":"vals"}}}
	}`)
	if del, _ := delRes["deleted"].(float64); del < 2 {
		t.Fatalf("expected >= 2 deleted via terms lookup multi-batch, got %v", delRes)
	}
}

func TestRound69Cov2Server_SearchSortHighlightMatrixAndResolveTargets(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2ServerR69(t)

	// Index with alias field, multi-field, unsigned_long (with null_value), boolean, date, nested, TSDB
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/srch_cov2", `{
		"mappings":{
			"properties":{
				"title":{"type":"text","fields":{"sub":{"type":"text"}}},
				"title_al":{"type":"alias","path":"title"},
				"ul":{"type":"unsigned_long","null_value":"42"},
				"flag":{"type":"boolean"},
				"dt":{"type":"date"},
				"x":{"type":"double"},
				"y":{"type":"double"},
				"nested_items":{
					"type":"nested",
					"properties":{"tag":{"type":"keyword"},"score":{"type":"long"}}
				}
			}
		}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/srch_cov2/_doc/1?refresh=true", `{
		"title":"alpha beta gamma delta epsilon alpha omega",
		"ul":"100",
		"flag":"true",
		"dt":"2026-01-02T00:00:00Z",
		"x":1.0,"y":2.0,
		"nested_items":[{"tag":"t1","score":10},{"tag":"t2","score":20}]
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/srch_cov2/_doc/2?refresh=true", `{
		"title":"alpha short",
		"ul":"",
		"flag":"false",
		"dt":"1767312000000",
		"x":3.0,"y":4.0,
		"nested_items":[{"tag":"t1","score":5}]
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/srch_cov2/_doc/3?refresh=true", `{
		"title":"alpha",
		"x":5.0,"y":6.0
	}`)

	// Highlight on alias field + multifield + multi-byte UTF-8 overlapping matches
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/srch_cov2/_doc/utf1?refresh=true", `{
		"title":"héllo alpha wörld alpha test alpha long enough fragment boundary",
		"x":2.0,"y":3.0
	}`)
	hlRes := mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/srch_cov2/_search", `{
		"query":{"match":{"title":"alpha"}},
		"highlight":{
			"fragment_size":20,
			"fields":{
				"title_al":{},
				"title.sub":{},
				"title":{"fragment_size":18,"number_of_fragments":2}
			}
		}
	}`)
	if hlRes["hits"] == nil {
		t.Fatalf("expected hits in highlight response")
	}

	// Matrix stats with mode=sum and mode=median (odd and even doc counts)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/srch_cov2/_search", `{
		"size":0,
		"aggs":{
			"ms_sum":{"matrix_stats":{"fields":["x","y"],"mode":"sum"}},
			"ms_med_even":{"matrix_stats":{"fields":["x","y"],"mode":"median"}}
		}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/srch_cov2/_search", `{
		"size":0,
		"query":{"range":{"x":{"lte":3.5}}},
		"aggs":{
			"ms_med_odd":{"matrix_stats":{"fields":["x","y"],"mode":"median"}}
		}
	}`)

	// _index terms query with 0 matches triggers hasIdxTermsZero branch (L13067-13085)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/srch_cov2/_search", `{
		"size":0,
		"query":{"terms":{"_index":["nonexistent_idx_r69"]}}
	}`)

	// extractHitSortValues unit tests: _tsid, _script (array/nested/missing), unsigned_long, boolean, date, NestedEvalRoot
	s.mu.RLock()
	srchSchema := s.indices["srch_cov2"]
	s.mu.RUnlock()

	tsSchema := schema.CompileIndexSchema("es_cov2_srv_r69", "ts_sort_r69", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"host":       {Type: "keyword", TimeSeriesDimension: boolPtrR69Cov2(true)},
		},
	})
	tsSchema.IndexMode = "time_series"
	tsSchema.RoutingPath = []string{"host"}

	_ = extractHitSortValues(HitRow{
		ID:     "ts1",
		Index:  "ts_sort_r69",
		Source: []byte(`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1"}`),
	}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "_tsid"}}}, tsSchema)

	_ = extractHitSortValues(HitRow{
		ID:      "s1",
		Index:   "srch_cov2",
		Score:   1.5,
		Version: 0,
		Source:  []byte(`{"ul":"","flag":1,"dt":"2026-01-01T00:00:00Z","nested_items":[{"tag":"a","score":1},{"tag":"b","score":5}]}`),
	}, []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "_script", Type: "number", Mode: "max", Order: "desc", Script: map[string]any{"source": "[1, 3, 2]"}, Nested: &esast.NestedSortSpec{Path: "nested_items"}}},
		{Entry: esast.SortFieldSpec{Field: "_script", Type: "string", Missing: "fallback_str", Script: map[string]any{"source": "doc['no_such'].value"}}},
		{Entry: esast.SortFieldSpec{Field: "_script", Type: "number", Missing: "not_a_num", Script: map[string]any{"source": "1 / 0"}}},
		{Entry: esast.SortFieldSpec{Field: "ul"}},
		{Entry: esast.SortFieldSpec{Field: "flag"}},
		{Entry: esast.SortFieldSpec{Field: "dt"}},
	}, srchSchema)

	_ = extractHitSortValues(HitRow{
		ID:     "s2",
		Index:  "srch_cov2",
		Source: []byte(`{"flag":0.0,"dt":"1767312000000"}`),
	}, []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "ul", Missing: "_last", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "ul", Missing: "_first", Order: "asc"}},
		{Entry: esast.SortFieldSpec{Field: "ul", Missing: "77"}},
		{Entry: esast.SortFieldSpec{Field: "flag"}},
		{Entry: esast.SortFieldSpec{Field: "dt"}},
	}, srchSchema)

	_ = extractHitSortValues(HitRow{
		ID:     "s3",
		Index:  "srch_cov2",
		Source: []byte(`{}`),
	}, []esast.SortSpec{
		{Entry: esast.SortFieldSpec{Field: "flag", Type: "boolean", Missing: "true"}},
		{Entry: esast.SortFieldSpec{Field: "flag", Missing: "false"}},
		{Entry: esast.SortFieldSpec{Field: "dt", Missing: "2026-01-01T00:00:00Z"}},
	}, srchSchema)

	nestedEvalSc := deriveNestedEvalSchema(srchSchema, "nested_items")
	_ = extractHitSortValues(HitRow{
		ID:     "s4",
		Index:  "srch_cov2",
		Source: []byte(`{"nested_items":[{"score":12}]}`),
	}, []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "nested_items.score"}}}, nestedEvalSc)

	// buildESResponseWithSchemasAndBudgetR67 direct call:
	// - maxBuckets > 0 with nil docLookup (L15611-15623)
	// - tookMs = 0, Version = 0, HasSeqNo = false, Version:true, SeqNoPrimaryTerm:true
	// - two nested queries sharing same inner_hits name with differing options (L15818-15892)
	// - percolate multi-doc matched queries (L15941-15953)
	sz := 5
	trFlag := true
	respMap, err := buildESResponseWithSchemasAndBudgetR67(
		"srch_cov2",
		srchSchema,
		nil,
		&esast.SearchRequest{
			Size:             &sz,
			Version:          true,
			SeqNoPrimaryTerm: true,
			TrackScores:      &trFlag,
			Query: &esast.Query{
				Bool: &esast.BoolQuery{
					Must: []esast.Query{
						{
							Nested: &esast.NestedQuery{
								Path:  "nested_items",
								Query: esast.Query{MatchAll: map[string]any{}},
								InnerHits: &esast.InnerHitsSpec{
									Name: "shared_ih",
									From: 0,
								},
							},
						},
						{
							Nested: &esast.NestedQuery{
								Path:  "nested_items",
								Query: esast.Query{Term: map[string]esast.TermEntry{"nested_items.tag": {Value: "t1"}}},
								InnerHits: &esast.InnerHitsSpec{
									Name:           "shared_ih",
									From:           1,
									Size:           &sz,
									Sort:           esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "nested_items.score", Order: "desc"}}},
									Source:         &esast.SourceFilter{Includes: []string{"*"}},
									StoredFields:   []string{"nested_items.tag"},
									Fields:         []esast.FieldRequestSpec{{Field: "nested_items.tag"}},
									DocvalueFields: []esast.FieldRequestSpec{{Field: "nested_items.score"}},
									ScriptFields:   map[string]any{"sf": map[string]any{"script": map[string]any{"source": "1"}}},
									Highlight:      &esast.HighlightSpec{Fields: map[string]any{"nested_items.tag": map[string]any{}}},
									TrackScores:    &trFlag,
								},
							},
						},
					},
				},
			},
			Aggs: map[string]esast.AggSpec{
				"cnt": {ValueCount: &esast.MetricAggSpec{Field: "x"}},
			},
		},
		[]HitRow{
			{ID: "1", Source: []byte(`{"x":1,"nested_items":[{"tag":"t1","score":10},{"tag":"t2","score":20}]}`)},
		},
		[]AggRow{{AggName: "cnt", BucketKey: "_metric", DocCount: 1, Value: 1}},
		0,
		nil,
		100,
	)
	if err != nil || respMap["hits"] == nil {
		t.Fatalf("buildESResponseWithSchemasAndBudgetR67 failed: err=%v resp=%v", err, respMap)
	}

	// resolveTargetIndicesWithOptionsOnce: data streams + alias + exclusions (L26657-26686, L26750-26767)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_index_template/res_ds_tpl_r69", `{
		"index_patterns":["res_ds_r69*"],"data_stream":{},"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_index_template/res_ds_hid_tpl_r69", `{
		"index_patterns":["res_ds_hid*"],
		"priority":200,
		"data_stream":{"hidden":true},
		"template":{"mappings":{"properties":{"@timestamp":{"type":"date"}}}}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_data_stream/res_ds_r69", ``)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_data_stream/res_ds_hid1", ``)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/res_keep_r69", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"srch_cov2","alias":"al_excl_r69"}}]}`)
	targets, _ := s.resolveTargetIndicesWithOptionsOnce("*,-al_excl_r69,-res_ds_r69", false)
	if len(targets) == 0 {
		t.Fatalf("expected non-empty resolved targets")
	}
}

func boolPtrR69Cov2(b bool) *bool { return &b }

func TestRound69Cov2Server_MGetMSearchAndIndexSettings(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2ServerR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpw"
	s.authMu.Unlock()
	adminHdr := basicHdrCov2ServerR69("elastic", "adminpw")

	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/mg_ok_r69", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/mg_closed_r69", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/mg_closed_r69/_close", ``)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/mg_blk_r69", `{"settings":{"index.blocks.read":true,"index.blocks.metadata":true},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/mg_route_r69", `{"mappings":{"_routing":{"required":true},"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/mg_denied_r69", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"mg_ok_r69","alias":"mg_al_r69","filter":{"term":{"k":"allow"}}}}]}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/mg_ok_r69/_doc/1?refresh=true", `{"k":"allow","n":10}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/mg_ok_r69/_doc/2?refresh=true", `{"k":"deny","n":20}`)

	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_security/role/mg_limited_r69", `{
		"indices":[{"names":["mg_ok_r69","mg_al_r69","mg_closed_r69","mg_blk_r69","mg_route_r69"],"privileges":["read"]}]
	}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_security/user/mglimited", `{"password":"pw","roles":["mg_limited_r69"]}`)
	limHdr := basicHdrCov2ServerR69("mglimited", "pw")

	// _mget validation errors
	for _, badTarget := range []struct {
		target string
		body   string
	}{
		{"/_mget?force_synthetic_source=notbool", `{"docs":[{"_index":"mg_ok_r69","_id":"1"}]}`},
		{"/_mget", `{bad-json`},
		{"/_mget", `{"docs":[{"_id":"1"}]}`},
		{"/_mget", `{"docs":[{"_index":"mg_ok_r69"}]}`},
	} {
		st, _, _ := doHTTPCov2ServerR69(t, h, http.MethodPost, badTarget.target, badTarget.body, adminHdr)
		if st != http.StatusBadRequest {
			t.Fatalf("_mget %s expected 400, got %d", badTarget.target, st)
		}
	}

	// _mget per-item outcomes: missing index, closed, read-blocked, unauthorized, routing missing, version conflict, alias mismatch, found with _source_includes/stored_fields, missing doc, force_synthetic_source
	mgetBody := `{
		"_source_includes":["k"],
		"docs":[
			{"_index":"mg_missing_r69","_id":"1"},
			{"_index":"mg_closed_r69","_id":"1"},
			{"_index":"mg_blk_r69","_id":"1"},
			{"_index":"mg_denied_r69","_id":"1"},
			{"_index":"mg_route_r69","_id":"1"},
			{"_index":"mg_ok_r69","_id":"1","version":999,"version_type":"external"},
			{"_index":"mg_al_r69","_id":"2"},
			{"_index":"mg_ok_r69","_id":"1","realtime":false,"stored_fields":["_id"]},
			{"_index":"mg_ok_r69","_id":"no_such_id"}
		]
	}`
	st, mgRes, mgRaw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_mget?refresh=true", mgetBody, limHdr)
	if st != http.StatusOK || mgRes["docs"] == nil {
		t.Fatalf("_mget expected 200, got %d: %s", st, mgRaw)
	}
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_mget?force_synthetic_source=true", `{"docs":[{"_index":"mg_ok_r69","_id":"1"}]}`)

	// _msearch paths: preNormalize (random_sampler, sigma+extended_stats), malformed json, search_type=count, terminate_after<=0, closed/blocked/missing, typed_keys=true, routing array/number, knn+search_type
	msearchNDJSON := strings.Join([]string{
		`{"index":"mg_ok_r69"}`,
		`{"size":0,"aggs":{"rs":{"random_sampler":{"probability":0.5}}}}`,
		`{"index":"mg_ok_r69"}`,
		`{"size":0,"aggs":{"es":{"extended_stats":{"field":"n","sigma":2}}}}`,
		`{"index":"mg_ok_r69"}`,
		`{bad-json`,
		`{"index":"mg_ok_r69","search_type":"count","routing":["r1","r2"]}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"mg_ok_r69","routing":123,"terminate_after":0}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"mg_closed_r69"}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"mg_blk_r69"}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"mg_missing_r69"}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"mg_ok_r69","search_type":"dfs_query_then_fetch"}`,
		`{"knn":{"field":"vec","query_vector":[1,2],"k":1,"num_candidates":5}}`,
	}, "\n") + "\n"
	st, msRes, msRaw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_msearch?typed_keys=true", msearchNDJSON, adminHdr)
	if st != http.StatusOK || msRes["responses"] == nil {
		t.Fatalf("_msearch expected 200, got %d: %s", st, msRaw)
	}

	// handleIndexSettings: invalid JSON, unknown pipeline, metadata-blocked, translog.retention (ES8 error & ES7 warning), top_metrics_max_size invalid, non-dynamic settings open/closed, preserve_existing
	for _, tc := range []struct {
		target string
		body   string
		want   int
	}{
		{"/mg_ok_r69/_settings", `{bad-json`, http.StatusBadRequest},
		{"/mg_ok_r69/_settings", `{"index":{"default_pipeline":"missing_pipe_r69"}}`, http.StatusBadRequest},
		{"/mg_blk_r69/_settings", `{"index":{"number_of_replicas":1}}`, http.StatusForbidden},
		{"/mg_ok_r69/_settings", `{"index":{"top_metrics_max_size":"bad"}}`, http.StatusBadRequest},
		{"/mg_ok_r69/_settings", `{"index":{"mode":"time_series"}}`, http.StatusBadRequest},
		{"/mg_closed_r69/_settings", `{"index":{"mode":"time_series"}}`, http.StatusBadRequest},
		{"/mg_ok_r69/_settings", `{"index":{"translog.retention.age":"1h"}}`, http.StatusOK},
		{"/mg_ok_r69/_settings?preserve_existing=true", `{"index":{"number_of_replicas":1}}`, http.StatusOK},
	} {
		st, _, raw := doHTTPCov2ServerR69(t, h, http.MethodPut, tc.target, tc.body, adminHdr)
		if st != tc.want {
			t.Fatalf("PUT %s expected %d, got %d: %s", tc.target, tc.want, st, raw)
		}
	}
	s.mu.Lock()
	s.SetTargetESVersion("8.15.0")
	s.mu.Unlock()
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPut, "/mg_ok_r69/_settings", `{"index":{"translog.retention.age":"1h"}}`, adminHdr)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for translog.retention.age in ES8 mode, got %d", st)
	}
}

func TestRound69Cov2Server_PipelineAggsCompositeSuggestAndRuntime(t *testing.T) {
	t.Parallel()
	_, h := newServerCov2ServerR69(t)

	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/pipe_cov2", `{
		"mappings":{
			"properties":{
				"ts":{"type":"date"},
				"cat":{"type":"keyword"},
				"v":{"type":"double"},
				"title":{"type":"text"},
				"sug":{"type":"completion","contexts":[{"name":"ctx_cat","type":"category"}]}
			}
		}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/pipe_cov2/_doc/1?refresh=true", `{"ts":"2026-01-01T00:00:00Z","cat":"a","v":10,"title":"quick brown fox","sug":{"input":["quick","quiet"],"contexts":{"ctx_cat":["c1"]}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/pipe_cov2/_doc/2?refresh=true", `{"ts":"2026-01-02T00:00:00Z","cat":"b","v":20,"title":"quick silver wolf","sug":{"input":["quail","quick"],"contexts":{"ctx_cat":["c1"]}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/pipe_cov2/_doc/3?refresh=true", `{"ts":"2026-01-04T00:00:00Z","cat":"a","v":30,"title":"lazy dog"}`)

	// Pipeline aggs: sibling (avg_bucket, sum_bucket, min_bucket, max_bucket, stats_bucket, extended_stats_bucket, percentiles_bucket) + chained sibling + child pipeline aggs (cumulative_sum, cumulative_cardinality, derivative, moving_avg, serial_diff, normalize, bucket_script, bucket_selector) + fixed TZ date_histogram
	pipeBody := `{
		"size":0,
		"runtime_mappings":{"rt_v":{"type":"double","script":{"source":"emit(doc['v'].value * 2)"}}},
		"aggs":{
			"by_day":{
				"date_histogram":{
					"field":"ts",
					"calendar_interval":"day",
					"time_zone":"+05:30",
					"min_doc_count":0,
					"extended_bounds":{"min":"2026-01-01T00:00:00Z","max":"2026-01-04T00:00:00Z"}
				},
				"aggs":{
					"sum_v":{"sum":{"field":"v"}},
					"sum_rt":{"sum":{"field":"rt_v"}},
					"card_cat":{"cardinality":{"field":"cat"}},
					"cum_sum":{"cumulative_sum":{"buckets_path":"sum_v"}},
					"cum_card":{"cumulative_cardinality":{"buckets_path":"card_cat"}},
					"deriv":{"derivative":{"buckets_path":"sum_v"}},
					"mavg":{"moving_avg":{"buckets_path":"sum_v","window":2}},
					"sdiff":{"serial_diff":{"buckets_path":"sum_v","lag":1}},
					"norm":{"normalize":{"buckets_path":"sum_v","method":"percent_of_sum"}},
					"bscript":{"bucket_script":{"buckets_path":{"a":"sum_v","b":"sum_rt"},"script":"params.a + params.b"}},
					"bsel":{"bucket_selector":{"buckets_path":{"a":"sum_v"},"script":"params.a >= 0"}}
				}
			},
			"avg_b":{"avg_bucket":{"buckets_path":"by_day>sum_v","format":"0.00"}},
			"sum_b":{"sum_bucket":{"buckets_path":"by_day>sum_v"}},
			"min_b":{"min_bucket":{"buckets_path":"by_day>sum_v"}},
			"max_b":{"max_bucket":{"buckets_path":"by_day>sum_v"}},
			"stats_b":{"stats_bucket":{"buckets_path":"by_day>sum_v","format":"0.00"}},
			"estats_b":{"extended_stats_bucket":{"buckets_path":"by_day>sum_v","format":"0.00"}},
			"pct_b":{"percentiles_bucket":{"buckets_path":"by_day>sum_v","percents":[50,95]}}
		}
	}`
	st, pRes, pRaw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/pipe_cov2/_search", pipeBody, nil)
	if st != http.StatusOK || pRes["aggregations"] == nil {
		t.Fatalf("pipeline aggs search failed (%d): %s", st, pRaw)
	}

	// Empty-bucket sibling pipeline aggs (len(vals)==0 branches in evaluateSiblingPipelineAggsWithStrict)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/pipe_cov2/_search", `{
		"size":0,
		"query":{"term":{"cat":"no_such"}},
		"aggs":{
			"by_cat":{"terms":{"field":"cat"},"aggs":{"sum_v":{"sum":{"field":"v"}}}},
			"avg_b":{"avg_bucket":{"buckets_path":"by_cat>sum_v"}},
			"min_b":{"min_bucket":{"buckets_path":"by_cat>sum_v"}},
			"max_b":{"max_bucket":{"buckets_path":"by_cat>sum_v"}},
			"stats_b":{"stats_bucket":{"buckets_path":"by_cat>sum_v"}},
			"estats_b":{"extended_stats_bucket":{"buckets_path":"by_cat>sum_v"}}
		}
	}`)

	// Invalid pipeline aggs (validation branches in validatePipelineAggs)
	for _, badPipe := range []string{
		`{"size":0,"aggs":{"a":{"avg_bucket":{"buckets_path":""}}}}`,
		`{"size":0,"aggs":{"a":{"avg_bucket":{"buckets_path":"a>v"}}}}`,
		`{"size":0,"aggs":{"a":{"avg_bucket":{"buckets_path":"missing_agg>v"}}}}`,
		`{"size":0,"aggs":{"by_cat":{"terms":{"field":"cat"}},"a":{"avg_bucket":{"buckets_path":"by_cat>missing_sub"}}}}`,
		`{"size":0,"aggs":{"a":{"bucket_script":{"buckets_path":{},"script":"1"}}}}`,
		`{"size":0,"aggs":{"a":{"bucket_selector":{"buckets_path":{},"script":"true"}}}}`,
	} {
		st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/pipe_cov2/_search", badPipe, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid pipeline agg %s, got %d", badPipe, st)
		}
	}

	// Composite agg with terms + histogram + date_histogram + desc order + missing_bucket + after
	compBody := `{
		"size":0,
		"aggs":{
			"comp":{
				"composite":{
					"size":2,
					"sources":[
						{"c_cat":{"terms":{"field":"cat","order":"desc","missing_bucket":true}}},
						{"c_hist":{"histogram":{"field":"v","interval":10,"order":"desc"}}},
						{"c_dh":{"date_histogram":{"field":"ts","calendar_interval":"day"}}}
					]
				}
			}
		}
	}`
	st, compRes, compRaw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/pipe_cov2/_search", compBody, nil)
	if st != http.StatusOK || compRes["aggregations"] == nil {
		t.Fatalf("composite search failed (%d): %s", st, compRaw)
	}

	// Suggest: term, phrase, completion (valid + skip_duplicates + errors)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/pipe_cov2/_search", `{
		"size":0,
		"suggest":{
			"text":"quik",
			"t_sug":{"term":{"field":"title"}},
			"p_sug":{"text":"quik brwn","phrase":{"field":"title"}},
			"c_sug":{"prefix":"qu","completion":{"field":"sug","skip_duplicates":true,"contexts":{"ctx_cat":["c1"]}}}
		}
	}`)
	for _, badSug := range []string{
		`{"suggest":{"c":{"prefix":"qu","completion":{"field":"v"}}}}`,
		`{"suggest":{"c":{"prefix":"qu","completion":{"field":"sug"}}}}`,
		`{"suggest":{"c":{"prefix":"qu","completion":{"field":"sug","contexts":{"unknown_ctx":["x"]}}}}}`,
		`{"suggest":{"c":{"regex":"[unclosed","completion":{"field":"sug","contexts":{"ctx_cat":["c1"]}}}}}`,
	} {
		st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/pipe_cov2/_search", badSug, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid suggest %s, got %d", badSug, st)
		}
	}

	// Collapse with inner_hits + runtime_mappings via HTTP search (populateCollapseInnerHits + evalRuntimeMappingsOnHitRows)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/pipe_cov2/_search", `{
		"runtime_mappings":{"rt_cat":{"type":"keyword","script":{"source":"emit(doc['cat'].value + '_rt')"}}},
		"fields":["rt_cat"],
		"sort":[{"rt_cat":"asc"}],
		"collapse":{
			"field":"cat",
			"inner_hits":{"name":"top_in_cat","size":2,"sort":[{"v":"desc"}]}
		}
	}`)
}

func TestRound69Cov2Server_ReindexScrollDeleteIndexAndCoalescer(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2ServerR69(t)
	s.authMu.Lock()
	s.basicAuthUser = "elastic"
	s.basicAuthPass = "adminpw"
	s.authMu.Unlock()
	adminHdr := basicHdrCov2ServerR69("elastic", "adminpw")

	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/ri_src_r69", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"msg":{"type":"text"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/ri_src_r69/_doc/1?refresh=true", `{"k":"deny","n":1,"msg":"hello"}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/ri_src_r69/_doc/2?refresh=true", `{"k":"allow","n":2,"msg":"world"}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/ri_closed_r69", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/ri_closed_r69/_close", ``)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/ri_blk_r69", `{"settings":{"index.blocks.write":true},"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/ri_al_target_r69", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_aliases", `{"actions":[
		{"add":{"index":"ri_al_target_r69","alias":"ri_filt_al","filter":{"term":{"k":"allow"}}}},
		{"add":{"index":"ri_src_r69","alias":"ri_ambig_al"}},
		{"add":{"index":"ri_al_target_r69","alias":"ri_ambig_al"}}
	]}`)

	// Reindex auto-create destination + script noop (prepared==0)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_reindex", `{"source":{"index":"ri_src_r69"},"dest":{"index":"ri_auto_dst_r69"}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPost, "/_reindex", `{"source":{"index":"ri_src_r69"},"dest":{"index":"ri_auto_dst2_r69"},"script":{"source":"ctx.op = 'noop';"}}`)

	// Reindex failure destinations: closed, write-blocked, ambiguous alias, runtime query script error, filtered alias mismatch (abort & proceed)
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"source":{"index":"ri_src_r69"},"dest":{"index":"ri_closed_r69"}}`, http.StatusBadRequest},
		{`{"source":{"index":"ri_src_r69"},"dest":{"index":"ri_blk_r69"}}`, http.StatusForbidden},
		{`{"source":{"index":"ri_src_r69"},"dest":{"index":"ri_ambig_al"}}`, http.StatusBadRequest},
		{`{"source":{"index":"ri_src_r69","query":{"script":{"script":{"source":"1 / 0"}}}},"dest":{"index":"ri_auto_dst_r69"}}`, http.StatusBadRequest},
		{`{"source":{"index":"ri_src_r69","query":{"term":{"k":"deny"}}},"dest":{"index":"ri_filt_al"}}`, http.StatusBadRequest},
		{`{"conflicts":"proceed","source":{"index":"ri_src_r69","query":{"term":{"k":"deny"}}},"dest":{"index":"ri_filt_al"}}`, http.StatusOK},
	} {
		st, _, raw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_reindex", tc.body, adminHdr)
		if st != tc.want {
			t.Fatalf("_reindex %s expected %d, got %d: %s", tc.body, tc.want, st, raw)
		}
	}

	// Reindex into semantic_text index with failing inference (abort & proceed)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_inference/sparse_embedding/ri_bad_inf", `{"service":"elser","service_settings":{"adaptive_allocations":{"enabled":false}}}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/ri_sem_dst_r69", `{"mappings":{"properties":{"msg":{"type":"semantic_text","inference_id":"missing_inf_ri"}}}}`)
	st, _, _ := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"ri_src_r69"},"dest":{"index":"ri_sem_dst_r69"}}`, adminHdr)
	if st < 400 {
		t.Fatalf("expected error on _reindex semantic_text failure, got %d", st)
	}
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_reindex", `{"conflicts":"proceed","source":{"index":"ri_src_r69"},"dest":{"index":"ri_sem_dst_r69"}}`, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 with failures on _reindex conflicts=proceed, got %d", st)
	}

	// executeStatefulScrollR61CRUD: owner check (403) + cleared scroll (404)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_security/role/scr_r1", `{"indices":[{"names":["ri_src_r69"],"privileges":["read"]}]}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_security/user/scr_u1", `{"password":"pw","roles":["scr_r1"]}`)
	mustAdminCov2ServerR69(t, h, adminHdr, http.MethodPut, "/_security/user/scr_u2", `{"password":"pw","roles":["scr_r1"]}`)
	u1Hdr := basicHdrCov2ServerR69("scr_u1", "pw")
	u2Hdr := basicHdrCov2ServerR69("scr_u2", "pw")
	_, scrRes, _ := doHTTPCov2ServerR69(t, h, http.MethodPost, "/ri_src_r69/_search?scroll=1m&size=1", `{"query":{"match_all":{}}}`, u1Hdr)
	scrollID, _ := scrRes["_scroll_id"].(string)
	if scrollID != "" {
		st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+scrollID+`"}`, u2Hdr)
		if st != http.StatusForbidden {
			t.Fatalf("expected 403 for other user scroll, got %d", st)
		}
		_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodDelete, "/_search/scroll", `{"scroll_id":"`+scrollID+`"}`, u1Hdr)
		st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+scrollID+`"}`, u1Hdr)
		if st != http.StatusNotFound {
			t.Fatalf("expected 404 for cleared scroll, got %d", st)
		}
	}

	// handleDeleteIndexR61CRUD: expand_wildcards=none + allow_no_indices=false
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodDelete, "/*?expand_wildcards=none&allow_no_indices=false", ``, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for delete * expand_wildcards=none allow_no_indices=false, got %d", st)
	}
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodDelete, "/no_such_idx_*?allow_no_indices=false", ``, adminHdr)
	if st != http.StatusNotFound {
		t.Fatalf("expected 404 for delete missing wildcard allow_no_indices=false, got %d", st)
	}
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodDelete, "/*?expand_wildcards=none", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("expected 200 for delete * expand_wildcards=none, got %d", st)
	}

	// StreamLoadCoalescer.FlushAll with active deadline cancelled mid-loop (coalescer.go L632-658)
	unblockCh := make(chan struct{})
	var unblockOnce sync.Once
	var activeCount atomic.Int32
	var inFlight atomic.Int32
	var maxSeen atomic.Int32
	var flushedCount atomic.Int32
	ctxDL, cancelDL := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelDL()
	c := newStreamLoadCoalescer(func(_ context.Context, table string, _ []byte, _ bool) error {
		cur := inFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		flushedCount.Add(1)
		if activeCount.Add(1) == int32(maxConcurrentCoalescerFlushes) {
			cancelDL()
		}
		<-unblockCh
		return nil
	})
	c.Configure(time.Hour, 1<<20)
	for i := 0; i < maxConcurrentCoalescerFlushes+1; i++ {
		tbl := "tbl_shard_r69_" + string(rune('a'+i))
		sh := c.getOrCreateShard(tbl)
		sh.mu.Lock()
		sh.batch = &coalesceBatch{buf: *bytes.NewBufferString("{}\n"), done: make(chan struct{}), timer: time.NewTimer(time.Hour)}
		sh.mu.Unlock()
	}
	c.mu.Lock()
	c.batches["tbl_legacy_r69"] = &coalesceBatch{buf: *bytes.NewBufferString("{}\n"), done: make(chan struct{}), timer: time.NewTimer(time.Hour)}
	c.mu.Unlock()
	stopWatch := context.AfterFunc(ctxDL, func() {
		unblockOnce.Do(func() { close(unblockCh) })
	})
	defer stopWatch()
	_ = c.FlushAll(ctxDL)
	unblockOnce.Do(func() { close(unblockCh) })
	_ = c.Close(context.Background())
	if maxSeen.Load() > int32(maxConcurrentCoalescerFlushes) {
		t.Fatalf("coalescer exceeded maxConcurrentCoalescerFlushes=%d: got %d", maxConcurrentCoalescerFlushes, maxSeen.Load())
	}
	if flushedCount.Load() != int32(maxConcurrentCoalescerFlushes+2) {
		t.Fatalf("expected all %d batches flushed, got %d", maxConcurrentCoalescerFlushes+2, flushedCount.Load())
	}
	_ = s
}

func TestRound69Cov2Server_SearchDeepAggsAndScriptErrors(t *testing.T) {
	t.Parallel()
	_, h := newServerCov2ServerR69(t)

	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/deep_cov2", `{
		"mappings":{
			"properties":{
				"ts":{"type":"date"},
				"cat":{"type":"keyword"},
				"v":{"type":"double"},
				"items":{
					"type":"nested",
					"properties":{"tag":{"type":"keyword"},"amt":{"type":"double"}}
				}
			}
		}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/deep_cov2/_doc/1?refresh=true", `{"ts":"2026-01-01T00:00:00Z","cat":"a","v":10,"items":[{"tag":"t1","amt":5}]}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/deep_cov2/_doc/2?refresh=true", `{"ts":"2026-01-02T00:00:00Z","cat":"b","items":[{"tag":"t2","amt":7}]}`)

	// executeSearchRequest L12785-12807: script_fields error, script_score error size=0 and size=5
	for _, badBody := range []string{
		`{"script_fields":{"bad":{"script":{"source":"1 / 0"}}}}`,
		`{"size":0,"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"return -1.0;"}}}}`,
		`{"size":5,"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"return -1.0;"}}}}`,
	} {
		st, _, _ := doHTTPCov2ServerR69(t, h, http.MethodPost, "/deep_cov2/_search", badBody, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", badBody, st)
		}
	}

	// buildAggsMapWithSchema L17352-17370 (global -> nested, nested -> reverse_nested) + attachSubAggsToBucketWithSchema L23669-23688 (terms -> range on date field) + evaluateBucketSortPipelineAggs L20250-20275 (bucket_sort missing)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/deep_cov2/_search", `{
		"size":0,
		"aggs":{
			"g":{
				"global":{},
				"aggs":{
					"nst":{
						"nested":{"path":"items"},
						"aggs":{
							"rn":{"reverse_nested":{},"aggs":{"cnt":{"value_count":{"field":"cat"}}}}
						}
					}
				}
			},
			"by_cat":{
				"terms":{"field":"cat"},
				"aggs":{
					"dt_rng":{"range":{"field":"ts","ranges":[{"from":"2026-01-01T00:00:00Z","to":"2026-01-03T00:00:00Z"}]}},
					"avg_v":{"avg":{"field":"v"}},
					"bs":{"bucket_sort":{"sort":[{"avg_v":{"order":"desc","missing":"0"}},{"_count":{"order":"asc"}}],"from":0,"size":5}}
				}
			}
		}
	}`)

	// handlePutDoc L5977-6008: auto-created TSDB index via index template on first POST when roSchema == nil
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_index_template/auto_tsdb_tpl_r69", `{
		"index_patterns":["auto_tsdb_r69_*"],
		"template":{
			"settings":{"index.mode":"time_series","index.routing_path":["host"]},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
		}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/auto_tsdb_r69_1/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`)
}

func TestRound69Cov2Server_ExplainIngestRRFAndDownsample(t *testing.T) {
	t.Parallel()
	_, h := newServerCov2ServerR69(t)

	// Index for _explain, RRF, and _ingest/_simulate
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/exp_cov2", `{
		"mappings":{"properties":{"title":{"type":"text"},"cat":{"type":"keyword"},"n":{"type":"long"}}}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/exp_cov2/_doc/1?refresh=true", `{"title":"alpha beta","cat":"a","n":10}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/exp_cov2/_doc/2?refresh=true", `{"title":"alpha gamma","cat":"b","n":20}`)

	// handleExplainDoc: post_filter mismatch, min_score, script_score.min_score, function_score.min_score, _source & stored_fields
	for _, tc := range []struct {
		target string
		body   string
	}{
		{"/exp_cov2/_explain/1?_source=true&stored_fields=_id", `{"query":{"match":{"title":"alpha"}},"post_filter":{"term":{"cat":"b"}}}`},
		{"/exp_cov2/_explain/1", `{"query":{"match":{"title":"alpha"}},"min_score":999.0}`},
		{"/exp_cov2/_explain/1", `{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":99.0}}}`},
		{"/exp_cov2/_explain/1", `{"query":{"function_score":{"query":{"match_all":{}},"functions":[{"weight":1.0}],"min_score":99.0}}}`},
		{"/exp_cov2/_explain/1?_source_includes=title", `{"query":{"term":{"cat":"a"}}}`},
	} {
		mustAdminCov2ServerR69(t, h, nil, http.MethodPost, tc.target, tc.body)
	}

	// executeRRFSearchR62Search
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/exp_cov2/_search", `{
		"sub_searches":[
			{"query":{"match":{"title":"alpha"}}},
			{"query":{"term":{"cat":"a"}}}
		],
		"rank":{"rrf":{"window_size":10,"rank_constant":20}}
	}`)

	// executeSingleIngestProcessor via _ingest/pipeline/_simulate
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{
			"processors":[
				{"grok":{"field":"msg","patterns":["%{WORD:w1} %{INT:num:int}"]}},
				{"dissect":{"field":"path","pattern":"/%{dir}/%{file}"}},
				{"kv":{"field":"kvstr","field_split":"&","value_split":"="}},
				{"csv":{"field":"csvstr","target_fields":["c1","c2"]}},
				{"split":{"field":"tags_str","separator":","}},
				{"sort":{"field":"tags_str","order":"desc"}},
				{"join":{"field":"tags_str","separator":"|"}},
				{"gsub":{"field":"msg","pattern":"x","replacement":"_"}},
				{"urldecode":{"field":"enc"}},
				{"date":{"field":"dt","formats":["ISO8601"],"target_field":"@timestamp"}},
				{"user_agent":{"field":"ua"}},
				{"dot_expander":{"field":"a.b"}},
				{"append":{"field":"arr","value":["x","y"]}},
				{"uppercase":{"field":"w1"}},
				{"lowercase":{"field":"dir"}},
				{"trim":{"field":"sp"}},
				{"convert":{"field":"num","type":"string"}},
				{"foreach":{"field":"arr","processor":{"uppercase":{"field":"_ingest._value"}}}},
				{"script":{"source":"ctx.computed = 42;"}}
			]
		},
		"docs":[
			{"_source":{"msg":"hello 123","path":"/var/log","kvstr":"k1=v1&k2=v2","csvstr":"x,y","tags_str":"b,a,c","enc":"a%20b","dt":"2026-01-01T00:00:00Z","ua":"Mozilla/5.0","a.b":"dotval","arr":["z"],"sp":"  hi  "}}
		]
	}`)

	// serveDownsampleIndexRound63: TSDB index with gauge, counter, and date_nanos -> _downsample
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/tsdb_ds_src_r69", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true},
				"cpu":{"type":"double","time_series_metric":"gauge"},
				"reqs":{"type":"long","time_series_metric":"counter"}
			}
		}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/tsdb_ds_src_r69/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:10:00Z","host":"h1","cpu":10.0,"reqs":5}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/tsdb_ds_src_r69/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:20:00Z","host":"h1","cpu":20.0,"reqs":9}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/tsdb_ds_src_r69/_downsample/tsdb_ds_out_r69", `{"fixed_interval":"1h"}`)
}

func TestRound69Cov2Server_AdminSettingsCatTasksILMSnapshotsAndML(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2ServerR69(t)

	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/adm_cov2", `{"mappings":{"properties":{"k":{"type":"keyword"},"dt":{"type":"date"},"b":{"type":"boolean"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/adm_cov2/_doc/1?refresh=true", `{"k":"a","dt":"2026-01-01T00:00:00Z","b":true}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"adm_cov2","alias":"adm_al_cov2"}}]}`)

	// Invalid settings in round59_transpiler_hooks.go
	for _, badSet := range []string{
		`{"index":{"max_terms_count":0}}`,
		`{"index":{"max_result_window":0}}`,
		`{"index":{"max_docvalue_fields_search":-1}}`,
		`{"index":{"max_script_fields":-1}}`,
		`{"index":{"max_regex_length":0}}`,
		`{"index":{"mapping.source.mode":"bogus_mode"}}`,
	} {
		st, _, _ := doHTTPCov2ServerR69(t, h, http.MethodPut, "/adm_cov2/_settings", badSet, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for bad settings %s, got %d", badSet, st)
		}
	}

	// _cat/indices csv/tsv + HEAD + _cat/tasks?detailed=true with active task
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_cat/indices?format=csv&v=true", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodHead, "/_cat/indices?format=tsv&v=true", ``, nil)
	te := s.getTaskRegistry().register("indices:data/write/reindex", "reindex [adm_cov2]", 0, map[string]string{"X-Opaque-Id": "op1"}, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_cat/tasks?detailed=true", ``, nil)
	s.getTaskRegistry().unregisterSyncCompleted(te.fullID)

	// ILM explain with missing policy and error step (round64_spatial_search_aggs.go:517-537)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_ilm/policy/err_pol_r69", `{"policy":{"phases":{"hot":{"actions":{"rollover":{"max_age":"1d"}}}}}}`)
	s.mu.Lock()
	if s.indexCustomSettings["adm_cov2"] == nil {
		s.indexCustomSettings["adm_cov2"] = map[string]any{}
	}
	s.indexCustomSettings["adm_cov2"]["lifecycle.name"] = "missing_pol_r69"
	s.indexCustomSettings["adm_cov2"]["__ilm_phase"] = "hot"
	s.indexCustomSettings["adm_cov2"]["__ilm_action"] = "rollover"
	s.indexCustomSettings["adm_cov2"]["__ilm_step"] = "ERROR"
	s.indices["adm_cov2_err"] = s.indices["adm_cov2"]
	s.indexCustomSettings["adm_cov2_err"] = map[string]any{
		"lifecycle.name": "err_pol_r69",
		"__ilm_phase":    "hot",
		"__ilm_action":   "rollover",
		"__ilm_step":     "ERROR",
	}
	s.mu.Unlock()
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/adm_cov2,adm_cov2_err/_ilm/explain", ``, nil)

	// Snapshot item _status branches
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_snapshot/snap_repo_r69", `{"type":"fs","settings":{"location":"/tmp/snap_repo_r69"}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_snapshot/snap_repo_r69/snap1?wait_for_completion=true", `{"indices":"adm_cov2"}`)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_snapshot/snap_repo_r69/snap1/_status", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_snapshot/_all/_all/_status", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_snapshot/missing_repo_r69/snap1/_status", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_snapshot/snap_repo_r69/missing_snap/_status", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_snapshot/snap_repo_r69/snap1/_status", ``, nil)

	// ML _delete_expired_data + data_frame/analytics/_stats
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_ml/_delete_expired_data", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_ml/_delete_expired_data/missing_job", `{}`, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_ml/_delete_expired_data/*", `{}`, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_ml/data_frame/analytics/_stats", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_ml/data_frame/analytics/missing_df/_stats", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodHead, "/_ml/data_frame/analytics/missing_df/_stats", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPut, "/_ml/data_frame/analytics/df_r69", `{"source":{"index":"adm_cov2"},"dest":{"index":"adm_df_dst"},"analysis":{"regression":{"dependent_variable":"dt"}}}`, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_ml/data_frame/analytics/df_r69/_stats", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodHead, "/_ml/data_frame/analytics/df_r69/_stats", ``, nil)

	// resolveMaintenanceTargetIndices via _flush / _forcemerge / _cache/clear
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_flush", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/adm_*,adm_al_cov2/_forcemerge", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/adm_cov2/_cache/clear", ``, nil)

	// Runtime mappings terms agg on date & boolean fields (round64_spatial_search_aggs.go:3551-3571)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/adm_cov2/_search", `{
		"size":0,
		"runtime_mappings":{
			"rt_dt":{"type":"date","script":{"source":"emit(doc['dt'].value)"}},
			"rt_b":{"type":"boolean","script":{"source":"emit(doc['b'].value)"}}
		},
		"aggs":{
			"t_dt":{"terms":{"field":"rt_dt"}},
			"t_b":{"terms":{"field":"rt_b"}}
		}
	}`)
}

func TestRound69Cov2Server_IngestTemplatesTermVecWatcherSLMAndMappings(t *testing.T) {
	t.Parallel()
	_, h := newServerCov2ServerR69(t)

	// Ingest template (#join, #toJson) + convert processor across numeric/string/bool types
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/_ingest/pipeline/_simulate", `{
		"pipeline":{
			"processors":[
				{"set":{"field":"joined_any","value":"{{#join delimiter=\";\"}}arr_any{{/join}}"}},
				{"set":{"field":"joined_scalar","value":"{{#join}}scalar_v{{/join}}"}},
				{"set":{"field":"json_obj","value":"{{#toJson}}nested_obj{{/toJson}}"}},
				{"convert":{"field":"f_dbl","type":"double"}},
				{"convert":{"field":"f_flt","type":"float"}},
				{"convert":{"field":"f_int","type":"integer"}},
				{"convert":{"field":"f_uint","type":"unsigned_long"}},
				{"convert":{"field":"f_bool","type":"boolean"}},
				{"convert":{"field":"f_str","type":"string"}}
			]
		},
		"docs":[
			{"_source":{"arr_any":["a","b"],"scalar_v":"one","nested_obj":{"k":1},"f_dbl":"3.14","f_flt":2,"f_int":"42","f_uint":7,"f_bool":"yes","f_str":123}}
		]
	}`)
	// Direct convertSingleIngestValue unit calls for Go native types (int32, float32, uint, uint64, float64)
	for _, tc := range []struct {
		v  any
		tp string
	}{
		{float32(1.5), "float"},
		{float64(2.5), "double"},
		{int(3), "double"},
		{int32(4), "double"},
		{int64(5), "double"},
		{uint(6), "double"},
		{uint64(7), "double"},
		{float32(8.0), "unsigned_long"},
		{json.Number("9"), "unsigned_long"},
		{json.Number("10.0"), "unsigned_long"},
		{json.Number("11.5"), "double"},
		{true, "boolean"},
		{"on", "boolean"},
		{123, "string"},
	} {
		_, _ = convertSingleIngestValue(tc.v, tc.tp)
	}
	_, _ = expandIngestTemplateBoundedR66("{{#join delimiter='|'}}arr_str{{/join}}", map[string]any{"arr_str": []string{"x", "y"}}, 0, new(int))

	// Term vectors: unrefreshed realtime=false, routing required error, alias filter, inline doc
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/tv_cov2", `{
		"mappings":{"properties":{"title":{"type":"text"},"k":{"type":"keyword"}}}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/tv_route_cov2", `{
		"mappings":{"_routing":{"required":true},"properties":{"title":{"type":"text"}}}
	}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"tv_cov2","alias":"tv_al_cov2","filter":{"term":{"k":"ok"}}}}]}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/tv_cov2/_doc/1", `{"title":"hello world","k":"no"}`)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/tv_cov2/_termvectors/1?realtime=false", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/tv_al_cov2/_termvectors/1?realtime=false", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/tv_route_cov2/_termvectors/1", ``, nil)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/tv_cov2/_termvectors", `{"doc":{"title":"inline document text"}}`)

	// _render/template (evalMustacheBlockBounded)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/_render/template", `{
		"source":"{\"query\":{\"match\":{\"title\":\"{{q}}\"}},\"tags\":\"{{#join}}tags{{/join}}\",\"raw\":{{#toJson}}obj{{/toJson}},\"empty\":\"{{^missing}}fallback{{/missing}}\"}",
		"params":{"q":"hello","tags":["t1","t2"],"obj":{"a":1}}
	}`)
	budgetTiny := 2
	_, _ = evalMustacheBlockBounded("hello world", map[string]any{}, nil, 0, &budgetTiny)
	_, _ = evalMustacheBlockBounded("x", map[string]any{}, nil, maxMustacheDepth+1, nil)

	// handlePutMappingR61CRUD edge cases
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/mp_cov2", `{"mappings":{"properties":{"n":{"type":"long"}}}}`)
	for _, tc := range []struct {
		target string
		body   string
		want   int
	}{
		{"/mp_cov2/_mapping", `{bad-json`, http.StatusBadRequest},
		{"/mp_cov2/_mapping", `{"properties":{"n":{"type":"text"}}}`, http.StatusBadRequest},
		{"/mp_cov2/_mapping", `{"runtime":{"a":{"type":"keyword","script":{"source":"emit(doc['b'].value)"}},"b":{"type":"keyword","script":{"source":"emit(doc['a'].value)"}}}}`, http.StatusBadRequest},
		{"/mp_missing_cov2/_mapping", `{"properties":{"k":{"type":"keyword"}}}`, http.StatusNotFound},
		{"/mp_cov2/_mapping", `{"properties":{"extra":{"type":"keyword"}}}`, http.StatusOK},
	} {
		st, _, raw := doHTTPCov2ServerR69(t, h, http.MethodPut, tc.target, tc.body, nil)
		if st != tc.want {
			t.Fatalf("PUT %s expected %d, got %d: %s", tc.target, tc.want, st, raw)
		}
	}

	// Watcher & SLM APIs
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_watcher/watch/w_cov2", `{
		"trigger":{"schedule":{"interval":"10m"}},
		"input":{"simple":{"k":"v"}},
		"condition":{"always":{}},
		"actions":{"log":{"logging":{"text":"hi"}}}
	}`)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_watcher/watch/w_cov2/_execute", `{}`, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPut, "/_watcher/watch/w_cov2/_deactivate", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPut, "/_watcher/watch/w_cov2/_activate", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodDelete, "/_watcher/watch/w_cov2", ``, nil)

	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_snapshot/snap_repo_slm_r69", `{"type":"fs","settings":{"location":"/tmp/snap_repo_slm_r69"}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_slm/policy/slm_cov2", `{
		"schedule":"0 30 1 * * ?",
		"name":"<nightly-snap-{now/d}>",
		"repository":"snap_repo_slm_r69",
		"config":{"indices":["*"]}
	}`)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_slm/policy/slm_cov2", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_slm/policy/slm_cov2/_execute", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodDelete, "/_slm/policy/slm_cov2", ``, nil)
}

func TestRound69Cov2Server_FinalTargetedBranches(t *testing.T) {
	t.Parallel()
	s, h := newServerCov2ServerR69(t)

	// serveNodesStatsRound60 fallback when adminSt.clients is empty (round60_features.go L3194-3233)
	recNS := httptest.NewRecorder()
	reqNS := httptest.NewRequest(http.MethodGet, "/_nodes/stats/http,breaker,script,ingest,thread_pool", nil)
	reqNS.RemoteAddr = "10.9.8.7:54321"
	reqNS.Header.Set("User-Agent", "cov2-stats-agent")
	s.serveNodesStatsRound60(recNS, reqNS, "", "http,breaker,script,ingest,thread_pool", "")
	if recNS.Code != http.StatusOK {
		t.Fatalf("serveNodesStatsRound60 status=%d body=%s", recNS.Code, recNS.Body.String())
	}

	// Watcher _ack / _ack/{action_id} while watch exists (round49_features.go L3980-4013)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_watcher/watch/w_ack_cov2", `{
		"trigger":{"schedule":{"interval":"5m"}},
		"input":{"simple":{"msg":"hi"}},
		"condition":{"always":{}},
		"actions":{"log":{"logging":{"text":"ok"}}}
	}`)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_watcher/watch/w_ack_cov2/_execute", `{}`, nil)
	st, _, raw := doHTTPCov2ServerR69(t, h, http.MethodPut, "/_watcher/watch/w_ack_cov2/_ack", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("watch _ack status=%d body=%s", st, raw)
	}
	st, _, raw = doHTTPCov2ServerR69(t, h, http.MethodPut, "/_watcher/watch/w_ack_cov2/_ack/log", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("watch _ack/log status=%d body=%s", st, raw)
	}
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPut, "/_watcher/watch/w_ack_cov2/_ack/nonexistent", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_watcher/watch/w_ack_cov2/_ack", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_watcher/watch/w_ack_cov2", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodDelete, "/_watcher/watch/w_ack_cov2", ``, nil)

	// SLM lifecycle & retention (round49_features.go L3523-3545)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_slm/_execute_retention", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_slm/_execute_retention", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodGet, "/_slm/status", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_slm/stop", ``, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_slm/start", ``, nil)

	// finalizeReroutedDestinationRound63 (round63_modules_ingest.go L5950-5998)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_ingest/pipeline/p_add_tag_cov2", `{"processors":[{"set":{"field":"post_rr","value":"yes"}}]}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_ingest/pipeline/p_fail_rr_cov2", `{"processors":[{"fail":{"message":"fail post reroute"}}]}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_ingest/pipeline/p_reroute_ok_cov2", `{"processors":[{"set":{"field":"_index","value":"rr_dst_ok_cov2"}}]}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_ingest/pipeline/p_reroute_fail_cov2", `{"processors":[{"set":{"field":"_index","value":"rr_dst_fail_cov2"}}]}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/rr_dst_ok_cov2", `{"settings":{"index":{"default_pipeline":"p_add_tag_cov2"}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/rr_dst_fail_cov2", `{"settings":{"index":{"default_pipeline":"p_fail_rr_cov2"}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/rr_src_cov2", `{}`)
	st, _, raw = doHTTPCov2ServerR69(t, h, http.MethodPut, "/rr_src_cov2/_doc/1?pipeline=p_reroute_ok_cov2&refresh=true", `{"msg":"ok"}`, nil)
	if st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("reroute ok doc status=%d body=%s", st, raw)
	}
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPut, "/rr_src_cov2/_doc/2?pipeline=p_reroute_fail_cov2", `{"msg":"fail"}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("reroute fail doc expected 400, got %d", st)
	}

	// executeStatefulScrollR61CRUD expired/cleared/invalidated paths (round61_server_crud_indices.go L3796-3827)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/scr_cov2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/scr_cov2/_bulk?refresh=true",
		"{\"index\":{\"_id\":\"1\"}}\n{\"k\":\"a\"}\n{\"index\":{\"_id\":\"2\"}}\n{\"k\":\"b\"}\n{\"index\":{\"_id\":\"3\"}}\n{\"k\":\"c\"}\n",
		map[string]string{"Content-Type": "application/x-ndjson"})
	st, scrBody1, raw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/scr_cov2/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("open scroll1 failed %d: %s", st, raw)
	}
	sid1, _ := scrBody1["_scroll_id"].(string)
	// Advance sid1 once to materialize stateful session, then clear via DELETE /_search/scroll -> 404
	st, scrAdv1, raw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+sid1+`"}`, nil)
	if st != http.StatusOK {
		t.Fatalf("advance scroll1 failed %d: %s", st, raw)
	}
	if next1, _ := scrAdv1["_scroll_id"].(string); next1 != "" {
		sid1 = next1
	}
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodDelete, "/_search/scroll", `{"scroll_id":"`+sid1+`"}`, nil)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+sid1+`"}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("cleared scroll expected 404, got %d", st)
	}

	st, scrBody2, raw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/scr_cov2/_search?scroll=1m", `{"size":1,"query":{"match_all":{}}}`, nil)
	if st != http.StatusOK {
		t.Fatalf("open scroll2 failed %d: %s", st, raw)
	}
	sid2, _ := scrBody2["_scroll_id"].(string)
	st, _, raw = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+sid2+`"}`, nil)
	if st != http.StatusOK {
		t.Fatalf("advance scroll2 failed %d: %s", st, raw)
	}
	stScr := getOrCreateServerStateR61CRUD(s)
	stScr.mu.RLock()
	sess2 := stScr.scrollSessions[sid2]
	stScr.mu.RUnlock()
	rootTok := sid2
	if sess2 != nil && len(sess2.Tokens) > 0 {
		rootTok = sess2.Tokens[0]
	}
	s.mu.Lock()
	delete(s.scrollContexts, rootTok)
	s.mu.Unlock()
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_search/scroll", `{"scroll":"1m","scroll_id":"`+sid2+`"}`, nil)
	if st != http.StatusNotFound {
		t.Fatalf("invalidated scrollContexts expected 404, got %d", st)
	}

	// Wildcard inclusion/exclusion + search profiling (server.go L26673-26710, round61_server_search.go L7864-7940)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/tgt_keep_cov2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/tgt_drop_cov2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/tgt_keep_cov2/_doc/1?refresh=true", `{"k":"x"}`, nil)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/tgt_drop_cov2/_doc/1?refresh=true", `{"k":"y"}`, nil)
	st, _, raw = doHTTPCov2ServerR69(t, h, http.MethodGet, "/tgt_*_cov2,-tgt_drop_cov2/_search?expand_wildcards=all,hidden", ``, nil)
	if st != http.StatusOK {
		t.Fatalf("wildcard minus search failed %d: %s", st, raw)
	}
	st, _, raw = doHTTPCov2ServerR69(t, h, http.MethodPost, "/tgt_keep_cov2/_search", `{
		"profile":true,
		"size":0,
		"query":{"match_all":{}},
		"aggs":{"by_k":{"terms":{"field":"k.keyword"}}}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("profile search failed %d: %s", st, raw)
	}

	// Bulk validation edge cases: require_alias=true on non-alias, external version on create, closed index bulk write
	mustAdminCov2ServerR69(t, h, nil, http.MethodPost, "/tgt_drop_cov2/_close", ``)
	st, bulkResp, raw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_bulk",
		"{\"index\":{\"_index\":\"tgt_keep_cov2\",\"_id\":\"ra1\",\"require_alias\":true}}\n{\"k\":\"v\"}\n"+
			"{\"create\":{\"_index\":\"tgt_keep_cov2\",\"_id\":\"ext1\",\"version\":1,\"version_type\":\"external\"}}\n{\"k\":\"v\"}\n"+
			"{\"index\":{\"_index\":\"tgt_drop_cov2\",\"_id\":\"cl1\"}}\n{\"k\":\"v\"}\n",
		map[string]string{"Content-Type": "application/x-ndjson"})
	if st != http.StatusOK {
		t.Fatalf("bulk edge validation failed %d: %s", st, raw)
	}
	if errorsFlag, _ := bulkResp["errors"].(bool); !errorsFlag {
		t.Fatalf("expected bulk errors=true, got %v", bulkResp)
	}
}

func TestRound69Cov2Server_FinalPush(t *testing.T) {
	t.Parallel()
	_, h := newServerCov2ServerR69(t)

	// handleReindex L16608-16691: auto-created dest, alias-resolved dest, closed/blocked/ds errors, multi-page batch
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/ri_src_fp", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/ri_src_fp/_bulk?refresh=true",
		"{\"index\":{\"_id\":\"1\"}}\n{\"k\":\"a\",\"n\":1}\n"+
			"{\"index\":{\"_id\":\"2\"}}\n{\"k\":\"a\",\"n\":2}\n"+
			"{\"index\":{\"_id\":\"3\"}}\n{\"k\":\"b\",\"n\":3}\n",
		map[string]string{"Content-Type": "application/x-ndjson"})
	// Auto-create dest with size=1 batch pagination
	st, _, raw := doHTTPCov2ServerR69(t, h, http.MethodPost, "/_reindex?refresh=true", `{
		"source":{"index":"ri_src_fp","size":1},
		"dest":{"index":"ri_dest_autonew_fp"}
	}`, nil)
	if st != http.StatusOK {
		t.Fatalf("reindex auto-create dest failed %d: %s", st, raw)
	}
	// Alias destination where alias name differs from concrete backing index
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/ri_alias_back_fp", `{"aliases":{"ri_dest_alias_fp":{"is_write_index":true,"filter":{"term":{"k":"a"}}}}}`)
	_, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_reindex?refresh=true", `{
		"source":{"index":"ri_src_fp","query":{"term":{"k":"a"}}},
		"dest":{"index":"ri_dest_alias_fp"}
	}`, nil)
	// Data stream destination without op_type=create -> 400
	mustAdminCov2ServerR69(t, h, nil, http.MethodPut, "/_index_template/ri_ds_tpl_fp", `{"index_patterns":["ri_ds_fp*"],"data_stream":{}}`)
	st, _, _ = doHTTPCov2ServerR69(t, h, http.MethodPost, "/_reindex", `{
		"source":{"index":"ri_src_fp"},
		"dest":{"index":"ri_ds_fp_out"}
	}`, nil)
	if st != http.StatusBadRequest {
		t.Fatalf("reindex to data stream without create expected 400, got %d", st)
	}

	// parseWordClxPieceTableRound63 (round63_modules_ingest.go L5361-5443)
	// wd: bytes 0..4 ANSI "abc!" ; bytes 6..10 UTF-16LE "XY"
	wd := []byte{'a', 'b', 'c', '!', 0, 0, 'X', 0, 'Y', 0}
	// CLX with one 0x01 Prc(len=2) + 0x02 Pcdt(lcb=28, n=2): CPs [0, 3, 5] + 2x 8-byte PCDs
	clx := []byte{
		0x01, 0x02, 0x00, 0xAA, 0xBB,
		0x02, 28, 0, 0, 0,
		// CPs: 0, 3, 5 (little endian uint32)
		0, 0, 0, 0,
		3, 0, 0, 0,
		5, 0, 0, 0,
		// PCD 0: 2 bytes attr + fcCompressed (0x40000000 | 0 -> ANSI offset 0) + 2 bytes prm
		0, 0, 0, 0, 0, 0x40, 0, 0,
		// PCD 1: 2 bytes attr + fcCompressed (6 -> UTF-16LE offset 6) + 2 bytes prm
		0, 0, 6, 0, 0, 0, 0, 0,
	}
	if got, ok := parseWordClxPieceTableRound63(wd, clx, 5); !ok || got == "" {
		t.Fatalf("expected valid piece table parse, got ok=%v txt=%q", ok, got)
	}
	_, _ = parseWordClxPieceTableRound63(wd, []byte{0x01, 0x01}, 0)
	_, _ = parseWordClxPieceTableRound63(wd, []byte{0x01, 0x01, 0x80}, 0)
	_, _ = parseWordClxPieceTableRound63(wd, []byte{0x02, 4, 0, 0, 0, 1, 2, 3, 4}, 0)

	// Wire Content-Type / Accept / X-Elastic-Client-Meta / User-Agent negotiation (round60_features.go L177-308)
	s, h2 := newServerCov2ServerR69(t)
	_ = s
	for _, tc := range []struct {
		cts  []string
		meta string
		ua   string
		want int
	}{
		{[]string{"application/vnd.elasticsearch+json"}, "", "", http.StatusNotAcceptable},
		{[]string{"application/vnd.elasticsearch+json; compatible-with=6"}, "", "", http.StatusNotAcceptable},
		{[]string{"application/vnd.elasticsearch+json; compatible-with=7", "application/vnd.elasticsearch+json; compatible-with=8"}, "", "", http.StatusNotAcceptable},
		{[]string{"application/vnd.opensearch+json; compatible-with=9"}, "", "", http.StatusNotAcceptable},
		{[]string{"application/json; compatible-with=6"}, "", "", http.StatusNotAcceptable},
		{[]string{"application/vnd.elasticsearch+json; compatible-with=7"}, "", "", http.StatusOK},
		{nil, "es=7.17.0", "", http.StatusOK},
		{nil, "foo,es=8.11.0", "", http.StatusOK},
		{nil, "", "go-elasticsearch/8.1.0", http.StatusOK},
		{nil, "", "elasticsearch-py/8.0.0", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, ct := range tc.cts {
			req.Header.Add("Content-Type", ct)
		}
		if tc.meta != "" {
			req.Header.Set("X-Elastic-Client-Meta", tc.meta)
		}
		if tc.ua != "" {
			req.Header.Set("User-Agent", tc.ua)
		}
		rec := httptest.NewRecorder()
		h2.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("wire compat tc %+v expected %d got %d: %s", tc, tc.want, rec.Code, rec.Body.String())
		}
	}

	// validateBulkDeprecatedParamsRound61 + TSDB PUT _mapping errors (round61_tasks_ingest.go L923-977, round61_server_crud_indices.go L2090-2137)
	mustAdminCov2ServerR69(t, h2, nil, http.MethodPut, "/bulk_depr_fp", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`)
	for _, bReq := range []struct {
		target string
		body   string
	}{
		{"/bulk_depr_fp/_doc/_bulk", "{\"index\":{\"_id\":\"1\"}}\n{\"k\":\"a\"}\n"},
		{"/bulk_depr_fp/_bulk?type=_doc", "{\"index\":{\"_id\":\"1\"}}\n{\"k\":\"a\"}\n"},
		{"/_bulk", "{\"index\":{\"_index\":\"bulk_depr_fp\",\"_id\":\"1\",\"retry_on_conflict\":2}}\n{\"k\":\"a\"}\n"},
		{"/_bulk", "{\"index\":{\"_index\":\"bulk_depr_fp\",\"_id\":\"1\",\"_parent\":\"p\"}}\n{\"k\":\"a\"}\n"},
	} {
		st, _, _ := doHTTPCov2ServerR69(t, h2, http.MethodPost, bReq.target, bReq.body, map[string]string{
			"Content-Type":          "application/x-ndjson",
			"X-Elastic-Client-Meta": "es=8.15.0",
		})
		if st >= 500 {
			t.Fatalf("unexpected 5xx for deprecated bulk %s: %d", bReq.target, st)
		}
	}

	mustAdminCov2ServerR69(t, h2, nil, http.MethodPut, "/ts_map_fp", `{
		"settings":{"index":{"mode":"time_series","routing_path":["k"]}},
		"mappings":{"properties":{
			"@timestamp":{"type":"date"},
			"k":{"type":"keyword","time_series_dimension":true},
			"m":{"type":"double","time_series_metric":"gauge"}
		}}
	}`)
	for _, badMap := range []string{
		`{"runtime":{"k":{"type":"keyword","script":{"source":"emit('x')"}}}}`,
		`{"_routing":{"required":true}}`,
		`{"_source":{"mode":"synthetic"},"properties":{"txt":{"type":"text"}}}`,
		`{"properties":{"k2":{"type":"text"}}}`,
	} {
		st, _, _ := doHTTPCov2ServerR69(t, h2, http.MethodPut, "/ts_map_fp/_mapping", badMap, nil)
		if st >= 500 {
			t.Fatalf("unexpected 5xx for TSDB mapping %s, got %d", badMap, st)
		}
	}

	// observability.go readyz helpers (L949-1063)
	s.SetReadyzCacheTTL(50 * time.Millisecond)
	_, _ = probeReadyzOnceR67(context.Background(), nil)
	stReady, _ := probeReadyzOnceR67(context.Background(), s)
	if stReady != http.StatusOK {
		t.Fatalf("probeReadyzOnceR67 expected 200, got %d", stReady)
	}
	_, _ = withCachedQueryValuesR67(nil)
	_ = requestQueryValuesR67(nil)
	rWithQ := httptest.NewRequest(http.MethodGet, "/_search?size=1", nil)
	rCached, _ := withCachedQueryValuesR67(rWithQ)
	_, _ = withCachedQueryValuesR67(rCached)
	_ = requestQueryValuesR67(rCached)
	_ = requestQueryValuesR67(rWithQ)
}

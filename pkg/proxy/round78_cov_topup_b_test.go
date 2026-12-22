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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func doReqR78B(t *testing.T, srv *Server, method, path, body string, p *securityPrincipalR67) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if p != nil {
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), p))
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func mustJSONStatusR78B(t *testing.T, srv *Server, method, path, body string, wantStatus int, p *securityPrincipalR67) map[string]any {
	t.Helper()
	rec := doReqR78B(t, srv, method, path, body, p)
	if rec.Code != wantStatus {
		t.Fatalf("%s %s: status=%d, want=%d, body=%s", method, path, rec.Code, wantStatus, rec.Body.String())
	}
	if rec.Body.Len() == 0 {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: invalid JSON (%v): %s", method, path, err, rec.Body.String())
	}
	return out
}

type ddlErrorBackendR78B struct {
	*MemoryBackend
	ddlErr error
}

func (b *ddlErrorBackendR78B) ExecDDL(ctx context.Context, ddl string) error {
	if b.ddlErr != nil {
		return b.ddlErr
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func TestRound78TopupB_Round61CRUDIndices_HealthMappingAliasDeleteScroll(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// Create open, closed, and hidden indices.
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_idx_open", `{"mappings":{"properties":{"name":{"type":"keyword","store":true},"alias_name":{"type":"alias","path":"name"}}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_idx_closed", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_idx_closed/_close", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/.r78b_idx_hidden", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`, http.StatusOK, nil)

	// 1. handleClusterHealthR61Admin wildcard filtering & _all expand_wildcards (700-710, 721-727)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cluster/health/r78b_idx_*?expand_wildcards=none", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cluster/health/r78b_idx_*?expand_wildcards=open", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cluster/health/*r78b_idx_*?expand_wildcards=closed", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cluster/health/*r78b_idx_*?expand_wildcards=hidden", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cluster/health?expand_wildcards=open", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cluster/health?expand_wildcards=closed,hidden", "", http.StatusOK, nil)

	// 2. handleGetMappingsWithTypesR61CRUD expand_wildcards=none & allow_no_indices (1747-1765, 1789-1793)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/r78b_idx_*/_mapping?expand_wildcards=none&allow_no_indices=false", "", http.StatusNotFound, nil)
	recHeadMap := httptest.NewRecorder()
	reqHeadMap := httptest.NewRequest(http.MethodHead, "/r78b_idx_*/_mapping?expand_wildcards=none&allow_no_indices=false", nil)
	reqHeadMap.SetPathValue("index", "r78b_idx_*")
	srv.handleGetMappingsWithTypesR61CRUD(recHeadMap, reqHeadMap, false)
	if recHeadMap.Code != http.StatusNotFound {
		t.Fatalf("HEAD _mapping expand_wildcards=none: status=%d, want 404", recHeadMap.Code)
	}
	reqDirectAllowNo := httptest.NewRequest(http.MethodGet, "/r78b_idx_*/_mapping?expand_wildcards=none&allow_no_indices=true", nil)
	reqDirectAllowNo.SetPathValue("index", "r78b_idx_*")
	recDirectAllowNo := httptest.NewRecorder()
	srv.handleGetMappingsWithTypesR61CRUD(recDirectAllowNo, reqDirectAllowNo, false)
	if recDirectAllowNo.Code != http.StatusOK {
		t.Fatalf("GET _mapping expand_wildcards=none&allow_no_indices=true: status=%d", recDirectAllowNo.Code)
	}
	// Mixed wildcard + concrete index with expand_wildcards=none
	reqMixed := httptest.NewRequest(http.MethodGet, "/r78b_idx_*,r78b_idx_open/_mapping?expand_wildcards=none", nil)
	reqMixed.SetPathValue("index", "r78b_idx_*,r78b_idx_open")
	recMixed := httptest.NewRecorder()
	srv.handleGetMappingsWithTypesR61CRUD(recMixed, reqMixed, false)
	if recMixed.Code != http.StatusOK {
		t.Fatalf("GET _mapping mixed wildcard+concrete expand_wildcards=none: status=%d, body=%s", recMixed.Code, recMixed.Body.String())
	}

	// Data stream .ds-<name>-000001 fallback when backing index is absent from s.indices (1789-1793)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_index_template/r78b_ds_map_tpl", `{
		"index_patterns": ["r78b_ds_map*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"msg": {"type": "keyword"}}}}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_data_stream/r78b_ds_map", "", http.StatusOK, nil)
	srv.mu.Lock()
	srv.indices["r78b_ds_map"] = schema.CompileIndexSchema("db", "r78b_ds_map", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"msg": {Type: "keyword"}},
	})
	delete(srv.indices, ".ds-r78b_ds_map-000001")
	srv.mu.Unlock()
	mustJSONStatusR78B(t, srv, http.MethodGet, "/.ds-r78b_ds_map-000001/_mapping", "", http.StatusOK, nil)
	// handleGetFieldMappingR61CRUD @timestamp fallback on data stream + HEAD missing type 404 (1618-1627, 1640-1644)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/.ds-r78b_ds_map-000001/_mapping/field/@timestamp", "", http.StatusOK, nil)
	reqHeadFM := httptest.NewRequest(http.MethodHead, "/r78b_idx_open/_mapping/missing_type/field/name", nil)
	reqHeadFM.SetPathValue("index", "r78b_idx_open")
	reqHeadFM.SetPathValue("type", "missing_type")
	reqHeadFM.SetPathValue("fields", "name")
	recHeadFM := httptest.NewRecorder()
	srv.handleGetFieldMappingR61CRUD(recHeadFM, reqHeadFM)
	if recHeadFM.Code != http.StatusNotFound {
		t.Fatalf("HEAD _mapping/missing_type/field/name: status=%d, want 404", recHeadFM.Code)
	}

	// 3. resolveGetAliasTargetIndicesR61CRUD (2642-2649, 2737-2744)
	// Branch 2642-2649: _all with expand_wildcards=none & allow_no_indices=false (GET and HEAD)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_all/_alias?expand_wildcards=none&allow_no_indices=false", "", http.StatusNotFound, nil)
	recHeadAliasAll := doReqR78B(t, srv, http.MethodHead, "/_all/_alias?expand_wildcards=none&allow_no_indices=false", "", nil)
	if recHeadAliasAll.Code != http.StatusNotFound {
		t.Fatalf("HEAD /_all/_alias?expand_wildcards=none&allow_no_indices=false: status=%d, want 404", recHeadAliasAll.Code)
	}
	// Branch 2737-2744: concrete alias pointing only to a closed index, queried with expand_wildcards=open&allow_no_indices=false
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_idx_closed/_alias/r78b_closed_only_al", `{}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/r78b_closed_only_al/_alias?expand_wildcards=open&allow_no_indices=false", "", http.StatusNotFound, nil)
	recHeadAliasClosed := doReqR78B(t, srv, http.MethodHead, "/r78b_closed_only_al/_alias?expand_wildcards=open&allow_no_indices=false", "", nil)
	if recHeadAliasClosed.Code != http.StatusNotFound {
		t.Fatalf("HEAD closed alias with expand_wildcards=open: status=%d, want 404", recHeadAliasClosed.Code)
	}

	// 4. handleAliasAction PUT/DELETE error branches (3019-3040, 3059-3069)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_missing_idx/_alias/r78b_al1", `{}`, http.StatusNotFound, nil)
	mustJSONStatusR78B(t, srv, http.MethodDelete, "/r78b_missing_idx/_alias/r78b_al1", "", http.StatusNotFound, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_idx_open/_alias/r78b_ds_map", `{}`, http.StatusBadRequest, nil)
	srv.mu.Lock()
	if srv.indexCustomSettings == nil {
		srv.indexCustomSettings = make(map[string]map[string]any)
	}
	srv.indexCustomSettings["r78b_idx_open"] = map[string]any{"blocks.metadata": true}
	srv.mu.Unlock()
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_idx_open/_alias/r78b_al_blk", `{}`, http.StatusForbidden, nil)
	mustJSONStatusR78B(t, srv, http.MethodDelete, "/r78b_idx_open/_alias/r78b_al_blk", "", http.StatusForbidden, nil)
	srv.mu.Lock()
	delete(srv.indexCustomSettings, "r78b_idx_open")
	srv.mu.Unlock()

	// 5. executeStatefulScrollR61CRUD expired/cleared session (3873-3885)
	st := getOrCreateServerStateR61CRUD(srv)
	expiredID := "r78b_expired_scroll_tok"
	st.mu.Lock()
	st.scrollSessions[expiredID] = &scrollSessionStateR61CRUD{
		Index:       "r78b_idx_open",
		Tokens:      []string{expiredID},
		ExpiresAtMs: time.Now().UnixMilli() - 1000,
	}
	st.mu.Unlock()
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_search/scroll", fmt.Sprintf(`{"scroll":"1m","scroll_id":%q}`, expiredID), http.StatusNotFound, nil)

	// 6. handleDeleteIndexR61CRUD on empty server (2388-2400)
	srvEmpty, _ := newTestServer()
	mustJSONStatusR78B(t, srvEmpty, http.MethodDelete, "/*?allow_no_indices=false", "", http.StatusNotFound, nil)
	mustJSONStatusR78B(t, srvEmpty, http.MethodDelete, "/*?expand_wildcards=none&allow_no_indices=false", "", http.StatusNotFound, nil)
	mustJSONStatusR78B(t, srvEmpty, http.MethodPut, "/r78b_del_target", `{"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srvEmpty, http.MethodDelete, "/*?allow_no_indices=false", "", http.StatusOK, nil)
}

func TestRound78TopupB_Round61CRUDIndices_DocsMappingsTSDBAndHelpers(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// 1. applyUnrefreshedSnapshotToReadDocR61CRUD (3267-3286) + stored_fields=* (3436-3442) + validateMGetRawBodyR61CRUD (3523-3529)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_doc_idx", `{"mappings":{"properties":{"title":{"type":"keyword","store":true},"count":{"type":"long"}}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_doc_idx/_doc/d1?refresh=true", `{"title":"v1","count":1}`, http.StatusCreated, nil)

	// Direct snapshot tests: existedBefore=true with empty prevHit.ID
	srv.mu.Lock()
	if srv.unrefreshedDocs == nil {
		srv.unrefreshedDocs = make(map[string]map[int]map[string]unrefreshedDocState)
	}
	srv.unrefreshedDocs["r78b_doc_idx"] = map[int]map[string]unrefreshedDocState{
		0: {
			"d_prev": {
				existedBefore: true,
				prevHit:       HitRow{Source: json.RawMessage(`{"title":"old"}`)},
			},
			"d_new": {
				existedBefore: false,
			},
		},
	}
	srv.mu.Unlock()
	if got, found := srv.applyUnrefreshedSnapshotToReadDocR61CRUD("r78b_doc_idx", "d_prev", nil, false, false); !found || got == nil || got.ID != "d_prev" || got.Index != "r78b_doc_idx" {
		t.Fatalf("expected prevHit with populated ID/Index, got found=%v hit=%+v", found, got)
	}
	if _, found := srv.applyUnrefreshedSnapshotToReadDocR61CRUD("r78b_doc_idx", "d_new", nil, false, false); found {
		t.Fatalf("expected newly created unrefreshed doc not found when realtime=false")
	}
	live := &HitRow{ID: "d_prev", Index: "r78b_doc_idx"}
	if got, found := srv.applyUnrefreshedSnapshotToReadDocR61CRUD("r78b_doc_idx", "d_prev", live, true, true); !found || got != live {
		t.Fatalf("expected realtime=true to return live hit")
	}

	// GET with stored_fields=*
	getRes := mustJSONStatusR78B(t, srv, http.MethodGet, "/r78b_doc_idx/_doc/d1?stored_fields=*", "", http.StatusOK, nil)
	if _, ok := getRes["fields"]; !ok {
		t.Fatalf("expected fields in stored_fields=* response, got %+v", getRes)
	}
	// _mget invalid realtime -> 400
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_mget", `{"realtime":"invalid_bool","docs":[{"_index":"r78b_doc_idx","_id":"d1"}]}`, http.StatusBadRequest, nil)

	// 2. handleLegacyTemplateCompatR61 error passthrough (1290-1294)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_template/r78b_nonexistent_legacy_tpl", "", http.StatusNotFound, nil)

	// 3. buildMetadataFieldMappingDefR61CRUD (1364-1397)
	idxSyn := schema.CompileIndexSchema("db", "r78b_syn", &esast.MappingSpec{
		Source: map[string]any{"mode": "synthetic"},
		Routing: &esast.RoutingMetaSpec{
			Required: true,
		},
	})
	idxSyn.SyntheticSource = true
	if def, ok := buildMetadataFieldMappingDefR61CRUD("_source", idxSyn, true, true); !ok || def["_source"] == nil {
		t.Fatalf("expected _source def, got %v %v", def, ok)
	}
	if def, ok := buildMetadataFieldMappingDefR61CRUD("_routing", idxSyn, true, false); !ok || def["_routing"] == nil {
		t.Fatalf("expected _routing def")
	}
	if _, ok := buildMetadataFieldMappingDefR61CRUD("_type", idxSyn, true, false); ok {
		t.Fatalf("expected _type disabled in ES8 mode")
	}
	if _, ok := buildMetadataFieldMappingDefR61CRUD("_type", idxSyn, false, false); !ok {
		t.Fatalf("expected _type enabled in ES7 mode")
	}
	if _, ok := buildMetadataFieldMappingDefR61CRUD("_unknown_meta", idxSyn, true, false); ok {
		t.Fatalf("expected unknown meta field false")
	}

	// 4. docObjHasUnmappedFieldR71 with subobjects: false (4225-4236)
	subFalse := false
	idxSub := schema.CompileIndexSchema("db", "r78b_sub", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"obj":       {Type: "object", Subobjects: &subFalse},
			"obj.known": {Type: "keyword"},
		},
	})
	if docObjHasUnmappedFieldR71(idxSub, "", map[string]any{"obj": map[string]any{"known": "v", "": "skip", "nilv": nil}}, 0) {
		t.Fatalf("expected mapped subobjects=false path to be valid")
	}
	if !docObjHasUnmappedFieldR71(idxSub, "", map[string]any{"obj": map[string]any{"unknown_sub": "v"}}, 0) {
		t.Fatalf("expected unmapped subobjects=false path to report unmapped")
	}

	// 5. ensureWritableIndexSchemaWithDocsErrR61CRUD TSDB + array promotion (4600-4607)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_index_template/r78b_tsdb_arr_tpl", `{
		"index_patterns": ["r78b_tsdb_arr_*"],
		"template": {
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"tags": {"type": "keyword"}
			}}
		}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_tsdb_arr_1/_doc?refresh=true",
		`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","tags":["t1","t2"]}`, http.StatusCreated, nil)

	// 6. PUT _mapping edge validations (2130-2156) & ExecDDL error (2256-2260)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_pm_tsdb", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {"properties": {
			"@timestamp": {"type": "date"},
			"host": {"type": "keyword", "time_series_dimension": true},
			"val": {"type": "long", "time_series_metric": "gauge"}
		}}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_pm_tsdb/_mapping",
		`{"runtime":{"host":{"type":"keyword","script":{"source":"emit('x')"}}}}`, http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_pm_tsdb/_mapping",
		`{"runtime":{"val":{"type":"long","script":{"source":"emit(1L)"}}}}`, http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_pm_tsdb/_mapping",
		`{"_routing":{"required":true}}`, http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_pm_tsdb/_alias/r78b_tsdb_al",
		`{"routing":"r1"}`, http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_doc_idx/_mapping",
		`{"properties":{"bad_al":{"type":"alias","path":"missing_target"}}}`, http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_doc_idx/_mapping",
		`{"_source":{"mode":"bogus"}}`, http.StatusBadRequest, nil)

	srvErr, memErr := newTestServer()
	srvErr.backend = &ddlErrorBackendR78B{MemoryBackend: memErr, ddlErr: errors.New("ddl boom")}
	srvErr.mu.Lock()
	srvErr.indices["r78b_empty_ddl"] = nil
	srvErr.mu.Unlock()
	mustJSONStatusR78B(t, srvErr, http.MethodPut, "/r78b_empty_ddl/_mapping", `{"properties":{"k":{"type":"keyword"}}}`, http.StatusInternalServerError, nil)

	// 7. mergeCappedDynamicMappingInDocOrderR69 (4136-4143)
	if mergeCappedDynamicMappingInDocOrderR69(nil, true, nil) != nil {
		t.Fatalf("expected nil for nil index schema")
	}
	idxDyn := schema.CompileIndexSchema("db", "r78b_dyn", &esast.MappingSpec{Properties: map[string]esast.FieldProperty{}})
	if spec := mergeCappedDynamicMappingInDocOrderR69(idxDyn, true, []json.RawMessage{json.RawMessage(`{"k":"v"}`)}); spec == nil || len(spec.Properties) == 0 {
		t.Fatalf("expected inferred property k, got %+v", spec)
	}
	idxDyn.IgnoreDynamicBeyondLimit = true
	if spec := mergeCappedDynamicMappingInDocOrderR69(idxDyn, true, []json.RawMessage{json.RawMessage(`{"k2":"v2"}`)}); spec == nil {
		t.Fatalf("expected non-nil capped spec")
	}

	// 8. Script op "create" (4961-4966) and TSDB dotted immutability lookup (5136-5139)
	if _, op, err := applyUpdateDocWithFieldsAPIR61CRUD([]byte(`{}`), &painless.UpdateRequest{
		Script:         &painless.ScriptSpec{Source: "ctx.op = 'create'; ctx._source.x = 1"},
		ScriptedUpsert: true,
	}, false, false, false, true); err != nil || op != "created" {
		t.Fatalf("expected op=created, got op=%q err=%v", op, err)
	}
	if _, op, err := applyUpdateDocWithFieldsAPIR61CRUD([]byte(`{"x":1}`), &painless.UpdateRequest{
		Script: &painless.ScriptSpec{Source: "ctx.op = 'none'"},
	}, true, false, false, true); err != nil || op != "noop" {
		t.Fatalf("expected op=noop, got op=%q err=%v", op, err)
	}
	tsDim := true
	idxTS := schema.CompileIndexSchema("db", "r78b_ts_imm", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"@timestamp": {Type: "date"},
			"a.b":        {Type: "keyword", TimeSeriesDimension: &tsDim},
		},
	})
	idxTS.IndexMode = "time_series"
	if err := checkTSDBImmutabilityOnUBQR61CRUD(idxTS, json.RawMessage(`{"@timestamp":"2026-06-01T00:00:00Z","a.b":"1"}`), json.RawMessage(`{"@timestamp":"2026-06-01T00:00:00Z","a.b":"2"}`)); err == nil {
		t.Fatalf("expected immutable dimension error for dotted key a.b")
	}
}

func TestRound78TopupB_Round61AdminCatStats_FieldCapsNodesStatsDiskUsage(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// 1. handleFieldCapsRound61 (3560-3566, 3761-3775, 3841-3894, 4024-4031, 4043-4048)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_fc_idx", `{
		"mappings": {
			"dynamic": true,
			"properties": {
				"base_kw": {"type": "keyword"},
				"alias_kw": {"type": "alias", "path": "base_kw"},
				"secret_kw": {"type": "keyword"}
			}
		}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_fc_tsdb", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`, http.StatusOK, nil)
	fcTS := mustJSONStatusR78B(t, srv, http.MethodGet, "/r78b_fc_tsdb/_field_caps?fields=*", "", http.StatusOK, nil)
	if fields, _ := fcTS["fields"].(map[string]any); fields["_tsid"] == nil || fields["host"] == nil {
		t.Fatalf("expected _tsid and host in TSDB _field_caps, got %+v", fcTS)
	}
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_fc_idx/_doc/1?refresh=true",
		`{"base_kw":"ok","dyn_str":"hello","dyn_int":42,"dyn_flt":3.14,"dyn_bool":true}`, http.StatusCreated, nil)

	// Dynamic fields with include_empty_fields=false + explicit target ES version
	srv.mu.Lock()
	prevExplicitES := srv.explicitTargetESVerAtomic.Load()
	srv.explicitTargetESVerAtomic.Store(true)
	t.Cleanup(func() { srv.explicitTargetESVerAtomic.Store(prevExplicitES) })
	srv.mu.Unlock()
	fcNonEmpty := mustJSONStatusR78B(t, srv, http.MethodGet, "/r78b_fc_idx/_field_caps?fields=*&include_empty_fields=false", "", http.StatusOK, nil)
	if fields, _ := fcNonEmpty["fields"].(map[string]any); fields["dyn_flt"] == nil || fields["dyn_str"] == nil {
		t.Fatalf("expected dynamic fields in _field_caps, got %+v", fcNonEmpty)
	}
	srv.explicitTargetESVerAtomic.Store(prevExplicitES)

	// Data stream backing index missing from s.indices + dynamic docs (3761-3775)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_index_template/r78b_fc_ds_tpl", `{
		"index_patterns": ["r78b_fc_ds*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "text"}}}}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_data_stream/r78b_fc_ds", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_fc_ds/_doc?refresh=true",
		`{"@timestamp":"2026-06-01T00:00:00Z","msg":"hi","dyn_ds_txt":"abc","dyn_ds_num":7}`, http.StatusCreated, nil)
	srv.mu.Lock()
	var backingName string
	if dsMeta := srv.dataStreams["r78b_fc_ds"]; dsMeta != nil {
		if idxs, ok := dsMeta["indices"].([]map[string]any); ok && len(idxs) > 0 {
			backingName, _ = idxs[0]["index_name"].(string)
		}
	}
	if backingName != "" {
		delete(srv.indices, backingName)
	}
	srv.mu.Unlock()
	mustJSONStatusR78B(t, srv, http.MethodGet, "/r78b_fc_ds/_field_caps?fields=*&include_empty_fields=false", "", http.StatusOK, nil)

	// 2. buildNodesStatsIndicesSectionRound61 (2508-2516) + parseNodeIndicesMetricsRound61 (2345-2363)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_fc_idx/_search?stats=r78b_g1", `{"query":{"match_all":{}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_search?stats=r78b_g_all", `{"query":{"match_all":{}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_nodes/stats/indices/merge,_all,?groups=*", "", http.StatusOK, nil)

	// 3. _disk_usage with nested properties + unrefreshedDocs (1747-1752, 1897-1905)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_du_idx", `{
		"mappings": {"properties": {
			"user": {"properties": {"name": {"type": "text", "fields": {"raw": {"type": "keyword"}}}}}
		}}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_du_idx/_doc/1?refresh=true", `{"user":{"name":"alice"}}`, http.StatusCreated, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_du_idx/_disk_usage?run_expensive_tasks=true&human=true", "", http.StatusOK, nil)

	// 4. walkQuery knn filter branches (522-529) + lookupIndexRoutingAllocationEnableLocked (1285-1291)
	srv.mu.Lock()
	if srv.clusterTransientSettings == nil {
		srv.clusterTransientSettings = make(map[string]any)
	}
	srv.clusterTransientSettings["cluster.routing.allocation.enable"] = "primaries"
	gotAlloc := lookupIndexRoutingAllocationEnableLocked(srv, "")
	srv.mu.Unlock()
	if gotAlloc != "primaries" {
		t.Fatalf("expected cluster.routing.allocation.enable=primaries, got %q", gotAlloc)
	}
	recordSearchFieldUsageRound61(srv, []string{"r78b_fc_idx"}, []byte(`{"query":{"knn":{"field":"vec","filter":[{"term":{"tag":"a"}}]}}}`))
	recordSearchFieldUsageRound61(srv, []string{"r78b_fc_idx"}, []byte(`{"query":{"knn":{"field":"vec","filter":{"term":{"tag":"b"}}}}}`))
}

func TestRound78TopupB_Round58Features_TransformScrollRollupCatReroute(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// 1. clearScrollTokens clearAll=true with active, expired, invalidated entries (877-884)
	srv.mu.Lock()
	srv.ensureScrollStoreLocked()
	srv.scrollContexts["r78b_sc_active"] = &scrollContextEntry{Token: "r78b_sc_active", SessionID: "s_act", ExpiresAt: time.Now().Add(time.Minute)}
	srv.scrollContexts["r78b_sc_expired"] = &scrollContextEntry{Token: "r78b_sc_expired", SessionID: "s_exp", ExpiresAt: time.Now().Add(-time.Minute)}
	srv.scrollContexts["r78b_sc_inv"] = &scrollContextEntry{Token: "r78b_sc_inv", SessionID: "s_inv", ExpiresAt: time.Now().Add(time.Minute)}
	srv.invalidatedScrollSessions["s_inv"] = true
	srv.mu.Unlock()
	okClear, freed := srv.clearScrollTokens(nil, true)
	if !okClear || freed < 1 {
		t.Fatalf("expected clearAll ok=true freed>=1, got ok=%v freed=%d", okClear, freed)
	}

	// 2. loadRollupTimeZoneR65 (5333-5341) & floorRollupDateMillisR65 / nextRollupDateBucketMillisR65 (5359-5404)
	if loc := loadRollupTimeZoneR65("US/Eastern"); loc == nil || loc == time.UTC {
		t.Fatalf("expected non-UTC location for obsolete alias US/Eastern, got %v", loc)
	}
	if loc := loadRollupTimeZoneR65("+05:30"); loc == nil || loc == time.UTC {
		t.Fatalf("expected fixed offset +05:30, got %v", loc)
	}
	if loc := loadRollupTimeZoneR65("Invalid/Zone_Name_R78B"); loc != time.UTC {
		t.Fatalf("expected fallback UTC, got %v", loc)
	}
	nyLoc := loadRollupTimeZoneR65("America/New_York")
	sampleMs := time.Date(2026, 6, 17, 15, 42, 10, 0, time.UTC).UnixMilli()
	for _, iv := range []string{"1y", "1M", "1w", "1d", "2h"} {
		spec := map[string]any{"calendar_interval": iv, "offset": "+30m"}
		if iv == "2h" {
			spec = map[string]any{"fixed_interval": iv, "offset": "+30m"}
		}
		fl := floorRollupDateMillisR65(sampleMs, spec, nyLoc)
		nx := nextRollupDateBucketMillisR65(fl, spec, nyLoc)
		if nx <= fl {
			t.Fatalf("interval %s: next %d <= floor %d", iv, nx, fl)
		}
	}

	// 3. executeRerouteProcessorRound58 (3475-3531)
	if _, err := executeRerouteProcessorRound58(map[string]any{"msg": "hi"}, map[string]any{"ignore_missing": false}); err == nil {
		t.Fatalf("expected error when ignore_missing=false and data_stream.dataset missing")
	}
	docArr := map[string]any{"data_stream": map[string]any{"type": "logs", "dataset": "app-svc", "namespace": "prod"}, "custom": "val-x"}
	changed, err := executeRerouteProcessorRound58(docArr, map[string]any{
		"dataset":       []any{"missing_f", "{{custom}}"},
		"namespace":     "my-ns",
		"remove_fields": true,
	})
	if err != nil || !changed || docArr["_index"] != "logs-val_x-my_ns" {
		t.Fatalf("unexpected reroute result: changed=%v err=%v doc=%+v", changed, err, docArr)
	}

	// 4. compareAnyDocValues (3903-3920) & stripLeadingUnderscoreKeysR65 (3930-3936)
	if compareAnyDocValues(5, 10) >= 0 || compareAnyDocValues(10, 5) <= 0 || compareAnyDocValues(5, 5) != 0 {
		t.Fatalf("numeric compareAnyDocValues mismatch")
	}
	if compareAnyDocValues("alpha", "beta") >= 0 || compareAnyDocValues("beta", "alpha") <= 0 || compareAnyDocValues("same", "same") != 0 {
		t.Fatalf("string compareAnyDocValues mismatch")
	}
	stripDoc := map[string]any{
		"_id": "1",
		"nested": map[string]any{
			"_internal": "drop",
			"keep":      "ok",
		},
		"arr": []any{map[string]any{"_secret": 1, "v": 2}},
	}
	stripLeadingUnderscoreKeysR65(stripDoc)
	if _, has := stripDoc["_id"]; has {
		t.Fatalf("expected _id stripped")
	}
	if nm, _ := stripDoc["nested"].(map[string]any); nm["_internal"] != nil || nm["keep"] != "ok" {
		t.Fatalf("expected nested _internal stripped, got %+v", nm)
	}

	// 5. writeCatResponseWithHelpCols (2850-2920, 3193-3210)
	catRows := []map[string]any{
		{"index": "b_idx", "docs.count": "10", "extra_col": "x"},
		{"index": "a_idx", "docs.count": "2", "extra_col": "y"},
	}
	for _, tc := range []struct {
		method string
		target string
		want   int
	}{
		{http.MethodPost, "/_cat/indices", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_cat/indices?format=bogus", http.StatusBadRequest},
		{http.MethodGet, "/_cat/indices?help=true", http.StatusOK},
		{http.MethodGet, "/_cat/indices?v=true&s=docs.count:asc", http.StatusOK},
		{http.MethodGet, "/_cat/indices?format=yaml", http.StatusOK},
		{http.MethodGet, "/_cat/indices?format=csv", http.StatusOK},
		{http.MethodGet, "/_cat/indices?format=tsv", http.StatusOK},
		{http.MethodHead, "/_cat/indices?format=json&pretty=true&filter_path=*.index", http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.target, nil)
		writeCatResponseWithHelpCols(rec, req, []string{"index", "docs.count"}, []string{"index", "docs.count"}, catRows)
		if rec.Code != tc.want {
			t.Fatalf("writeCatResponseWithHelpCols(%s %s): status=%d, want=%d", tc.method, tc.target, rec.Code, tc.want)
		}
	}

	// 6. collectSourceDocsWithRuntimeForJob (3626-3685) via transform with runtime_mappings
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_xf_src", `{"mappings":{"properties":{"k":{"type":"keyword"},"v":{"type":"long"}}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_xf_src/_doc/1?refresh=true", `{"k":"g1","v":5}`, http.StatusCreated, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_transform/r78b_xf_job", `{
		"source": {
			"index": ["r78b_xf_src"],
			"runtime_mappings": {
				"v2": {"type": "long", "script": {"source": "emit(doc['v'].value * 3)"}}
			}
		},
		"pivot": {
			"group_by": {"k": {"terms": {"field": "k"}}},
			"aggregations": {"s": {"sum": {"field": "v2"}}}
		},
		"dest": {"index": "r78b_xf_dest"}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_transform/r78b_xf_job/_start", "", http.StatusOK, nil)

	// 7. Helper coverage: matchesTemplateIndexPatterns, stringifyTemplateSettingValue, advanceArrayFilterPatterns, extractDocFieldValues, HEAD _resolve/index
	if matchesTemplateIndexPatterns("logs-secret", []string{"logs-*", "-logs-secret"}) {
		t.Fatalf("expected negative pattern -logs-secret to exclude")
	}
	if stringifyTemplateSettingValue(nil) != nil || stringifyTemplateSettingValue(true) != "true" || stringifyTemplateSettingValue(false) != "false" {
		t.Fatalf("unexpected stringifyTemplateSettingValue output")
	}
	ep, leaf := advanceArrayFilterPatterns([][]string{{"**"}, {"**", "*", "a"}, {"0", "b"}}, 0)
	if !leaf || len(ep) == 0 {
		t.Fatalf("expected matchedLeaf and remaining patterns, got ep=%v leaf=%v", ep, leaf)
	}
	if vals := extractDocFieldValues(map[string]any{"items": []any{map[string]any{"tag": "t1"}, map[string]any{"tag": "t2"}}}, "items.tag"); len(vals) != 2 {
		t.Fatalf("expected 2 extracted values, got %+v", vals)
	}
	recHeadResolve := doReqR78B(t, srv, http.MethodHead, "/_resolve/index/r78b_*", "", nil)
	if recHeadResolve.Code != http.StatusOK {
		t.Fatalf("HEAD /_resolve/index/r78b_*: status=%d, want 200", recHeadResolve.Code)
	}
}

func TestRound78TopupB_MemBackend_ExtractQueryHitsJoinWhereFulltextFuncs(t *testing.T) {
	t.Parallel()
	mem := NewMemoryBackend(false)
	ctx := context.Background()

	// 1. memExtractRawDocJSON (447-459)
	if b := memExtractRawDocJSON(map[string]any{"_doc": json.RawMessage(`{"a":1}`)}); string(b) != `{"a":1}` {
		t.Fatalf("json.RawMessage mismatch: %s", b)
	}
	if b := memExtractRawDocJSON(map[string]any{"_doc": []byte(`{"b":2}`)}); string(b) != `{"b":2}` {
		t.Fatalf("[]byte mismatch: %s", b)
	}
	if b := memExtractRawDocJSON(map[string]any{"_doc": map[string]any{"c": 3}}); !strings.Contains(string(b), `"c":3`) {
		t.Fatalf("map mismatch: %s", b)
	}

	// 2. findLeadingBaseMatchedInnerJoin with escaped double quotes (2810-2818)
	if _, _, _, ok := findLeadingBaseMatchedInnerJoin(`FROM "t\"INNER JOIN (" AS t`); ok {
		t.Fatalf("expected inner join inside double quotes not to match")
	}

	// 3. QueryHits __tsid sort with nil + collapse on []any and []string (687-745)
	mem.mu.Lock()
	mem.tables["r78b_mem_tsid"] = map[string]map[string]any{
		"1": {"_id": "1", "_version": int64(1), "_deleted": false, "__tsid": nil, "grp": []any{nil, "z", "a"}, "_source": `{"id":"1"}`},
		"2": {"_id": "2", "_version": int64(1), "_deleted": false, "__tsid": "0002", "grp": []any{"a", "m"}, "_source": `{"id":"2"}`},
		"3": {"_id": "3", "_version": int64(1), "_deleted": false, "__tsid": "0001", "grp": []any{"b"}, "_source": `{"id":"3"}`},
		"4": {"_id": "4", "_version": int64(1), "_deleted": false, "__tsid": nil, "grp": []any{"c"}, "_source": `{"id":"4"}`},
	}
	mem.tables["r78b_mem_coll_str"] = map[string]map[string]any{
		"s1": {"_id": "s1", "_version": int64(1), "_deleted": false, "tags": []string{"x", "a"}, "_source": `{"id":"s1"}`},
		"s2": {"_id": "s2", "_version": int64(1), "_deleted": false, "tags": []string{"a", "y"}, "_source": `{"id":"s2"}`},
	}
	mem.mu.Unlock()
	collapsedSQL1 := "SELECT `_id`, `_version`, `_source`, `_score`, `_total_hits` FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY `grp` ORDER BY `_id` ASC) AS `_collapse_rn` FROM (SELECT *, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`r78b_mem_tsid` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_scored`) `_collapsed` WHERE `_collapse_rn` = 1 ORDER BY `__tsid` ASC LIMIT 10 OFFSET 0"
	hits1, err := mem.QueryHits(ctx, collapsedSQL1)
	if err != nil || len(hits1) != 3 {
		t.Fatalf("QueryHits __tsid + collapse []any failed: len=%d err=%v", len(hits1), err)
	}
	hitsSQL2 := "SELECT `_id`, `_version`, `_source`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`r78b_mem_tsid` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `__tsid` DESC LIMIT 10 OFFSET 0"
	if hits2, err := mem.QueryHits(ctx, hitsSQL2); err != nil || len(hits2) != 4 {
		t.Fatalf("QueryHits __tsid DESC failed: len=%d err=%v", len(hits2), err)
	}
	collapsedSQL3 := "SELECT `_id`, `_version`, `_source`, `_score`, `_total_hits` FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY `tags` ORDER BY `_id` ASC) AS `_collapse_rn` FROM (SELECT *, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `db`.`r78b_mem_coll_str` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE) `_scored`) `_collapsed` WHERE `_collapse_rn` = 1 ORDER BY `_id` ASC LIMIT 10 OFFSET 0"
	if hits3, err := mem.QueryHits(ctx, collapsedSQL3); err != nil || len(hits3) != 1 {
		t.Fatalf("QueryHits collapse []string failed: len=%d err=%v", len(hits3), err)
	}

	// 4. evalWhereExpr nested _el1 with _parent_id (3496-3500)
	nestedRow := map[string]any{
		"_el": `{"_nested_id":"1"}`,
		"_el1": []any{
			`{"_parent_id":"2","name":"wrong_parent"}`,
			`{"_parent_id":"1.1","name":"right_parent"}`,
		},
	}
	if !evalWhereExpr(nestedRow, `array_exists(_el1 -> json_extract_string(_el1, '$.name') = 'right_parent', _el1)`) {
		t.Fatalf("expected nested _el1 with matching _parent_id prefix to match")
	}
	if evalWhereExpr(nestedRow, `array_exists(_el1 -> json_extract_string(_el1, '$.name') = 'wrong_parent', _el1)`) {
		t.Fatalf("expected nested _el1 with non-matching _parent_id to be skipped")
	}

	// 5. evalFulltextMatch MATCH_REGEXP token fallback & matchPhraseWithSlop (3898-3903, 3986-3995)
	ftRow := map[string]any{"msg": "Hello-World_99 Alpha Beta Gamma"}
	if !evalFulltextMatch(ftRow, "msg", "MATCH_REGEXP", "^world_99$") {
		t.Fatalf("expected MATCH_REGEXP token fallback to match ^world_99$")
	}
	if evalFulltextMatch(ftRow, "msg", "MATCH_REGEXP", "^missing$") {
		t.Fatalf("expected MATCH_REGEXP miss")
	}
	if !matchPhraseWithSlop([]string{"alpha", "beta", "gamma"}, []string{"beta"}, 1) {
		t.Fatalf("expected 1-token matchPhraseWithSlop true")
	}
	if matchPhraseWithSlop([]string{"alpha", "beta"}, []string{"zzz"}, 1) {
		t.Fatalf("expected 1-token matchPhraseWithSlop false")
	}
	if matchPhraseWithSlop([]string{"alpha"}, nil, 1) {
		t.Fatalf("expected empty phraseTokens false")
	}

	// 6. evalColumnFuncR62Mem LEFT(str, n) (8144-8161)
	rowLeft := map[string]any{"s": "abcdef", "nilcol": nil}
	if v, ok := evalColumnFuncR62Mem(rowLeft, "LEFT(`s`, 3)"); !ok || v != "abc" {
		t.Fatalf("LEFT(s, 3) = %v, %v", v, ok)
	}
	if v, ok := evalColumnFuncR62Mem(rowLeft, "LEFT(`s`, 99)"); !ok || v != "abcdef" {
		t.Fatalf("LEFT(s, 99) = %v, %v", v, ok)
	}
	if v, ok := evalColumnFuncR62Mem(rowLeft, "LEFT(`s`, 0)"); !ok || v != "" {
		t.Fatalf("LEFT(s, 0) = %v, %v", v, ok)
	}
	if v, ok := evalColumnFuncR62Mem(rowLeft, "LEFT(`nilcol`, 3)"); !ok || v != nil {
		t.Fatalf("LEFT(nilcol, 3) = %v, %v", v, ok)
	}
	if v, ok := evalColumnFuncR62Mem(rowLeft, "LEFT(`s`)"); !ok || v != nil {
		t.Fatalf("LEFT(s) wrong arity = %v, %v", v, ok)
	}

	// 7. parseSQLLiteralValue CAST/TRY_CAST, memArrayMapCastType, resolveVectorValue, memCoerceArrayOfFloat
	if v := parseSQLLiteralValue("TRY_CAST('42' AS BIGINT)"); v != "42" {
		t.Fatalf("TRY_CAST = %#v", v)
	}
	if ok, typ := memArrayMapCastType("ARRAY_REMOVE(ARRAY_MAP(x -> IF(x IS NOT NULL, CAST(x AS LARGEINT), NULL), arr), NULL)"); !ok || typ != "LARGEINT" {
		t.Fatalf("memArrayMapCastType = %v, %s", ok, typ)
	}
	vecRow := map[string]any{"flag": 1, "v1": []float64{1.5, 2.5}, "v2": []any{3, 4}}
	if vec := resolveVectorValue(vecRow, "IF(`flag` = 1, COALESCE(`missing_v`, `v1`), `v2`)"); len(vec) != 2 || vec[0] != 1.5 {
		t.Fatalf("resolveVectorValue = %v", vec)
	}
	if arr := memCoerceArrayOfFloat([]float64{1.0}); len(arr) != 1 {
		t.Fatalf("memCoerceArrayOfFloat([]float64) = %v", arr)
	}
	if arr := memCoerceArrayOfFloat([]float64{}); arr != nil {
		t.Fatalf("memCoerceArrayOfFloat(empty) = %v", arr)
	}
	if arr := memCoerceArrayOfFloat([]any{"not_num"}); arr != nil {
		t.Fatalf("memCoerceArrayOfFloat(bad) = %v", arr)
	}
	tsRow := map[string]any{"t1": "2026-06-01 00:00:00", "t2": "2026-06-02 01:02:03"}
	if got := memEvalSecondsAddMemoR85(tsRow, "`t1`", "10 + 5", 0, newMemExprEvalMemoR85()); got != "2026-06-01 00:00:15.000000" {
		t.Fatalf("memEvalSecondsAdd arithmetic = %v", got)
	}
	for _, tc := range []struct {
		unit string
		want int64
	}{
		{"'SECOND'", 90123},
		{"'MINUTE'", 1502},
		{"'HOUR'", 25},
		{"'DAY'", 1},
	} {
		if got := memEvalTimestampDiffMemoR85(tsRow, tc.unit, "`t1`", "`t2`", 0, newMemExprEvalMemoR85()); got != tc.want {
			t.Fatalf("memEvalTimestampDiffMemoR85(%s, 0, newMemExprEvalMemoR85()) = %v, want %d", tc.unit, got, tc.want)
		}
	}
	if got := memEvalTimestampDiffMemoR85(tsRow, "'WEEK'", "`t1`", "`t2`", 0, newMemExprEvalMemoR85()); got != nil {
		t.Fatalf("memEvalTimestampDiff unknown unit = %v", got)
	}
}

func TestRound78TopupB_Features_YAMLWriterSearchShardsPromoteExplain(t *testing.T) {
	t.Parallel()
	srv, mem := newTestServer()

	// 1. esFormatResponseWriter WriteHeader non-JSON + prebuffered yamlBuf (208-214) & Finalize bad JSON / empty / HEAD (297-339)
	rec1 := httptest.NewRecorder()
	fw1 := &esFormatResponseWriter{ResponseWriter: rec1, yamlFormat: true, statusCode: http.StatusOK}
	fw1.yamlBuf.WriteString("raw text")
	fw1.Header().Set("Content-Type", "text/plain")
	fw1.WriteHeader(http.StatusOK)
	if !fw1.passThrough || rec1.Body.String() != "raw text" {
		t.Fatalf("expected non-JSON flush, passThrough=%v body=%q", fw1.passThrough, rec1.Body.String())
	}

	rec2 := httptest.NewRecorder()
	fw2 := &esFormatResponseWriter{ResponseWriter: rec2, yamlFormat: true, wroteHeader: true, statusCode: http.StatusOK}
	fw2.yamlBuf.WriteString("{not valid json")
	fw2.Finalize()
	if rec2.Body.String() != "{not valid json" {
		t.Fatalf("expected invalid JSON raw fallback, got %q", rec2.Body.String())
	}

	rec3 := httptest.NewRecorder()
	fw3 := &esFormatResponseWriter{ResponseWriter: rec3, yamlFormat: true, wroteHeader: true, statusCode: http.StatusOK}
	fw3.Finalize()
	if rec3.Body.String() != "--- {}\n" {
		t.Fatalf("expected empty YAML object, got %q", rec3.Body.String())
	}

	// 2. handleSearchShards with filtered alias using RawFilter (1308-1313)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_ss_idx", `{"mappings":{"properties":{"env":{"type":"keyword"}}}}`, http.StatusOK, nil)
	srv.mu.Lock()
	srv.aliases["r78b_ss_al"] = []string{"r78b_ss_idx"}
	if srv.aliasMeta == nil {
		srv.aliasMeta = make(map[string]map[string]AliasMetadata)
	}
	srv.aliasMeta["r78b_ss_al"] = map[string]AliasMetadata{
		"r78b_ss_idx": {
			RawFilter: map[string]any{"term": map[string]any{"env": "prod"}},
		},
	}
	srv.mu.Unlock()
	ssRes := mustJSONStatusR78B(t, srv, http.MethodGet, "/r78b_ss_al/_search_shards", "", http.StatusOK, nil)
	if idxs, _ := ssRes["indices"].(map[string]any); idxs["r78b_ss_idx"] == nil {
		t.Fatalf("expected r78b_ss_idx in _search_shards, got %+v", ssRes)
	}

	// 3. promoteFieldWithOptionsR67 removing promoted field from Runtime (2414-2425)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_prom_idx", `{
		"mappings": {
			"runtime": {
				"dyn_f": {"type": "keyword", "script": {"source": "emit('x')"}},
				"other_rt": {"type": "keyword", "script": {"source": "emit('y')"}}
			},
			"properties": {"base": {"type": "keyword"}}
		}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_prom_idx/_doc/1?refresh=true", `{"base":"b","dyn_f":"v"}`, http.StatusCreated, nil)
	if _, err := srv.promoteFieldWithOptionsR67(context.Background(), "r78b_prom_idx", "dyn_f", "keyword", false); err != nil {
		t.Fatalf("promoteFieldWithOptionsR67: %v", err)
	}
	_ = mem
	// Also test when runtime only had the single promoted field (len(rtCopy) == 0)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_prom_one", `{
		"mappings": {
			"runtime": {"only_rt": {"type": "keyword", "script": {"source": "emit('x')"}}},
			"properties": {"base": {"type": "keyword"}}
		}
	}`, http.StatusOK, nil)
	if _, err := srv.promoteFieldWithOptionsR67(context.Background(), "r78b_prom_one", "only_rt", "keyword", false); err != nil {
		t.Fatalf("promoteFieldWithOptionsR67 single runtime: %v", err)
	}

	// 4. handleCatNodes / handleCatShards invalid bytes/time units -> 400 (1366-1379, 1842-1854)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_cat/nodes", "", http.StatusMethodNotAllowed, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cat/nodes?bytes=badunit", "", http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cat/nodes?time=badunit", "", http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_cat/shards", "", http.StatusMethodNotAllowed, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cat/shards?bytes=badunit", "", http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_cat/shards?time=badunit", "", http.StatusBadRequest, nil)

	// 5. _explain with script_score.min_score and function_score.min_score (3849-3886)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_exp_idx", `{"mappings":{"properties":{"score_f":{"type":"double"},"tag":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_exp_idx/_doc/1?refresh=true", `{"score_f":1.5,"tag":"go"}`, http.StatusCreated, nil)
	expSS := mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_exp_idx/_explain/1", `{
		"query": {
			"script_score": {
				"query": {"term": {"tag": "go"}},
				"script": {"source": "doc['score_f'].value"},
				"min_score": 100.0
			}
		}
	}`, http.StatusOK, nil)
	if matched, _ := expSS["matched"].(bool); matched {
		t.Fatalf("expected matched=false when script_score < min_score, got %+v", expSS)
	}
	expFS := mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_exp_idx/_explain/1", `{
		"query": {
			"function_score": {
				"query": {"term": {"tag": "go"}},
				"weight": 2.0,
				"min_score": 100.0
			}
		}
	}`, http.StatusOK, nil)
	if matched, _ := expFS["matched"].(bool); matched {
		t.Fatalf("expected matched=false when function_score < min_score, got %+v", expFS)
	}

	// 6. expandEnrichScalarSlice (5133-5151)
	if got := expandEnrichScalarSlice([]any{"a", nil, "b"}); len(got) != 2 {
		t.Fatalf("expandEnrichScalarSlice([]any) = %v", got)
	}
	if got := expandEnrichScalarSlice([]string{"x", "y"}); len(got) != 2 {
		t.Fatalf("expandEnrichScalarSlice([]string) = %v", got)
	}
	if got := expandEnrichScalarSlice(nil); got != nil {
		t.Fatalf("expandEnrichScalarSlice(nil) = %v", got)
	}
}

func TestRound78TopupB_Round49Features_SnapshotSLMSimulateWatchURL(t *testing.T) {
	t.Parallel()
	srv, _ := newTestServer()

	// 1. handleSLMAction (3267-3324) & handleSnapshotRepo (1240-1291, 1374-1380)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_slm/_execute_retention", "", http.StatusMethodNotAllowed, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_slm/_execute_retention", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_slm/stop", "", http.StatusOK, nil)
	if st := mustJSONStatusR78B(t, srv, http.MethodGet, "/_slm/status", "", http.StatusOK, nil); st["operation_mode"] != "STOPPED" {
		t.Fatalf("expected STOPPED, got %+v", st)
	}
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_slm/start", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_slm/stats", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_slm/bogus_action", "", http.StatusNotFound, nil)

	// Snapshot repo HEAD _all empty -> 404, non-empty -> 200, missing -> 404, DELETE mounted -> 409
	if rec := doReqR78B(t, srv, http.MethodHead, "/_snapshot/_all", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("HEAD /_snapshot/_all empty: status=%d, want 404", rec.Code)
	}
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_snapshot/r78b_repo", `{"type":"fs","settings":{"location":"/tmp/r78b_repo"}}`, http.StatusOK, nil)
	if rec := doReqR78B(t, srv, http.MethodHead, "/_snapshot/_all", "", nil); rec.Code != http.StatusOK || rec.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD /_snapshot/_all non-empty: status=%d cl=%q", rec.Code, rec.Header().Get("Content-Length"))
	}
	if rec := doReqR78B(t, srv, http.MethodHead, "/_snapshot/r78b_missing_repo", "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("HEAD /_snapshot/r78b_missing_repo: status=%d, want 404", rec.Code)
	}
	srv.mu.Lock()
	srv.indices["r78b_mounted_idx"] = schema.CompileIndexSchema("db", "r78b_mounted_idx", &esast.MappingSpec{})
	srv.indexCustomSettings["r78b_mounted_idx"] = map[string]any{
		"store.type":                "snapshot",
		"store.snapshot.repository": "r78b_repo",
	}
	srv.mu.Unlock()
	mustJSONStatusR78B(t, srv, http.MethodDelete, "/_snapshot/r78b_repo", "", http.StatusConflict, nil)

	// 2. handleSnapshotItemAction _status (2412-2437)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_snapshot/r78b_repo/snap1", `{"indices":"r78b_mounted_idx"}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_snapshot/r78b_repo/snap1/_status", "", http.StatusMethodNotAllowed, nil)
	stSnap := mustJSONStatusR78B(t, srv, http.MethodGet, "/_snapshot/r78b_repo/snap1/_status", "", http.StatusOK, nil)
	if snaps, _ := stSnap["snapshots"].([]any); len(snaps) != 1 {
		t.Fatalf("expected 1 snapshot in _status, got %+v", stSnap)
	}
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_snapshot/r78b_repo/snap1/_unknown_snap_action", "", http.StatusNotFound, nil)

	// 3. handleSimulateIndexTemplate (2574-2578, 2592-2596, 2699-2705, 2830-2838)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_index_template/_simulate/r78b_missing_tpl", `{"priority":10}`, http.StatusNotFound, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_template/r78b_legacy_v1", `{"index_patterns":["r78b_sim_*"],"mappings":{"properties":{"f":{"type":"keyword"}}}}`, http.StatusOK, nil)
	simRes := mustJSONStatusR78B(t, srv, http.MethodPost, "/_index_template/_simulate", `{
		"index_patterns": ["r78b_sim_*"],
		"template": {
			"aliases": {"r78b_sim_al": {}},
			"mappings": {"properties": {"g": {"type": "long"}}}
		}
	}`, http.StatusOK, nil)
	if simRes["template"] == nil {
		t.Fatalf("expected simulated template in response, got %+v", simRes)
	}
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_index_template/_simulate_index/r78b_sim_idx", "", http.StatusOK, nil)

	// 4. handleWatcherAction _ack & _activate/_deactivate errors (3701-3759)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_watcher/watch/r78b_w1", `{
		"trigger": {"schedule": {"interval": "10m"}},
		"input": {"simple": {"k": "v"}},
		"condition": {"always": {}},
		"actions": {"log_act": {"logging": {"text": "hi"}}}
	}`, http.StatusCreated, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_watcher/watch/r78b_w1/_ack/no_such_act", "", http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_watcher/watch/r78b_missing_w/_activate", "", http.StatusNotFound, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_watcher/watch/r78b_missing_w/_deactivate", "", http.StatusNotFound, nil)

	// 5. URL pattern matching & FS catalog persistence/fetch (595-638, 874-914, 995-1019)
	if allowed, _, _ := evaluateAllowedURLPatternsR65([]string{"", "-https://blocked.example/*", "https://[::1]:8443/*", "https://[broken/*", "https://allowed.example*"}, "https://blocked.example/a", "https", "blocked.example"); allowed {
		t.Fatalf("expected negative pattern to deny")
	}
	if allowed, expHost, ips := evaluateAllowedURLPatternsR65([]string{"https://[::1]:8443/*"}, "https://[::1]:8443/snap", "https", "::1"); !allowed || !expHost || len(ips) != 1 {
		t.Fatalf("expected IPv6 explicit host match, got allowed=%v expHost=%v ips=%v", allowed, expHost, ips)
	}
	tmpRepo := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(tmpRepo); err == nil {
		tmpRepo = resolved
	}
	persistFSSnapshotsDiskPayloadR65(map[string]any{
		"type":     "fs",
		"settings": map[string]any{"location": tmpRepo},
	}, []byte(`{"snap1":{"snapshot":"snap1"}}`), []string{tmpRepo})
	if raw, ok := fetchURLSnapshotCatalogBytesR64("file://"+filepath.ToSlash(tmpRepo), []string{tmpRepo}, []string{"file://*"}); !ok || !bytes.Contains(raw, []byte("snap1")) {
		t.Fatalf("expected file:// snapshot catalog bytes, got ok=%v raw=%s", ok, string(raw))
	}
	// Missing file & uncontained path fail safely
	if _, ok := fetchURLSnapshotCatalogBytesR64("file://"+filepath.ToSlash(filepath.Join(tmpRepo, "missing")), []string{tmpRepo}, []string{"file://*"}); ok {
		t.Fatalf("expected missing dir to return ok=false")
	}
	_ = os.Remove(filepath.Join(tmpRepo, proxySnapshotCatalogFileR64))
}

func TestRound78TopupB_ExtraUncoveredBlocks(t *testing.T) {
	t.Parallel()
	srv, mem := newTestServer()
	ctx := context.Background()

	// 1. features.go: _terms_enum invalid JSON & oversized size (3363-3371) + enrich range/match execute (5350-5465)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_te_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"val":{"type":"long"}}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_te_idx/_doc/1?refresh=true", `{"k":"alpha","val":10}`, http.StatusCreated, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_te_idx/_terms_enum", `{bad`, http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_te_idx/_terms_enum", `{"field":"k","size":999999}`, http.StatusBadRequest, nil)

	// Enrich range policy + execute + simulate
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_enr_src", `{"mappings":{"properties":{"rng":{"type":"long_range"},"label":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_enr_src/_doc/1?refresh=true", `{"rng":{"gte":1,"lte":20},"label":"low"}`, http.StatusCreated, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_enrich/policy/r78b_rng_pol", `{
		"range": {"indices": "r78b_enr_src", "match_field": "rng", "enrich_fields": ["label"]}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_enrich/policy/r78b_rng_pol/_execute", "", http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_ingest/pipeline/r78b_enr_pipe", `{
		"processors": [{"enrich": {"policy_name": "r78b_rng_pol", "field": "num", "target_field": "enriched"}}]
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_ingest/pipeline/r78b_enr_pipe/_simulate", `{"docs":[{"_source":{"num":10}}]}`, http.StatusOK, nil)

	// 2. membackend.go: compareAny date/num (6827-6839), CAST arithmetic BIGINT (5564-5573), COALESCE literals (4747-4759)
	if compareAny(float64(1700000000000), "2023-11-14T22:13:20Z") != 0 {
		t.Fatalf("expected numeric == ISO date epoch millis")
	}
	if compareAny("2023-11-14T22:13:20Z", float64(1700000000000)) != 0 {
		t.Fatalf("expected ISO date == numeric epoch millis")
	}
	memRow := map[string]any{"ts": "2026-06-01 00:00:10", "a": int64(2), "b": int64(3)}
	if got := resolveColumnValue(memRow, "CAST(`a` + `b` AS BIGINT)"); got != int64(5) {
		t.Fatalf("CAST(a+b AS BIGINT) = %#v", got)
	}
	if got := resolveColumnValue(memRow, "COALESCE(NULL, 1.5)"); got != 1.5 {
		t.Fatalf("COALESCE(NULL, 1.5) = %#v", got)
	}
	if got := resolveColumnValue(memRow, "COALESCE(NULL, `a` + `b`)"); got != float64(5) {
		t.Fatalf("COALESCE(NULL, a+b) = %#v", got)
	}
	_ = mem

	// 3. round49_features.go: snapshot delete wildcard 404 (1957-1961), url readonly 400 (1962-1968), indexHasIncompleteSourceR65Locked (1399-1411)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_snapshot/r78b_ex_fs", `{"type":"fs","settings":{"location":"/tmp/r78b_ex_fs"}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodDelete, "/_snapshot/r78b_ex_fs/r78b_no_such_*", "", http.StatusNotFound, nil)
	srv.mu.Lock()
	if srv.snapshotRepos == nil {
		srv.snapshotRepos = make(map[string]map[string]any)
	}
	if srv.snapshots == nil {
		srv.snapshots = make(map[string]map[string]map[string]any)
	}
	srv.snapshotRepos["r78b_ex_url"] = map[string]any{"type": "url", "settings": map[string]any{"url": "https://snapshots.example.com/repo"}}
	srv.snapshots["r78b_ex_url"] = map[string]map[string]any{"snap_u": {"snapshot": "snap_u"}}
	srv.mu.Unlock()
	mustJSONStatusR78B(t, srv, http.MethodDelete, "/_snapshot/r78b_ex_url/snap_u", "", http.StatusBadRequest, nil)

	scInc := &schema.IndexSchema{SourceConfig: &schema.SourceConfig{Includes: []string{"a"}}}
	scSynCfg := &schema.IndexSchema{SourceConfig: &schema.SourceConfig{Mode: "synthetic"}}
	scRawSyn := &schema.IndexSchema{RawMapping: &esast.MappingSpec{Source: map[string]any{"mode": "synthetic"}}}
	if !indexHasIncompleteSourceR65Locked(scInc) || !indexHasIncompleteSourceR65Locked(scSynCfg) || !indexHasIncompleteSourceR65Locked(scRawSyn) {
		t.Fatalf("expected indexHasIncompleteSourceR65Locked true for all incomplete source configs")
	}

	// 4. round58_features.go: transform deduce_mappings=false (4500-4517) & dropped pipeline doc (4481-4483)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_ingest/pipeline/r78b_drop_pipe", `{"processors":[{"drop":{}}]}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_transform/r78b_xf_nodeduce", `{
		"source": {"index": ["r78b_te_idx"]},
		"pivot": {"group_by": {"k": {"terms": {"field": "k"}}}, "aggregations": {"c": {"value_count": {"field": "val"}}}},
		"dest": {"index": "r78b_xf_nodeduce_dest", "pipeline": "r78b_drop_pipe"},
		"settings": {"deduce_mappings": false}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/_transform/r78b_xf_nodeduce/_start", "", http.StatusOK, nil)

	// 5. round61_admin_cat_stats.go: computeAdjustedLiveDocCountRound61 (1747-1752) + _field_caps dynamic=false unmapped doc fields (3560-3566, 4043-4048)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_fc_static", `{"mappings":{"dynamic":false,"properties":{"known":{"type":"keyword"}}}}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_fc_static/_doc/1?refresh=true",
		`{"known":"ok","dyn_s":"hello","dyn_f":1.25,"dyn_b":true}`, http.StatusCreated, nil)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/r78b_fc_static/_field_caps?fields=*&include_empty_fields=false", "", http.StatusOK, nil)

	srv.mu.Lock()
	srv.docDeleted["r78b_fc_static"] = map[string]bool{"1": true}
	if srv.unrefreshedDocs == nil {
		srv.unrefreshedDocs = make(map[string]map[int]map[string]unrefreshedDocState)
	}
	srv.unrefreshedDocs["r78b_fc_static"] = map[int]map[string]unrefreshedDocState{
		0: {"1": {existedBefore: true}},
	}
	srv.mu.Unlock()
	adjCnt, delCnt, _ := srv.computeAdjustedLiveDocCountRound61(ctx, "r78b_fc_static")
	if adjCnt < 1 || delCnt != 0 {
		t.Fatalf("expected unrefreshed deleted doc still counted, got adjCnt=%d delCnt=%d", adjCnt, delCnt)
	}

	// 6. round58_features.go: allow_auto_create=false (1808-1810) and data_stream template auto-create guards (1811-1820)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/_index_template/r78b_noauto_tpl", `{
		"index_patterns": ["r78b_noauto_*"],
		"allow_auto_create": false,
		"template": {"mappings": {"properties": {"f": {"type": "keyword"}}}}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_noauto_1/_doc", `{"f":"v"}`, http.StatusNotFound, nil)

	mustJSONStatusR78B(t, srv, http.MethodPut, "/_index_template/r78b_ds_guard_tpl", `{
		"index_patterns": [".r78b_ds_guard*", "r78b_ds_guard*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}}}}
	}`, http.StatusOK, nil)
	mustJSONStatusR78B(t, srv, http.MethodPut, "/r78b_ds_guard_1/_doc/1", `{"@timestamp":"2026-06-01T00:00:00Z"}`, http.StatusBadRequest, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/.r78b_ds_guard_dot/_create/1", `{"@timestamp":"2026-06-01T00:00:00Z"}`, http.StatusBadRequest, nil)

	// 7. round49_features.go: handlePromoteDataStream (3053-3061) & handleIndexDowngrade (3080-3087)
	mustJSONStatusR78B(t, srv, http.MethodGet, "/_data_stream/_promote/r78b_ds_missing", "", http.StatusMethodNotAllowed, nil)
	recPromEmpty := httptest.NewRecorder()
	reqPromEmpty := httptest.NewRequest(http.MethodPost, "/_data_stream/_promote/", nil)
	srv.handlePromoteDataStream(recPromEmpty, reqPromEmpty)
	if recPromEmpty.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty data stream promote name, got %d", recPromEmpty.Code)
	}
	mustJSONStatusR78B(t, srv, http.MethodGet, "/r78b_te_idx/_downgrade", "", http.StatusMethodNotAllowed, nil)
	mustJSONStatusR78B(t, srv, http.MethodPost, "/r78b_missing_dg/_downgrade", "", http.StatusNotFound, nil)

	// 8. membackend.go: QueryRows collapse max score with ROW_NUMBER() OVER (ORDER BY ...) (789-796)
	mem.mu.Lock()
	mem.tables["r78b_qr_t"] = map[string]map[string]any{
		"1": {"_id": "1", "_version": int64(1), "_deleted": false, "k": 1.0},
	}
	mem.mu.Unlock()
	if qRows, err := mem.QueryRows(ctx, "SELECT CAST(MAX(`_score`) AS DOUBLE) AS `_overall_max_score` FROM (SELECT CAST(1.0 AS DOUBLE) AS `_score` FROM `db`.`r78b_qr_t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE AND ROW_NUMBER() OVER (ORDER BY `k` ASC) <= 5) `_scored`"); err != nil || len(qRows) != 1 {
		t.Fatalf("QueryRows collapse max score failed: rows=%+v err=%v", qRows, err)
	}
}

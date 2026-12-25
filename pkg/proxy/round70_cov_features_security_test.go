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
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newR70FeatSecServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_r70_feat_sec", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		_ = srv.Close(context.Background())
	})
	return srv, srv.Handler()
}

func doR70FeatSecHTTP(t *testing.T, h http.Handler, method, target, body string, headers ...[2]string) (int, map[string]any, http.Header, string) {
	t.Helper()
	var bodyReader *bytes.Reader
	if body != "" {
		bodyReader = bytes.NewReader([]byte(body))
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, bodyReader)
	if body != "" {
		hasCT := false
		for _, hdr := range headers {
			if strings.EqualFold(hdr[0], "Content-Type") {
				hasCT = true
				break
			}
		}
		if !hasCT {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	for _, hdr := range headers {
		req.Header.Set(hdr[0], hdr[1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &parsed)
	}
	return rec.Code, parsed, rec.Header(), raw
}

func r70BasicHdr(user, pass string) [2]string {
	return [2]string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))}
}

func r70BearerHdr(tok string) [2]string {
	return [2]string{"Authorization", "Bearer " + tok}
}

func TestRound70Cov_FeaturesSec_ReindexBranches(t *testing.T) {
	t.Parallel()
	s, h := newR70FeatSecServer(t)

	// Setup source indices & destination indices
	for _, idx := range []string{"r70_rsrc1", "r70_rsrc2", "r70_rdest", "r70_rdest_alt", "r70_rdest_pipe", "r70_rdest_routing"} {
		st, _, _, raw := doR70FeatSecHTTP(t, h, http.MethodPut, "/"+idx,
			`{"settings":{"number_of_shards":1,"number_of_replicas":0},"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"},"score_num":{"type":"integer"}}}}`)
		if st != http.StatusOK {
			t.Fatalf("create %s failed: %d %s", idx, st, raw)
		}
	}
	// Create routing-required destination index
	st, _, _, raw := doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rdest_req_routing",
		`{"mappings":{"_routing":{"required":true},"properties":{"title":{"type":"text"}}}}`)
	if st != http.StatusOK {
		t.Fatalf("create r70_rdest_req_routing failed: %d %s", st, raw)
	}

	// Seed documents with routing
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rsrc1/_doc/1?routing=r1&refresh=true", `{"title":"alpha","tag":"keep","score_num":10}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rsrc1/_doc/2?routing=r2&refresh=true", `{"title":"beta","tag":"dropme","score_num":20}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rsrc2/_doc/3?routing=r1&refresh=true", `{"title":"gamma","tag":"keep","score_num":30}`)

	// Method & validation errors
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_reindex", ""); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /_reindex, got %d", st)
	}
	for _, tc := range []struct {
		name string
		path string
		body string
		want int
	}{
		{"bad_conflicts", "/_reindex", `{"conflicts":"bad","source":{"index":"r70_rsrc1"},"dest":{"index":"r70_rdest"}}`, http.StatusBadRequest},
		{"bad_op_type", "/_reindex", `{"source":{"index":"r70_rsrc1"},"dest":{"index":"r70_rdest","op_type":"bad"}}`, http.StatusBadRequest},
		{"bad_version_type", "/_reindex", `{"source":{"index":"r70_rsrc1"},"dest":{"index":"r70_rdest","version_type":"bogus"}}`, http.StatusBadRequest},
		{"bad_routing_mode", "/_reindex", `{"source":{"index":"r70_rsrc1"},"dest":{"index":"r70_rdest","routing":"invalid"}}`, http.StatusBadRequest},
		{"empty_source", "/_reindex", `{"source":{"index":""},"dest":{"index":"r70_rdest"}}`, http.StatusBadRequest},
		{"empty_dest", "/_reindex", `{"source":{"index":"r70_rsrc1"},"dest":{"index":""}}`, http.StatusBadRequest},
		{"invalid_dest_name", "/_reindex", `{"source":{"index":"r70_rsrc1"},"dest":{"index":"INVALID_UPPER"}}`, http.StatusBadRequest},
		{"max_docs_query_lt_slices", "/_reindex?max_docs=1&slices=2", `{"source":{"index":"r70_rsrc1"},"dest":{"index":"r70_rdest"}}`, http.StatusBadRequest},
		{"size_query_lt_slices", "/_reindex?size=1&slices=2", `{"source":{"index":"r70_rsrc1"},"dest":{"index":"r70_rdest"}}`, http.StatusBadRequest},
		{"body_size_lt_slices", "/_reindex", `{"size":1,"slices":2,"source":{"index":"r70_rsrc1"},"dest":{"index":"r70_rdest"}}`, http.StatusBadRequest},
	} {
		st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, tc.path, tc.body)
		if st != tc.want {
			t.Fatalf("%s: got %d, want %d; body=%s", tc.name, st, tc.want, raw)
		}
	}

	// Global sort across multiple source indices + runtime script_score + array routing + scroll_size
	st, resp, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex?scroll_size=2",
		`{"max_docs":10,"source":{"index":["r70_rsrc1","r70_rsrc2"],"routing":["r1"],"size":2,"sort":[{"_score":"desc"}],"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['score_num'].value"}}}},"dest":{"index":"r70_rdest","routing":"discard"}}`)
	if st != http.StatusOK || resp["created"] != float64(2) {
		t.Fatalf("multi-source global sort reindex failed: %d %s", st, raw)
	}

	// Empty _source filter + script retargeting _index, op="delete", _id=null (auto ID)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rdest_alt/_doc/2?refresh=true", `{"title":"to_delete"}`)
	st, resp, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1","_source":{"includes":["nonexistent_field"]}},"dest":{"index":"r70_rdest_alt","routing":"=fixed_r"},"script":{"source":"if (ctx._id == '2') { ctx.op = 'delete'; } else { ctx._index = 'r70_rdest_routing'; ctx._id = null; }"}}`)
	if st != http.StatusOK || resp["deleted"] != float64(1) || resp["created"] != float64(1) {
		t.Fatalf("script delete & retarget failed: %d %s", st, raw)
	}

	// Delete noop when target doc doesn't exist
	st, resp, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70_rdest_alt"},"script":{"source":"ctx.op = 'delete';"}}`)
	if st != http.StatusOK || resp["noops"] != float64(1) {
		t.Fatalf("script delete noop failed: %d %s", st, raw)
	}

	// Pipeline with drop + reroute via ctx._index
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r70_reindex_pipe",
		`{"processors":[{"drop":{"if":"ctx.tag == 'dropme'"}},{"set":{"field":"_index","value":"r70_rdest_pipe"}}]}`)
	st, resp, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1"},"dest":{"index":"r70_rdest","pipeline":"r70_reindex_pipe"}}`)
	if st != http.StatusOK || resp["noops"] != float64(1) || resp["created"] != float64(1) {
		t.Fatalf("pipeline drop+reroute reindex failed: %d %s", st, raw)
	}

	// Destination alias with filter: conflict when doc doesn't match alias filter
	doR70FeatSecHTTP(t, h, http.MethodPost, "/_aliases",
		`{"actions":[{"add":{"index":"r70_rdest_alt","alias":"r70_filtered_dest_alias","filter":{"term":{"tag":"keep"}}}}]}`)
	st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["2"]}}},"dest":{"index":"r70_filtered_dest_alias"}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 on alias filter mismatch abort, got %d", st)
	}
	st, resp, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex?conflicts=proceed",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["2"]}}},"dest":{"index":"r70_filtered_dest_alias"}}`)
	if st != http.StatusOK || resp["version_conflicts"] != float64(1) {
		t.Fatalf("expected conflicts=proceed version_conflicts=1 on alias filter mismatch, got %d %s", st, raw)
	}

	// External version_type conflict & tombstone conflict
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rdest_alt/_doc/1?version=100&version_type=external&refresh=true", `{"title":"v100"}`)
	st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70_rdest_alt","version_type":"external"}}`)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on external version conflict, got %d", st)
	}
	st, resp, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex?conflicts=proceed",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70_rdest_alt","version_type":"external_gte"}}`)
	if st != http.StatusOK || resp["version_conflicts"] != float64(1) {
		t.Fatalf("expected conflicts=proceed external_gte version_conflicts=1, got %d %s", st, raw)
	}
	// Delete doc 1 externally with high version -> tombstone conflict
	doR70FeatSecHTTP(t, h, http.MethodDelete, "/r70_rdest_alt/_doc/1?version=200&version_type=external&refresh=true", "")
	st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70_rdest_alt","version_type":"external"}}`)
	if st != http.StatusConflict {
		t.Fatalf("expected 409 on external tombstone conflict, got %d", st)
	}
	st, resp, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex?conflicts=proceed",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70_rdest_alt","version_type":"external_gte"}}`)
	if st != http.StatusOK || resp["version_conflicts"] != float64(1) {
		t.Fatalf("expected conflicts=proceed external_gte tombstone version_conflicts=1, got %d %s", st, raw)
	}

	// Routing required on dest without routing -> 400
	st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70_rdest_req_routing","routing":"discard"}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing required routing, got %d", st)
	}

	// Unrefreshed docs handling during reindex (unrefreshed new doc skipped, unrefreshed update uses prevHit)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rsrc1/_doc/99?refresh=false", `{"title":"unref_new","tag":"keep"}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rsrc1/_doc/1?refresh=false", `{"title":"unref_upd","tag":"keep"}`)
	st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["1","99"]}}},"dest":{"index":"r70_rdest_new_auto"}}`)
	if st != http.StatusOK {
		t.Fatalf("unrefreshed reindex failed: %d %s", st, raw)
	}

	// Auto-create dest via data stream template without op_type=create -> 400
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_index_template/r70_reidx_ds_tpl",
		`{"index_patterns":["r70_reidx_ds_*"],"data_stream":{},"priority":500}`)
	st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70_reidx_ds_auto"}}`)
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for auto-created data stream without op_type=create, got %d", st)
	}

	// Script RBAC check when retargeting _index
	s.mu.Lock()
	s.securityRoles["r70_reidx_limited"] = map[string]any{
		"indices": []any{
			map[string]any{"names": []any{"r70_rsrc1", "r70_rdest"}, "privileges": []any{"read", "write", "create_index"}},
		},
	}
	s.securityUsers["r70_reidx_user"] = map[string]any{
		"username":          "r70_reidx_user",
		"roles":             []string{"r70_reidx_limited"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Pass123!"),
	}
	s.mu.Unlock()
	st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_reindex",
		`{"source":{"index":"r70_rsrc1","query":{"ids":{"values":["1"]}}},"dest":{"index":"r70_rdest"},"script":{"source":"ctx._index = 'r70_rdest_alt';"}}`,
		r70BasicHdr("r70_reidx_user", "Pass123!"))
	if st != http.StatusForbidden {
		t.Fatalf("expected 403 when script retargets to unauthorized index, got %d", st)
	}
}

func TestRound70Cov_FeaturesSec_IngestValidationAndExecution(t *testing.T) {
	t.Parallel()
	s, h := newR70FeatSecServer(t)

	// 1. Direct helper tests: docMapHasFieldPathR67
	if docMapHasFieldPathR67(map[string]any{"a": 1}, nil) {
		t.Fatalf("expected false for empty segs")
	}
	docSample := map[string]any{
		"items": []any{
			map[string]any{"name": "ok"},
			"scalar",
		},
		"leaf": "val",
	}
	if !docMapHasFieldPathR67(docSample, []string{"items", "name"}) {
		t.Fatalf("expected true for slice-of-maps path")
	}
	if docMapHasFieldPathR67(docSample, []string{"items", "missing"}) {
		t.Fatalf("expected false for missing slice field")
	}
	if docMapHasFieldPathR67(docSample, []string{"leaf", "sub"}) {
		t.Fatalf("expected false for non-map intermediate")
	}

	// 2. Direct helper tests: isIPInNetworkDirectionNets
	for _, tc := range []struct {
		ip   string
		nets []string
		want bool
	}{
		{"100.64.10.1", nil, true},
		{"192.168.1.1", []string{"rfc1918"}, true},
		{"100.64.10.2", []string{"rfc6598"}, true},
		{"127.0.0.1", []string{"loopback"}, true},
		{"169.254.1.1", []string{"link_local"}, true},
		{"224.0.0.1", []string{"multicast"}, true},
		{"0.0.0.0", []string{"unspecified"}, true},
		{"203.0.113.5", []string{"203.0.113.0/24"}, true},
		{"198.51.100.7", []string{"198.51.100.7"}, true},
		{"8.8.8.8", []string{"loopback", "link_local", "multicast", "unspecified", "rfc1918", "rfc6598", "10.0.0.0/8", "1.1.1.1"}, false},
	} {
		got := isIPInNetworkDirectionNets(net.ParseIP(tc.ip), tc.nets)
		if got != tc.want {
			t.Fatalf("isIPInNetworkDirectionNets(%s, %v) = %v, want %v", tc.ip, tc.nets, got, tc.want)
		}
	}

	// 3. Direct helper tests: collectStaticSubPipelineRefsRound60 & findMissingStaticSubPipelineForES7SimulateRound60
	procsForRefs := []any{
		"non-map",
		map[string]any{
			"on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "sub_top_onfail"}}},
			"set": map[string]any{
				"field":      "a",
				"value":      1,
				"on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "sub_inner_onfail"}}},
			},
		},
		map[string]any{
			"pipeline": map[string]any{
				"name":       "sub_main",
				"on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "sub_pipe_onfail"}}},
			},
		},
		map[string]any{
			"foreach": map[string]any{
				"field":      "arr",
				"processor":  map[string]any{"pipeline": map[string]any{"name": "sub_fe_single"}},
				"processors": []any{map[string]any{"pipeline": map[string]any{"name": "sub_fe_list"}}},
				"on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "sub_fe_onfail"}}},
			},
		},
	}
	refs := collectStaticSubPipelineRefsRound60(procsForRefs)
	if len(refs) < 6 {
		t.Fatalf("expected >=6 collected sub-pipeline refs, got %v", refs)
	}
	if m := findMissingStaticSubPipelineForES7SimulateRound60(s, nil, nil); m != "" {
		t.Fatalf("expected empty for nil pipe, got %s", m)
	}
	for _, pipe := range []map[string]any{
		{"on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "missing_top"}}}},
		{"processors": []any{"bad", map[string]any{"on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "missing_proc_onfail"}}}, "set": map[string]any{"field": "x", "value": 1}}}},
		{"processors": []any{map[string]any{"pipeline": map[string]any{"name": "missing_direct", "on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "missing_p_onfail"}}}}}}},
		{"processors": []any{map[string]any{"pipeline": map[string]any{"name": "missing_ign", "ignore_missing_pipeline": true, "on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "missing_after_ign"}}}}}}},
		{"processors": []any{map[string]any{"foreach": map[string]any{"field": "a", "processor": map[string]any{"pipeline": map[string]any{"name": "missing_fe1"}}}}}},
		{"processors": []any{map[string]any{"foreach": map[string]any{"field": "a", "processors": []any{map[string]any{"pipeline": map[string]any{"name": "missing_fe2"}}}}}}},
		{"processors": []any{map[string]any{"foreach": map[string]any{"field": "a", "on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "missing_fe_onfail"}}}}}}},
		{"processors": []any{map[string]any{"set": map[string]any{"field": "a", "value": 1, "on_failure": []any{map[string]any{"pipeline": map[string]any{"name": "missing_def_onfail"}}}}}}},
	} {
		if m := findMissingStaticSubPipelineForES7SimulateRound60(s, pipe, nil); m == "" {
			t.Fatalf("expected missing sub-pipeline for %+v", pipe)
		}
	}

	// 4. validateIngestPipelineProcessors error branches via PUT /_ingest/pipeline/...
	badPipelines := []struct {
		name string
		body string
	}{
		{"bad_outer_opt", `{"processors":[{"ignore_failure":"nope","set":{"field":"a","value":1}}]}`},
		{"bad_top_onfail_empty", `{"processors":[{"on_failure":[],"set":{"field":"a","value":1}}]}`},
		{"bad_top_onfail_nested", `{"processors":[{"on_failure":[{"set":{}}],"set":{"field":"a","value":1}}]}`},
		{"bad_reqstr_nonstring", `{"processors":[{"set":{"field":123,"value":1}}]}`},
		{"bad_dateidx_fmt_nonempty", `{"processors":[{"date_index_name":{"field":"ts","index_name_prefix":"p-","date_formats":[""]}}]}`},
		{"bad_dateidx_fmt_invalid", `{"processors":[{"date_index_name":{"field":"ts","index_name_prefix":"p-","date_formats":["INVALID_FMT_$$$"]}}]}`},
		{"bad_dateidx_tz", `{"processors":[{"date_index_name":{"field":"ts","index_name_prefix":"p-","date_formats":["ISO8601"],"timezone":"Invalid/Zone_XYZ"}}]}`},
		{"bad_fp_excl_empty", `{"processors":[{"fingerprint":{"exclude_fields":[""]}}]}`},
		{"bad_fp_method", `{"processors":[{"fingerprint":{"fields":["a"],"method":"BAD_HASH"}}]}`},
		{"bad_enrich_sr_type", `{"processors":[{"enrich":{"policy_name":"p","field":"f","target_field":"t","shape_relation":123}}]}`},
		{"bad_enrich_sr_val", `{"processors":[{"enrich":{"policy_name":"p","field":"f","target_field":"t","shape_relation":"BAD_REL"}}]}`},
		{"bad_foreach_proc", `{"processors":[{"foreach":{"field":"arr","processor":{"set":{}}}}]}`},
		{"bad_foreach_procs", `{"processors":[{"foreach":{"field":"arr","processors":[{"set":{}}]}}]}`},
		{"bad_circle_field", `{"processors":[{"circle":{"error_distance":10,"shape_type":"geo_shape"}}]}`},
		{"bad_circle_ed_neg", `{"processors":[{"circle":{"field":"loc","error_distance":-1,"shape_type":"geo_shape"}}]}`},
		{"bad_circle_st", `{"processors":[{"circle":{"field":"loc","error_distance":10,"shape_type":"polygon"}}]}`},
		{"bad_geogrid", `{"processors":[{"geo_grid":{"field":"loc","target_field":"t","tile_type":"bad_type"}}]}`},
		{"bad_reroute_dest_empty", `{"processors":[{"reroute":{"destination":""}}]}`},
		{"bad_reroute_conflict", `{"processors":[{"reroute":{"destination":"logs-a-b","dataset":"a"}}]}`},
		{"bad_reroute_ds_empty_list", `{"processors":[{"reroute":{"dataset":[]}}]}`},
		{"bad_reroute_ds_bad_elem", `{"processors":[{"reroute":{"dataset":[123]}}]}`},
		{"bad_reroute_ds_dash_list", `{"processors":[{"reroute":{"dataset":["a-b"]}}]}`},
		{"bad_reroute_ds_type", `{"processors":[{"reroute":{"dataset":123}}]}`},
		{"bad_reroute_bool", `{"processors":[{"reroute":{"ignore_missing":"yes"}}]}`},
		{"bad_commid_seed_neg", `{"processors":[{"community_id":{"seed":-1}}]}`},
		{"bad_commid_seed_flt", `{"processors":[{"community_id":{"seed":1.5}}]}`},
		{"bad_netdir_empty", `{"processors":[{"network_direction":{"internal_networks":[]}}]}`},
		{"bad_netdir_elem", `{"processors":[{"network_direction":{"internal_networks":[""]}}]}`},
		{"bad_netdir_cidr", `{"processors":[{"network_direction":{"internal_networks":["not-a-cidr"]}}]}`},
		{"bad_inner_onfail_empty", `{"processors":[{"set":{"field":"a","value":1,"on_failure":[]}}]}`},
		{"bad_inner_onfail_nested", `{"processors":[{"set":{"field":"a","value":1,"on_failure":[{"set":{}}]}}]}`},
	}
	for _, tc := range badPipelines {
		st, _, _, raw := doR70FeatSecHTTP(t, h, http.MethodPut, "/_ingest/pipeline/"+tc.name, tc.body)
		if st != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d; body=%s", tc.name, st, raw)
		}
	}

	// Valid community_id (int & json.Number) + network_direction ({{tpl}}, CIDR, IP)
	st, _, _, raw := doR70FeatSecHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r70_valid_net_comm",
		`{"processors":[{"community_id":{"seed":42}},{"network_direction":{"internal_networks":["private","{{my_net}}","10.1.0.0/16","192.168.1.5"]}}]}`)
	if st != http.StatusOK {
		t.Fatalf("expected 200 on valid net/comm pipeline, got %d %s", st, raw)
	}

	// 5. executeSingleIngestProcessor error & edge branches via _simulate
	_, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r70_sub_ok",
		`{"processors":[{"set":{"field":"sub_done","value":true}}]}`)
	_, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r70_sub_fail",
		`{"processors":[{"fail":{"message":"sub failure"}}]}`)
	_, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_scripts/r70_painless_err",
		`{"script":{"lang":"painless","source":"throw new Exception('boom');"}}`)

	simCases := []struct {
		name string
		body string
	}{
		{"fail_bad_tpl", `{"pipeline":{"processors":[{"fail":{"message":"bad {{unclosed"}}]},"docs":[{"_source":{"a":1}}]}`},
		{"pipe_bad_tpl", `{"pipeline":{"processors":[{"pipeline":{"name":"p_{{unclosed"}}]},"docs":[{"_source":{"a":1}}]}`},
		{"pipe_onfail_prop", `{"pipeline":{"processors":[{"pipeline":{"name":"r70_sub_fail","on_failure":[{"set":{"field":"caught","value":true}}]}}]},"docs":[{"_source":{"a":1}}]}`},
		{"set_bad_tpl", `{"pipeline":{"processors":[{"set":{"field":"a_{{bad","value":"v"}}]},"docs":[{"_source":{"a":1}}]}`},
		{"set_bad_val_tpl", `{"pipeline":{"processors":[{"set":{"field":"a","value":"v_{{bad"}}]},"docs":[{"_source":{"a":1}}]}`},
		{"set_bad_copy_tpl", `{"pipeline":{"processors":[{"set":{"field":"a","copy_from":"b_{{bad"}}]},"docs":[{"_source":{"b":1}}]}`},
		{"default_bad_tpl", `{"pipeline":{"processors":[{"default":{"field":"a_{{bad","value":"v"}}]},"docs":[{"_source":{"a":1}}]}`},
		{"rename_bad_tpl", `{"pipeline":{"processors":[{"rename":{"field":"a_{{bad","target_field":"b"}}]},"docs":[{"_source":{"a":1}}]}`},
		{"copy_bad_tpl", `{"pipeline":{"processors":[{"copy":{"field":"a_{{bad","target_field":"b"}}]},"docs":[{"_source":{"a":1}}]}`},
		{"remove_bad_tpl", `{"pipeline":{"processors":[{"remove":{"field":"a_{{bad"}}]},"docs":[{"_source":{"a":1}}]}`},
		{"split_bad_tpl", `{"pipeline":{"processors":[{"split":{"field":"a_{{bad","separator":","}}]},"docs":[{"_source":{"a":"x,y"}}]}`},
		{"append_bad_tpl", `{"pipeline":{"processors":[{"append":{"field":"a_{{bad","value":"x"}}]},"docs":[{"_source":{"a":[]}}]}`},
		{"gsub_bad_tpl", `{"pipeline":{"processors":[{"gsub":{"field":"a_{{bad","pattern":"x","replacement":"y"}}]},"docs":[{"_source":{"a":"x"}}]}`},
		{"json_trailing_target", `{"pipeline":{"processors":[{"json":{"field":"j","target_field":"out"}}]},"docs":[{"_source":{"j":"{\"k\":1} extra"}}]}`},
		{"json_bad_root", `{"pipeline":{"processors":[{"json":{"field":"j","add_to_root":true}}]},"docs":[{"_source":{"j":"{bad"}}]}`},
		{"json_trailing_root", `{"pipeline":{"processors":[{"json":{"field":"j","add_to_root":true}}]},"docs":[{"_source":{"j":"{\"k\":1} extra"}}]}`},
		{"kv_nonstring", `{"pipeline":{"processors":[{"kv":{"field":"k","field_split":" ","value_split":"=","ignore_missing":true}}]},"docs":[{"_source":{"k":123}}]}`},
		{"kv_bad_tpl", `{"pipeline":{"processors":[{"kv":{"field":"k_{{bad","field_split":" ","value_split":"="}}]},"docs":[{"_source":{"k":"a=1"}}]}`},
		{"dot_expander_conflict", `{"pipeline":{"processors":[{"dot_expander":{"field":"a.b","path":"p"}}]},"docs":[{"_source":{"p":{"a":"not_a_map","a.b":1}}}]}`},
		{"dot_expander_nested_map", `{"pipeline":{"processors":[{"dot_expander":{"field":"a.b.c"}}]},"docs":[{"_source":{"a":{"b":{"existing":1}},"a.b.c":2}}]}`},
		{"date_bad_tpl", `{"pipeline":{"processors":[{"date":{"field":"ts_{{bad","formats":["ISO8601"]}}]},"docs":[{"_source":{"ts":"2025-01-01T00:00:00Z"}}]}`},
		{"date_missing_ignore", `{"pipeline":{"processors":[{"date":{"field":"ts","formats":["ISO8601"],"ignore_missing":true}}]},"docs":[{"_source":{}}]}`},
		{"dateidx_bad_fmt", `{"pipeline":{"processors":[{"date_index_name":{"field":"ts","index_name_prefix":"idx-","date_rounding":"d","index_name_format":"INVALID_$$$"}}]},"docs":[{"_source":{"ts":"2025-01-01T00:00:00Z"}}]}`},
		{"dateidx_bad_tpl", `{"pipeline":{"processors":[{"date_index_name":{"field":"ts_{{bad","index_name_prefix":"idx-","date_rounding":"d"}}]},"docs":[{"_source":{"ts":"2025-01-01T00:00:00Z"}}]}`},
		{"grok_oversize", fmt.Sprintf(`{"pipeline":{"processors":[{"grok":{"field":"msg","patterns":["%%{DATA:x}"]}}]},"docs":[{"_source":{"msg":%q}}]}`, strings.Repeat("a", maxIngestGrokDissectBytesRound63+5))},
		{"fingerprint_excl_prefix", `{"pipeline":{"processors":[{"fingerprint":{"exclude_fields":["user"]}}]},"docs":[{"_source":{"user":{"name":"alice"},"ok":"1"}}]}`},
		{"redact_overlap_spans", `{"pipeline":{"processors":[{"redact":{"field":"msg","patterns":["%{WORD:a} %{WORD:b}"]}}]},"docs":[{"_source":{"msg":"hello world"}}]}`},
		{"csv_missing_ignore", `{"pipeline":{"processors":[{"csv":{"field":"line","target_fields":["a","b"],"ignore_missing":true}}]},"docs":[{"_source":{}}]}`},
		{"ua_os_major_minor", `{"pipeline":{"processors":[{"user_agent":{"field":"ua","properties":["os_major","os_minor"]}}]},"docs":[{"_source":{"ua":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"}}]}`},
		{"regdom_nonstring", `{"pipeline":{"processors":[{"registered_domain":{"field":"host","ignore_missing":true}}]},"docs":[{"_source":{"host":123}}]}`},
		{"foreach_nested", `{"pipeline":{"processors":[{"foreach":{"field":"items","processor":{"set":{"field":"_ingest._value.seen","value":true}}}}]},"docs":[{"_source":{"items":[{"x":1}]}}]}`},
		{"script_runtime_err", `{"pipeline":{"processors":[{"script":{"id":"r70_painless_err"}}]},"docs":[{"_source":{"a":1}}]}`},
		{"script_meta_preserve", `{"pipeline":{"processors":[{"script":{"source":"ctx.x = 1;"}}]},"docs":[{"_index":"i","_id":"1","_version":2,"_source":{"a":1}}]}`},
		{"circle_missing_ignore", `{"pipeline":{"processors":[{"circle":{"field":"loc","error_distance":10,"shape_type":"geo_shape","ignore_missing":true}}]},"docs":[{"_source":{}}]}`},
	}
	for _, tc := range simCases {
		st, _, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", tc.body)
		if st != http.StatusOK && st != http.StatusBadRequest {
			t.Fatalf("simulate %s unexpected status %d: %s", tc.name, st, raw)
		}
	}
}

func TestRound70Cov_FeaturesSec_DynamicRBACAndFLSAndExplain(t *testing.T) {
	t.Parallel()
	s, h := newR70FeatSecServer(t)

	// 1. Direct unit tests for redactDocMapForFLSR70
	if got := redactDocMapForFLSR70(nil, "idx", nil, nil); got != nil {
		t.Fatalf("expected nil for nil doc")
	}
	doc := map[string]any{
		"__meta_id":      "1",
		"__meta_index":   "idx1",
		"__meta_version": int64(2),
		"__meta_seq_no":  int64(3),
		"secret":         "hide",
		"public":         "show",
	}
	rules := map[string]flsRuleR68{
		"alias_tgt": {hasGrant: true, grants: []string{"public"}},
	}
	// Fallback to targets
	red := redactDocMapForFLSR70(doc, "other_idx", []string{"alias_tgt"}, rules)
	if red["public"] != "show" || red["secret"] != nil || red["__meta_id"] != "1" || red["__meta_index"] != "idx1" || red["__meta_version"] != int64(2) || red["__meta_seq_no"] != int64(3) {
		t.Fatalf("unexpected redactDocMapForFLSR70 result: %+v", red)
	}
	// No matching rule -> returns original doc
	if got := redactDocMapForFLSR70(doc, "missing", []string{"also_missing"}, rules); got["secret"] != "hide" {
		t.Fatalf("expected unredacted doc when no rule matches")
	}
	// Filter excludes everything -> still preserves __meta_*
	rulesEmpty := map[string]flsRuleR68{
		"idx1": {hasGrant: true, grants: []string{"nonexistent"}},
	}
	redEmpty := redactDocMapForFLSR70(doc, "idx1", nil, rulesEmpty)
	if redEmpty["__meta_id"] != "1" || redEmpty["__meta_seq_no"] != int64(3) {
		t.Fatalf("expected meta fields preserved on empty filtered doc: %+v", redEmpty)
	}

	// 2. Direct unit tests for requestPrincipalAndConfiguredR67
	if p, cfg, st, _ := (*Server)(nil).requestPrincipalAndConfiguredR67(nil); p != nil || cfg || st != 0 {
		t.Fatalf("expected nil,false,0 for nil server")
	}
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	if p, cfg, st, _ := s.requestPrincipalAndConfiguredR67(reqNoAuth); p != nil || cfg || st != 0 {
		t.Fatalf("expected unconfigured zero values, got %v %v %d", p, cfg, st)
	}

	// Setup dynamic RBAC roles & users
	s.mu.Lock()
	s.securityRoles["r70_monitor_role"] = map[string]any{
		"cluster": []any{"monitor"},
		"global": map[string]any{
			"application": map[string]any{
				"manage": map[string]any{
					"applications": []any{"app_ok"},
				},
			},
		},
	}
	s.securityRoles["r70_ccr_role"] = map[string]any{
		"cluster": []any{"manage_ccr"},
		"indices": []any{map[string]any{"names": []any{"r70_rbac_idx*"}, "privileges": []any{"read", "delete", "write", "manage"}}},
	}
	s.securityRoles["r70_read_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"r70_rbac_idx"}, "privileges": []any{"read"}}},
	}
	s.securityUsers["r70_noroles"] = map[string]any{
		"username":          "r70_noroles",
		"roles":             []string{},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Pass1!"),
	}
	s.securityUsers["r70_mon"] = map[string]any{
		"username":          "r70_mon",
		"roles":             []string{"r70_monitor_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Pass1!"),
	}
	s.securityUsers["r70_ccr"] = map[string]any{
		"username":          "r70_ccr",
		"roles":             []string{"r70_ccr_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Pass1!"),
	}
	s.securityUsers["r70_reader"] = map[string]any{
		"username":          "r70_reader",
		"roles":             []string{"r70_read_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Pass1!"),
	}
	s.securityUsers["r70_admin"] = map[string]any{
		"username":          "r70_admin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("Pass1!"),
	}
	s.mu.Unlock()

	// Configured with missing Auth -> 401
	if p, cfg, st, _ := s.requestPrincipalAndConfiguredR67(reqNoAuth); p != nil || !cfg || st != http.StatusUnauthorized {
		t.Fatalf("expected configured=true, 401 on missing auth; got %v %v %d", p, cfg, st)
	}
	reqBadAuth := httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	reqBadAuth.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("r70_mon:wrong")))
	if p, cfg, st, _ := s.requestPrincipalAndConfiguredR67(reqBadAuth); p != nil || !cfg || st != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %v %v %d", p, cfg, st)
	}
	reqGoodAuth := httptest.NewRequest(http.MethodGet, "/_cluster/health", nil)
	reqGoodAuth.Header.Set("Authorization", r70BasicHdr("r70_mon", "Pass1!")[1])
	if p, cfg, st, _ := s.requestPrincipalAndConfiguredR67(reqGoodAuth); p == nil || !cfg || st != 0 {
		t.Fatalf("expected valid principal, got %v %v %d", p, cfg, st)
	}

	adminHdr := r70BasicHdr("r70_admin", "Pass1!")
	monHdr := r70BasicHdr("r70_mon", "Pass1!")
	ccrHdr := r70BasicHdr("r70_ccr", "Pass1!")
	readerHdr := r70BasicHdr("r70_reader", "Pass1!")
	noRoleHdr := r70BasicHdr("r70_noroles", "Pass1!")

	// Seed index + alias + doc as admin
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rbac_idx", `{"mappings":{"properties":{"title":{"type":"text"}}}}`, adminHdr)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rbac_idx/_doc/1?refresh=true", `{"title":"hello world"}`, adminHdr)
	doR70FeatSecHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_rbac_idx","alias":"r70_rbac_al"}}]}`, adminHdr)

	// checkDynamicRBACR67 branches
	// 1. User with no assigned roles -> 403
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/r70_rbac_idx/_search", `{}`, noRoleHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for no roles, got %d", st)
	}
	// 2. OAuth2 token auth trying to change password -> 403
	st, tokResp, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		`{"grant_type":"password","username":"r70_mon","password":"Pass1!"}`)
	if st != http.StatusOK {
		t.Fatalf("oauth2 token failed: %d %s", st, raw)
	}
	tok, _ := tokResp["access_token"].(string)
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/user/_password", `{"password":"new"}`, r70BearerHdr(tok)); st != http.StatusForbidden {
		t.Fatalf("expected 403 for token password change, got %d", st)
	}
	// 3. GET /metrics allowed with monitor, denied without
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/metrics", "", monHdr); st != http.StatusOK {
		t.Fatalf("expected 200 on GET /metrics for monitor, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/metrics", "", readerHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on GET /metrics for reader, got %d", st)
	}
	// 4. POST /_security/privilege with JSON body app names (allowed vs denied vs oversized)
	if st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/privilege",
		`{"app_ok":{"read":{"actions":["data:read/*"]}}}`, monHdr); st != http.StatusOK {
		t.Fatalf("expected 200 for allowed app privilege, got %d %s", st, raw)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/privilege",
		`{"app_denied":{"read":{"actions":["data:read/*"]}}}`, monHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for denied app privilege, got %d", st)
	}
	// 5. _downsample unauthorized -> 403
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/r70_rbac_idx/_downsample/r70_rbac_ds", `{"fixed_interval":"1d"}`, readerHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on _downsample, got %d", st)
	}
	// 6. _ccr authorized vs unauthorized
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/r70_rbac_idx/_ccr/stats", "", ccrHdr); st == http.StatusForbidden {
		t.Fatalf("expected non-403 on _ccr/stats for ccr role, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_rbac_idx/_ccr/follow", `{}`, readerHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on _ccr/follow for reader, got %d", st)
	}
	// 7. DELETE /idx/_doc/1, POST /idx/_doc?op_type=index, unmatched wildcard PUT vs GET
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/r70_rbac_idx/_doc?op_type=index", `{"title":"x"}`, ccrHdr); st >= 400 {
		t.Fatalf("expected <400 on op_type=index, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/r70_rbac_idx/_doc/1", "", readerHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on DELETE doc for reader, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_unmatched*", `{}`, readerHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on PUT unmatched wildcard for reader, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/r70_rbac_al,r70_rbac_idx*/_search", `{}`, ccrHdr); st != http.StatusOK {
		t.Fatalf("expected 200 on alias+wildcard search, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_unmatched_exact", `{}`, readerHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 on PUT unmatched exact for reader, got %d", st)
	}

	// handleExplainDoc branches
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/r70_rbac_idx/_explain/1", `{"unknown_key":{}}`, adminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown explain key, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/r70_rbac_idx/_explain/1?lenient=notabool", `{"query":{"match_all":{}}}`, adminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid lenient param, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/r70_rbac_idx/_explain/1", `{"query":{"match_all":{}}}`, monHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized explain, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/r70_rbac_idx/_explain/missing_id", `{"query":{"match_all":{}}}`, adminHdr); st != http.StatusNotFound {
		t.Fatalf("expected 404 for missing doc explain, got %d", st)
	}
	// script_score + boost + stored_fields + _source
	st, expResp, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/r70_rbac_idx/_explain/1?_source=true&stored_fields=title,_none_",
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"params.b * 2.0","params":{"b":3.0}}}}}`, adminHdr)
	if st != http.StatusOK || expResp["matched"] != true {
		t.Fatalf("explain script_score without inner query failed: %d %s", st, raw)
	}
	// explain with stored_fields=title (without _none_) and boost on term query
	st, expResp, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/r70_rbac_idx/_explain/1?stored_fields=title",
		`{"query":{"term":{"title":{"value":"hello","boost":2.5}}}}`, adminHdr)
	if st != http.StatusOK || expResp["matched"] != true {
		t.Fatalf("explain term+boost+stored_fields failed: %d %s", st, raw)
	}
	// explain with script_score returning 0 / script error
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/r70_rbac_idx/_explain/1",
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1 / 0"}}}}`, adminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on explain script error, got %d", st)
	}
}

func TestRound70Cov_FeaturesSec_Round49SecurityAPI(t *testing.T) {
	t.Parallel()
	s, h := newR70FeatSecServer(t)

	// Seed a superuser + normal user
	s.mu.Lock()
	s.securityRoles["r70_sec_role"] = map[string]any{
		"cluster": []any{"monitor", "manage_own_api_key"},
		"indices": []any{map[string]any{"names": []any{"r70_*"}, "privileges": []any{"read"}}},
	}
	s.securityUsers["r70_sec_admin"] = map[string]any{
		"username":          "r70_sec_admin",
		"roles":             []string{"superuser"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("AdminPass1!"),
	}
	s.securityUsers["r70_sec_u1"] = map[string]any{
		"username":          "r70_sec_u1",
		"roles":             []string{"r70_sec_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("UserPass1!"),
	}
	s.mu.Unlock()

	adminHdr := r70BasicHdr("r70_sec_admin", "AdminPass1!")
	u1Hdr := r70BasicHdr("r70_sec_u1", "UserPass1!")

	// 1. User CRUD & password error branches + GET /_security/user as non-super vs super
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/user/r70_bad", `{bad`, adminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON user PUT, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/user/r70_sec_u1/_password", `{bad`, adminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON password POST, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/user/_password", `{"password":"UserPass2!"}`, u1Hdr); st != http.StatusOK {
		t.Fatalf("expected 200 on self password change, got %d", st)
	}
	u1Hdr = r70BasicHdr("r70_sec_u1", "UserPass2!")
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/user/r70_sec_u1/_password", `{"password":"UserPass2!"}`, adminHdr); st != http.StatusOK {
		t.Fatalf("expected 200 on admin password change, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/user/r70_sec_u1", "", u1Hdr); st != http.StatusOK {
		t.Fatalf("expected 200 on self GET user, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/user/r70_sec_u2",
		`{"password":"User2Pass!","roles":["r70_sec_role"],"full_name":"U2","email":"u2@example.com","enabled":true}`, adminHdr); st != http.StatusOK {
		t.Fatalf("expected 200 on create user u2, got %d", st)
	}

	// 2. Role & Privilege endpoints
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/role/r70_bad_role", `{bad`, adminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON role PUT, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/role/r70_full_role",
		`{"cluster":["monitor"],"indices":[{"names":["*"],"privileges":["read"]}],"run_as":["r70_sec_u1"],"applications":[{"application":"kibana","privileges":["all"],"resources":["*"]}]}`, adminHdr); st != http.StatusOK {
		t.Fatalf("expected 200 on role PUT, got %d", st)
	}
	if st, resp, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/role/r70_full_role", "", adminHdr); st != http.StatusOK || resp["r70_full_role"] == nil {
		t.Fatalf("expected 200 on role GET, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/privilege/r70_bad_priv", `{bad`, adminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON privilege PUT, got %d", st)
	}

	// 3. OAuth2 token: bad JSON, missing grant_type, password grant, client_credentials, refresh_token
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{bad`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON oauth2, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 missing grant_type, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		`{"grant_type":"password","username":"r70_sec_u1","password":"wrong"}`); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 wrong password grant, got %d", st)
	}
	st, oauthResp, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		`{"grant_type":"password","username":"r70_sec_u1","password":"UserPass2!"}`)
	if st != http.StatusOK {
		t.Fatalf("expected 200 password grant, got %d %s", st, raw)
	}
	accTok, _ := oauthResp["access_token"].(string)
	refTok, _ := oauthResp["refresh_token"].(string)

	// client_credentials with Basic auth and with client_id/client_secret
	if st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		`{"grant_type":"client_credentials"}`, u1Hdr); st != http.StatusOK {
		t.Fatalf("expected 200 client_credentials with Basic auth, got %d %s", st, raw)
	}
	if st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		`{"grant_type":"client_credentials","client_id":"r70_sec_u1","client_secret":"UserPass2!"}`); st != http.StatusOK {
		t.Fatalf("expected 200 client_credentials with body creds, got %d %s", st, raw)
	}
	// refresh_token (rotates token)
	st, refResp, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/oauth2/token",
		fmt.Sprintf(`{"grant_type":"refresh_token","refresh_token":%q}`, refTok))
	if st != http.StatusOK {
		t.Fatalf("expected 200 refresh_token, got %d %s", st, raw)
	}
	if newAcc, okA := refResp["access_token"].(string); okA && newAcc != "" {
		accTok = newAcc
	}

	// 4. Service tokens: create, list, delete
	st, svcResp, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/service/elastic/kibana/credential/token/r70_tok1", ``, adminHdr)
	if st != http.StatusOK {
		t.Fatalf("create service token failed: %d %s", st, raw)
	}
	svcVal, _ := svcResp["token"].(map[string]any)["value"].(string)
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/service/elastic/kibana/credential", "", adminHdr); st != http.StatusOK {
		t.Fatalf("get service creds failed: %d", st)
	}

	// 5. API Key: create, _grant (password & access_token), GET with filters, _query, DELETE with filters
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/api_key", `{bad`, adminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON api_key, got %d", st)
	}
	st, k1Resp, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/api_key",
		`{"name":"r70_k1","expiration":"1d","metadata":{"env":"test"}}`, u1Hdr)
	if st != http.StatusOK {
		t.Fatalf("create api_key failed: %d %s", st, raw)
	}
	k1ID, _ := k1Resp["id"].(string)
	// Grant via password
	st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/api_key/_grant",
		`{"grant_type":"password","username":"r70_sec_u1","password":"UserPass2!","api_key":{"name":"r70_k_grant_pw"}}`)
	if st != http.StatusOK {
		t.Fatalf("grant api_key via password failed: %d %s", st, raw)
	}
	// Grant via oauth2 access_token and service token
	st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/api_key/_grant",
		fmt.Sprintf(`{"grant_type":"access_token","access_token":%q,"api_key":{"name":"r70_k_grant_tok"}}`, accTok))
	if st != http.StatusOK {
		t.Fatalf("grant api_key via access_token failed: %d %s", st, raw)
	}
	st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/api_key/_grant",
		fmt.Sprintf(`{"grant_type":"access_token","access_token":%q,"api_key":{"name":"r70_k_grant_svc"}}`, svcVal), adminHdr)
	if st != http.StatusOK {
		t.Fatalf("grant api_key via service token failed: %d %s", st, raw)
	}
	// GET api_key with filters
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/api_key?id="+k1ID+"&with_limited_by=true", "", u1Hdr); st != http.StatusOK {
		t.Fatalf("GET api_key by id failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/api_key?username=r70_sec_u1&realm_name=default_native", "", adminHdr); st != http.StatusOK {
		t.Fatalf("GET api_key by username/realm failed: %d", st)
	}
	// POST _query/api_key
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/_query/api_key", `{"query":{"match_all":{}}}`, u1Hdr); st != http.StatusOK {
		t.Fatalf("POST _query/api_key failed: %d", st)
	}
	// DELETE api_key by ids/name/username/realm
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_security/api_key", `{bad`, u1Hdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad JSON delete api_key, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_security/api_key", `{"username":"r70_sec_admin"}`, u1Hdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 deleting other user's keys, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_security/api_key", fmt.Sprintf(`{"ids":[%q]}`, k1ID), u1Hdr); st != http.StatusOK {
		t.Fatalf("DELETE api_key by ids failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_security/api_key", `{"name":"r70_k_grant_pw"}`, u1Hdr); st != http.StatusOK {
		t.Fatalf("DELETE api_key by name failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_security/api_key", `{"username":"r70_sec_u1","realm_name":"default_native"}`, adminHdr); st != http.StatusOK {
		t.Fatalf("DELETE api_key by username+realm failed: %d", st)
	}

	// Delete service token
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_security/service/elastic/kibana/credential/token/r70_tok1", "", adminHdr); st != http.StatusOK {
		t.Fatalf("delete service token failed: %d", st)
	}

	// 6. Role mapping CRUD
	if st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/role_mapping/r70_rm1",
		`{"roles":["r70_sec_role"],"enabled":true,"rules":{"field":{"username":"*"}}}`, adminHdr); st != http.StatusOK {
		t.Fatalf("role_mapping PUT failed: %d %s", st, raw)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/role_mapping/r70_rm1", "", adminHdr); st != http.StatusOK {
		t.Fatalf("role_mapping GET failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_security/role_mapping/r70_rm1", "", adminHdr); st != http.StatusOK {
		t.Fatalf("role_mapping DELETE failed: %d", st)
	}
}

func TestRound70Cov_FeaturesSec_Round49RollupSnapshotAppMLSLM(t *testing.T) {
	t.Parallel()
	s, h := newR70FeatSecServer(t)

	// Setup indices, alias, and data stream
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_ru_src",
		`{"mappings":{"properties":{"ts":{"type":"date"},"val":{"type":"integer"}}}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_ru_src/_doc/1?refresh=true", `{"ts":"2025-01-01T00:00:00Z","val":5}`)
	doR70FeatSecHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_ru_src","alias":"r70_ru_al"}}]}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_index_template/r70_ds_tpl", `{"index_patterns":["r70_ds*"],"data_stream":{},"priority":500}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_data_stream/r70_ds_one", ``)

	// 1. handleDataStreamsStats
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPost, "/_data_stream/_stats", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST _data_stream/_stats, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_data_stream/r70_ds_missing/_stats", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing data stream stats, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_data_stream/r70_ds*,-r70_ds_none/_stats", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on wildcard+exclusion data stream stats, got %d", st)
	}

	// 2. resolveMaintenanceTargetIndices direct tests
	rec := httptest.NewRecorder()
	if got, ok := s.resolveMaintenanceTargetIndices(rec, "*"); !ok || len(got) == 0 {
		t.Fatalf("resolveMaintenanceTargetIndices('*') failed: ok=%v got=%v", ok, got)
	}
	if got, ok := s.resolveMaintenanceTargetIndices(rec, "r70_ds*,r70_ru_al,r70_ru_src"); !ok || len(got) == 0 {
		t.Fatalf("resolveMaintenanceTargetIndices multi failed: ok=%v got=%v", ok, got)
	}
	if got, ok := s.resolveMaintenanceTargetIndices(rec, "r70_ds_one"); !ok || len(got) == 0 {
		t.Fatalf("resolveMaintenanceTargetIndices ds failed: ok=%v got=%v", ok, got)
	}
	recMiss := httptest.NewRecorder()
	if _, ok := s.resolveMaintenanceTargetIndices(recMiss, "r70_no_such_idx"); ok || recMiss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing index, got ok=%v code=%d", ok, recMiss.Code)
	}

	// 3. handleRollup
	// Data endpoints
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPost, "/_rollup/data/r70_ru_src", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /_rollup/data, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_rollup/data/r70_ds_one", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on rollup data ds, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_rollup/data/r70_ru_*", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on rollup data wildcard, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_rollup/data/r70_ds*", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on rollup data ds wildcard, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_rollup/data/r70_missing_xyz", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing rollup data, got %d", st)
	}
	// Rollup job validation & CRUD
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_rollup/job/", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing rollup job id, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_rollup/job/j1", `{"unknown":1}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown rollup field, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_rollup/job/j1", `{"index_pattern":"r70_ru_src"}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on incomplete rollup job, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_rollup/job/j1",
		`{"index_pattern":"r70_ru_src","rollup_index":"r70_ru_dst","cron":"0 * * * * ?","page_size":10,"groups":{"date_histogram":{"field":"ts","fixed_interval":"1h"}},"metrics":[{"field":"val","metrics":["bad_metric"]}]}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad rollup metric, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_rollup/job/j1",
		`{"index_pattern":"r70_ru_src","rollup_index":"r70_ru_src","cron":"0 * * * * ?","page_size":10,"groups":{"date_histogram":{"field":"ts","fixed_interval":"1h"}}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on non-rollup existing dest index, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_rollup/job/j1",
		`{"index_pattern":"r70_ru_src","rollup_index":"r70_ru_dst","cron":"0 * * * * ?","page_size":10,"groups":{"date_histogram":{"field":"ts","fixed_interval":"1h"},"histogram":{"fields":["nonexistent"],"interval":5}}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on unmapped histogram field, got %d", st)
	}
	// Valid rollup job with Canada/Mountain warning
	st, _, hdrs, raw := doR70FeatSecHTTP(t, h, http.MethodPut, "/_rollup/job/r70_job1",
		`{"index_pattern":"r70_ru_src","rollup_index":"r70_ru_dst","cron":"0 * * * * ?","page_size":10,"groups":{"date_histogram":{"field":"ts","fixed_interval":"1h","time_zone":"Canada/Mountain"},"histogram":{"fields":["val"],"interval":5}},"metrics":[{"field":"val","metrics":["sum"]}]}`)
	if st != http.StatusOK || hdrs.Get("Warning") == "" {
		t.Fatalf("expected 200 + Warning on Canada/Mountain rollup job, got %d %s", st, raw)
	}
	// Duplicate job -> 400
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_rollup/job/r70_job1",
		`{"index_pattern":"r70_ru_src","rollup_index":"r70_ru_dst","cron":"0 * * * * ?","page_size":10,"groups":{"date_histogram":{"field":"ts","fixed_interval":"1h"}}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on duplicate rollup job, got %d", st)
	}
	// HEAD, GET, start, delete-while-started, stop, delete
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_rollup/job/r70_no_such", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD missing rollup job, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_rollup/job/r70_no_such?allow_no_match=true", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD allow_no_match=true, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_rollup/job/r70_job1", ``); st != http.StatusOK {
		t.Fatalf("GET rollup job failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_rollup/job/r70_job1/_start", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _start, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_rollup/job/r70_job1/_start", ``); st != http.StatusOK {
		t.Fatalf("POST _start failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_rollup/job/r70_job1", ``); st != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting started rollup job, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_rollup/job/r70_job1/_stop", ``); st != http.StatusOK {
		t.Fatalf("POST _stop failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_rollup/job/r70_job1", ``); st != http.StatusOK {
		t.Fatalf("DELETE stopped rollup job failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPatch, "/_rollup/job/r70_job1", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH rollup job, got %d", st)
	}

	// 4. handleSnapshotItemAction (_status, _mount, _restore)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_snapshot/r70_repo", `{"type":"fs","settings":{"location":"/tmp/r70_repo"}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_snapshot/r70_src_repo", `{"type":"source","settings":{"location":"/tmp/r70_src_repo"}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_ingest/pipeline/r70_snap_pipe", `{"processors":[{"set":{"field":"p","value":1}}]}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_component_template/r70_snap_ct", `{"template":{"settings":{"number_of_shards":1}}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_scripts/r70_snap_scr", `{"script":{"lang":"painless","source":"1"}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_snapshot/r70_repo/s1?wait_for_completion=true", `{"indices":"r70_ru_src","include_global_state":true}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_snapshot/r70_src_repo/s2?wait_for_completion=true", `{"indices":"r70_ru_src"}`)

	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_snapshot/r70_repo,r70_missing/s1/_status", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing repo in _status, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_snapshot/r70_repo/s_missing/_status", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on missing snap in _status, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_snapshot/r70_repo/s1/_status", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD _status, got %d", st)
	}
	// _mount error & success paths
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_snapshot/r70_repo/s1/_mount", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _mount, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_snapshot/r70_repo/s1/_mount", `{bad`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad JSON _mount, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_snapshot/r70_repo/s1/_mount", `{"unknown_field":1}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown field _mount, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_snapshot/r70_repo/s1/_mount", `{"index":"not_in_snap"}`); st != http.StatusNotFound {
		t.Fatalf("expected 404 on index not in snap, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_snapshot/r70_repo/s1/_mount", `{"index":"r70_ru_src","renamed_index":"BAD_NAME"}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid renamed_index, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_snapshot/r70_repo/s1/_mount", `{"index":"r70_ru_src"}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on existing index mount, got %d", st)
	}
	if st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_snapshot/r70_src_repo/s2/_mount",
		`{"index":"r70_ru_src","renamed_index":"r70_mounted_src","storage":"shared_cache","ignore_index_settings":["index.number_of_replicas"]}`); st != http.StatusOK {
		t.Fatalf("expected 200 on _mount, got %d %s", st, raw)
	}
	// _restore with array indices & include_global_state
	if st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_snapshot/r70_repo/s1/_restore",
		`{"indices":["r70_ru_src"],"rename_pattern":"r70_ru_(.*)","rename_replacement":"r70_restored_$1","include_global_state":true}`); st != http.StatusOK {
		t.Fatalf("expected 200 on _restore, got %d %s", st, raw)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_snapshot/r70_repo/s1/_unknown", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown snapshot action, got %d", st)
	}

	// 5. handleApplicationAPI (search_application + analytics)
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/search_application/r70_app_bad", `{"indices":[]}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 empty indices, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/search_application/r70_app_bad", `{"indices":"r70_ru_src","template":"bad"}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 non-object template, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/search_application/r70_app_bad", `{"indices":"r70_ru_src","template":{}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 missing script, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/search_application/r70_app_bad", `{"indices":"r70_ru_src","template":{"script":{"id":"s1"}}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 stored script in search app, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/search_application/r70_app_bad", `{"indices":"r70_ru_src","template":{"script":{"lang":"painless","source":"1"}}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 non-mustache lang, got %d", st)
	}
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/search_application/r70_app_bad", `{"indices":["r70_nonexistent_idx"]}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 nonexistent index, got %d", st)
	}
	// Default template app -> warning on PUT and GET, HEAD, list with query filter, ?create=true conflict
	if st, _, hdrs, raw = doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/search_application/r70_app_def",
		`{"indices":"r70_ru_src","analytics_collection_name":"r70_ac"}`); st != http.StatusOK || hdrs.Get("Warning") == "" {
		t.Fatalf("expected 200+Warning on default search app, got %d %s", st, raw)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/search_application/r70_app_def?create=true",
		`{"indices":["r70_ru_src"]}`); st != http.StatusConflict {
		t.Fatalf("expected 409 on create=true existing app, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_application/search_application?query=*def*&from=0&size=5", ``); st != http.StatusOK {
		t.Fatalf("list search apps with query filter failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_application/search_application", ``); st != http.StatusOK {
		t.Fatalf("HEAD search apps failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_application/search_application/r70_app_def", ``); st != http.StatusOK {
		t.Fatalf("HEAD search app failed: %d", st)
	}
	if st, _, hdrs, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_application/search_application/r70_app_def", ``); st != http.StatusOK || hdrs.Get("Warning") == "" {
		t.Fatalf("GET default search app expected 200+Warning, got %d", st)
	}
	// Custom template with object source & required dictionary param, _render_query, _search, DELETE
	if st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/search_application/r70_app_custom",
		`{"indices":["r70_ru_src"],"template":{"script":{"source":{"query":{"match_all":{}}},"params":{"q":"hi"}},"dictionary":{"required":["q"]}}}`); st != http.StatusOK {
		t.Fatalf("PUT custom search app failed: %d %s", st, raw)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_application/search_application/r70_app_custom/_render_query", `{"params":{}}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing required param, got %d", st)
	}
	if st, _, _, raw = doR70FeatSecHTTP(t, h, http.MethodPost, "/_application/search_application/r70_app_custom/_search", `{"params":{"q":"ok"}}`); st != http.StatusOK {
		t.Fatalf("_search on search app failed: %d %s", st, raw)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_application/search_application/r70_app_custom", ``); st != http.StatusOK {
		t.Fatalf("DELETE search app failed: %d", st)
	}
	// Analytics collection endpoints
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/analytics/r70_ac1", ``); st != http.StatusOK {
		t.Fatalf("PUT analytics collection failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_application/analytics/r70_ac1", ``); st != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate analytics collection, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_application/analytics", ``); st != http.StatusOK {
		t.Fatalf("HEAD analytics collections failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_application/analytics/r70_ac1", ``); st != http.StatusOK {
		t.Fatalf("HEAD analytics collection failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_application/analytics/r70_ac1", ``); st != http.StatusOK {
		t.Fatalf("GET analytics collection failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_application/analytics/r70_ac1", ``); st != http.StatusOK {
		t.Fatalf("DELETE analytics collection failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_application/analytics/r70_ac1", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing analytics collection, got %d", st)
	}

	// 6. handleMLCalendars
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_ml/calendars", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on PUT /_ml/calendars without id, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_ml/calendars/r70_cal1", `{"description":"maint"}`); st != http.StatusOK {
		t.Fatalf("PUT calendar failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_ml/calendars/r70_cal1/jobs", ``); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing job_id, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_ml/calendars/r70_cal1/jobs/j1", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET calendar job, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_ml/calendars/r70_cal1/jobs/j1,j2", ``); st != http.StatusOK {
		t.Fatalf("PUT calendar jobs failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_ml/calendars/r70_cal1/jobs/j1", ``); st != http.StatusOK {
		t.Fatalf("DELETE calendar job failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/calendars/r70_cal1/events", `{"events":[{"description":"ev1"}]}`); st != http.StatusOK {
		t.Fatalf("POST calendar events failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_ml/calendars/r70_cal1/events", ``); st != http.StatusOK {
		t.Fatalf("HEAD calendar events failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_ml/calendars/r70_cal1/events", ``); st != http.StatusOK {
		t.Fatalf("GET calendar events failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_ml/calendars/r70_cal1/events/ev_1", ``); st != http.StatusOK {
		t.Fatalf("DELETE calendar event failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPatch, "/_ml/calendars/r70_cal1/events", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PATCH calendar events, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_ml/calendars/r70_cal1/bogus", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown calendar subroute, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/calendars/r70_cal*", `{}`); st != http.StatusOK {
		t.Fatalf("POST wildcard calendars failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_ml/calendars/r70_cal_missing", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD missing calendar, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_ml/calendars/r70_cal1", ``); st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD calendar, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_ml/calendars/r70_cal1", ``); st != http.StatusOK {
		t.Fatalf("DELETE calendar failed: %d", st)
	}

	// 7. handleSLMAction
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/_slm/_execute_retention", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/_execute_retention", http.StatusOK},
		{http.MethodPost, "/_slm/status", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_slm/status", http.StatusOK},
		{http.MethodGet, "/_slm/start", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/start", http.StatusOK},
		{http.MethodGet, "/_slm/stop", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/stop", http.StatusOK},
		{http.MethodPost, "/_slm/stats", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_slm/stats", http.StatusOK},
		{http.MethodGet, "/_slm/unknown_act", http.StatusNotFound},
	} {
		if st, _, _, raw = doR70FeatSecHTTP(t, h, tc.method, tc.path, ``); st != tc.want {
			t.Fatalf("%s %s: got %d, want %d; body=%s", tc.method, tc.path, st, tc.want, raw)
		}
	}
}

func TestRound70Cov_FeaturesSec_Round48MustacheAndQueries(t *testing.T) {
	t.Parallel()
	s, h := newR70FeatSecServer(t)

	// 1. evalMustacheBlockBounded direct unit tests
	if _, err := evalMustacheBlockBounded("x", nil, nil, maxMustacheDepth+1, nil); err == nil {
		t.Fatalf("expected depth exceeded error")
	}
	smallBudget := 3
	for _, tpl := range []string{
		"abcdef",
		"{{{v}}}",
		"{{&v}}",
		"{{v}}",
		"{{#toJson}}arr{{/toJson}}",
		`{{#join}}arr{{/join}}`,
		`{{#url}}{{v}}{{/url}}`,
	} {
		b := smallBudget
		if _, err := evalMustacheBlockBounded(tpl, map[string]any{"v": "hello_world", "arr": []string{"aa", "bb"}}, nil, 0, &b); err == nil {
			t.Fatalf("expected budget exceeded error for %q", tpl)
		}
	}
	// Unclosed tags, comments, empty tag, toJson quoted/missing, join with []string/scalar, url, sections
	b := maxMustacheOutputBytes
	cases := []struct {
		tpl  string
		ctx  map[string]any
		want string
	}{
		{"{{{unclosed", nil, "{{{unclosed"},
		{"{{unclosed", nil, "{{unclosed"},
		{"{{ }}", nil, ""},
		{"{{! ignore me }}ok", nil, "ok"},
		{`"{{#toJson}}arr{{/toJson}}"`, map[string]any{"arr": []any{"a", "b"}}, `["a","b"]`},
		{`{{#toJson}}missing{{/toJson}}`, nil, "null"},
		{`{{#join delimiter='|'}}sarr{{/join}}`, map[string]any{"sarr": []string{"x", "y"}}, "x|y"},
		{`{{#join}}scalar{{/join}}`, map[string]any{"scalar": "z"}, "z"},
		{`{{#url}}a b{{/url}}`, nil, "a%20b"},
		{`{{^flag}}off{{/flag}}`, map[string]any{"flag": false}, "off"},
		{`{{#sarr}}{{.}};{{/sarr}}`, map[string]any{"sarr": []string{"p", "q"}}, "p;q;"},
		{`{{#obj}}{{k}}{{/obj}}`, map[string]any{"obj": map[string]any{"k": "v"}}, "v"},
		{`{{#b}}yes{{/b}}`, map[string]any{"b": true}, "yes"},
		{`{{#unclosed}}body`, map[string]any{"unclosed": true}, "body"},
		{`{{&raw}} {{{raw}}}`, map[string]any{"raw": "a\"b"}, `a"b a"b`},
	}
	for _, tc := range cases {
		b = maxMustacheOutputBytes
		got, err := evalMustacheBlockBounded(tc.tpl, tc.ctx, nil, 0, &b)
		if err != nil {
			t.Fatalf("evalMustacheBlockBounded(%q) unexpected err: %v", tc.tpl, err)
		}
		if got != tc.want {
			t.Fatalf("evalMustacheBlockBounded(%q) = %q, want %q", tc.tpl, got, tc.want)
		}
	}

	// 2. mergeMSearchTemplateHeaderOptionsWithRequest
	reqQS := httptest.NewRequest(http.MethodPost, "/_msearch/template?typed_keys=true&rest_total_hits_as_int=true", nil)
	merged := mergeMSearchTemplateHeaderOptionsWithRequest(`{"index":"i"}`, map[string]any{}, reqQS)
	if !strings.Contains(merged, `"typed_keys":true`) || !strings.Contains(merged, `"rest_total_hits_as_int":true`) {
		t.Fatalf("expected merged query params in header, got %s", merged)
	}
	mergedBody := mergeMSearchTemplateHeaderOptionsWithRequest(`{"index":"i"}`, map[string]any{"typed_keys": false, "rest_total_hits_as_int": false}, nil)
	if !strings.Contains(mergedBody, `"typed_keys":false`) {
		t.Fatalf("expected merged body options, got %s", mergedBody)
	}
	if unchanged := mergeMSearchTemplateHeaderOptionsWithRequest(`{bad`, map[string]any{"typed_keys": true}, nil); unchanged != `{bad` {
		t.Fatalf("expected bad JSON unchanged, got %s", unchanged)
	}
	if unchanged2 := mergeMSearchTemplateHeaderOptionsWithRequest(`{"typed_keys":true}`, map[string]any{"typed_keys": false}, nil); unchanged2 != `{"typed_keys":true}` {
		t.Fatalf("expected already-present typed_keys unchanged, got %s", unchanged2)
	}

	// 3. extractRankEvalHitRefs
	if refs := extractRankEvalHitRefs(nil, "fb"); len(refs) != 0 {
		t.Fatalf("expected 0 refs for nil resp")
	}
	if refs := extractRankEvalHitRefs(map[string]any{}, "fb"); len(refs) != 0 {
		t.Fatalf("expected 0 refs for missing hits")
	}
	refs1 := extractRankEvalHitRefs(map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{nil, {"_id": ""}, {"_id": "d1"}},
		},
	}, "fb_idx")
	if len(refs1) != 1 || refs1[0].index != "fb_idx" || refs1[0].id != "d1" {
		t.Fatalf("unexpected refs1: %+v", refs1)
	}
	refs2 := extractRankEvalHitRefs(map[string]any{
		"hits": map[string]any{
			"hits": []any{map[string]any{"_index": "i2", "_id": "d2"}},
		},
	}, "fb_idx")
	if len(refs2) != 1 || refs2[0].index != "i2" || refs2[0].id != "d2" {
		t.Fatalf("unexpected refs2: %+v", refs2)
	}

	// 4. extractDirectQueryClauseName
	if extractDirectQueryClauseName(nil) != "" {
		t.Fatalf("expected empty for nil query")
	}
	for _, tc := range []struct {
		q    *esast.Query
		want string
	}{
		{&esast.Query{Name: "top"}, "top"},
		{&esast.Query{ConstantScore: &esast.ConstantScoreQuery{Name: "cs"}}, "cs"},
		{&esast.Query{DisMax: &esast.DisMaxQuery{Name: "dm"}}, "dm"},
		{&esast.Query{HasChild: &esast.HasChildQuery{Name: "hc"}}, "hc"},
		{&esast.Query{HasParent: &esast.HasParentQuery{Name: "hp"}}, "hp"},
		{&esast.Query{ParentID: &esast.ParentIDQuery{Name: "pid"}}, "pid"},
		{&esast.Query{Percolate: &esast.PercolateQuery{Name: "perc"}}, "perc"},
		{&esast.Query{MoreLikeThis: &esast.MoreLikeThisQuery{Name: "mlt"}}, "mlt"},
		{&esast.Query{KNN: &esast.KNNQuery{Name: "knn"}}, "knn"},
		{&esast.Query{Wrapper: &esast.WrapperQuery{Name: "wr"}}, "wr"},
		{&esast.Query{Term: map[string]esast.TermEntry{"f": {Name: "tm"}}}, "tm"},
		{&esast.Query{}, ""},
	} {
		if got := extractDirectQueryClauseName(tc.q); got != tc.want {
			t.Fatalf("extractDirectQueryClauseName = %q, want %q", got, tc.want)
		}
	}

	// 5. preResolveSpecialQueriesInQuery via join + percolate indices
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_join_idx",
		`{"mappings":{"properties":{"my_join":{"type":"join","relations":{"question":"answer"}},"title":{"type":"text"}}}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_join_idx/_doc/q1?refresh=true", `{"title":"parent q","my_join":"question"}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_join_idx/_doc/a1?routing=q1&refresh=true", `{"title":"child a1","my_join":{"name":"answer","parent":"q1"}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_join_idx/_doc/a2?routing=q1&refresh=true", `{"title":"child a2","my_join":{"name":"answer","parent":"q1"}}`)

	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_perc_idx",
		`{"mappings":{"properties":{"query":{"type":"percolator"},"msg":{"type":"text"}}}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_perc_idx/_doc/p1?refresh=true", `{"query":{"match":{"msg":"hello"}}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_src_doc_idx", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_src_doc_idx/_doc/d1?refresh=true", `{"msg":"hello world"}`)

	ctx := context.Background()
	// Wrapper & Pinned error propagation + success
	badChild := &esast.Query{HasChild: &esast.HasChildQuery{Type: "unknown_rel", Query: esast.Query{MatchAll: map[string]any{}}}}
	if _, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{Wrapper: &esast.WrapperQuery{Decoded: badChild}}); err == nil {
		t.Fatalf("expected error from wrapped unmapped has_child")
	}
	if _, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{Pinned: &esast.PinnedQuery{Organic: badChild}}); err == nil {
		t.Fatalf("expected error from pinned unmapped has_child")
	}

	// Percolate by doc id & wrong field type & unmapped ignore
	if _, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_perc_idx"}, &esast.Query{Percolate: &esast.PercolateQuery{Field: "msg", Document: map[string]any{"msg": "hi"}}}); err == nil {
		t.Fatalf("expected error for non-percolator field")
	}
	if qRes, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_perc_idx"}, &esast.Query{Percolate: &esast.PercolateQuery{Index: "r70_src_doc_idx", ID: "d1"}}); err != nil || qRes == nil {
		t.Fatalf("percolate by id failed: %v", err)
	}

	// ParentID unmapped ignore_unmapped=true vs false
	if qRes, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{ParentID: &esast.ParentIDQuery{Type: "bogus", ID: "q1", IgnoreUnmapped: true}}); err != nil || qRes.Ids == nil {
		t.Fatalf("parent_id ignore_unmapped=true failed: %v", err)
	}
	if _, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{ParentID: &esast.ParentIDQuery{Type: "bogus", ID: "q1"}}); err == nil {
		t.Fatalf("expected error on unmapped parent_id")
	}

	// HasChild: ignore_unmapped, min>max, score modes (max, min, sum, avg, multiply), inner_hits
	if qRes, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{HasChild: &esast.HasChildQuery{Type: "bogus", IgnoreUnmapped: true, Query: esast.Query{MatchAll: map[string]any{}}}}); err != nil || qRes.Ids == nil {
		t.Fatalf("has_child ignore_unmapped failed: %v", err)
	}
	minC, maxC := 5, 1
	if qRes, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{HasChild: &esast.HasChildQuery{Type: "answer", MinChildren: &minC, MaxChildren: &maxC, Query: esast.Query{MatchAll: map[string]any{}}}}); err != nil || qRes.Ids == nil {
		t.Fatalf("has_child min>max failed: %v", err)
	}
	for _, sm := range []string{"max", "min", "sum", "avg", "other"} {
		qRes, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{
			HasChild: &esast.HasChildQuery{
				Type:      "answer",
				ScoreMode: sm,
				InnerHits: &esast.InnerHitsSpec{},
				Query:     esast.Query{MatchAll: map[string]any{}},
			},
		})
		if err != nil || qRes == nil || qRes.Ids == nil || len(qRes.Ids.Values) != 1 {
			t.Fatalf("has_child score_mode=%s failed: err=%v qRes=%+v", sm, err, qRes)
		}
	}

	// HasParent: unmapped ignore, score=true/false, inner_hits
	if qRes, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{HasParent: &esast.HasParentQuery{ParentType: "bogus", IgnoreUnmapped: true, Query: esast.Query{MatchAll: map[string]any{}}}}); err != nil || qRes.Ids == nil {
		t.Fatalf("has_parent ignore_unmapped failed: %v", err)
	}
	if _, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{HasParent: &esast.HasParentQuery{ParentType: "bogus", Query: esast.Query{MatchAll: map[string]any{}}}}); err == nil {
		t.Fatalf("expected error on unmapped has_parent")
	}
	scTrue := true
	qHP, err := s.preResolveSpecialQueriesInQuery(ctx, []string{"r70_join_idx"}, &esast.Query{
		HasParent: &esast.HasParentQuery{
			ParentType: "question",
			Score:      &scTrue,
			InnerHits:  &esast.InnerHitsSpec{},
			Query:      esast.Query{MatchAll: map[string]any{}},
		},
	})
	if err != nil || qHP == nil || qHP.Ids == nil || len(qHP.Ids.Values) != 2 {
		t.Fatalf("has_parent score+inner_hits failed: err=%v qHP=%+v", err, qHP)
	}
}

func TestRound70Cov_FeaturesSec_Round56ESQLSecurityML(t *testing.T) {
	t.Parallel()
	_, h := newR70FeatSecServer(t)

	// 1. Direct unit tests for splitESQLStatsByClause & computeESQLAggregateWithSummaryR64
	if a, b := splitESQLStatsByClause(`COUNT(*) BY 'a\'b', "c\"d", ` + "`by`" + `, FUNC(x BY y)`); a != "COUNT(*)" || !strings.Contains(b, "FUNC(x BY y)") {
		t.Fatalf("splitESQLStatsByClause quoted/nested failed: a=%q b=%q", a, b)
	}
	if a, b := splitESQLStatsByClause(`COUNT(*)`); a != "COUNT(*)" || b != "" {
		t.Fatalf("splitESQLStatsByClause no BY failed: a=%q b=%q", a, b)
	}
	sumSummary := esqlIndexFieldSummaryRound63{
		ambiguousError: map[string]string{"x": "ambiguous"},
	}
	rowsAgg := []map[string]any{{"x": "10", "__raw_x": "10"}}
	if v, tn := computeESQLAggregateWithSummaryR64("SUM", "TO_INTEGER(x)", rowsAgg, map[string]string{"x": "integer"}, sumSummary); v == nil || tn == "" {
		t.Fatalf("computeESQLAggregateWithSummaryR64 ambiguous rewrite failed: v=%v tn=%s", v, tn)
	}
	if v, tn := computeESQLAggregateWithSummaryR64("SUM", "u", []map[string]any{{"u": int64(5)}}, map[string]string{"u": "unsigned_long"}, esqlIndexFieldSummaryRound63{}); v != int64(5) || tn != "unsigned_long" {
		t.Fatalf("expected unsigned_long sum=5, got %v %s", v, tn)
	}
	if v, tn := computeESQLAggregateWithSummaryR64("VALUES", "z", nil, map[string]string{}, esqlIndexFieldSummaryRound63{}); v == nil || tn != "keyword" {
		t.Fatalf("expected empty slice, keyword for empty VALUES, got %v %s", v, tn)
	}

	// 2. executeESQLQueryEngine via POST /_query
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_esql_idx",
		`{"mappings":{"properties":{"grp":{"type":"keyword"},"msg":{"type":"text","fields":{"keyword":{"type":"keyword"}}},"val":{"type":"integer"},"loc":{"type":"geo_point"}}}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_esql_idx/_doc/1?refresh=true", `{"grp":"a","msg":"hello","val":10,"loc":"10.0,20.0"}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_esql_idx/_doc/2?refresh=true", `{"grp":"b","msg":"world"}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_esql_dynfalse", `{"mappings":{"dynamic":false,"properties":{}}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_esql_dynfalse/_doc/1?refresh=true", `{"extra":"x"}`)

	for _, tc := range []struct {
		name string
		path string
		body string
		want int
	}{
		{"show_info", "/_query", `{"query":"SHOW INFO"}`, http.StatusOK},
		{"show_bad", "/_query", `{"query":"SHOW BOGUS"}`, http.StatusBadRequest},
		{"row_pos", "/_query", `{"query":"ROW a = 1, 2 + 3"}`, http.StatusOK},
		{"from_meta_keep_drop_rename_sort_csv", "/_query?format=csv&drop_null_columns=true&profile=true&keep_on_completion=false",
			`{"delimiter":";","query":"FROM r70_esql_idx METADATA _id, _version, _source, _ignored | EVAL x = val + 1 | KEEP grp, val, x, msg.keyword, _id, _version, _source, _ignored | RENAME x AS x2 | SORT val DESC NULLS FIRST, grp ASC NULLS LAST | DROP _source, _ignored | LIMIT 10"}`, http.StatusOK},
		{"from_columnar_tsv", "/_query?format=tsv&columnar=true", `{"query":"FROM r70_esql_idx | STATS cnt = COUNT(*), s = SUM(val) BY grp"}`, http.StatusOK},
		{"from_txt", "/_query?format=txt", `{"query":"FROM r70_esql_idx | STATS cnt = COUNT(*)"}`, http.StatusOK},
		{"from_dynfalse", "/_query", `{"query":"FROM r70_esql_dynfalse"}`, http.StatusOK},
		{"from_missing_idx", "/_query", `{"query":"FROM r70_no_such_esql_idx"}`, http.StatusNotFound},
		{"stats_count_distinct_src", "/_query", `{"query":"FROM r70_esql_idx METADATA _source | STATS COUNT_DISTINCT(_source)"}`, http.StatusBadRequest},
		{"stats_values_geo", "/_query", `{"query":"FROM r70_esql_idx | STATS VALUES(loc)"}`, http.StatusBadRequest},
		{"stats_unknown_col", "/_query", `{"query":"FROM r70_esql_idx | STATS SUM(unknown_col)"}`, http.StatusBadRequest},
		{"stats_unknown_by", "/_query", `{"query":"FROM r70_esql_idx | STATS COUNT(*) BY unknown_by"}`, http.StatusBadRequest},
		{"sort_unknown_at", "/_query", `{"query":"FROM r70_esql_idx | SORT @timestamp"}`, http.StatusBadRequest},
		{"sort_geo", "/_query", `{"query":"FROM r70_esql_idx | SORT loc"}`, http.StatusBadRequest},
		{"unknown_cmd", "/_query", `{"query":"FROM r70_esql_idx | BOGUSCMD x"}`, http.StatusBadRequest},
	} {
		if st, _, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, tc.path, tc.body); st != tc.want {
			t.Fatalf("ESQL %s: got %d, want %d; body=%s", tc.name, st, tc.want, raw)
		}
	}

	// 3. handleSecurityRound56 (profiles, settings, cross_cluster/api_key)
	// Profile activate variants
	if st, _, _, _ := doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/profile/_activate", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET _activate, got %d", st)
	}
	st, p1, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/profile/_activate",
		`{"grant":{"user":{"username":"r70_prof_u","roles":["r1"],"email":"p@e.com","full_name":"Prof U"}}}`)
	if st != http.StatusOK {
		t.Fatalf("profile _activate grant.user failed: %d %s", st, raw)
	}
	uid, _ := p1["uid"].(string)
	// Re-activate existing profile via top-level username
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/profile/_activate", `{"username":"r70_prof_u"}`); st != http.StatusOK {
		t.Fatalf("profile re-activate failed: %d", st)
	}
	// Profile _data (add & delete keys)
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/profile/"+uid+"/_data", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET profile _data, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/profile/"+uid+"/_data",
		`{"labels":{"env":"prod","drop":null},"data":{"k1":"v1","k2":"v2"},"application":{"k3":"v3"}}`); st != http.StatusOK {
		t.Fatalf("profile _data failed: %d", st)
	}
	// GET / HEAD profile with data filter & missing uid
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/profile/"+uid+",missing_uid?data=k1", ``); st != http.StatusOK {
		t.Fatalf("GET profile failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_security/profile/missing_uid", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 on HEAD missing profile, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_security/profile/"+uid, ``); st != http.StatusOK {
		t.Fatalf("expected 200 on HEAD profile, got %d", st)
	}
	// _disable / _enable / _has_privileges
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/profile/"+uid+"/_disable", ``); st != http.StatusOK {
		t.Fatalf("profile _disable failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/profile/"+uid+"/_has_privileges", `{"cluster":["monitor"]}`); st != http.StatusOK {
		t.Fatalf("profile _has_privileges disabled failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/profile/"+uid+"/_enable", ``); st != http.StatusOK {
		t.Fatalf("profile _enable failed: %d", st)
	}
	// Security settings PUT / GET / flat_settings / HEAD
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/settings",
		`{"security":{"index":{"number_of_replicas":"1"},"custom":"val"},"extra_key":"x"}`); st != http.StatusOK {
		t.Fatalf("PUT _security/settings failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/settings?flat_settings=true", ``); st != http.StatusOK {
		t.Fatalf("GET flat _security/settings failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/settings", ``); st != http.StatusOK {
		t.Fatalf("GET nested _security/settings failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodHead, "/_security/settings", ``); st != http.StatusOK {
		t.Fatalf("HEAD _security/settings failed: %d", st)
	}

	// 4. handleMLAnomalySubRoutes
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_ml/anomaly_detectors/_validate", ``); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _validate, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 empty _validate, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate", `{"analysis_config":{"detectors":[{"function":"count"}]}}`); st != http.StatusOK {
		t.Fatalf("expected 200 valid _validate, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate/detector", `{}`); st != http.StatusBadRequest {
		t.Fatalf("expected 400 empty detector, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_validate/detector", `{"function":"count"}`); st != http.StatusOK {
		t.Fatalf("expected 200 valid detector, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/_estimate_model_memory", `{}`); st != http.StatusOK {
		t.Fatalf("expected 200 _estimate_model_memory, got %d", st)
	}

	// Create + open ML job
	if st, _, _, raw := doR70FeatSecHTTP(t, h, http.MethodPut, "/_ml/anomaly_detectors/r70_mlj",
		`{"analysis_config":{"bucket_span":"1h","detectors":[{"function":"count"}]},"data_description":{"time_field":"@timestamp"}}`); st != http.StatusOK {
		t.Fatalf("create ML job failed: %d %s", st, raw)
	}
	// _data on closed job -> 409
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/_data", `{"@timestamp":1700000000000}`); st != http.StatusConflict {
		t.Fatalf("expected 409 _data on closed job, got %d", st)
	}
	doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/_open", ``)
	// _data on opened job -> 200 (creates bucket & snapshot "1")
	if st, _, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/_data", `{"@timestamp":1700000000000,"v":1}`); st != http.StatusOK {
		t.Fatalf("POST _data failed: %d %s", st, raw)
	}
	// _forecast create & delete
	st, fcResp, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/_forecast", `{}`)
	if st != http.StatusOK {
		t.Fatalf("POST _forecast failed: %d %s", st, raw)
	}
	fcID, _ := fcResp["forecast_id"].(string)
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/r70_mlj/_forecast/missing_fc", ``); st != http.StatusNotFound {
		t.Fatalf("expected 404 delete missing forecast, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/r70_mlj/_forecast/missing_fc?allow_no_forecasts=true", ``); st != http.StatusOK {
		t.Fatalf("expected 200 delete missing forecast allow_no_forecasts, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodDelete, "/_ml/anomaly_detectors/r70_mlj/_forecast/"+fcID, ``); st != http.StatusOK {
		t.Fatalf("DELETE forecast failed: %d", st)
	}
	// results subroutes
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodGet, "/_ml/anomaly_detectors/r70_mlj/results/buckets", ``, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/r70_mlj/results/buckets/1700000000000", ``, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/r70_mlj/results/buckets/999", ``, http.StatusNotFound},
		{http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/results/overall_buckets", `{}`, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/r70_mlj/results/records", ``, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/r70_mlj/results/categories", ``, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/r70_mlj/results/categories/1", ``, http.StatusNotFound},
		{http.MethodGet, "/_ml/anomaly_detectors/r70_mlj/results/influencers", ``, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/r70_mlj/results/bogus", ``, http.StatusNotFound},
	} {
		if st, _, _, raw = doR70FeatSecHTTP(t, h, tc.method, tc.path, tc.body); st != tc.want {
			t.Fatalf("ML results %s %s: got %d, want %d; %s", tc.method, tc.path, st, tc.want, raw)
		}
	}
	// model_snapshots subroutes
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/model_snapshots", `{}`, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/r70_mlj/model_snapshots/1/_upgrade/_stats", ``, http.StatusOK},
		{http.MethodHead, "/_ml/anomaly_detectors/r70_mlj/model_snapshots/1/_upgrade/_stats", ``, http.StatusOK},
		{http.MethodHead, "/_ml/anomaly_detectors/r70_mlj/model_snapshots/99/_upgrade/_stats", ``, http.StatusNotFound},
		{http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/model_snapshots/1/_update", `{"description":"upd","retain":true}`, http.StatusOK},
		{http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/model_snapshots/1/_revert", `{}`, http.StatusOK},
		{http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/model_snapshots/1/_upgrade", `{}`, http.StatusOK},
		{http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/model_snapshots/1/_bogus", `{}`, http.StatusNotFound},
		{http.MethodDelete, "/_ml/anomaly_detectors/r70_mlj/model_snapshots/99", ``, http.StatusNotFound},
		{http.MethodDelete, "/_ml/anomaly_detectors/r70_mlj/model_snapshots/1", ``, http.StatusOK},
		{http.MethodDelete, "/_ml/anomaly_detectors/r70_mlj/_delete_expired_data", `{}`, http.StatusOK},
		{http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/_reset", ``, http.StatusConflict},
		{http.MethodPost, "/_ml/anomaly_detectors/r70_mlj/_reset?force=true", ``, http.StatusOK},
	} {
		if st, _, _, raw = doR70FeatSecHTTP(t, h, tc.method, tc.path, tc.body); st != tc.want {
			t.Fatalf("ML snap %s %s: got %d, want %d; %s", tc.method, tc.path, st, tc.want, raw)
		}
	}

	// Cross-cluster API key (create admin + low-priv user first, then test validation, 403, create & update)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/user/r70_cc_admin", `{"password":"Admin1!","roles":["superuser"]}`)
	ccAdminHdr := r70BasicHdr("r70_cc_admin", "Admin1!")
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/role/r70_cc_mon", `{"cluster":["monitor"]}`, ccAdminHdr)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/user/r70_cc_low", `{"password":"Low1!","roles":["r70_cc_mon"]}`, ccAdminHdr)
	ccLowHdr := r70BasicHdr("r70_cc_low", "Low1!")
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"access":{}}`, ccAdminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 missing name, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1"}`, ccAdminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 missing access, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key", `{"name":"cc1","access":{"search":[{"names":["*"]}]},"expiration":"bad"}`, ccAdminHdr); st != http.StatusBadRequest {
		t.Fatalf("expected 400 bad expiration, got %d", st)
	}
	st, ccResp, _, raw := doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key",
		`{"name":"cc1","access":{"search":[{"names":["logs-*"]}]},"expiration":"1d"}`, ccAdminHdr)
	if st != http.StatusOK {
		t.Fatalf("create cross_cluster api_key failed: %d %s", st, raw)
	}
	ccID, _ := ccResp["id"].(string)
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPost, "/_security/cross_cluster/api_key",
		`{"name":"cc_unauth","access":{"search":[{"names":["*"]}]}}`, ccLowHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 creating cross_cluster api_key as non-admin, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+ccID,
		`{"access":{"search":[{"names":["*"]}]},"metadata":{"m":1}}`, ccLowHdr); st != http.StatusForbidden {
		t.Fatalf("expected 403 updating cross_cluster api_key as non-admin, got %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodPut, "/_security/cross_cluster/api_key/"+ccID,
		`{"access":{"search":[{"names":["*"]}]},"metadata":{"m":1},"expiration":"2d"}`, ccAdminHdr); st != http.StatusOK {
		t.Fatalf("update cross_cluster api_key failed: %d", st)
	}
	if st, _, _, _ = doR70FeatSecHTTP(t, h, http.MethodGet, "/_security/cross_cluster/api_key/"+ccID, ``, ccAdminHdr); st != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET cross_cluster api_key, got %d", st)
	}
}

func TestRound70Cov_FeaturesSec_AdditionalFeaturesAndAdmin(t *testing.T) {
	t.Parallel()
	_, h := newR70FeatSecServer(t)

	// Setup source index & data stream
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_add_src",
		`{"settings":{"number_of_shards":1,"number_of_replicas":0,"number_of_routing_shards":4},"mappings":{"properties":{"kw":{"type":"keyword"},"txt":{"type":"text"},"ver":{"type":"version"}}}}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/r70_add_src/_doc/1?refresh=true", `{"kw":"alpha","txt":"hello","ver":"1.2.3"}`)
	doR70FeatSecHTTP(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"r70_add_src","alias":"r70_add_al"}}]}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_index_template/r70_add_ds_tpl", `{"index_patterns":["r70_add_ds*"],"data_stream":{},"priority":500}`)
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_data_stream/r70_add_ds1", ``)

	// 1. handleResizeOrCloneIndex (_clone / _split / _shrink)
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodGet, "/r70_add_src/_clone/r70_add_c1", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/r70_add_src/_clone/r70_add_c1?copy_settings=false", ``, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_clone/r70_add_c1?copy_settings=bad", ``, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_clone/BAD_UPPER", ``, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_clone/r70_add_c1", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_ds1/_clone/r70_add_c1", ``, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_clone/r70_add_al", ``, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_clone/r70_add_c1", `{"aliases":{"r70_add_src":{}}}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_split/r70_add_s1", `{"settings":{"index.number_of_routing_shards":8}}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_split/r70_add_s1", `{"settings":{"index.number_of_shards":3}}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_clone/r70_add_c1?copy_settings=true", `{"settings":{"index.number_of_replicas":0}}`, http.StatusOK},
	} {
		if st, _, _, raw := doR70FeatSecHTTP(t, h, tc.method, tc.path, tc.body); st != tc.want {
			t.Fatalf("ResizeOrClone %s %s: got %d, want %d; %s", tc.method, tc.path, st, tc.want, raw)
		}
	}

	// 2. handleTermsEnum
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodDelete, "/r70_add_src/_terms_enum", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/r70_add_src/_terms_enum?timeout=bad", `{"field":"kw"}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_terms_enum?timeout=5m", `{"field":"kw"}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_terms_enum", `{"unknown_k":1}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_terms_enum", `{"field":"kw","timeout":123}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_terms_enum", `{"field":"kw","timeout":"5m"}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_terms_enum", `{"field":"kw","size":0}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_terms_enum", `{"field":"kw","size":999999}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_terms_enum", `{"field":"txt"}`, http.StatusBadRequest},
		{http.MethodPost, "/r70_add_src/_terms_enum", `{"field":"ver"}`, http.StatusOK},
		{http.MethodPost, "/r70_add_src/_terms_enum", `{"field":"kw","string":"a","case_insensitive":true}`, http.StatusOK},
	} {
		if st, _, _, raw := doR70FeatSecHTTP(t, h, tc.method, tc.path, tc.body); st != tc.want {
			t.Fatalf("TermsEnum %s %s: got %d, want %d; %s", tc.method, tc.path, st, tc.want, raw)
		}
	}

	// 3. handleSLMPolicy
	doR70FeatSecHTTP(t, h, http.MethodPut, "/_snapshot/r70_slm_repo", `{"type":"fs","settings":{"location":"/tmp/r70_slm"}}`)
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPut, "/_slm/policy/", `{}`, http.StatusBadRequest},
		{http.MethodPut, "/_slm/policy/p1", `{bad`, http.StatusBadRequest},
		{http.MethodPut, "/_slm/policy/p1", ``, http.StatusBadRequest},
		{http.MethodPut, "/_slm/policy/p1", `{"name":"s","repository":"r70_slm_repo"}`, http.StatusBadRequest},
		{http.MethodPut, "/_slm/policy/p1", `{"schedule":"0 0 * * * ?","repository":"r70_slm_repo"}`, http.StatusBadRequest},
		{http.MethodPut, "/_slm/policy/p1", `{"schedule":"0 0 * * * ?","name":"s"}`, http.StatusBadRequest},
		{http.MethodPut, "/_slm/policy/p1", `{"schedule":"0 0 * * * ?","name":"s","repository":"missing_repo"}`, http.StatusNotFound},
		{http.MethodPut, "/_slm/policy/p1", `{"schedule":"0 0 * * * ?","name":"s-<now>","repository":"r70_slm_repo"}`, http.StatusOK},
		{http.MethodPut, "/_slm/policy/p1", `{"schedule":"0 0 * * * ?","name":"s-<now>","repository":"r70_slm_repo"}`, http.StatusOK},
		{http.MethodHead, "/_slm/policy/missing_pol", ``, http.StatusNotFound},
		{http.MethodGet, "/_slm/policy/missing_pol", ``, http.StatusNotFound},
		{http.MethodHead, "/_slm/policy/p1", ``, http.StatusOK},
		{http.MethodGet, "/_slm/policy/p1", ``, http.StatusOK},
		{http.MethodDelete, "/_slm/policy/", ``, http.StatusBadRequest},
		{http.MethodDelete, "/_slm/policy/missing_pol", ``, http.StatusNotFound},
		{http.MethodDelete, "/_slm/policy/p*", ``, http.StatusOK},
		{http.MethodPatch, "/_slm/policy/p1", ``, http.StatusMethodNotAllowed},
	} {
		if st, _, _, raw := doR70FeatSecHTTP(t, h, tc.method, tc.path, tc.body); st != tc.want {
			t.Fatalf("SLMPolicy %s %s: got %d, want %d; %s", tc.method, tc.path, st, tc.want, raw)
		}
	}

	// 4. handleMLFilters
	for _, tc := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodPut, "/_ml/filters", `{}`, http.StatusBadRequest},
		{http.MethodPut, "/_ml/filters/f1", `{"items":["a","b"],"description":"d1"}`, http.StatusOK},
		{http.MethodGet, "/_ml/filters/f1/_update", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_ml/filters/missing_f/_update", `{"add_items":["c"]}`, http.StatusNotFound},
		{http.MethodPost, "/_ml/filters/f1/_update", `{"add_items":["c"],"remove_items":["a"],"description":"d2"}`, http.StatusOK},
		{http.MethodHead, "/_ml/filters/missing_f", ``, http.StatusNotFound},
		{http.MethodGet, "/_ml/filters/missing_f", ``, http.StatusNotFound},
		{http.MethodHead, "/_ml/filters/f1", ``, http.StatusOK},
		{http.MethodGet, "/_ml/filters/f*", ``, http.StatusOK},
		{http.MethodDelete, "/_ml/filters", ``, http.StatusBadRequest},
		{http.MethodDelete, "/_ml/filters/missing_f", ``, http.StatusNotFound},
		{http.MethodDelete, "/_ml/filters/f1", ``, http.StatusOK},
		{http.MethodPatch, "/_ml/filters/f1", ``, http.StatusMethodNotAllowed},
	} {
		if st, _, _, raw := doR70FeatSecHTTP(t, h, tc.method, tc.path, tc.body); st != tc.want {
			t.Fatalf("MLFilters %s %s: got %d, want %d; %s", tc.method, tc.path, st, tc.want, raw)
		}
	}
}

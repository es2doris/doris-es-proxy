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
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound89CovTopupA_ESQLEQLAndRuleSort(t *testing.T) {
	t.Parallel()

	t.Run("floor_ceil_to_unsigned_long_branches", func(t *testing.T) {
		t.Parallel()

		if v, ok := evalESQLFuncRound57("FLOOR", []any{math.NaN()}); !ok || v != nil {
			t.Fatalf("FLOOR(NaN) = (%#v, %v), want (nil, true)", v, ok)
		}
		if v, ok := evalESQLFuncRound57("FLOOR", []any{math.Inf(1)}); !ok || v != nil {
			t.Fatalf("FLOOR(+Inf) = (%#v, %v), want (nil, true)", v, ok)
		}
		if v, ok := evalESQLFuncRound57("CEIL", []any{float64(1e30)}); !ok || v != float64(1e30) {
			t.Fatalf("CEIL(1e30) = (%#v, %v), want (1e30, true)", v, ok)
		}

		if v, ok := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{uint64(42)}); !ok || v != int64(42) {
			t.Fatalf("TO_UNSIGNED_LONG(uint64(42)) = (%#v, %v), want int64(42)", v, ok)
		}
		big := uint64(math.MaxInt64) + 5
		if v, ok := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{big}); !ok || v != big {
			t.Fatalf("TO_UNSIGNED_LONG(big uint64) = (%#v, %v), want %d", v, ok, big)
		}
		if v, ok := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{json.Number("-1")}); !ok || v != nil {
			t.Fatalf("TO_UNSIGNED_LONG(json.Number(-1)) = (%#v, %v), want nil", v, ok)
		}
		if v, ok := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{json.Number("42")}); !ok || v != int64(42) {
			t.Fatalf("TO_UNSIGNED_LONG(json.Number(42)) = (%#v, %v), want int64(42)", v, ok)
		}
		if v, ok := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{json.Number("18446744073709551615")}); !ok || v != uint64(math.MaxUint64) {
			t.Fatalf("TO_UNSIGNED_LONG(max uint64 json.Number) = (%#v, %v), want MaxUint64", v, ok)
		}
		if v, ok := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{json.Number("notanumber")}); !ok || v != nil {
			t.Fatalf("TO_UNSIGNED_LONG(invalid json.Number) = (%#v, %v), want nil", v, ok)
		}
		if v, ok := evalESQLFuncRound57("TO_UNSIGNED_LONG", []any{int64(-5)}); !ok || v != nil {
			t.Fatalf("TO_UNSIGNED_LONG(-5) = (%#v, %v), want nil", v, ok)
		}
	})

	t.Run("eql_sequence_with_runs_errors", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name string
			q    string
		}{
			{"missing_eq", "sequence [any where true] with runs 2 [any where true]"},
			{"non_number", "sequence [any where true] with runs=abc [any where true]"},
			{"out_of_range", "sequence [any where true] with runs=0 [any where true]"},
			{"absent_with_runs", "sequence [any where true] ![any where false] with runs=2"},
		}
		for _, tc := range cases {
			toks, err := tokenizeEQL(tc.q)
			if err != nil {
				t.Fatalf("%s: unexpected tokenize error: %v", tc.name, err)
			}
			p := &eqlParser{toks: toks}
			if _, err := p.parseQuery(); err == nil {
				t.Fatalf("%s: expected parse error for %q", tc.name, tc.q)
			}
		}
	})

	t.Run("rule_sort_missing_and_mixed_int_strings", func(t *testing.T) {
		t.Parallel()

		sortsFirst := esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "v", Missing: "_first"}}}
		sortsLast := esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "v"}}}
		if got := compareRuleSortAfterR84([]any{1}, []any{nil}, sortsFirst); got != 1 {
			t.Fatalf("rv=nil missing=_first got %d, want 1", got)
		}
		if got := compareRuleSortAfterR84([]any{1}, []any{nil}, sortsLast); got != -1 {
			t.Fatalf("rv=nil missing=_last got %d, want -1", got)
		}
		if got := compareRuleSortAfterR84([]any{"2"}, []any{"10"}, sortsLast); got != -1 {
			t.Fatalf("string 2 vs 10 got %d, want -1", got)
		}
		if got := compareRuleSortAfterR84([]any{"10"}, []any{"2"}, sortsLast); got != 1 {
			t.Fatalf("string 10 vs 2 got %d, want 1", got)
		}
		if got := compareRuleSortAfterR84([]any{"2"}, []any{int64(10)}, sortsLast); got != -1 {
			t.Fatalf("string 2 vs int64(10) got %d, want -1", got)
		}
		if got := compareRuleSortAfterR84([]any{"10"}, []any{int64(2)}, sortsLast); got != 1 {
			t.Fatalf("string 10 vs int64(2) got %d, want 1", got)
		}
		if got := compareRuleSortAfterR84([]any{int64(2)}, []any{"10"}, sortsLast); got != -1 {
			t.Fatalf("int64(2) vs string 10 got %d, want -1", got)
		}
		if got := compareRuleSortAfterR84([]any{int64(10)}, []any{"2"}, sortsLast); got != 1 {
			t.Fatalf("int64(10) vs string 2 got %d, want 1", got)
		}
	})

	t.Run("ppl_fillnull_signed_value", func(t *testing.T) {
		t.Parallel()

		got, err := translatePPLFillNullStageR75("with - 1 in a, b")
		if err != nil {
			t.Fatalf("translatePPLFillNullStageR75 failed: %v", err)
		}
		if !strings.Contains(got, "-1") {
			t.Fatalf("expected signed literal -1 in %q", got)
		}
	})

	t.Run("esql_dedup_zero_count", func(t *testing.T) {
		t.Parallel()

		srv, h := r89NewAuthServer(t)
		_ = srv
		_, _ = r89Req(t, h, http.MethodPut, "/r89_dedup", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, "elastic", "AdminPass1!", nil)
		code, body := r89Req(t, h, http.MethodPost, "/_query", `{"query":"FROM r89_dedup | DEDUP 0 msg"}`, "elastic", "AdminPass1!", nil)
		if code != http.StatusBadRequest || !strings.Contains(body, "DEDUP") {
			t.Fatalf("expected 400 DEDUP count error, got %d %s", code, body)
		}
	})
}

func TestRound89CovTopupA_IngestAppendAndMarshal(t *testing.T) {
	t.Parallel()

	t.Run("append_scalar_keys_and_nonscalar_dedup", func(t *testing.T) {
		t.Parallel()

		srv, _ := r89NewAuthServer(t)
		doc := map[string]any{
			"tags": []any{
				true,
				false,
				int(1),
				int64(2),
				float64(3.5),
				nil,
				map[string]any{"k": "v"},
			},
		}
		steps := 0
		proc := map[string]any{
			"append": map[string]any{
				"field":            "tags",
				"allow_duplicates": false,
				"value": []any{
					true,
					false,
					int(1),
					int64(2),
					float64(3.5),
					nil,
					map[string]any{"k": "v"},
					map[string]any{"k": "new"},
				},
			},
		}
		_, _, _, _, _, err := executeSingleIngestProcessorBudgetedR81(srv, doc, proc, 0, nil, &steps)
		if err != nil {
			t.Fatalf("unexpected append error: %v", err)
		}
		got := doc["tags"].([]any)
		if len(got) != 8 {
			t.Fatalf("expected 8 unique tags after append, got %d: %#v", len(got), got)
		}

		// Exceed maxIngestProcessorStepsR81 while checking non-scalar duplicates.
		stepsOver := maxIngestProcessorStepsR81
		doc2 := map[string]any{
			"tags": []any{map[string]any{"a": 1}},
		}
		proc2 := map[string]any{
			"append": map[string]any{
				"field":            "tags",
				"allow_duplicates": false,
				"value":            []any{map[string]any{"a": 2}},
			},
		}
		_, _, _, _, _, err = executeSingleIngestProcessorBudgetedR81(srv, doc2, proc2, 0, nil, &stepsOver)
		if err == nil || !strings.Contains(err.Error(), "exceeds max") {
			t.Fatalf("expected step budget exceeded error, got %v", err)
		}
	})

	t.Run("marshal_ingest_doc_bounded_encode_error", func(t *testing.T) {
		t.Parallel()

		if _, err := marshalIngestDocBoundedR89(map[string]any{"bad": make(chan int)}); err == nil {
			t.Fatal("expected encode error for channel value")
		}
	})
}

func TestRound89CovTopupA_StreamLoadBackoffPollBranches(t *testing.T) {
	t.Parallel()

	newSL := func(rt round63RoundTripFunc) *StreamLoadClient {
		sl := NewStreamLoadClient(StreamLoadConfig{
			FEHTTPEndpoint: "http://127.0.0.1:8030",
			User:           "root",
			Password:       "pass",
			Database:       "es_compat",
			Timeout:        2 * time.Second,
			MaxRetries:     1,
			BaseBackoff:    time.Millisecond,
			MaxBackoff:     2 * time.Millisecond,
		})
		sl.httpClient.Transport = rt
		if sl.errHTTPClient != nil {
			sl.errHTTPClient.Transport = rt
		}
		return sl
	}

	t.Run("backoff_visible_success", func(t *testing.T) {
		t.Parallel()
		var polls atomic.Int32
		sl := newSL(func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Path, "get_load_state") {
				if polls.Add(1) == 1 {
					return newRound63JSONResponse(req, http.StatusNotFound, nil, `{}`), nil
				}
				return newRound63JSONResponse(req, http.StatusOK, nil, `{"code":0,"state":"VISIBLE"}`), nil
			}
			return newRound63JSONResponse(req, http.StatusOK, nil, `{"Status":"Publish Timeout","NumberFilteredRows":0}`), nil
		})
		if err := sl.loadSingleNDJSONBatchWithOptions(t.Context(), "tbl_r89", []byte("{\"id\":\"1\"}\n"), true, StreamLoadOptions{}); err != nil {
			t.Fatalf("expected nil on backoff VISIBLE, got %v", err)
		}
	})

	t.Run("backoff_visible_filtered_rows", func(t *testing.T) {
		t.Parallel()
		var polls atomic.Int32
		sl := newSL(func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Path, "_load_error_log") {
				return newRound63JSONResponse(req, http.StatusOK, nil, `bad row detail`), nil
			}
			if strings.Contains(req.URL.Path, "get_load_state") {
				if polls.Add(1) == 1 {
					return newRound63JSONResponse(req, http.StatusNotFound, nil, `{}`), nil
				}
				return newRound63JSONResponse(req, http.StatusOK, nil, `{"code":0,"state":"VISIBLE"}`), nil
			}
			return newRound63JSONResponse(req, http.StatusOK, nil, `{"Status":"Publish Timeout","Message":"filtered","NumberFilteredRows":1,"NumberTotalRows":2,"ErrorURL":"http://127.0.0.1:8030/api/_load_error_log?file=e1"}`), nil
		})
		err := sl.loadSingleNDJSONBatchWithOptions(t.Context(), "tbl_r89", []byte("{\"id\":\"1\"}\n"), true, StreamLoadOptions{})
		if err == nil || !strings.Contains(err.Error(), "filtered 1/2 rows") {
			t.Fatalf("expected filtered rows error, got %v", err)
		}
	})

	t.Run("backoff_aborted_retries_and_succeeds", func(t *testing.T) {
		t.Parallel()
		var loads, polls atomic.Int32
		sl := newSL(func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Path, "get_load_state") {
				if polls.Add(1) == 1 {
					return newRound63JSONResponse(req, http.StatusNotFound, nil, `{}`), nil
				}
				return newRound63JSONResponse(req, http.StatusOK, nil, `{"code":0,"state":"ABORTED"}`), nil
			}
			if loads.Add(1) == 1 {
				return newRound63JSONResponse(req, http.StatusOK, nil, `{"Status":"Publish Timeout","Message":"timeout"}`), nil
			}
			return newRound63JSONResponse(req, http.StatusOK, nil, `{"Status":"Success"}`), nil
		})
		if err := sl.loadSingleNDJSONBatchWithOptions(t.Context(), "tbl_r89", []byte("{\"id\":\"1\"}\n"), true, StreamLoadOptions{}); err != nil {
			t.Fatalf("expected retry after backoff ABORTED to succeed, got %v", err)
		}
	})

	t.Run("backoff_empty_poll_empty_msg", func(t *testing.T) {
		t.Parallel()
		sl := newSL(func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Path, "get_load_state") {
				return newRound63JSONResponse(req, http.StatusNotFound, nil, `{}`), nil
			}
			return newRound63JSONResponse(req, http.StatusOK, nil, `{"Status":"Publish Timeout"}`), nil
		})
		err := sl.loadSingleNDJSONBatchWithOptions(t.Context(), "tbl_r89", []byte("{\"id\":\"1\"}\n"), true, StreamLoadOptions{})
		if err == nil || !strings.Contains(err.Error(), "Publish Timeout") {
			t.Fatalf("expected publish timeout error with raw body fallback, got %v", err)
		}
	})
}

func TestRound89CovTopupA_RBACSnapshotsSLMTransformsMLAndAdmin(t *testing.T) {
	t.Parallel()

	srv, h := r89NewAuthServer(t)
	_, _ = r89Req(t, h, http.MethodPut, "/r89_pub", `{"mappings":{"properties":{"msg":{"type":"text"},"loc":{"type":"geo_point"}}}}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPut, "/r89_sec", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/r89_pub/_doc/1?refresh=true", `{"msg":"hi","loc":{"lat":1,"lon":2}}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/r89_sec/_doc/1?refresh=true", `{"msg":"secret"}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPut, "/_snapshot/r89_repo", `{"type":"fs","settings":{"location":"/tmp/r89_topup_repo"}}`, "elastic", "AdminPass1!", nil)

	// Admin snapshots for r89_pub and r89_sec.
	if code, body := r89Req(t, h, http.MethodPut, "/_snapshot/r89_repo/snap_pub?wait_for_completion=true", `{"indices":"r89_pub","include_global_state":true}`, "elastic", "AdminPass1!", nil); code != http.StatusOK {
		t.Fatalf("snap_pub failed: %d %s", code, body)
	}
	if code, body := r89Req(t, h, http.MethodPut, "/_snapshot/r89_repo/snap_sec?wait_for_completion=true", `{"indices":"r89_sec"}`, "elastic", "AdminPass1!", nil); code != http.StatusOK {
		t.Fatalf("snap_sec failed: %d %s", code, body)
	}

	// Roles and users.
	_, _ = r89Req(t, h, http.MethodPut, "/_security/role/r89_snap_dls", `{
		"cluster":["manage_snapshot","manage_slm"],
		"indices":[{"names":["r89_pub"],"privileges":["read","manage"],"query":{"match_all":{}}}]
	}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/_security/user/r89_snap_dls_u", `{"password":"UserPass1!","roles":["r89_snap_dls"]}`, "elastic", "AdminPass1!", nil)

	_, _ = r89Req(t, h, http.MethodPut, "/_security/role/r89_snap_pub", `{
		"cluster":["manage_snapshot","manage_slm"],
		"indices":[{"names":["r89_pub"],"privileges":["read","manage"]},{"names":["r89_pub_dst"],"privileges":["create_index","manage"]}]
	}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/_security/user/r89_snap_pub_u", `{"password":"UserPass1!","roles":["r89_snap_pub"]}`, "elastic", "AdminPass1!", nil)

	_, _ = r89Req(t, h, http.MethodPut, "/_security/role/r89_tr_nodel", `{
		"cluster":["manage_transform"],
		"indices":[{"names":["r89_pub"],"privileges":["read"]},{"names":["r89_pub_dst"],"privileges":["read","write","index"]}]
	}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/_security/user/r89_tr_nodel_u", `{"password":"UserPass1!","roles":["r89_tr_nodel"]}`, "elastic", "AdminPass1!", nil)

	_, _ = r89Req(t, h, http.MethodPut, "/_security/role/r89_ingest_only", `{
		"cluster":["manage_ingest_pipelines"],
		"indices":[{"names":["r89_pub"],"privileges":["write","index"]}]
	}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/_security/user/r89_ingest_u", `{"password":"UserPass1!","roles":["r89_ingest_only"]}`, "elastic", "AdminPass1!", nil)

	_, _ = r89Req(t, h, http.MethodPut, "/_security/role/r89_sec_mgr", `{
		"cluster":["manage_security"]
	}`, "elastic", "AdminPass1!", nil)
	_, _ = r89Req(t, h, http.MethodPost, "/_security/user/r89_sec_mgr_u", `{"password":"UserPass1!","roles":["r89_sec_mgr"]}`, "elastic", "AdminPass1!", nil)

	t.Run("snapshot_dls_global_mount_restore_and_limits", func(t *testing.T) {
		t.Parallel()

		// Snapshot create with active DLS -> 403.
		if code, body := r89Req(t, h, http.MethodPut, "/_snapshot/r89_repo/snap_dls_try?wait_for_completion=true", `{"indices":"r89_pub"}`, "r89_snap_dls_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for snapshot create with DLS, got %d %s", code, body)
		}
		// Snapshot create with include_global_state=true by non-cluster-manage user strips global state -> 200.
		if code, body := r89Req(t, h, http.MethodPut, "/_snapshot/r89_repo/snap_pub_noglob?wait_for_completion=true", `{"indices":"r89_pub","include_global_state":true}`, "r89_snap_pub_u", "UserPass1!", nil); code != http.StatusOK {
			t.Fatalf("expected 200 for snapshot create stripping global state, got %d %s", code, body)
		}
		// Mount unauthorized source index -> 403.
		if code, body := r89Req(t, h, http.MethodPost, "/_snapshot/r89_repo/snap_sec/_mount", `{"index":"r89_sec","renamed_index":"r89_pub_dst"}`, "r89_snap_pub_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for _mount unauthorized source, got %d %s", code, body)
		}
		// Mount unauthorized target index -> 403.
		if code, body := r89Req(t, h, http.MethodPost, "/_snapshot/r89_repo/snap_pub/_mount", `{"index":"r89_pub","renamed_index":"r89_sec_mnt"}`, "r89_snap_pub_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for _mount unauthorized target, got %d %s", code, body)
		}
		// Restore unauthorized target index -> 403.
		if code, body := r89Req(t, h, http.MethodPost, "/_snapshot/r89_repo/snap_pub/_restore", `{"indices":"r89_pub","rename_pattern":"r89_pub","rename_replacement":"r89_sec_rst"}`, "r89_snap_pub_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for _restore unauthorized target, got %d %s", code, body)
		}
		// Restore with include_global_state=true by non-cluster-manage user -> 403.
		if code, body := r89Req(t, h, http.MethodPost, "/_snapshot/r89_repo/snap_pub/_restore", `{"indices":"r89_pub","rename_pattern":"r89_pub","rename_replacement":"r89_pub_dst","include_global_state":true}`, "r89_snap_pub_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for _restore include_global_state without manage cluster priv, got %d %s", code, body)
		}
	})

	t.Run("snapshot_restore_global_state_store_limits", func(t *testing.T) {
		t.Parallel()

		s2, h2 := r89NewAuthServer(t)
		_, _ = r89Req(t, h2, http.MethodPut, "/r89_gl_src", `{"mappings":{"properties":{"msg":{"type":"text"}}}}`, "elastic", "AdminPass1!", nil)
		_, _ = r89Req(t, h2, http.MethodPut, "/_snapshot/r89_gl_repo", `{"type":"fs","settings":{"location":"/tmp/r89_gl_repo"}}`, "elastic", "AdminPass1!", nil)
		_, _ = r89Req(t, h2, http.MethodPut, "/_snapshot/r89_gl_repo/snap_gl?wait_for_completion=true", `{"indices":"r89_gl_src","include_global_state":true}`, "elastic", "AdminPass1!", nil)

		s2.mu.Lock()
		snapRef := s2.snapshots["r89_gl_repo"]["snap_gl"]
		snapRef["__pipelines"] = map[string]any{"r89_new_p": map[string]any{"processors": []any{}}}
		snapRef["__component_templates"] = map[string]any{"r89_new_ct": map[string]any{"template": map[string]any{}}}
		snapRef["__scripts"] = map[string]any{"r89_new_sc": map[string]any{"script": map[string]any{"source": "1"}}}
		s2.pipelines = make(map[string]map[string]any, maxAdminStoreEntriesR67)
		s2.componentTemplates = make(map[string]map[string]any, maxAdminStoreEntriesR67)
		s2.scripts = make(map[string]map[string]any, maxAdminStoreEntriesR67)
		for i := 0; i < maxAdminStoreEntriesR67; i++ {
			k := fmt.Sprintf("fill_%d", i)
			s2.pipelines[k] = map[string]any{}
			s2.componentTemplates[k] = map[string]any{}
			s2.scripts[k] = map[string]any{}
		}
		s2.mu.Unlock()

		code, body := r89Req(t, h2, http.MethodPost, "/_snapshot/r89_gl_repo/snap_gl/_restore", `{"indices":"r89_gl_src","rename_pattern":"r89_gl_src","rename_replacement":"r89_gl_dst","include_global_state":true}`, "elastic", "AdminPass1!", nil)
		if code != http.StatusOK {
			t.Fatalf("expected 200 restoring with capped global stores, got %d %s", code, body)
		}
		s2.mu.Lock()
		_, hasNewP := s2.pipelines["r89_new_p"]
		_, hasNewCT := s2.componentTemplates["r89_new_ct"]
		_, hasNewSC := s2.scripts["r89_new_sc"]
		s2.mu.Unlock()
		if hasNewP || hasNewCT || hasNewSC {
			t.Fatalf("expected store caps to skip new entries: p=%v ct=%v sc=%v", hasNewP, hasNewCT, hasNewSC)
		}
	})

	t.Run("slm_execute_and_simulate_ingest_rbac", func(t *testing.T) {
		t.Parallel()

		_, _ = r89Req(t, h, http.MethodPut, "/_slm/policy/r89_slm_sec", `{"name":"<slm-sec>","schedule":"0 30 1 * * ?","repository":"r89_repo","config":{"indices":["r89_sec"]}}`, "elastic", "AdminPass1!", nil)
		_, _ = r89Req(t, h, http.MethodPut, "/_slm/policy/r89_slm_pub", `{"name":"<slm-pub>","schedule":"0 30 1 * * ?","repository":"r89_repo","config":{"indices":["r89_pub"],"include_global_state":true}}`, "elastic", "AdminPass1!", nil)

		if code, body := r89Req(t, h, http.MethodPost, "/_slm/policy/r89_slm_sec/_execute", "", "r89_snap_pub_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for SLM execute unauthorized index, got %d %s", code, body)
		}
		if code, body := r89Req(t, h, http.MethodPost, "/_slm/policy/r89_slm_pub/_execute", "", "r89_snap_dls_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for SLM execute with DLS, got %d %s", code, body)
		}
		if code, body := r89Req(t, h, http.MethodPost, "/_slm/policy/r89_slm_pub/_execute", "", "r89_snap_pub_u", "UserPass1!", nil); code != http.StatusOK {
			t.Fatalf("expected 200 for SLM execute stripping global state, got %d %s", code, body)
		}
		// /{index}/_ingest/_simulate allowed for manage_ingest_pipelines, denied for unauthorized doc _index.
		if code, body := r89Req(t, h, http.MethodPost, "/r89_pub/_ingest/_simulate", `{"pipeline":{"processors":[{"set":{"field":"x","value":1}}]},"docs":[{"_index":"r89_pub","_source":{"msg":"ok"}}]}`, "r89_ingest_u", "UserPass1!", nil); code != http.StatusOK {
			t.Fatalf("expected 200 for ingest_u on r89_pub/_ingest/_simulate, got %d %s", code, body)
		}
		if code, body := r89Req(t, h, http.MethodPost, "/_ingest/_simulate", `{"pipeline":{"processors":[{"set":{"field":"x","value":1}}]},"docs":[{"_index":"r89_sec","_source":{"msg":"no"}}]}`, "r89_ingest_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for ingest_u simulating doc into r89_sec, got %d %s", code, body)
		}
	})

	t.Run("transform_reset_synonyms_and_query_rules_caps", func(t *testing.T) {
		t.Parallel()

		if code, body := r89Req(t, h, http.MethodPut, "/_transform/r89_tr_sec", `{"source":{"index":"r89_sec"},"dest":{"index":"r89_pub_dst"},"pivot":{"group_by":{"msg":{"terms":{"field":"msg.keyword"}}},"aggregations":{"c":{"value_count":{"field":"msg.keyword"}}}}}`, "elastic", "AdminPass1!", nil); code != http.StatusOK {
			t.Fatalf("create r89_tr_sec failed: %d %s", code, body)
		}
		if code, body := r89Req(t, h, http.MethodPut, "/_transform/r89_tr_nodel", `{"source":{"index":"r89_pub"},"dest":{"index":"r89_pub_dst"},"pivot":{"group_by":{"msg":{"terms":{"field":"msg.keyword"}}},"aggregations":{"c":{"value_count":{"field":"msg.keyword"}}}}}`, "elastic", "AdminPass1!", nil); code != http.StatusOK {
			t.Fatalf("create r89_tr_nodel failed: %d %s", code, body)
		}
		if code, body := r89Req(t, h, http.MethodPost, "/_transform/r89_tr_sec/_reset", "", "r89_tr_nodel_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for _reset unauthorized source, got %d %s", code, body)
		}
		if code, body := r89Req(t, h, http.MethodPost, "/_transform/r89_tr_nodel/_reset", "", "r89_tr_nodel_u", "UserPass1!", nil); code != http.StatusForbidden {
			t.Fatalf("expected 403 for _reset without delete_index, got %d %s", code, body)
		}

		var synBuf strings.Builder
		synBuf.WriteString(`{"synonyms_set":[`)
		for i := 0; i <= maxAdminStoreEntriesR67; i++ {
			if i > 0 {
				synBuf.WriteByte(',')
			}
			synBuf.WriteString(`{"synonyms":"a,b"}`)
		}
		synBuf.WriteString(`]}`)
		if code, body := r89Req(t, h, http.MethodPut, "/_synonyms/r89_syn_big", synBuf.String(), "elastic", "AdminPass1!", nil); code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 for oversized synonym set, got %d %s", code, body)
		}

		var qrBuf strings.Builder
		qrBuf.WriteString(`{"rules":[`)
		for i := 0; i <= maxAdminStoreEntriesR67; i++ {
			if i > 0 {
				qrBuf.WriteByte(',')
			}
			qrBuf.WriteString(`{"rule_id":"r","type":"pinned","criteria":[{"type":"exact","metadata":"q","values":["x"]}],"actions":{"ids":["1"]}}`)
		}
		qrBuf.WriteString(`]}`)
		if code, body := r89Req(t, h, http.MethodPut, "/_query_rules/r89_qr_big", qrBuf.String(), "elastic", "AdminPass1!", nil); code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 for oversized query ruleset, got %d %s", code, body)
		}
	})

	t.Run("ml_calendar_and_filter_store_caps", func(t *testing.T) {
		t.Parallel()

		s2, h2 := r89NewAuthServer(t)
		_, _ = r89Req(t, h2, http.MethodPut, "/_ml/calendars/r89_cal", `{"description":"d"}`, "elastic", "AdminPass1!", nil)
		_, _ = r89Req(t, h2, http.MethodPut, "/_ml/filters/r89_flt", `{"description":"d","items":[]}`, "elastic", "AdminPass1!", nil)
		s2.mu.Lock()
		s2.mlCalendars["r89_cal"]["_events"] = make([]any, maxAdminStoreEntriesR67)
		s2.mlFilters["r89_flt"]["items"] = make([]any, maxAdminStoreEntriesR67)
		s2.mu.Unlock()

		if code, body := r89Req(t, h2, http.MethodPost, "/_ml/calendars/r89_cal/events", `{"events":[{"description":"ev","start_time":1700000000000,"end_time":1700003600000}]}`, "elastic", "AdminPass1!", nil); code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 for calendar events cap, got %d %s", code, body)
		}
		if code, body := r89Req(t, h2, http.MethodPost, "/_ml/filters/r89_flt/_update", `{"add_items":["x"]}`, "elastic", "AdminPass1!", nil); code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 for ML filter items cap, got %d %s", code, body)
		}
	})

	t.Run("termvectors_restricted_alias_rank_eval_mvt_tasks_and_deepclone", func(t *testing.T) {
		t.Parallel()

		srv.mu.Lock()
		srv.aliases["r89_al_sec"] = []string{".security-7"}
		srv.mu.Unlock()

		// Invoke handlers directly with authenticated principal context so we reach
		// the in-handler pre-RBAC guards rather than returning early in HTTP middleware.
		unauthCtx := context.WithValue(t.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "r89_snap_pub_u",
			roles:    []string{"r89_snap_pub"},
		})

		tvReq := httptest.NewRequestWithContext(unauthCtx, http.MethodGet, "/r89_al_sec/_termvectors/1", nil)
		if _, st, _, _ := srv.computeSingleTermVectorResponseWithRequestRound61(unauthCtx, tvReq, "r89_al_sec", "1", nil, "", false, nil, nil, nil); st != http.StatusForbidden {
			t.Fatalf("expected 403 for termvectors alias targeting restricted index, got %d", st)
		}

		reReq := httptest.NewRequestWithContext(unauthCtx, http.MethodPost, "/r89_missing_re/_rank_eval", strings.NewReader(`{"requests":[]}`))
		reReq.SetPathValue("index", "r89_missing_re")
		reRec := httptest.NewRecorder()
		srv.handleRankEval(reRec, reReq)
		if reRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for rank_eval unauthorized missing index, got %d %s", reRec.Code, reRec.Body.String())
		}

		mvtReq := httptest.NewRequestWithContext(unauthCtx, http.MethodGet, "/r89_missing_mvt/_mvt/loc/0/0/0", nil)
		mvtReq.SetPathValue("index", "r89_missing_mvt")
		mvtReq.SetPathValue("field", "loc")
		mvtReq.SetPathValue("zoom", "0")
		mvtReq.SetPathValue("x", "0")
		mvtReq.SetPathValue("y", "0")
		mvtRec := httptest.NewRecorder()
		srv.serveMVTRound63(mvtRec, mvtReq)
		if mvtRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for _mvt unauthorized missing index, got %d %s", mvtRec.Code, mvtRec.Body.String())
		}

		taskReq := httptest.NewRequestWithContext(unauthCtx, http.MethodPost, "/r89_missing_task/_tasks/local:999/_rethrottle?requests_per_second=1", nil)
		taskRec := httptest.NewRecorder()
		srv.handleTaskRethrottleRound60(taskRec, taskReq, "r89_missing_task", "local:999")
		if taskRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for task _rethrottle unauthorized missing index, got %d %s", taskRec.Code, taskRec.Body.String())
		}

		// Cyclic []any, cyclic []map[string]any, and depth > maxDeepCloneDepthR89.
		cycSlice := []any{nil}
		cycSlice[0] = cycSlice
		if got := deepCloneAnyR68(cycSlice).([]any); len(got) != 1 {
			t.Fatalf("expected cyclic []any clone len 1, got %d", len(got))
		}
		cycMaps := []map[string]any{{}}
		cycMaps[0]["self"] = cycMaps
		if got := deepCloneAnyR68(cycMaps).([]map[string]any); len(got) != 1 {
			t.Fatalf("expected cyclic []map[string]any clone len 1, got %d", len(got))
		}
		deep := map[string]any{"v": 1}
		for i := 0; i <= maxDeepCloneDepthR89+2; i++ {
			deep = map[string]any{"n": deep}
		}
		_ = deepCloneAnyR68(deep)
	})

	t.Run("cross_cluster_apikey_expiration_clamped_to_parent", func(t *testing.T) {
		t.Parallel()

		code, body := r89Req(t, h, http.MethodPost, "/_security/api_key", `{"name":"parent_cc","expiration":"1h"}`, "r89_sec_mgr_u", "UserPass1!", nil)
		if code != http.StatusOK {
			t.Fatalf("create parent api key failed: %d %s", code, body)
		}
		var parentResp map[string]any
		if err := json.Unmarshal([]byte(body), &parentResp); err != nil {
			t.Fatalf("decode parent api key response: %v", err)
		}
		parentExp, _ := toInt64(parentResp["expiration"])
		encoded, _ := parentResp["encoded"].(string)

		ccCode, ccBody := r89Req(t, h, http.MethodPost, "/_security/cross_cluster/api_key",
			`{"name":"child_cc","expiration":"24h","access":{"replication":[{"names":["*"]}]}}`,
			"", "", map[string]string{"Authorization": "ApiKey " + encoded})
		if ccCode != http.StatusOK {
			t.Fatalf("create cross_cluster api key failed: %d %s", ccCode, ccBody)
		}
		var childResp map[string]any
		if err := json.Unmarshal([]byte(ccBody), &childResp); err != nil {
			t.Fatalf("decode child api key response: %v", err)
		}
		childExp, _ := toInt64(childResp["expiration"])
		if childExp > parentExp {
			t.Fatalf("expected child expiration %d clamped <= parent %d", childExp, parentExp)
		}
	})
}

func TestRound89CovTopupA_CatalogSyncerUBQAndRescore(t *testing.T) {
	t.Parallel()

	t.Run("catalog_syncer_auto_partition_doris_column_and_preserve", func(t *testing.T) {
		t.Parallel()

		cb := &r70CatalogOnlyBackend{MemoryBackend: NewMemoryBackend(false)}
		srv := NewServer("es_r89_cat", cb, transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv.Close(context.Background()) })

		payloadWithCol := `{"properties":{"ts":{"type":"date"}},"_doris_auto_partition_interval":"DAY","_doris_auto_partition_column":"ts","_doris_auto_partition_doris_column":"ts_col"}`
		cb.loadEntries = []CatalogEntry{{
			EntityType:     "index",
			EntityKey:      "r89_ap_idx",
			PayloadJSON:    payloadWithCol,
			UpdatedEpochMs: 100,
		}}
		if err := srv.catalogSyncer.syncOnce(t.Context(), cb); err != nil {
			t.Fatalf("first syncOnce failed: %v", err)
		}
		srv.mu.RLock()
		got1 := srv.indices["r89_ap_idx"].AutoPartitionDorisColumn
		srv.mu.RUnlock()
		if got1 != "ts_col" {
			t.Fatalf("expected AutoPartitionDorisColumn=ts_col, got %q", got1)
		}

		// Second sync omits _doris_auto_partition_doris_column: must preserve prevSchema value.
		payloadWithoutCol := `{"properties":{"ts":{"type":"date"},"extra":{"type":"keyword"}}}`
		cb.loadEntries = []CatalogEntry{{
			EntityType:     "index",
			EntityKey:      "r89_ap_idx",
			PayloadJSON:    payloadWithoutCol,
			UpdatedEpochMs: 200,
		}}
		if err := srv.catalogSyncer.syncOnce(t.Context(), cb); err != nil {
			t.Fatalf("second syncOnce failed: %v", err)
		}
		srv.mu.RLock()
		got2 := srv.indices["r89_ap_idx"].AutoPartitionDorisColumn
		srv.mu.RUnlock()
		if got2 != "ts_col" {
			t.Fatalf("expected preserved AutoPartitionDorisColumn=ts_col, got %q", got2)
		}
	})

	t.Run("ubq_duplicate_no_write_before_prune_and_post_prune_error", func(t *testing.T) {
		t.Parallel()

		// Case 1: Backend without DeleteDocsByIDsBeforeR79 uses pre-delete path.
		noPhys := &r68TopCoreNoPhysDelBackend{inner: NewMemoryBackend(false)}
		srv1 := NewServer("es_r89_ubq1", noPhys, transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv1.Close(context.Background()) })
		h1 := srv1.Handler()
		_, _ = r89Req(t, h1, http.MethodPut, "/r89_dup1", `{"mappings":{"properties":{"cnt":{"type":"integer"}}}}`, "", "", nil)
		srv1.mu.Lock()
		srv1.indices["r89_dup1"].TableKeyModel = "duplicate"
		srv1.mu.Unlock()
		if code, body := r89Req(t, h1, http.MethodPost, "/r89_dup1/_doc/1?refresh=true", `{"cnt":1}`, "", "", nil); code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index dup1 doc failed: %d %s", code, body)
		}
		if code, body := r89Req(t, h1, http.MethodPost, "/r89_dup1/_update_by_query?refresh=true", `{"query":{"match_all":{}},"script":{"source":"ctx._source.cnt = 2;"}}`, "", "", nil); code != http.StatusOK {
			t.Fatalf("expected 200 ubq on dup1 without post-prune, got %d %s", code, body)
		}

		// Case 2: Backend with failing DeleteDocsByIDsBeforeR79 returns 500 during post-prune.
		fb := &faultBackendR81CovCore{MemoryBackend: NewMemoryBackend(false)}
		srv2 := NewServer("es_r89_ubq2", fb, transpiler.TranspilerOptions{ES8Compat: true})
		t.Cleanup(func() { _ = srv2.Close(context.Background()) })
		h2 := srv2.Handler()
		_, _ = r89Req(t, h2, http.MethodPut, "/r89_dup2", `{"mappings":{"properties":{"cnt":{"type":"integer"}}}}`, "", "", nil)
		srv2.mu.Lock()
		srv2.indices["r89_dup2"].TableKeyModel = "duplicate"
		srv2.mu.Unlock()
		if code, body := r89Req(t, h2, http.MethodPost, "/r89_dup2/_doc/1?refresh=true", `{"cnt":1}`, "", "", nil); code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("index dup2 doc failed: %d %s", code, body)
		}
		fb.mu.Lock()
		fb.failDeleteBefore = true
		fb.mu.Unlock()
		if code, body := r89Req(t, h2, http.MethodPost, "/r89_dup2/_update_by_query?refresh=true", `{"query":{"match_all":{}},"script":{"source":"ctx._source.cnt = 2;"}}`, "", "", nil); code != http.StatusInternalServerError {
			t.Fatalf("expected 500 ubq on dup2 post-prune error, got %d %s", code, body)
		}
	})

	t.Run("rescore_zero_window_skipped", func(t *testing.T) {
		t.Parallel()

		srv, _ := r89NewAuthServer(t)
		zero := 0
		hits := []HitRow{{ID: "1", Score: 1.0}}
		out := srv.applyRescoreToHits(&esast.SearchRequest{Rescore: esast.RescoreSlice{{WindowSize: &zero}}}, hits, nil, nil, 10)
		if len(out) != 1 || out[0].Score != 1.0 {
			t.Fatalf("expected unchanged hits for window_size=0, got %#v", out)
		}
	})
}

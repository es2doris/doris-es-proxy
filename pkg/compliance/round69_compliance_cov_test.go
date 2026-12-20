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

package compliance

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestRound69Cov2Compliance_ExecAssertionsAndHelpers(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_capabilities":
			switch r.URL.Query().Get("path") {
			case "/_bad_json":
				_, _ = w.Write([]byte(`{not-json`))
			case "/_err_status":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{}`))
			default:
				_, _ = w.Write([]byte(`{"supported":true}`))
			}
		default:
			_, _ = w.Write([]byte(`{"acknowledged":true}`))
		}
	}))
	defer ts.Close()

	ctx := newRunnerContext(ts.Client(), ts.URL)
	ctx.targetVersion = "8.15.5"
	ctx.setDefaultAuthHeader(basicAuthHeaderValue("elastic", "secret"))

	// 1. execIsAfter: invalid pairs, _arbitrary_key_ missing/fail/pass, normal missing/pass/fail
	if err := ctx.execIsAfter("not-a-map"); err == nil {
		t.Fatal("expected error for non-map is_after")
	}
	ctx.lastResponse = map[string]any{
		"dates": map[string]any{
			"old": "2020-01-01T00:00:00Z",
			"new": "2026-01-01T00:00:00Z",
		},
		"ts": "2026-05-01T00:00:00Z",
	}
	ctx.lastBodyRaw = `{"dates":{"old":"2020-01-01T00:00:00Z","new":"2026-01-01T00:00:00Z"},"ts":"2026-05-01T00:00:00Z"}`
	if err := ctx.execIsAfter(map[string]any{"missing._arbitrary_key_": "2025-01-01T00:00:00Z"}); err == nil {
		t.Fatal("expected missing _arbitrary_key_ path error")
	}
	if err := ctx.execIsAfter(map[string]any{"dates._arbitrary_key_": "2030-01-01T00:00:00Z"}); err == nil {
		t.Fatal("expected failing _arbitrary_key_ is_after")
	}
	if err := ctx.execIsAfter(map[string]any{"dates._arbitrary_key_": "2025-01-01T00:00:00Z"}); err != nil {
		t.Fatalf("expected passing _arbitrary_key_ is_after: %v", err)
	}
	if err := ctx.execIsAfter(map[string]any{"no_such_field": "2025-01-01T00:00:00Z"}); err == nil {
		t.Fatal("expected missing field error in execIsAfter")
	}
	if err := ctx.execIsAfter(map[string]any{"ts": "2025-01-01T00:00:00Z"}); err != nil {
		t.Fatalf("expected passing execIsAfter: %v", err)
	}

	// 2. execLength: invalid rawVal, invalid len, _arbitrary_key_ missing/fail/pass, stash fallback, missing path
	if err := ctx.execLength("bad"); err == nil {
		t.Fatal("expected error on non-map length")
	}
	if err := ctx.execLength(map[string]any{"ts": "not-int"}); err == nil {
		t.Fatal("expected error on non-int length")
	}
	ctx.lastResponse = map[string]any{
		"groups": map[string]any{
			"a": []any{1},
			"b": []any{1, 2, 3},
		},
		"arr": []any{"x", "y"},
	}
	ctx.stash["stashed_arr"] = []any{"a", "b", "c"}
	if err := ctx.execLength(map[string]any{"missing._arbitrary_key_": 2}); err == nil {
		t.Fatal("expected error on missing _arbitrary_key_ length")
	}
	if err := ctx.execLength(map[string]any{"groups._arbitrary_key_": 99}); err == nil {
		t.Fatal("expected error on mismatch _arbitrary_key_ length")
	}
	if err := ctx.execLength(map[string]any{"groups._arbitrary_key_": 3}); err != nil {
		t.Fatalf("expected pass on _arbitrary_key_ length: %v", err)
	}
	if err := ctx.execLength(map[string]any{"$stashed_arr": 3}); err != nil {
		t.Fatalf("expected pass on stash length: %v", err)
	}
	if err := ctx.execLength(map[string]any{"missing_key": 1}); err == nil {
		t.Fatal("expected missing_key error in execLength")
	}

	// 3. execIsTrue / execIsFalse with $stash_var
	ctx.stash["flag_true"] = true
	ctx.stash["flag_false"] = false
	if err := ctx.execIsTrue("$flag_true"); err != nil {
		t.Fatalf("execIsTrue($flag_true) failed: %v", err)
	}
	if err := ctx.execIsTrue("$flag_false"); err == nil {
		t.Fatal("execIsTrue($flag_false) expected error")
	}
	if err := ctx.execIsFalse("$flag_false"); err != nil {
		t.Fatalf("execIsFalse($flag_false) failed: %v", err)
	}
	if err := ctx.execIsFalse("$flag_true"); err == nil {
		t.Fatal("execIsFalse($flag_true) expected error")
	}

	// 4. containsElementMatch, execMatch stash fallback & _arbitrary_key_, execContains regex key
	if containsElementMatch("not-map", map[string]any{"a": 1}) {
		t.Fatal("expected false for non-map elem")
	}
	if containsElementMatch(map[string]any{}, map[string]any{"_arbitrary_key_": 1}) {
		t.Fatal("expected false for empty map with _arbitrary_key_")
	}
	if containsElementMatch(map[string]any{"k": 1}, map[string]any{"_arbitrary_key_": 2, "missing": 1}) {
		t.Fatal("expected false for missing explicit key")
	}
	if !containsElementMatch(map[string]any{"fixed": "ok", "dyn": "hit"}, map[string]any{"_arbitrary_key_": "hit", "fixed": "ok"}) {
		t.Fatal("expected true for _arbitrary_key_ + fixed key")
	}
	if containsElementMatch(map[string]any{"fixed": "ok", "dyn": "miss"}, map[string]any{"_arbitrary_key_": "hit", "fixed": "ok"}) {
		t.Fatal("expected false when _arbitrary_key_ mismatches")
	}
	if !containsElementMatch([]any{"a", "b"}, []any{"a", "b"}) {
		t.Fatal("expected true for slice match")
	}
	if containsElementMatch([]any{"a"}, []any{"a", "b"}) {
		t.Fatal("expected false for slice length mismatch")
	}

	ctx.stash["obj"] = map[string]any{"name": "alpha"}
	if err := ctx.execMatch(map[string]any{"$obj.name": "alpha"}); err != nil {
		t.Fatalf("execMatch stash fallback failed: %v", err)
	}
	ctx.lastResponse = map[string]any{
		"items": map[string]any{"k1": "v1", "k2": "v2"},
		"m":     map[string]any{"prefix_123": true},
	}
	if err := ctx.execMatch(map[string]any{"items._arbitrary_key_": "v2"}); err != nil {
		t.Fatalf("execMatch _arbitrary_key_ failed: %v", err)
	}
	if err := ctx.execContains(map[string]any{"m": "/prefix_\\d+/"}); err != nil {
		t.Fatalf("execContains regex key failed: %v", err)
	}

	// 5. lookupAllResponsePaths edge cases
	ctx.lastResponse = nil
	if got := ctx.lookupAllResponsePaths(""); got != nil {
		t.Fatalf("expected nil for nil root, got %v", got)
	}
	ctx.lastResponse = map[string]any{"a": map[string]any{"b": "val"}}
	if got := ctx.lookupAllResponsePaths(""); len(got) != 1 {
		t.Fatalf("expected root slice for empty path, got %v", got)
	}
	if got := ctx.lookupAllResponsePaths("a..b"); len(got) != 1 || got[0] != "val" {
		t.Fatalf("expected compacted path lookup 'val', got %v", got)
	}

	// 6. toInt & compareAsNumbers & checkSingleCompare edge cases
	if _, ok := toInt(json.Number("999999999999999999999999999")); ok {
		t.Fatal("expected overflow json.Number to fail toInt")
	}
	if v, ok := toInt(json.Number("42.0")); !ok || v != 42 {
		t.Fatalf("expected 42 from float json.Number, got %d %v", v, ok)
	}
	if _, ok := toInt(json.Number("not-a-num")); ok {
		t.Fatal("expected invalid json.Number to fail toInt")
	}
	if _, ok := toInt(uint(1)); !ok {
		t.Fatal("expected uint to pass toInt")
	}
	if _, ok := toInt(uint64(math.MaxUint64)); ok {
		t.Fatal("expected uint64 overflow to fail toInt")
	}
	if _, ok := toInt(math.NaN()); ok {
		t.Fatal("expected NaN to fail toInt")
	}
	if _, ok := toInt("1_000"); ok {
		t.Fatal("expected underscore string to fail toInt")
	}
	if v, ok := toInt("7.0"); !ok || v != 7 {
		t.Fatalf("expected 7 from '7.0', got %d %v", v, ok)
	}

	if cmp, ok := compareAsNumbers(int64(5), math.Inf(1)); !ok || cmp != -1 {
		t.Fatalf("expected -1 for 5 vs +Inf, got %d %v", cmp, ok)
	}
	if cmp, ok := compareAsNumbers(int64(5), math.Inf(-1)); !ok || cmp != 1 {
		t.Fatalf("expected 1 for 5 vs -Inf, got %d %v", cmp, ok)
	}
	if _, ok := compareAsNumbers(int64(5), math.NaN()); ok {
		t.Fatal("expected false for 5 vs NaN")
	}
	if cmp, ok := compareAsNumbers(math.Inf(1), int64(5)); !ok || cmp != 1 {
		t.Fatalf("expected 1 for +Inf vs 5, got %d %v", cmp, ok)
	}
	if cmp, ok := compareAsNumbers(math.Inf(-1), int64(5)); !ok || cmp != -1 {
		t.Fatalf("expected -1 for -Inf vs 5, got %d %v", cmp, ok)
	}
	if _, ok := compareAsNumbers(math.NaN(), int64(5)); ok {
		t.Fatal("expected false for NaN vs 5")
	}
	if cmp, ok := compareAsNumbers(5.5, int64(5)); !ok || cmp != 1 {
		t.Fatalf("expected 1 for 5.5 vs 5, got %d %v", cmp, ok)
	}
	if err := checkSingleCompare("gt", "f", 10, "not_num", "not_num"); err == nil {
		t.Fatal("expected error comparing 10 > 'not_num'")
	}
	if err := checkSingleCompare("gt", "f", map[string]any{}, 5, 5); err == nil {
		t.Fatal("expected error comparing map > 5")
	}

	// 7. evalTransformExpr stashPathValue & unsupported fn & toInt fail
	ctx.lastResponse = map[string]any{"bad": "xyz", "arr": []any{1, 2}, "m": map[string]any{"k": 1}}
	ctx.stash["nested"] = map[string]any{"tok": "hello"}
	if v, err := ctx.evalTransformExpr("upper($nested.tok)"); err != nil || v != "HELLO" {
		t.Fatalf("expected HELLO, got %v err=%v", v, err)
	}
	if _, err := ctx.evalTransformExpr("upper($nested.missing)"); err == nil {
		t.Fatal("expected error for missing nested stash path")
	}
	if _, err := ctx.evalTransformExpr("toInt(bad)"); err == nil {
		t.Fatal("expected error for toInt on 'xyz'")
	}
	if _, err := ctx.evalTransformExpr("unknownFn(arr)"); err == nil {
		t.Fatal("expected error for unknownFn")
	}
	if v, err := ctx.evalTransformExpr("size(m)"); err != nil || v != 1 {
		t.Fatalf("expected size(m)=1, got %v err=%v", v, err)
	}

	// 8. probeServerCapability error/non-200/bad-JSON & nil ctx
	var nilCtx *runnerContext
	if nilCtx.probeServerCapability(CapabilityRequirement{Method: "GET", Path: "/"}) {
		t.Fatal("expected false for nil ctx")
	}
	if ctx.probeServerCapability(CapabilityRequirement{Method: "GET", Path: "/_bad_json"}) {
		t.Fatal("expected false for bad JSON")
	}
	if ctx.probeServerCapability(CapabilityRequirement{Method: "GET", Path: "/_err_status"}) {
		t.Fatal("expected false for 500")
	}
	if !ctx.probeServerCapability(CapabilityRequirement{Method: "GET", Path: "/_ok"}) {
		t.Fatal("expected true for 200 supported=true")
	}

	// 9. evalClusterFeature gt_v / lt_v / custom
	if !ctx.evalClusterFeature("gt_v8.0.0") || ctx.evalClusterFeature("lt_v8.0.0") {
		t.Fatal("unexpected gt_v / lt_v evaluation")
	}
	if ctx.evalClusterFeature("nonexistent_custom_feat") {
		t.Fatal("expected false for unknown cluster feature")
	}

	// 10. serializeNDJSON multi-line JSON string, parseIgnoreStatuses json.Number, cleanupAll with background tasks
	ndjsonBytes, err := serializeNDJSON([]any{"  {\n  \"a\": 1\n}\n", map[string]any{"b": 2}})
	if err != nil || !strings.Contains(string(ndjsonBytes), `{"a":1}`) {
		t.Fatalf("unexpected serializeNDJSON output: %q err=%v", string(ndjsonBytes), err)
	}
	if m := parseIgnoreStatuses(json.Number("404")); !m[404] {
		t.Fatal("expected 404 from json.Number parseIgnoreStatuses")
	}
	if m := parseIgnoreStatuses(json.Number("404.0")); !m[404] {
		t.Fatal("expected 404 from float json.Number parseIgnoreStatuses")
	}

	ctx.startedBackgroundTasks = true
	ctx.cleanupAll()
	if ctx.startedBackgroundTasks {
		t.Fatal("expected startedBackgroundTasks cleared after cleanupAll")
	}

	// 11. execDo: empty action, _internal skip, map[string]string headers
	if err := ctx.execDo(&OrderedMap{Fields: []YAMLField{{Key: "headers", Value: map[string]string{"X-Test": "1"}}}}, false); err == nil {
		t.Fatal("expected error for missing API action name")
	}
	if err := ctx.execDo(&OrderedMap{Fields: []YAMLField{{Key: "_internal.unlisted_action", Value: map[string]any{}}}}, false); err == nil {
		t.Fatal("expected skip error for unlisted _internal action")
	}
	if err := ctx.execDo(&OrderedMap{Fields: []YAMLField{
		{Key: "info", Value: map[string]any{}},
		{Key: "headers", Value: map[string]string{"X-Cov": "yes"}},
	}}, false); err != nil {
		t.Fatalf("execDo with map[string]string headers failed: %v", err)
	}
}

func TestRound69Cov2Compliance_TrackCreatedResourcesAndBuildAction(t *testing.T) {
	t.Parallel()

	ctx := newRunnerContext(http.DefaultClient, "http://127.0.0.1:9200")
	ctx.supportedClusterFeatures["_internal"] = true

	// 1. trackCreatedResources branches
	ctx.createdRepositories["repo_default"] = struct{}{}
	ctx.trackCreatedResources("indices.modify_data_stream", map[string]any{
		"name": "ds_cov",
		"body": map[string]any{
			"actions": []any{
				"not-a-map",
				map[string]any{
					"add_backing_index": map[string]any{"data_stream": "ds_cov2", "index": ".ds-cov-1"},
				},
			},
		},
	}, nil)
	ctx.trackCreatedResources("ingest.put_pipeline", map[string]any{"name": "pipe_by_name"}, nil)
	ctx.trackCreatedResources("ilm.put_lifecycle", map[string]any{"name": "ilm_by_name"}, nil)
	ctx.trackCreatedResources("slm.execute_lifecycle", map[string]any{"policy_id": "unknown_pol"}, map[string]any{"snapshot_name": "snap_fallback"})
	ctx.trackCreatedResources("watcher.put_watch", map[string]any{"watch_id": "w_cov"}, nil)
	ctx.trackCreatedResources("transform.put_transform", map[string]any{"id": "t_cov"}, nil)
	ctx.trackCreatedResources("searchable_snapshots.mount", map[string]any{"body": map[string]any{"index": "ss_idx"}}, nil)
	ctx.trackCreatedResources("snapshot.restore", map[string]any{"body": map[string]any{"indices": []any{"", "wild*", "restored_idx"}}}, nil)
	ctx.trackCreatedResources("security.bulk_put_role", map[string]any{"body": map[string]any{"roles": map[string]any{"role_a": map[string]any{}}}}, nil)
	ctx.trackCreatedResources("security.put_privileges", map[string]any{"body": map[string]any{"bad_app": "not-a-map"}}, nil)
	ctx.trackCreatedResources("connector.put", map[string]any{}, map[string]any{"id": "conn_from_resp"})
	ctx.trackCreatedResources("sql.query", map[string]any{}, map[string]any{"id": "sql_async_1", "cursor": "cur_1"})
	ctx.trackCreatedResources("sql.delete_async", map[string]any{"id": "sql_async_1"}, nil)
	if !ctx.createdPipelines["pipe_by_name"] || !ctx.createdILMPolicies["ilm_by_name"] || !ctx.createdWatches["w_cov"] ||
		!ctx.createdTransforms["t_cov"] || !ctx.createdIndices["ss_idx"] || !ctx.createdSecurityRoles["role_a"] ||
		!ctx.createdConnectors["conn_from_resp"] || ctx.createdSQLAsyncIDs["sql_async_1"] {
		t.Fatal("unexpected trackCreatedResources state")
	}

	// 2. clear_scroll slice & default scroll_id variants in buildActionRequest
	for _, tc := range []struct {
		sid      any
		wantPath string
	}{
		{[]string{"_all"}, "/_search/scroll/_all"},
		{[]string{"s1", "s2"}, "/_search/scroll"},
		{[]any{"_all"}, "/_search/scroll/_all"},
		{[]any{"s1", "s2"}, "/_search/scroll"},
		{12345, "/_search/scroll"},
		{"_all", "/_search/scroll/_all"},
	} {
		spec, err := ctx.buildActionRequest("clear_scroll", map[string]any{"scroll_id": tc.sid})
		if err != nil || spec.path != tc.wantPath {
			t.Fatalf("clear_scroll(%T %v) = %v err=%v, want %s", tc.sid, tc.sid, spec, err, tc.wantPath)
		}
	}
	// Test non-string/slice default "_all" via custom fmt.Stringer or string-like joinParamValue
	if spec, err := ctx.buildActionRequest("clear_scroll", map[string]any{"scroll_id": []int{1, 2}}); err != nil || spec.path != "/_search/scroll" {
		t.Fatalf("clear_scroll([]int) = %v err=%v", spec, err)
	}

	// 3. Valid alternate branches in buildActionRequest
	okCases := []struct {
		action string
		params map[string]any
	}{
		{"knn_search", map[string]any{"index": "idx1", "body": map[string]any{}}},
		{"cat.data_streams", map[string]any{}},
		{"snapshot.status", map[string]any{}},
		{"cat.snapshots", map[string]any{}},
		{"indices.simulate_template", map[string]any{}},
		{"connector.sync_job_claim", map[string]any{"connector_sync_job_id": "j1"}},
		{"security.has_privileges_user_profile", map[string]any{"uid": "u1", "body": map[string]any{}}},
		{"security.has_privileges_user_profile", map[string]any{"body": map[string]any{}}},
		{"_internal.prevalidate_node_removal", map[string]any{"body": map[string]any{"node": "n1"}}},
	}
	for _, tc := range okCases {
		if _, err := ctx.buildActionRequest(tc.action, tc.params); err != nil {
			t.Fatalf("buildActionRequest(%s) unexpected error: %v", tc.action, err)
		}
	}

	// 4. Missing-parameter error branches in buildActionRequest
	missingErrActions := []string{
		"snapshot.create_repository", "snapshot.put_repository", "snapshot.delete_repository",
		"snapshot.verify_repository", "snapshot.create", "snapshot.get", "snapshot.delete",
		"snapshot.restore", "snapshot.clone", "snapshot.cleanup_repository",
		"indices.simulate_index_template", "indices.add_block", "indices.downgrade",
		"slm.put_lifecycle", "slm.delete_lifecycle", "slm.execute_lifecycle",
		"watcher.put_watch", "watcher.get_watch", "watcher.delete_watch",
		"watcher.ack_watch", "watcher.activate_watch", "watcher.deactivate_watch",
		"transform.put_transform", "transform.delete_transform", "transform.start_transform", "transform.stop_transform",
		"dangling_indices.import_dangling_index", "dangling_indices.delete_dangling_index",
		"autoscaling.put_autoscaling_policy", "autoscaling.delete_autoscaling_policy",
		"connector.update_active_filtering",
		"search_application.put", "search_application.get", "search_application.delete",
		"search_application.search", "search_application.render_query",
		"async_search.get", "async_search.status", "async_search.delete",
		"esql.async_query_get", "esql.async_query_stop", "esql.async_query_delete",
		"sql.get_async", "sql.get_async_status", "sql.delete_async",
		"eql.get", "eql.get_status", "eql.delete",
		"ml.put_job", "ml.update_job", "ml.delete_job", "ml.open_job", "ml.close_job",
		"ml.put_datafeed", "ml.update_datafeed", "ml.delete_datafeed", "ml.start_datafeed", "ml.stop_datafeed",
		"ml.put_trained_model", "ml.delete_trained_model",
		"ml.put_calendar", "ml.delete_calendar", "ml.put_calendar_job", "ml.delete_calendar_job",
		"ml.put_calendar_event", "ml.get_calendar_events", "ml.delete_calendar_event",
		"ml.put_filter", "ml.update_filter", "ml.delete_filter",
		"security.put_role_mapping", "security.delete_role_mapping",
		"nodes.clear_repositories_metering_archive",
	}
	for _, act := range missingErrActions {
		if _, err := ctx.buildActionRequest(act, map[string]any{}); err == nil {
			t.Fatalf("buildActionRequest(%s) expected missing parameter error", act)
		}
	}
	if spec, err := ctx.buildActionRequest("connector.update_active_filtering", map[string]any{"connector_id": "c1"}); err != nil || spec.path != "/_connector/c1/_filtering/active" {
		t.Fatalf("unexpected connector.update_active_filtering default state: spec=%+v err=%v", spec, err)
	}
}

func TestRound69Cov2Compliance_YAMLParsingEdges(t *testing.T) {
	t.Parallel()

	// 1. Anchors on empty lines, block scalar on --- marker, sequence anchors, flow anchors
	yamlText := `---
setup:
  - do:
      info: {}
"YAML edges":
  - do:
      search:
        body:
          next_line_anc: &nla
            nested: true
          reuse_nla: *nla
          flow_anc: &fa [1, 2]
          reuse_fa: *fa
          single_quote_esc: 'a''b'
          "'quoted_key'": "line one \
            line two   \
            line three\t  "
          plain_fold: >
            folded line
          plain_multi: first line

            third line
            # stop comment
          seq:
            - &seq_empty
            - &seq_block |
              hello block
            - *seq_block
            - &seq_flow {a: 1, b: "x"}
            - <<: *nla
              extra: 2
`
	doc, err := ParseSpecFile(yamlText)
	if err != nil {
		t.Fatalf("ParseSpecFile failed: %v", err)
	}
	if len(doc.Sections) != 1 {
		t.Fatalf("expected 1 section, got %d", len(doc.Sections))
	}

	// 2. Document with inline block scalar after ---
	docs, err := ParseYAMLDocuments("--- |\n      hello\n...\n")
	if err != nil || len(docs) != 1 {
		t.Fatalf("ParseYAMLDocuments block scalar failed: %v", err)
	}

	// 3. Error cases in YAML parser (empty key, bad mapping line, bad anchor in flow)
	for _, bad := range []string{
		"\"\": 1\n",
		"not_a_mapping\n",
		"a: &badflow\n",
		"a: [&empty_flow]\n",
		"a: |22\n  x\n",
		"a: |z\n  x\n",
	} {
		_, _ = ParseYAMLDocuments(bad)
	}

	// 4. Direct helper coverage: skip/known_issues/capabilities, merge, key, float, HWS
	skipSpec, err := parseSkipSpec(&OrderedMap{Fields: []YAMLField{
		{Key: "test_runner_features", Value: "feat_a, feat_b"},
		{Key: "features", Value: []any{"f1"}},
	}})
	if err != nil || len(skipSpec.TestRunnerFeatures) != 2 {
		t.Fatalf("parseSkipSpec failed: %+v err=%v", skipSpec, err)
	}
	kis := parseKnownIssues([]any{
		OrderedMap{Fields: []YAMLField{{Key: "cluster_features", Value: "gte_v8.0.0"}, {Key: "fixed_by", Value: "gte_v9.0.0"}}},
		map[string]any{"cluster_features": "gte_v8.0.0"},
		(*OrderedMap)(nil),
		"invalid",
	})
	if len(kis) != 2 {
		t.Fatalf("parseKnownIssues len = %d, want 2", len(kis))
	}
	caps := parseCapabilityRequirements([]any{
		OrderedMap{Fields: []YAMLField{{Key: "method", Value: "GET"}, {Key: "path", Value: "/"}}},
		map[string]any{"method": "POST", "path": "/_search"},
		(*OrderedMap)(nil),
		123,
	})
	if len(caps) != 2 {
		t.Fatalf("parseCapabilityRequirements len = %d, want 2", len(caps))
	}
	if _, err := parseKey(""); err == nil {
		t.Fatal("expected error for empty key")
	}
	if k, err := parseKey(`"quoted"`); err != nil || k != "quoted" {
		t.Fatalf("parseKey quoted failed: %q err=%v", k, err)
	}
	if _, err := extractMergeSourceMaps(OrderedMap{Fields: []YAMLField{{Key: "a", Value: 1}}}); err != nil {
		t.Fatalf("extractMergeSourceMaps(OrderedMap) failed: %v", err)
	}
	if got := trimUnescapedTrailingHWS(`abc\   `); got != `abc\ ` {
		t.Fatalf("trimUnescapedTrailingHWS = %q", got)
	}
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{"", false},
		{"-", false},
		{"1e+2", true},
		{"1e", false},
	} {
		if got := isValidRFC8259FloatNumber(tc.s); got != tc.want {
			t.Fatalf("isValidRFC8259FloatNumber(%q) = %v, want %v", tc.s, got, tc.want)
		}
	}
}

type mockStaticRepoSetterR69 struct {
	roots   []string
	allowed []string
}

func (m *mockStaticRepoSetterR69) SetStaticPathRepo(roots []string) { m.roots = roots }
func (m *mockStaticRepoSetterR69) SetStaticRepositoriesURLAllowedURLs(patterns []string) {
	m.allowed = patterns
}

type mockRemoteReindexTargetR69 struct {
	rt http.RoundTripper
	wl string
}

func (m *mockRemoteReindexTargetR69) SetRemoteReindexTransport(rt http.RoundTripper) { m.rt = rt }
func (m *mockRemoteReindexTargetR69) SetRemoteReindexWhitelistForTest(w string)      { m.wl = w }

type mockRTUnwrapperR69 struct{ next http.RoundTripper }

func (m mockRTUnwrapperR69) RoundTrip(r *http.Request) (*http.Response, error) {
	return m.next.RoundTrip(r)
}
func (m mockRTUnwrapperR69) Unwrap() http.RoundTripper { return m.next }

type mockHandlerUnwrapperR69 struct {
	http.Handler
	next http.Handler
}

func (m mockHandlerUnwrapperR69) Unwrap() http.Handler { return m.next }

type mockServerProviderR69 struct{ srv any }

func (m mockServerProviderR69) RoundTrip(r *http.Request) (*http.Response, error) { return nil, nil }
func (m mockServerProviderR69) Server() any                                       { return m.srv }

func TestRound69Cov2Compliance_ScorecardAndSchemaValidator(t *testing.T) {
	t.Parallel()

	// 1. deriveSpecCategory & deriveCorpusQualifier
	if got := deriveSpecCategory("/es/x-pack/plugin/watcher/rest-api-spec/test", "basic.yml"); got != "watcher" {
		t.Fatalf("deriveSpecCategory x-pack = %q", got)
	}
	if got := deriveSpecCategory("/es/plugins/analysis-icu", "basic.yml"); got != "analysis-icu" {
		t.Fatalf("deriveSpecCategory plugins = %q", got)
	}
	if got := deriveCorpusQualifier("/repo/yamlRestTestV7Compat/test"); got != "v7compat" {
		t.Fatalf("deriveCorpusQualifier = %q", got)
	}
	if got := deriveCorpusQualifier("/repo/x-pack/plugin/downsample/qa/with-security/src/yamlRestTest/resources/rest-api-spec/test"); got != "x-pack/plugin/downsample/qa/with-security" {
		t.Fatalf("deriveCorpusQualifier qa = %q", got)
	}

	// 2. findStaticRepoSettingsSetter & applyRemoteReindexTarget & inProcessHandlerTransport
	if findStaticRepoSettingsSetter(nil) != nil {
		t.Fatal("expected nil for nil client")
	}
	setter := &mockStaticRepoSetterR69{}
	if got := findStaticRepoSettingsSetter(&http.Client{Transport: mockServerProviderR69{srv: setter}}); got == nil {
		t.Fatal("expected setter via Server()")
	}
	if got := findStaticRepoSettingsSetter(&http.Client{Transport: inProcessHandlerTransport{}}); got != nil {
		t.Fatal("expected nil for empty inProcessHandlerTransport")
	}
	if got := findStaticRepoSettingsSetter(&http.Client{Transport: &inProcessHandlerTransport{}}); got != nil {
		t.Fatal("expected nil for empty *inProcessHandlerTransport")
	}
	if got := findStaticRepoSettingsSetter(&http.Client{Transport: inProcessHandlerTransport{handler: mockHandlerUnwrapperR69{next: nil}}}); got != nil {
		t.Fatal("expected nil for nil handler unwrap")
	}
	if got := findStaticRepoSettingsSetter(&http.Client{Transport: mockRTUnwrapperR69{next: mockServerProviderR69{srv: setter}}}); got == nil {
		t.Fatal("expected setter via Unwrap() RoundTripper")
	}
	if got := findStaticRepoSettingsSetter(&http.Client{Transport: mockRTUnwrapperR69{}}); got != nil {
		t.Fatal("expected nil for nil RoundTripper unwrap")
	}

	rrt := &mockRemoteReindexTargetR69{}
	applyRemoteReindexTarget(nil, nil)
	applyRemoteReindexTarget(rrt, inProcessHandlerTransport{handler: http.NotFoundHandler()})
	if rrt.rt == nil || rrt.wl == "" {
		t.Fatal("expected applyRemoteReindexTarget to set transport and whitelist")
	}
	if _, err := (inProcessHandlerTransport{}).RoundTrip(httptest.NewRequest(http.MethodGet, "http://conformance.local/", nil)); err == nil {
		t.Fatal("expected error from nil inProcessHandlerTransport")
	}

	// 3. isBasicLicenseRestrictionSection
	sec := SpecSection{
		Name: "basic license section",
		Steps: []SpecStep{
			{Op: "do", Value: &OrderedMap{Fields: []YAMLField{{Key: "catch", Value: "current license is non-compliant"}}}},
			{Op: "match", Value: "bad-non-map"},
			{Op: "contains", Value: map[string]any{"reason": "current license is non-compliant"}},
		},
	}
	if !isBasicLicenseRestrictionSection(sec) {
		t.Fatal("expected isBasicLicenseRestrictionSection=true")
	}

	// 4. ScoreDirectories with colliding filenames & ScoreSuiteFS
	tmpDir1 := t.TempDir()
	tmpDir2 := t.TempDir()
	specContent := "---\n\"ok\":\n  - do:\n      info: {}\n"
	if err := os.WriteFile(filepath.Join(tmpDir1, "same.yml"), []byte(specContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir2, "same.yml"), []byte(specContent), 0o600); err != nil {
		t.Fatal(err)
	}
	sc, err := ScoreDirectories(SuiteOptions{
		TargetVersion: "8.15.5",
		NewHandler: func() http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
			})
		},
	}, tmpDir1, tmpDir2)
	if err != nil || sc.TotalFiles != 2 {
		t.Fatalf("ScoreDirectories failed: sc=%+v err=%v", sc, err)
	}

	fsys := fstest.MapFS{
		".git/ignored.yml": {Data: []byte(specContent)},
		"sub/test.yml":     {Data: []byte(specContent)},
	}
	scFS, err := ScoreSuiteFS(SuiteOptions{
		TargetVersion: "8.15.5",
		NewHandler: func() http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
			})
		},
	}, fsys)
	if err != nil || scFS.TotalFiles != 1 {
		t.Fatalf("ScoreSuiteFS failed: sc=%+v err=%v", scFS, err)
	}

	// 5. SchemaValidator uncovered branches
	const schemaJSON = `{
  "endpoints": [
    {
      "name": "cov.ep",
      "urls": [{"methods": ["GET"], "path": "/_cov/{target}"}],
      "response": {"name": "CovResp", "namespace": "cov"},
      "responseMediaType": []
    }
  ],
  "types": [
    {
      "kind": "interface",
      "name": {"name": "BaseObj", "namespace": "cov"},
      "properties": [{"name": "base_id", "type": {"kind": "instance_of", "type": {"name": "string", "namespace": "_builtins"}}, "required": true}],
      "additionalProperties": {"key": {"kind": "instance_of", "type": {"name": "string", "namespace": "_builtins"}}, "value": {"kind": "instance_of", "type": {"name": "number", "namespace": "_builtins"}}}
    },
    {
      "kind": "interface",
      "name": {"name": "CovResp", "namespace": "cov"},
      "inherits": {"type": {"name": "BaseObj", "namespace": "cov"}},
      "properties": [
        {"name": "items", "type": {"kind": "array_of", "value": {"kind": "instance_of", "type": {"name": "number", "namespace": "_builtins"}}}},
        {"name": "esql", "type": {"kind": "instance_of", "type": {"name": "EsqlColumns", "namespace": "_types"}}},
        {"name": "kind", "type": {"kind": "instance_of", "type": {"name": "KindEnum", "namespace": "cov"}}}
      ]
    },
    {
      "kind": "enum",
      "name": {"name": "KindEnum", "namespace": "cov"},
      "members": [{"name": "true"}, {"name": "alpha"}]
    },
    {
      "kind": "interface",
      "name": {"name": "ErrorResponseBase", "namespace": "_types"},
      "properties": [{"name": "status", "type": {"kind": "instance_of", "type": {"name": "number", "namespace": "_builtins"}}, "required": true}]
    }
  ]
}`
	v, err := ParseSpecSchemaValidator([]byte(schemaJSON))
	if err != nil {
		t.Fatalf("ParseSpecSchemaValidator failed: %v", err)
	}
	if !acceptsJSONMedia(nil) {
		t.Fatal("expected acceptsJSONMedia(nil)=true")
	}
	if ep := v.MatchEndpoint(http.MethodGet, "/_cov/my_idx"); ep != "cov.ep" {
		t.Fatalf("MatchEndpoint failed: ep=%q", ep)
	}
	if !isSpecWildcardTargetSegment("_all,my_idx") || isSpecWildcardTargetSegment("_doc") {
		t.Fatal("unexpected isSpecWildcardTargetSegment")
	}
	// Valid response
	if err := v.ValidateHTTPResponse("cov.ep", 200, []byte(`{"base_id":"1","items":[1,2],"esql":{"columns":[{"name":"a","type":"keyword"}],"values":[["x"]]},"kind":"alpha","extra":5}`)); err != nil {
		t.Fatalf("ValidateHTTPResponse valid failed: %v", err)
	}
	// Invalid array element
	if err := v.ValidateHTTPResponse("cov.ep", 200, []byte(`{"base_id":"1","items":["bad"]}`)); err == nil {
		t.Fatal("expected error for invalid array element")
	}
	// Invalid ErrorResponseBase on 400
	if err := v.ValidateHTTPResponse("cov.ep", 400, []byte(`{"error":{"type":"x"},"status":"not-int"}`)); err == nil {
		t.Fatal("expected error for invalid ErrorResponseBase")
	}
	// Bool vs non-bool enum member
	if err := v.validateTypeExpr("$.kind", true, specTypeExpr{Kind: "instance_of", Type: &specTypeName{Name: "KindEnum", Namespace: "cov"}}, nil, 0); err != nil {
		t.Fatalf("expected bool true to match enum member true: %v", err)
	}
	if !schemaLiteralEquals("x", "x") {
		t.Fatal("expected schemaLiteralEquals('x','x')=true")
	}
	sub := substituteTypeExpr(specTypeExpr{Kind: "union_of"}, nil)
	if sub.Kind != "union_of" {
		t.Fatal("expected union_of preserved")
	}
	subArr := substituteTypeExpr(specTypeExpr{Kind: "array_of"}, nil)
	if subArr.Kind != "array_of" {
		t.Fatal("expected array_of preserved")
	}
}

type customStringerR69 string

func (c customStringerR69) String() string { return string(c) }

func TestRound69Cov2Compliance_Wave2Expansion(t *testing.T) {
	t.Parallel()

	if feats := DefaultSupportedClusterFeaturesForVersion(""); !feats["gte_v8.0.0"] && len(feats) == 0 {
		t.Fatal("expected non-empty default cluster features")
	}

	ctx := newRunnerContext(http.DefaultClient, "http://127.0.0.1:9200")
	ctx.lastResponse = map[string]any{"v": "hello"}
	ctx.stash["nested"] = map[string]any{"k": "v"}
	if err := ctx.execSet(map[string]any{"$nested.k": "out_var"}); err != nil {
		t.Fatalf("execSet nested stash failed: %v", err)
	}
	if ctx.stash["out_var"] != "hello" {
		t.Fatalf("expected out_var=hello, got %v", ctx.stash["out_var"])
	}
	if spec, err := ctx.buildActionRequest("clear_scroll", map[string]any{"scroll_id": customStringerR69("_all")}); err != nil || spec.path != "/_search/scroll/_all" {
		t.Fatalf("clear_scroll customStringerR69('_all') = %+v err=%v", spec, err)
	}

	// ScoreDirectories exercising failing section step and teardown step without aborting t
	tmpDir := t.TempDir()
	failSpec := "---\n\"failing section\":\n  - do:\n      info: {}\n  - match:\n      missing_field: 1\nteardown:\n  - do:\n      nonexistent_action_xyz: {}\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "fail.yml"), []byte(failSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	sc, err := ScoreDirectories(SuiteOptions{
		TargetVersion: "8.15.5",
		NewHandler: func() http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
			})
		},
	}, tmpDir)
	if err != nil || sc.SectionsFailed != 1 {
		t.Fatalf("expected 1 failed section, got sc=%+v err=%v", sc, err)
	}
}

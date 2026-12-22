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
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doMLCov2RawReq(t *testing.T, s *Server, method, path, body string, hdrs map[string]string) (int, []byte, http.Header) {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		if hdrs["Content-Type"] == "" {
			req.Header.Set("Content-Type", "application/json")
		}
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()
	return res.StatusCode, rec.Body.Bytes(), res.Header
}

func TestRound71Wave4_MLCov2_UtilityParsersAndHelpers(t *testing.T) {
	t.Parallel()
	// parseMLByteSize branches
	validByteCases := []struct {
		in   any
		want int64
	}{
		{float64(128), 128},
		{int(256), 256},
		{int64(512), 512},
		{json.Number("1024"), 1024},
		{json.Number("1024.5"), 1024},
		{"-1", -1},
		{"1pb", 1024 * 1024 * 1024 * 1024 * 1024},
		{"1p", 1024 * 1024 * 1024 * 1024 * 1024},
		{"1tb", 1024 * 1024 * 1024 * 1024},
		{"1t", 1024 * 1024 * 1024 * 1024},
		{"2g", 2 * 1024 * 1024 * 1024},
		{"3m", 3 * 1024 * 1024},
		{"4kb", 4 * 1024},
		{"5k", 5 * 1024},
		{"64b", 64},
		{"100", 100},
	}
	for _, tc := range validByteCases {
		got, err := parseMLByteSize(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("parseMLByteSize(%#v) = %d, %v (want %d)", tc.in, got, err, tc.want)
		}
	}
	invalidByteCases := []any{
		math.NaN(), math.Inf(1), float64(-1), int(-1), int64(-1),
		json.Number("-5"), json.Number("bad"), json.Number("-2.5"),
		"", "   ", "badmb", "-5kb", "-9", "abc", true,
	}
	for _, in := range invalidByteCases {
		if _, err := parseMLByteSize(in); err == nil {
			t.Fatalf("expected parseMLByteSize(%#v) error", in)
		}
	}

	// formatMLByteSizeCompact & formatMLByteSizeMB
	if got := formatMLByteSizeCompact(0); got != "0b" {
		t.Fatalf("formatMLByteSizeCompact(0) = %q", got)
	}
	if got := formatMLByteSizeCompact(512); got != "512b" {
		t.Fatalf("formatMLByteSizeCompact(512) = %q", got)
	}
	if got := formatMLByteSizeCompact(4096); got != "4kb" {
		t.Fatalf("formatMLByteSizeCompact(4096) = %q", got)
	}
	if got := formatMLByteSizeCompact(3 * 1024 * 1024); got != "3mb" {
		t.Fatalf("formatMLByteSizeCompact(3mb) = %q", got)
	}
	if got := formatMLByteSizeCompact(2 * 1024 * 1024 * 1024); got != "2gb" {
		t.Fatalf("formatMLByteSizeCompact(2gb) = %q", got)
	}
	if got := formatMLByteSizeMB(0); got != "0b" {
		t.Fatalf("formatMLByteSizeMB(0) = %q", got)
	}
	if got := formatMLByteSizeMB(512); got != "512b" {
		t.Fatalf("formatMLByteSizeMB(512) = %q", got)
	}
	if got := formatMLByteSizeMB(4096); got != "4kb" {
		t.Fatalf("formatMLByteSizeMB(4096) = %q", got)
	}
	if got := formatMLByteSizeMB(1024*1024 + 1); got != "2mb" {
		t.Fatalf("formatMLByteSizeMB(1mb+1) = %q", got)
	}

	// normalizeMLModelMemoryLimit
	for _, tc := range []struct {
		in   any
		want string
	}{
		{float64(64), "64mb"},
		{int(128), "128mb"},
		{int64(256), "256mb"},
		{json.Number("512"), "512mb"},
		{"2gb", "2048mb"},
	} {
		sVal, bVal, err := normalizeMLModelMemoryLimit(tc.in)
		if err != nil || sVal != tc.want || bVal <= 0 {
			t.Fatalf("normalizeMLModelMemoryLimit(%#v) = %q, %d, %v", tc.in, sVal, bVal, err)
		}
	}
	for _, bad := range []any{float64(0), math.NaN(), int(0), int64(-1), json.Number("0"), "-1", "bad", true} {
		if _, _, err := normalizeMLModelMemoryLimit(bad); err == nil {
			t.Fatalf("expected normalizeMLModelMemoryLimit(%#v) error", bad)
		}
	}

	// parseMLDurationSeconds
	for _, tc := range []struct {
		in   any
		want int64
	}{
		{float64(30), 30},
		{int(45), 45},
		{int64(60), 60},
		{json.Number("90"), 90},
		{json.Number("12.5"), 12},
		{"120", 120},
		{"2m", 120},
	} {
		got, err := parseMLDurationSeconds(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("parseMLDurationSeconds(%#v) = %d, %v", tc.in, got, err)
		}
	}
	for _, bad := range []any{math.NaN(), math.Inf(-1), json.Number("x"), "", "-5m", "not_dur", false} {
		if _, err := parseMLDurationSeconds(bad); err == nil {
			t.Fatalf("expected parseMLDurationSeconds(%#v) error", bad)
		}
	}

	// parseMLDateMillis & parseMLRecordTimeWithFormat
	for _, tc := range []any{
		float64(1700000000000),
		int64(1700000000000),
		int(1700000000),
		json.Number("1700000000000"),
		json.Number("1700000000000.0"),
		"1700000000000",
		"2023-11-14T22:13:20Z",
		"2023-11-14",
		"2023-11-14T22:13:20Z||+1h",
		"now-1h/h",
	} {
		if _, err := parseMLDateMillis(tc); err != nil {
			t.Fatalf("parseMLDateMillis(%#v) failed: %v", tc, err)
		}
	}
	for _, bad := range []any{math.NaN(), json.Number("bad"), "", "bad||+1h", "not_a_date", true} {
		if _, err := parseMLDateMillis(bad); err == nil {
			t.Fatalf("expected parseMLDateMillis(%#v) error", bad)
		}
	}
	for _, v := range []any{float64(1700), int64(1700), int(1700), json.Number("1700"), "1700"} {
		if ms, err := parseMLRecordTimeWithFormat(v, "epoch"); err != nil || ms != 1700000 {
			t.Fatalf("parseMLRecordTimeWithFormat(%#v, epoch) = %d, %v", v, ms, err)
		}
	}
	if _, err := parseMLRecordTimeWithFormat(json.Number("bad"), "epoch"); err == nil {
		t.Fatal("expected error for bad json.Number in epoch format")
	}
	if _, err := parseMLRecordTimeWithFormat("bad", "epoch"); err == nil {
		t.Fatal("expected error for bad string in epoch format")
	}
	if ms, err := parseMLRecordTimeWithFormat(int64(1700000000000), "epoch_ms"); err != nil || ms != 1700000000000 {
		t.Fatalf("epoch_ms failed: %d, %v", ms, err)
	}
	if ms, err := parseMLRecordTimeWithFormat("2023-11-14T22:13:20Z", ""); err != nil || ms == 0 {
		t.Fatalf("default format failed: %d, %v", ms, err)
	}

	// parseMLBoolParam
	for _, tr := range []string{"true", "1", "yes", "on"} {
		if b, err := parseMLBoolParam(tr, false); err != nil || !b {
			t.Fatalf("parseMLBoolParam(%q) = %v, %v", tr, b, err)
		}
	}
	for _, fl := range []string{"false", "0", "no", "off"} {
		if b, err := parseMLBoolParam(fl, true); err != nil || b {
			t.Fatalf("parseMLBoolParam(%q) = %v, %v", fl, b, err)
		}
	}
	if b, err := parseMLBoolParam("", true); err != nil || !b {
		t.Fatalf("parseMLBoolParam empty = %v, %v", b, err)
	}
	if _, err := parseMLBoolParam("maybe", false); err == nil {
		t.Fatal("expected error for parseMLBoolParam(maybe)")
	}

	// parseMLPagination
	reqPag := httptest.NewRequest(http.MethodGet, "/_ml?from=2&size=5", nil)
	if f, sz, exp, errStr := parseMLPagination(reqPag, map[string]any{"page": map[string]any{"from": 1, "size": 3}}, 100); errStr != "" || f != 1 || sz != 3 || !exp {
		t.Fatalf("unexpected pagination: f=%d sz=%d exp=%v err=%s", f, sz, exp, errStr)
	}
	for _, badURL := range []string{"/_ml?from=-1", "/_ml?size=bad"} {
		rBad := httptest.NewRequest(http.MethodGet, badURL, nil)
		if _, _, _, errStr := parseMLPagination(rBad, nil, 100); errStr == "" {
			t.Fatalf("expected pagination error for %s", badURL)
		}
	}
	for _, badBody := range []map[string]any{
		{"from": -1},
		{"size": -2},
		{"page": map[string]any{"from": -1}},
		{"page": map[string]any{"size": -1}},
	} {
		if _, _, _, errStr := parseMLPagination(nil, badBody, 100); errStr == "" {
			t.Fatalf("expected pagination error for body %+v", badBody)
		}
	}
	if f, sz, exp, errStr := parseMLPagination(nil, map[string]any{"from": 3, "size": 7}, 100); errStr != "" || f != 3 || sz != 7 || !exp {
		t.Fatalf("unexpected body pagination: f=%d sz=%d exp=%v err=%s", f, sz, exp, errStr)
	}

	// formatESDurationFromSeconds & formatESBucketSpan
	for _, tc := range []struct {
		sec  int64
		want string
	}{
		{0, "0s"},
		{86400 * 2, "2d"},
		{3600 * 3, "3h"},
		{60 * 7, "7m"},
		{19, "19s"},
	} {
		if got := formatESDurationFromSeconds(tc.sec); got != tc.want {
			t.Fatalf("formatESDurationFromSeconds(%d) = %q, want %q", tc.sec, got, tc.want)
		}
	}

	// stripMLJobGeneratedFields, stripMLDatafeedGeneratedFields, stripMLDFAGeneratedFields
	strippedJob := stripMLJobGeneratedFields(map[string]any{
		"job_id":                 "j1",
		"job_type":               "anomaly_detector",
		"job_version":            "8.15.5",
		"create_time":            123,
		"finished_time":          456,
		"datafeed_config":        map[string]any{},
		"state":                  "closed",
		"assignment_explanation": "x",
		"results_index_name":     "shared",
		"analysis_limits":        map[string]any{},
		"data_description":       map[string]any{"time_field": "t", "format": "xcontent"},
	})
	if _, has := strippedJob["analysis_limits"]; has {
		t.Fatal("expected empty analysis_limits stripped")
	}
	if _, has := strippedJob["data_description"].(map[string]any)["format"]; has {
		t.Fatal("expected data_description.format stripped")
	}
	strippedDF := stripMLDatafeedGeneratedFields(map[string]any{
		"datafeed_id":               "df1",
		"create_time":               1,
		"state":                     "stopped",
		"assignment_explanation":    "x",
		"authorization":             map[string]any{},
		"chunking_config":           map[string]any{},
		"query_delay":               "60s",
		"delayed_data_check_config": map[string]any{},
	})
	if len(strippedDF) != 1 || strippedDF["datafeed_id"] != "df1" {
		t.Fatalf("unexpected strippedDF: %+v", strippedDF)
	}
	strippedDFA := stripMLDFAGeneratedFields(map[string]any{
		"id":            "dfa1",
		"_state":        "stopped",
		"create_time":   1,
		"version":       "8.15.5",
		"authorization": map[string]any{},
	})
	if len(strippedDFA) != 1 || strippedDFA["id"] != "dfa1" {
		t.Fatalf("unexpected strippedDFA: %+v", strippedDFA)
	}

	// lookupMLNestedField
	if _, ok := lookupMLNestedField(nil, "a"); ok {
		t.Fatal("expected false for nil doc")
	}
	docNested := map[string]any{
		"flat.key": "v1",
		"kw":       "v2",
		"ml":       map[string]any{"score": 0.9, "leaf": "ok"},
		"scalar":   42,
	}
	if v, ok := lookupMLNestedField(docNested, "flat.key"); !ok || v != "v1" {
		t.Fatalf("flat.key lookup failed: %v, %v", v, ok)
	}
	if v, ok := lookupMLNestedField(docNested, "kw.keyword"); !ok || v != "v2" {
		t.Fatalf("kw.keyword lookup failed: %v, %v", v, ok)
	}
	if v, ok := lookupMLNestedField(docNested, "ml.score.keyword"); !ok || v != 0.9 {
		t.Fatalf("ml.score.keyword lookup failed: %v, %v", v, ok)
	}
	if _, ok := lookupMLNestedField(docNested, "scalar.sub"); ok {
		t.Fatal("expected false traversing non-map")
	}
	if _, ok := lookupMLNestedField(docNested, "ml.missing"); ok {
		t.Fatal("expected false for missing nested key")
	}

	// Server locked helpers: settings, calendars, group conflicts, cleanup, upgrade mode, index/query docs
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	if v, ok := lookupMLSettingNestedLocked(nil, "a.b"); ok || v != nil {
		t.Fatal("expected false for nil settings store")
	}
	nestedStore := map[string]any{
		"xpack": map[string]any{
			"ml": map[string]any{
				"max_model_memory_limit": float64(536870912),
			},
		},
	}
	if v, ok := lookupMLSettingNestedLocked(nestedStore, "xpack.ml.max_model_memory_limit"); !ok || v == nil {
		t.Fatal("expected nested lookup hit")
	}
	s.mu.Lock()
	s.clusterPersistentSettings = map[string]any{
		"xpack": map[string]any{
			"ml": map[string]any{
				"max_model_memory_limit": float64(268435456),
			},
		},
		"cluster": map[string]any{
			"persistent_tasks": map[string]any{
				"allocation": map[string]any{"enable": "none"},
			},
		},
	}
	if b, ok, str := getMLMaxModelMemoryLimitLocked(s); !ok || b != 268435456 || str != "256mb" {
		t.Fatalf("getMLMaxModelMemoryLimitLocked = %d, %v, %q", b, ok, str)
	}
	if !isMLPersistentTasksDisabledLocked(s) {
		t.Fatal("expected isMLPersistentTasksDisabledLocked=true")
	}
	s.clusterTransientSettings = map[string]any{"xpack.ml.max_model_memory_limit": "  "}
	s.clusterPersistentSettings = map[string]any{}
	if _, ok, _ := getMLMaxModelMemoryLimitLocked(s); ok {
		t.Fatal("expected false for blank max_model_memory_limit")
	}
	s.clusterTransientSettings = map[string]any{}

	// removeJobFromCalendarsLocked & checkMLJobGroupConflictsLocked & cleanupDeletedMLJobLocked & applyMLUpgradeModeLocked
	s.mlJobs = map[string]map[string]any{
		"j_existing": {"job_id": "j_existing", "groups": []any{"g_used"}, "state": "opened"},
	}
	s.mlDatafeeds = map[string]map[string]any{
		"df_running": {"datafeed_id": "df_running", "job_id": "j_existing", "state": "started"},
	}
	s.mlCalendars = map[string]map[string]any{
		"cal1": {"calendar_id": "cal1", "job_ids": []any{"j_existing", "j_other"}},
		"cal2": {"calendar_id": "cal2", "job_ids": []any{}},
	}
	applyMLUpgradeModeLocked(s, true)
	if !s.mlUpgradeMode || s.mlJobs["j_existing"]["assignment_explanation"] == "" {
		t.Fatal("expected upgrade mode assignment_explanation on opened job")
	}
	applyMLUpgradeModeLocked(s, false)
	if s.mlUpgradeMode || s.mlJobs["j_existing"]["assignment_explanation"] != nil {
		t.Fatal("expected upgrade mode cleared on opened job")
	}

	if st, _, _ := checkMLJobGroupConflictsLocked(s, "j_existing", nil, false); st == 0 {
		t.Fatal("expected duplicate job error")
	}
	if st, _, _ := checkMLJobGroupConflictsLocked(s, "g_used", nil, false); st == 0 {
		t.Fatal("expected job id clashing with group error")
	}
	if st, _, _ := checkMLJobGroupConflictsLocked(s, "j_new", []string{"j_new"}, false); st == 0 {
		t.Fatal("expected group clashing with job id error")
	}
	if st, _, _ := checkMLJobGroupConflictsLocked(s, "j_new", []string{"j_existing"}, false); st == 0 {
		t.Fatal("expected group clashing with existing job error")
	}
	if st, _, _ := cleanupDeletedMLJobLocked(s, "missing_j", false); st != http.StatusNotFound {
		t.Fatalf("expected 404 missing job cleanup, got %d", st)
	}
	if st, _, _ := cleanupDeletedMLJobLocked(s, "j_existing", false); st != http.StatusConflict {
		t.Fatalf("expected 409 opened job cleanup, got %d", st)
	}
	s.mlJobs["j_existing"]["state"] = "closed"
	if st, _, _ := cleanupDeletedMLJobLocked(s, "j_existing", false); st != http.StatusConflict {
		t.Fatalf("expected 409 started datafeed cleanup, got %d", st)
	}
	if st, _, _ := cleanupDeletedMLJobLocked(s, "j_existing", true); st != 0 {
		t.Fatalf("expected 0 force cleanup, got %d", st)
	}
	s.mu.Unlock()

	// indexMLDocument & queryMLResultsDocs on closed index & alias
	doMLParityReq(t, s, http.MethodPut, "/cov2_ml_res", `{"mappings":{"properties":{"job_id":{"type":"keyword"}}}}`)
	doMLParityReq(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"cov2_ml_res","alias":"cov2_ml_alias"}}]}`)
	doMLParityReq(t, s, http.MethodPost, "/cov2_ml_res/_close", ``)
	if err := indexMLDocument(s, "cov2_ml_res", "d1", map[string]any{"job_id": "j1"}); err == nil {
		t.Fatal("expected error indexing into closed ML index")
	}
	if err := indexMLDocument(s, "cov2_ml_alias", "d1", map[string]any{"job_id": "j1"}); err == nil {
		t.Fatal("expected error indexing into closed ML alias target")
	}
	if _, st, _, _ := queryMLResultsDocsWithReq(s, nil, "cov2_ml_alias", nil, 10); st != http.StatusForbidden {
		t.Fatalf("expected 403 querying closed ML alias, got %d", st)
	}
}

func TestRound71Wave4_MLCov2_JobValidationAndMemoryEstimation(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// validateAndNormalizeMLDetector direct edges
	if st, _, _ := validateAndNormalizeMLDetector(nil); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for nil detector, got %d", st)
	}
	if st, _, _ := validateAndNormalizeMLDetector(map[string]any{}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty detector function, got %d", st)
	}
	if st, _, _ := validateAndNormalizeMLDetector(map[string]any{"function": "bogus_fn"}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown detector function, got %d", st)
	}
	if st, _, _ := validateAndNormalizeMLDetector(map[string]any{"function": "hl"}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for high_mean missing field_name, got %d", st)
	}
	detNorm := map[string]any{
		"function":     "hl",
		"field_name":   "rt",
		"custom_rules": []any{map[string]any{"scope": map[string]any{"svc": map[string]any{"filter_id": "f1"}}}},
	}
	if st, _, _ := validateAndNormalizeMLDetector(detNorm); st != 0 || detNorm["function"] != "high_mean" {
		t.Fatalf("expected hl -> high_mean normalization, got st=%d det=%+v", st, detNorm)
	}

	// Set cluster max_model_memory_limit to 512mb for limit tests
	doMLParityReq(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"xpack.ml.max_model_memory_limit":"512mb"}}`)

	// _validate endpoint invalid jobs
	invalidJobs := []string{
		`{"model_snapshot_id":"s1","analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"job_id":"_bad","analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"groups":"not_array","analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"groups":[123],"analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"groups":["_bad"],"analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"data_description":"bad","analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"data_description":{"format":"csv"},"analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"analysis_config":null}`,
		`{"analysis_config":{"categorization_filters":["a"],"categorization_analyzer":{"tokenizer":"ml_standard"},"detectors":[{"function":"count"}]}}`,
		`{"analysis_config":{"bucket_span":"-5m","detectors":[{"function":"count"}]}}`,
		`{"analysis_config":{"bucket_span":"5m","model_prune_window":"bad","detectors":[{"function":"count"}]}}`,
		`{"analysis_config":{"bucket_span":"5m","model_prune_window":"7m","detectors":[{"function":"count"}]}}`,
		`{"analysis_config":{"bucket_span":"5m","model_prune_window":"5m","detectors":[{"function":"count"}]}}`,
		`{"analysis_config":{"detectors":[]}}`,
		`{"analysis_config":{"detectors":["not_obj"]}}`,
		`{"analysis_config":{"detectors":[{"function":"max","field_name":"time"}]},"data_description":{"time_field":"time"}}`,
		`{"analysis_config":{"detectors":[{"function":"count"},{"function":"count"}]}}`,
		`{"analysis_config":{"influencers":["time"],"detectors":[{"function":"count"}]},"data_description":{"time_field":"time"}}`,
		`{"model_snapshot_retention_days":-1,"analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"model_snapshot_retention_days":5,"daily_model_snapshot_retention_after_days":-1,"analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"model_snapshot_retention_days":5,"daily_model_snapshot_retention_after_days":8,"analysis_config":{"detectors":[{"function":"count"}]}}`,
		`{"analysis_config":{"detectors":[{"function":"count"}]},"analysis_limits":{"model_memory_limit":"bad"}}`,
		`{"analysis_config":{"detectors":[{"function":"count"}]},"analysis_limits":{"model_memory_limit":"1gb"}}`,
	}
	for _, payload := range invalidJobs {
		if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/_validate", payload); code != http.StatusBadRequest {
			t.Fatalf("expected 400 validating %s, got %d", payload, code)
		}
	}
	// Invalid method on _validate and _validate/detector and _estimate_model_memory
	for _, ep := range []string{"/_ml/anomaly_detectors/_validate", "/_ml/anomaly_detectors/_validate/detector", "/_ml/anomaly_detectors/_estimate_model_memory"} {
		if code, _, _ := doMLParityReq(t, s, http.MethodGet, ep, ``); code != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 for GET %s, got %d", ep, code)
		}
	}

	// Valid _validate with categorization_filters, non-integral bucket_span deprecation warnings, top-level model_prune_window, model_plot_config
	for _, validPayload := range []string{
		`{"groups":["z_grp","a_grp","z_grp"],"model_prune_window":"14m","model_plot_config":{"enabled":true},"data_description":{"format":"delimited","time_field":"ts"},"analysis_config":{"categorization_filters":["foo"],"bucket_span":"7m","detectors":[{"function":"count"}]}}`,
		`{"analysis_config":{"bucket_span":"36h","detectors":[{"function":"count"}]}}`,
	} {
		code, resp, hdr := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/_validate", validPayload)
		if code != http.StatusOK || resp["acknowledged"] != true {
			t.Fatalf("expected 200 on valid _validate %s, got %d %+v", validPayload, code, resp)
		}
		if hdr.Get("Warning") == "" {
			t.Fatalf("expected deprecation Warning header for %s", validPayload)
		}
	}

	// PUT job validation errors (mismatched job_id, invalid job_id, group == job_id)
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_j1", `{"job_id":"other","analysis_config":{"detectors":[{"function":"count"}]}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 mismatched job_id, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/_bad", `{"analysis_config":{"detectors":[{"function":"count"}]}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid job_id, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_j1", `{"groups":["cov2_j1"],"analysis_config":{"detectors":[{"function":"count"}]}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 group == job_id, got %d", code)
	}

	// _estimate_model_memory branches
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{}`, http.StatusOK},
		{`{"analysis_config":{"detectors":[]}}`, http.StatusOK},
		{`{"analysis_config":{"detectors":[{"function":"max","field_name":"rt","over_field_name":"svc"}]}}`, http.StatusBadRequest},
		{`{"analysis_config":{"detectors":[{"function":"max","field_name":"rt","partition_field_name":"host"}]}}`, http.StatusBadRequest},
		{`{"analysis_config":{"influencers":["user"],"detectors":[{"function":"count"}]}}`, http.StatusBadRequest},
		{`{"analysis_config":{"influencers":["user","host"],"detectors":[{"function":"max","field_name":"rt","by_field_name":"svc","over_field_name":"op","partition_field_name":"host"}]},"overall_cardinality":{"svc":100,"op":50,"host":10},"max_bucket_cardinality":{"user":200,"host":5}}`, http.StatusOK},
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/_estimate_model_memory", tc.body); code != tc.code {
			t.Fatalf("_estimate_model_memory(%s) = %d, want %d", tc.body, code, tc.code)
		}
	}
}

func TestRound71Wave4_MLCov2_EvaluateDataFrame(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// Create test index with float, double, boolean, keyword, nested top_classes
	doMLParityReq(t, s, http.MethodPut, "/cov2_eval_idx", `{
		"mappings": {
			"properties": {
				"actual_bool": {"type": "boolean"},
				"actual_num": {"type": "double"},
				"pred_prob": {"type": "float"},
				"pred_double": {"type": "double"},
				"actual_cls": {"type": "keyword"},
				"pred_cls": {"type": "keyword"},
				"tag": {"type": "keyword"},
				"ml.outlier_score": {"type": "double"},
				"ml.top_classes": {"type": "object"}
			}
		}
	}`)

	docs := []string{
		`{"actual_bool":true,"actual_num":10.0,"pred_prob":0.9,"pred_double":9.5,"actual_cls":"cat","pred_cls":"cat","tag":"both","ml":{"outlier_score":0.9,"top_classes":[{"class_name":"cat","class_probability":0.8},{"class_name":"dog","class_probability":0.15},{"class_name":"bird","class_probability":0.05}]}}`,
		`{"actual_bool":true,"actual_num":20.0,"pred_prob":0.9,"pred_double":21.0,"actual_cls":"cat","pred_cls":"dog","tag":"both","ml":{"outlier_score":0.8,"top_classes":[{"class_name":"cat","class_probability":0.6},{"class_name":"dog","class_probability":0.3},{"class_name":"bird","class_probability":0.1}]}}`,
		`{"actual_bool":false,"actual_num":30.0,"pred_prob":0.2,"pred_double":29.0,"actual_cls":"dog","pred_cls":"dog","tag":"both","ml":{"outlier_score":0.2,"top_classes":[{"class_name":"cat","class_probability":0.2},{"class_name":"dog","class_probability":0.7},{"class_name":"bird","class_probability":0.1}]}}`,
		`{"actual_bool":false,"actual_num":40.0,"pred_prob":0.1,"pred_double":41.0,"actual_cls":"bird","pred_cls":"cat","tag":"both","ml":{"outlier_score":0.1,"top_classes":[{"class_name":"cat","class_probability":0.5},{"class_name":"dog","class_probability":0.2},{"class_name":"bird","class_probability":0.3}]}}`,
		`{"actual_bool":true,"actual_num":10.0,"pred_prob":0.8,"pred_double":10.0,"actual_cls":"cat","pred_cls":"cat","tag":"pos_only","ml":{"outlier_score":0.7,"top_classes":[{"class_name":"dog","class_probability":0.9}]}}`,
		`{"actual_bool":false,"actual_num":0.0,"pred_prob":0.1,"pred_double":0.0,"actual_cls":"dog","pred_cls":"dog","tag":"neg_only","ml":{"outlier_score":0.1}}`,
	}
	for i, d := range docs {
		doMLParityReq(t, s, http.MethodPut, "/cov2_eval_idx/_doc/"+string(rune('1'+i))+"?refresh=true", d)
	}

	// Top-level validation errors
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{}`, http.StatusBadRequest},
		{`{"index":"cov2_eval_idx"}`, http.StatusBadRequest},
		{`{"index":"no_such_idx","evaluation":{"regression":{"actual_field":"a","predicted_field":"p"}}}`, http.StatusNotFound},
		{`{"index":"cov2_eval_idx","evaluation":{}}`, http.StatusBadRequest},
		{`{"index":"cov2_eval_idx","evaluation":{"regression":null}}`, http.StatusBadRequest},
		{`{"index":"cov2_eval_idx","evaluation":{"regression":{"actual_field":"actual_num","predicted_field":"pred_double","metrics":{}}}}`, http.StatusBadRequest},
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", tc.body); code != tc.code {
			t.Fatalf("_evaluate(%s) = %d, want %d", tc.body, code, tc.code)
		}
	}

	// Outlier detection & binary_soft_classification
	if code, resp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index": "cov2_eval_idx",
		"query": {"term": {"tag": "both"}},
		"evaluation": {"outlier_detection": {"actual_field": "actual_bool"}}
	}`); code != http.StatusOK || resp["outlier_detection"] == nil {
		t.Fatalf("outlier_detection default failed: %d %+v", code, resp)
	}
	if code, resp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index": "cov2_eval_idx",
		"query": {"term": {"tag": "both"}},
		"evaluation": {"binary_soft_classification": {"actual_field": "actual_bool", "predicted_probability_field": "pred_prob"}}
	}`); code != http.StatusOK || resp["binary_soft_classification"] == nil {
		t.Fatalf("binary_soft_classification default failed: %d %+v", code, resp)
	}
	// Single-class without explicit metrics -> auc_roc returns 1.0
	if code, resp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index": "cov2_eval_idx",
		"query": {"term": {"tag": "pos_only"}},
		"evaluation": {"binary_soft_classification": {"actual_field": "actual_bool", "predicted_field": "pred_prob"}}
	}`); code != http.StatusOK || resp["binary_soft_classification"] == nil {
		t.Fatalf("single class default binary_soft_classification failed: %d %+v", code, resp)
	}
	// Explicit metrics with include_curve=true & threshold yielding nil precision
	if code, resp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index": "cov2_eval_idx",
		"query": {"term": {"tag": "both"}},
		"evaluation": {
			"binary_soft_classification": {
				"actual_field": "actual_bool",
				"predicted_field": "pred_prob",
				"metrics": {
					"auc_roc": {"include_curve": true},
					"precision": {"at": [0.99, 0.5]},
					"recall": {"at": [0.5]}
				}
			}
		}
	}`); code != http.StatusOK || resp["binary_soft_classification"] == nil {
		t.Fatalf("explicit binary_soft_classification failed: %d %+v", code, resp)
	}
	// Error cases for outlier/binary_soft_classification
	for _, bad := range []string{
		`{"index":"cov2_eval_idx","evaluation":{"binary_soft_classification":{"actual_field":"actual_bool","predicted_field":"pred_prob","metrics":{"bogus":{}}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"binary_soft_classification":{"actual_field":"actual_bool","predicted_field":"pred_prob","metrics":{"precision":"bad"}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"binary_soft_classification":{"actual_field":"actual_bool","predicted_field":"pred_prob","metrics":{"precision":{"at":[]}}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"binary_soft_classification":{"actual_field":"actual_bool","predicted_field":"pred_prob","metrics":{"recall":{"at":[1.5]}}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"binary_soft_classification":{"actual_field":"missing_f","predicted_field":"pred_prob"}}}`,
		`{"index":"cov2_eval_idx","query":{"term":{"tag":"pos_only"}},"evaluation":{"binary_soft_classification":{"actual_field":"actual_bool","predicted_field":"pred_prob","metrics":{"auc_roc":{}}}}}`,
		`{"index":"cov2_eval_idx","query":{"term":{"tag":"neg_only"}},"evaluation":{"binary_soft_classification":{"actual_field":"actual_bool","predicted_field":"pred_prob","metrics":{"auc_roc":{}}}}}`,
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", bad); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for binary eval %s, got %d", bad, code)
		}
	}

	// Classification: auc_roc with include_curve, accuracy, precision, recall, multiclass_confusion_matrix(size=2)
	if code, resp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index": "cov2_eval_idx",
		"query": {"term": {"tag": "both"}},
		"evaluation": {
			"classification": {
				"actual_field": "actual_cls",
				"predicted_field": "pred_cls",
				"metrics": {
					"auc_roc": {"class_name": "cat", "include_curve": true},
					"accuracy": {},
					"precision": {},
					"recall": {},
					"multiclass_confusion_matrix": {"size": 2}
				}
			}
		}
	}`); code != http.StatusOK || resp["classification"] == nil {
		t.Fatalf("classification evaluation failed: %d %+v", code, resp)
	}
	// Default classification metrics
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index": "cov2_eval_idx",
		"query": {"term": {"tag": "both"}},
		"evaluation": {"classification": {"actual_field": "actual_cls", "predicted_field": "pred_cls"}}
	}`); code != http.StatusOK {
		t.Fatalf("default classification evaluation failed: %d", code)
	}
	// Classification error cases
	for _, bad := range []string{
		`{"index":"cov2_eval_idx","evaluation":{"classification":{"predicted_field":"pred_cls"}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"classification":{"actual_field":"actual_cls","predicted_field":"pred_cls","metrics":{"bogus":{}}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"classification":{"actual_field":"actual_cls","metrics":{"auc_roc":{}}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"classification":{"actual_field":"actual_cls","metrics":{"accuracy":{}}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"classification":{"actual_field":"actual_cls","top_classes_field":"missing_tc","metrics":{"auc_roc":{"class_name":"cat"}}}}}`,
		`{"index":"cov2_eval_idx","query":{"term":{"tag":"both"}},"evaluation":{"classification":{"actual_field":"actual_cls","metrics":{"auc_roc":{"class_name":"never_actual"}}}}}`,
		`{"index":"cov2_eval_idx","query":{"term":{"tag":"pos_only"}},"evaluation":{"classification":{"actual_field":"actual_cls","metrics":{"auc_roc":{"class_name":"cat"}}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"classification":{"actual_field":"actual_cls","metrics":{"auc_roc":{"class_name":"cat"}}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"classification":{"actual_field":"missing_a","predicted_field":"pred_cls","metrics":{"accuracy":{}}}}}`,
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", bad); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for classification eval %s, got %d", bad, code)
		}
	}

	// Regression: default + msle + huber + error branches
	if code, resp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index": "cov2_eval_idx",
		"query": {"term": {"tag": "both"}},
		"evaluation": {"regression": {"actual_field": "actual_num", "predicted_field": "pred_double"}}
	}`); code != http.StatusOK || resp["regression"] == nil {
		t.Fatalf("default regression failed: %d %+v", code, resp)
	}
	if code, resp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index": "cov2_eval_idx",
		"query": {"term": {"tag": "pos_only"}},
		"evaluation": {
			"regression": {
				"actual_field": "actual_num",
				"predicted_field": "pred_double",
				"metrics": {"msle": {"offset": 1.0}, "huber": {"delta": 2.0}, "r_squared": {}}
			}
		}
	}`); code != http.StatusOK || resp["regression"] == nil {
		t.Fatalf("regression msle+huber+r_squared failed: %d %+v", code, resp)
	}
	for _, bad := range []string{
		`{"index":"cov2_eval_idx","evaluation":{"regression":{"predicted_field":"pred_double"}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"regression":{"actual_field":"actual_num"}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"regression":{"actual_field":"actual_num","predicted_field":"pred_double","metrics":{"bogus":{}}}}}`,
		`{"index":"cov2_eval_idx","evaluation":{"regression":{"actual_field":"missing_a","predicted_field":"pred_double"}}}`,
		`{"index":"cov2_eval_idx","query":{"term":{"tag":"neg_only"}},"evaluation":{"regression":{"actual_field":"actual_num","predicted_field":"pred_double","metrics":{"msle":{"offset":0.0}}}}}`,
		`{"index":"cov2_eval_idx","query":{"term":{"tag":"both"}},"evaluation":{"regression":{"actual_field":"actual_num","predicted_field":"pred_double","metrics":{"huber":{"delta":0}}}}}`,
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", bad); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for regression eval %s, got %d", bad, code)
		}
	}
}

func TestRound71Wave4_MLCov2_AnomalyDetectorsSubRoutesResultsSnapshots(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// Create filter + source index
	doMLParityReq(t, s, http.MethodPut, "/_ml/filters/cov2_f", `{"items":["x"]}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_src_idx", `{"mappings":{"properties":{"time":{"type":"date"},"rt":{"type":"double"},"svc":{"type":"keyword"}}}}`)

	// PUT job with embedded datafeed_config (invalid first, then valid)
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_j_emb", `{
		"analysis_config": {"bucket_span":"5m","detectors":[{"function":"count"}]},
		"datafeed_config": {"headers":{"x":"y"}}
	}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid embedded datafeed_config, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_j_emb", `{
		"groups": ["cov2_grp"],
		"analysis_config": {"bucket_span":"5m","detectors":[{"function":"max","field_name":"rt","by_field_name":"svc"}]},
		"data_description": {"time_field":"time"},
		"datafeed_config": {"indices":["cov2_src_idx"]}
	}`); code != http.StatusOK {
		t.Fatalf("PUT cov2_j_emb failed: %d", code)
	}
	// GET job with exclude_generated=true, HEAD 200/404, bad allow_no_match/pagination
	if code, resp, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb?exclude_generated=true", ``); code != http.StatusOK || resp["count"] != float64(1) {
		t.Fatalf("GET exclude_generated failed: %d %+v", code, resp)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodHead, "/_ml/anomaly_detectors/cov2_j_emb", ``); code != http.StatusOK {
		t.Fatalf("HEAD job failed: %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodHead, "/_ml/anomaly_detectors/no_such_j", ``); code != http.StatusNotFound {
		t.Fatalf("HEAD missing job = %d, want 404", code)
	}
	for _, badPath := range []string{
		"/_ml/anomaly_detectors/_all?allow_no_match=bad",
		"/_ml/anomaly_detectors/_all?from=-1",
		"/_ml/anomaly_detectors/no_such_j?allow_no_match=false",
	} {
		code, _, _ := doMLParityReq(t, s, http.MethodGet, badPath, ``)
		if code != http.StatusBadRequest && code != http.StatusNotFound {
			t.Fatalf("unexpected status %d for %s", code, badPath)
		}
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb", `{}`); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST job root, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 PUT without job_id, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodDelete, "/_ml/anomaly_detectors", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 DELETE without job_id, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodDelete, "/_ml/anomaly_detectors/cov2_j_emb?force=bad", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 DELETE bad force, got %d", code)
	}

	// _stats routes
	for _, sp := range []string{
		"/_ml/anomaly_detectors/_stats",
		"/_ml/anomaly_detectors/cov2_j_emb/_stats",
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodGet, sp, ``); code != http.StatusOK {
			t.Fatalf("GET %s failed: %d", sp, code)
		}
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodHead, "/_ml/anomaly_detectors/cov2_j_emb/_stats", ``); code != http.StatusOK {
		t.Fatalf("HEAD _stats failed: %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodHead, "/_ml/anomaly_detectors/no_such/_stats", ``); code != http.StatusNotFound {
		t.Fatalf("HEAD missing _stats = %d, want 404", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/_stats", `{}`); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 POST _stats, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/_stats?allow_no_match=bad", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _stats bad allow_no_match, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/_stats?size=-1", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _stats bad size, got %d", code)
	}

	// _open error branches (missing job, upgrade mode, missing filter, persistent_tasks disabled, bad JSON, wrong method)
	if code, _, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/_open", ``); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _open, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/no_such/_open", ``); code != http.StatusNotFound {
		t.Fatalf("expected 404 _open missing, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPost, "/_ml/set_upgrade_mode?enabled=true", ``)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_open", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _open in upgrade mode, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPost, "/_ml/set_upgrade_mode", `{"enabled":false}`)

	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_j_badfilt", `{"analysis_config":{"detectors":[{"function":"count","custom_rules":[{"scope":{"svc":{"filter_id":"missing_f"}}}]}]}}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_badfilt/_open", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _open missing filter, got %d", code)
	}

	doMLParityReq(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"cluster.persistent_tasks.allocation.enable":"none"}}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_open", ``); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _open persistent tasks disabled, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"cluster.persistent_tasks.allocation.enable":null}}`)

	// Open job + start embedded datafeed, then _close job should stop datafeed
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_open", ``); code != http.StatusOK {
		t.Fatalf("_open failed: %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_j_emb/_start", ``); code != http.StatusOK {
		t.Fatalf("datafeed _start failed: %d", code)
	}

	// _update validation errors and success
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/_all/_update", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _update _all, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/no_such/_update", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 _update unknown, got %d", code)
	}
	for _, badUpd := range []string{
		`{"groups":["_bad"]}`,
		`{"groups":["cov2_j_badfilt"]}`,
		`{"analysis_limits":{"model_memory_limit":"100mb"}}`,
		`{"model_prune_window":"1w"}`,
		`{"model_prune_window":"bad"}`,
		`{"model_prune_window":"7m"}`,
		`{"model_prune_window":"5m"}`,
		`{"model_snapshot_retention_days":-1}`,
		`{"daily_model_snapshot_retention_after_days":-1}`,
		`{"model_snapshot_retention_days":2,"daily_model_snapshot_retention_after_days":5}`,
	} {
		code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_update", badUpd)
		if code != http.StatusBadRequest {
			t.Fatalf("expected 400 _update(%s), got %d", badUpd, code)
		}
	}
	// Valid _update while open (model_prune_window, detectors, model_plot_config)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_update", `{
		"model_prune_window": "15m",
		"model_plot_config": {"enabled": true},
		"detectors": [{"detector_index": 0, "description": "d1", "detector_description": "d2", "custom_rules": [{"scope": {"svc": {"filter_id": "cov2_f"}}}]}]
	}`); code != http.StatusOK {
		t.Fatalf("valid _update failed: %d", code)
	}

	// _flush error paths & pending_buckets skip_time pruning
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/no_such/_flush", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 _flush missing, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_flush?skip_time=bad", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _flush bad skip_time, got %d", code)
	}
	s.mu.Lock()
	s.mlJobs["cov2_j_emb"]["_pending_buckets"] = map[string]any{"1699999000000": map[string]any{}}
	s.mlJobs["cov2_j_emb"]["_last_data_time"] = int64(1700000600000)
	s.mlJobs["cov2_j_emb"]["_bucket_count"] = int64(2)
	s.mlJobs["cov2_j_emb"]["_buckets"] = map[string]any{
		"1700000000000": map[string]any{"job_id": "cov2_j_emb", "result_type": "bucket", "timestamp": int64(1700000000000), "anomaly_score": 40.0, "is_interim": false},
		"1700000300000": map[string]any{"job_id": "cov2_j_emb", "result_type": "bucket", "timestamp": int64(1700000300000), "anomaly_score": 80.0, "is_interim": true},
	}
	s.mlJobs["cov2_j_emb"]["_snapshots"] = map[string]any{
		"s_auto":    map[string]any{"snapshot_id": "s_auto", "job_id": "cov2_j_emb", "description": "auto", "timestamp": int64(1700000000000), "quantiles": map[string]any{}},
		"s_corrupt": map[string]any{"snapshot_id": "s_corrupt", "job_id": "cov2_j_emb", "description": "manual", "timestamp": int64(1700000300000)},
	}
	s.mu.Unlock()
	if code, resp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_flush", `{"skip_time": "1700000300"}`); code != http.StatusOK || resp["flushed"] != true {
		t.Fatalf("_flush with epoch sec skip_time failed: %d %+v", code, resp)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_flush", `{}`); code != http.StatusOK {
		t.Fatalf("_flush without skip_time failed: %d", code)
	}

	// Seed model_size_stats & data_counts & records/influencers/categories into .ml-anomalies-shared for stats & results coverage
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_j_emb-model-size-stats", map[string]any{"job_id": "cov2_j_emb", "result_type": "model_size_stats", "model_bytes": 1024})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_j_emb-data-counts", map[string]any{"job_id": "cov2_j_emb", "result_type": "data_counts", "processed_record_count": 5})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_r1", map[string]any{"job_id": "cov2_j_emb", "result_type": "record", "timestamp": int64(1700000000000), "record_score": 40.0, "is_interim": false})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_r2", map[string]any{"job_id": "cov2_j_emb", "result_type": "record", "timestamp": int64(1700000300000), "record_score": 80.0, "is_interim": true})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_i1", map[string]any{"job_id": "cov2_j_emb", "result_type": "influencer", "timestamp": int64(1700000000000), "influencer_score": 40.0, "is_interim": false})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_i2", map[string]any{"job_id": "cov2_j_emb", "result_type": "influencer", "timestamp": int64(1700000300000), "influencer_score": 80.0, "is_interim": true})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_c1", map[string]any{"job_id": "cov2_j_emb", "result_type": "category", "category_id": 1, "partition_field_value": "api"})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_c2", map[string]any{"job_id": "cov2_j_emb", "result_type": "category", "category_id": 2, "partition_field_value": "web"})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_b1", map[string]any{"job_id": "cov2_j_emb", "result_type": "bucket", "timestamp": int64(1700000000000), "anomaly_score": 40.0, "is_interim": false})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "cov2_b2", map[string]any{"job_id": "cov2_j_emb", "result_type": "bucket", "timestamp": int64(1700000300000), "anomaly_score": 80.0, "is_interim": true})

	if code, stResp, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/_stats", ``); code != http.StatusOK || stResp["count"] != float64(1) {
		t.Fatalf("GET merged _stats failed: %d %+v", code, stResp)
	}

	// Results routes: error branches & POST body filters
	for _, tc := range []struct {
		method string
		path   string
		body   string
		code   int
	}{
		{http.MethodGet, "/_ml/anomaly_detectors/no_such_j/results/buckets", ``, http.StatusNotFound},
		{http.MethodGet, "/_ml/anomaly_detectors/missing*/results/buckets?allow_no_match=false", ``, http.StatusNotFound},
		{http.MethodGet, "/_ml/anomaly_detectors/missing*/results/overall_buckets", ``, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets?allow_no_match=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets?start=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets?end=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets?exclude_interim=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets?desc=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets?from=-1", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets?anomaly_score=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets/1700000000000?start=1", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets/bad_ts", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets/1900000000000", ``, http.StatusNotFound},
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets", `{"timestamp":"1700000000000","expand":true}`, http.StatusOK},
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/results/buckets", `{"start":"1700000000000","end":"1700000900000","exclude_interim":false,"desc":true,"sort":"anomaly_score"}`, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/_all/results/overall_buckets?top_n=0", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/_all/results/overall_buckets?overall_score=-1", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/_all/results/overall_buckets?bucket_span=bad", ``, http.StatusBadRequest},
		{http.MethodPost, "/_ml/anomaly_detectors/_all/results/overall_buckets", `{"top_n":2,"overall_score":10,"start":"1699999000000","end":"1800000000000"}`, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/records?record_score=bad", ``, http.StatusBadRequest},
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/results/records", `{"start":"1700000000000","end":"1700000900000","exclude_interim":true,"desc":false}`, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/influencers?influencer_score=bad", ``, http.StatusBadRequest},
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/results/influencers", `{"start":"1700000000000","end":"1700000900000","exclude_interim":true,"desc":false}`, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/categories/999", ``, http.StatusNotFound},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/results/categories", ``, http.StatusOK},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, tc.body); code != tc.code {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}

	// Synthetic 1700000000000 bucket fallback when job has no buckets
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_j_nobkt", `{"analysis_config":{"detectors":[{"function":"count"}]}}`)
	if code, resp, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/cov2_j_nobkt/results/buckets/1700000000000", ``); code != http.StatusOK || resp["count"] != float64(1) {
		t.Fatalf("expected synthetic 1700000000000 bucket fallback, got %d %+v", code, resp)
	}

	// Model snapshots error & edge cases
	for _, tc := range []struct {
		method string
		path   string
		body   string
		code   int
	}{
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/s_auto/_upgrade/_stats", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/missing/_upgrade/_stats", ``, http.StatusNotFound},
		{http.MethodHead, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/missing/_upgrade/_stats", ``, http.StatusNotFound},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/s_auto/_update", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/missing/_update", `{}`, http.StatusNotFound},
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/s_auto/_bogus", `{}`, http.StatusNotFound},
		{http.MethodDelete, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/missing", ``, http.StatusNotFound},
		{http.MethodPut, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots", `{}`, http.StatusMethodNotAllowed},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots?start=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots?end=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots?desc=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots?from=-1", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/missing_concrete", ``, http.StatusNotFound},
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/s_auto/_upgrade", `{}`, http.StatusOK},
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/s_corrupt/_upgrade", `{}`, http.StatusOK},
		{http.MethodGet, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/_all/_upgrade/_stats", ``, http.StatusOK},
		{http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/s_*", `{"start":"1699999000000","end":"1800000000000","desc":false}`, http.StatusOK},
		{http.MethodDelete, "/_ml/anomaly_detectors/cov2_j_emb/model_snapshots/s_corrupt", ``, http.StatusOK},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, tc.body); code != tc.code {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}

	// _close stops bound started datafeed + _flush on closed job returns 409
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_close", `{}`); code != http.StatusOK {
		t.Fatalf("_close failed: %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_j_emb/_flush", `{}`); code != http.StatusConflict {
		t.Fatalf("expected 409 _flush on closed job, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/no_such/_close?allow_no_match=false", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 _close missing, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodDelete, "/_ml/anomaly_detectors/cov2_j_emb", ``); code != http.StatusOK {
		t.Fatalf("DELETE closed job failed: %d", code)
	}
}

func TestRound71Wave4_MLCov2_DatafeedsPreviewDFAAndAdminRoutes(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// Create source indices (one with time+rt+svc, one without rt mapping)
	doMLParityReq(t, s, http.MethodPut, "/cov2_df_src", `{"mappings":{"properties":{"time":{"type":"date"},"rt":{"type":"double"},"svc":{"type":"keyword"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_df_src/_doc/1?refresh=true", `{"time":1700000000000,"rt":10.5,"svc":"api"}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_df_src/_doc/2?refresh=true", `{"time":1700000300000,"rt":20.5,"svc":"web"}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_df_nomap", `{"mappings":{"properties":{"other":{"type":"keyword"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_df_nomap/_doc/1?refresh=true", `{"other":"x"}`)

	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_df_job", `{
		"analysis_config":{"bucket_span":"5m","detectors":[{"function":"max","field_name":"rt","by_field_name":"svc"}]},
		"data_description":{"time_field":"time"}
	}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_df_job2", `{
		"analysis_config":{"bucket_span":"5m","detectors":[{"function":"max","field_name":"rt"}]},
		"data_description":{"time_field":"time"}
	}`)

	// validateMLDatafeedBody error & normalization branches via PUT /_ml/datafeeds/{id}
	for _, tc := range []struct {
		id   string
		path string
		body string
		code int
	}{
		{"bad", "/_ml/datafeeds/_bad_df", `{"job_id":"cov2_df_job","indices":["cov2_df_src"]}`, http.StatusBadRequest},
		{"mismatch", "/_ml/datafeeds/cov2_df1", `{"datafeed_id":"other","job_id":"cov2_df_job","indices":["cov2_df_src"]}`, http.StatusBadRequest},
		{"no_job", "/_ml/datafeeds/cov2_df1", `{"indices":["cov2_df_src"]}`, http.StatusBadRequest},
		{"empty_idx", "/_ml/datafeeds/cov2_df1", `{"job_id":"cov2_df_job","indices":[]}`, http.StatusBadRequest},
		{"bad_q_type", "/_ml/datafeeds/cov2_df1", `{"job_id":"cov2_df_job","indices":["cov2_df_src"],"query":"bad"}`, http.StatusBadRequest},
		{"unknown_q", "/_ml/datafeeds/cov2_df1", `{"job_id":"cov2_df_job","indices":["cov2_df_src"],"query":{"bogus_query":{}}}`, http.StatusBadRequest},
		{"bad_qp", "/_ml/datafeeds/cov2_df1?ignore_throttled=bad", `{"job_id":"cov2_df_job","indices":["cov2_df_src"]}`, http.StatusBadRequest},
		{"missing_job", "/_ml/datafeeds/cov2_df1", `{"job_id":"no_such_job","indices":["cov2_df_src"]}`, http.StatusNotFound},
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPut, tc.path, tc.body); code != tc.code {
			t.Fatalf("PUT %s (%s) = %d, want %d", tc.path, tc.id, code, tc.code)
		}
	}

	// Valid PUT with string indices, aggs alias, expand_wildcards ordering, query params
	if code, _, hdr := doMLParityReq(t, s, http.MethodPut, "/_ml/datafeeds/cov2_df1?ignore_throttled=false&expand_wildcards=open,closed", `{
		"job_id": "cov2_df_job",
		"indexes": "cov2_df_src",
		"aggs": {"by_svc": {"terms": {"field": "svc"}, "aggs": {"max_rt": {"max": {"field": "rt"}}}}},
		"indices_options": {"expand_wildcards": ["closed", "open", "all"]}
	}`); code != http.StatusOK || hdr.Get("Warning") == "" {
		t.Fatalf("PUT cov2_df1 failed: code=%d warn=%q", code, hdr.Get("Warning"))
	}
	// Duplicate dfID & duplicate job_id
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/datafeeds/cov2_df1", `{"job_id":"cov2_df_job2","indices":["cov2_df_src"]}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate dfID, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/datafeeds/cov2_df_dupjob", `{"job_id":"cov2_df_job","indices":["cov2_df_src"]}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 job already has datafeed, got %d", code)
	}

	// _start error branches & lifecycle
	if code, _, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/datafeeds/cov2_df1/_start", ``); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _start, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/no_such/_start", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 _start unknown df, got %d", code)
	}
	for _, path := range []string{
		"/_ml/datafeeds/cov2_df1/_start?start=bad",
		"/_ml/datafeeds/cov2_df1/_start?end=bad",
		"/_ml/datafeeds/cov2_df1/_start?start=2000&end=1000",
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPost, path, `{}`); code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", path, code)
		}
	}
	// Closed job -> 409
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df1/_start", `{}`); code != http.StatusConflict {
		t.Fatalf("expected 409 _start when job closed, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_df_job/_open", ``)
	// Start with persistent_tasks disabled
	doMLParityReq(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"cluster.persistent_tasks.allocation.enable":"none"}}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df1/_start", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _start persistent tasks disabled, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"cluster.persistent_tasks.allocation.enable":null}}`)

	// Missing concrete index & missing wildcard index & missing field mapping on cov2_df2
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_df_job2/_open", ``)
	doMLParityReq(t, s, http.MethodPut, "/_ml/datafeeds/cov2_df2", `{"job_id":"cov2_df_job2","indices":["no_such_src_idx"]}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df2/_start", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 _start missing concrete index, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df2/_update", `{"indices":["no_such_*"]}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df2/_start", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _start missing wildcard index, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df2/_update", `{"indices":["cov2_df_nomap"]}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df2/_start", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _start missing field mapping, got %d", code)
	}

	// Valid _start with end -> real_time_configured=false, then already started -> 409
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df1/_start", `{"start":"1700000000000","end":"1700003600000"}`); code != http.StatusOK {
		t.Fatalf("valid _start failed: %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df1/_start", `{}`); code != http.StatusConflict {
		t.Fatalf("expected 409 already started, got %d", code)
	}

	// _stats & GET & DELETE error branches
	for _, tc := range []struct {
		method string
		path   string
		code   int
	}{
		{http.MethodPost, "/_ml/datafeeds/_stats", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_ml/datafeeds/_stats?allow_no_match=bad", http.StatusBadRequest},
		{http.MethodGet, "/_ml/datafeeds/_stats?from=-1", http.StatusBadRequest},
		{http.MethodHead, "/_ml/datafeeds/no_such_df/_stats", http.StatusNotFound},
		{http.MethodHead, "/_ml/datafeeds/cov2_df1/_stats", http.StatusOK},
		{http.MethodGet, "/_ml/datafeeds/cov2_df1/_stats", http.StatusOK},
		{http.MethodGet, "/_ml/datafeeds/_all?exclude_generated=true", http.StatusOK},
		{http.MethodGet, "/_ml/datafeeds/_all?allow_no_match=bad", http.StatusBadRequest},
		{http.MethodGet, "/_ml/datafeeds/_all?size=-1", http.StatusBadRequest},
		{http.MethodHead, "/_ml/datafeeds/no_such_df", http.StatusNotFound},
		{http.MethodHead, "/_ml/datafeeds/cov2_df1", http.StatusOK},
		{http.MethodDelete, "/_ml/datafeeds/cov2_df1", http.StatusConflict},
		{http.MethodDelete, "/_ml/datafeeds/no_such_df", http.StatusNotFound},
		{http.MethodDelete, "/_ml/datafeeds/cov2_df1?force=bad", http.StatusBadRequest},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, ``); code != tc.code {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}

	// _stop & _update error branches
	if code, _, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/datafeeds/cov2_df1/_stop", ``); code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 GET _stop, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df1/_stop?allow_no_match=bad", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _stop bad allow_no_match, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/no_such_df/_stop", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 _stop missing df, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/no_such*/_stop?allow_no_match=false", `{}`); code != http.StatusNotFound {
		t.Fatalf("expected 404 _stop wildcard allow_no_match=false, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df1/_update", `{"job_id":"cov2_df_job2"}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _update changing job_id, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df1/_update?ignore_throttled=bad", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 _update bad query param, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_df1/_update", `{"aggs":{"by_svc":{"terms":{"field":"svc"},"aggs":{"max_rt":{"max":{"field":"rt"}}}}}}`); code != http.StatusOK {
		t.Fatalf("valid _update aggs failed: %d", code)
	}

	// _preview error & edge paths (including nested job_config.datafeed_config, runtime_mappings string script, start/end filtering, unmapped sort fallback)
	for _, tc := range []struct {
		method string
		path   string
		body   string
		code   int
	}{
		{http.MethodDelete, "/_ml/datafeeds/cov2_df1/_preview", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_ml/datafeeds/cov2_df1/_preview", `{"datafeed_config":{}}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/datafeeds/no_such_df/_preview", ``, http.StatusNotFound},
		{http.MethodPost, "/_ml/datafeeds/_preview", ``, http.StatusBadRequest},
		{http.MethodPost, "/_ml/datafeeds/_preview", `{"datafeed_config":{"indices":["cov2_df_src"]},"job_config":{"datafeed_config":{"indices":["cov2_df_src"]}}}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/datafeeds/_preview", `{"datafeed_config":{}}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/datafeeds/_preview", `{"job_config":{"data_description":{"time_field":"time"},"datafeed_config":{"indices":["cov2_df_src"]}}}`, http.StatusOK},
		{http.MethodPost, "/_ml/datafeeds/_preview?start=1700000100000&end=1700000200000", `{"datafeed_config":{"indices":["cov2_df_src"],"job_id":"cov2_df_job"}}`, http.StatusOK},
		{http.MethodPost, "/_ml/datafeeds/_preview", `{"datafeed_config":{"indices":["cov2_df_nomap"]}}`, http.StatusOK},
		{http.MethodPost, "/_ml/datafeeds/_preview", `{"datafeed_config":{"indices":["cov2_df_src"],"summary_count_field_name":"doc_count","runtime_mappings":{"rt_scaled":{"type":"double","script":"emit(doc['rt'].value * 3);"}},"aggs":{"by_svc":{"terms":{"field":"svc"},"aggs":{"h":{"histogram":{"field":"rt","interval":10},"aggs":{"avg_s":{"avg":{"field":"rt_scaled"}}}}}}}}}`, http.StatusOK},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, tc.body); code != tc.code {
			t.Fatalf("%s %s (%s) = %d, want %d", tc.method, tc.path, tc.body, code, tc.code)
		}
	}

	// validateAndBuildMLDFAConfig remaining branches
	doMLParityReq(t, s, http.MethodPut, "/cov2_dfa_d1", `{"mappings":{"properties":{"f":{"type":"double"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_dfa_d2", `{"mappings":{"properties":{"f":{"type":"double"}}}}`)
	doMLParityReq(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"cov2_dfa_d1","alias":"cov2_dfa_multi"}},{"add":{"index":"cov2_dfa_d2","alias":"cov2_dfa_multi"}}]}`)
	doMLParityReq(t, s, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"cov2_dfa_d1","alias":"cov2_dfa_src_alias"}}]}`)

	for _, badDFA := range []string{
		`{"source":null,"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":[]},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":[""]},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"remote:idx"},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":null,"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":""},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"-bad"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_multi"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"no_such_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"cov2_dfa_src_alias"},"dest":{"index":"cov2_dfa_d1"},"analysis":{"outlier_detection":{}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":null}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":null}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{"unknown_od":1}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{"feature_influence_threshold":1.5}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{"outlier_fraction":1.0}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{"standardization_window":0}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"regression":{}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"regression":{"dependent_variable":"rt","lambda":-1}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"regression":{"dependent_variable":"rt","gamma":-1}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"regression":{"dependent_variable":"rt","eta":2.0}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"regression":{"dependent_variable":"rt","max_trees":0}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"regression":{"dependent_variable":"rt","feature_bag_fraction":0}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"regression":{"dependent_variable":"rt","training_percent":101}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"regression":{"dependent_variable":"rt","loss_function_parameter":0}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"classification":{"dependent_variable":"svc","num_top_classes":1001}}}`,
		`{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"regression":{"dependent_variable":"rt"}},"model_memory_limit":"bad"}`,
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/data_frame/analytics/cov2_dfa_bad", badDFA); code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid DFA %s, got %d", badDFA, code)
		}
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/data_frame/analytics/_bad_id", `{"source":{"index":"cov2_df_src"},"dest":{"index":"cov2_dfa_out"},"analysis":{"outlier_detection":{}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid DFA id, got %d", code)
	}
	// Valid regression DFA with deprecated maximum_number_trees + cluster max_model_memory_limit
	doMLParityReq(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"xpack.ml.max_model_memory_limit":"256mb"}}`)
	if code, _, hdr := doMLParityReq(t, s, http.MethodPut, "/_ml/data_frame/analytics/cov2_dfa_reg", `{
		"source": {"index": "cov2_df_src"},
		"dest": {"index": "cov2_dfa_out"},
		"analysis": {"regression": {"dependent_variable": "rt", "maximum_number_trees": 10, "lambda": 0.1, "gamma": 0.1, "eta": 0.3, "feature_bag_fraction": 0.8, "training_percent": 80, "loss_function_parameter": 1.5}}
	}`); code != http.StatusOK || hdr.Get("Warning") == "" {
		t.Fatalf("valid regression DFA failed: code=%d warn=%q", code, hdr.Get("Warning"))
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/data_frame/analytics/cov2_dfa_over", `{
		"source": {"index": "cov2_df_src"},
		"dest": {"index": "cov2_dfa_out2"},
		"analysis": {"classification": {"dependent_variable": "svc", "num_top_classes": -1}},
		"model_memory_limit": "512mb"
	}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 DFA exceeding cluster max_model_memory_limit, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPut, "/_cluster/settings", `{"transient":{"xpack.ml.max_model_memory_limit":null}}`)

	// Trained models extra error & lifecycle branches
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/_bad_tm", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid model id, got %d", code)
	}
	for _, badTM := range []string{
		`{"input":{"field_names":[]}}`,
		`{"input":{"field_names":["f1"]},"inference_config":{"learning_to_rank":{}}}`,
		`{"definition":{"trained_model":{"tree":{"feature_names":["f1"],"tree_structure":[{"node_index":0,"split_feature":5}]}}}}`,
		`{"inference_config":{"classification":{}},"definition":{"trained_model":{"ensemble":{"target_type":"regression","trained_models":[{"tree":{"feature_names":["f1"],"tree_structure":[{"node_index":0,"leaf_value":1.0}]}}]}}}}`,
		`{"inference_config":{"regression":{}},"definition":{"trained_model":{"ensemble":{"target_type":"regression","trained_models":[]}}}}`,
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_tm_bad", badTM); code != http.StatusBadRequest {
			t.Fatalf("expected 400 invalid TM %s, got %d", badTM, code)
		}
	}
	doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_tm_fm", `{"model_type":"pytorch","tags":["t1"],"inference_config":{"fill_mask":{"tokenization":{"roberta":{}}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_tm_fm2", `{"tags":["t2"],"inference_config":{"fill_mask":{"tokenization":{"bert":{}}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_tm_fm/model_aliases/cov2_tm_alias", `{}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/trained_models/cov2_tm_fm/deployment/_start", `{}`)

	for _, tc := range []struct {
		method string
		path   string
		code   int
	}{
		{http.MethodPost, "/_ml/trained_models/_stats", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_ml/trained_models/_stats?allow_no_match=bad", http.StatusBadRequest},
		{http.MethodGet, "/_ml/trained_models/_stats?from=-1", http.StatusBadRequest},
		{http.MethodHead, "/_ml/trained_models/no_such_tm/_stats", http.StatusNotFound},
		{http.MethodHead, "/_ml/trained_models/cov2_tm_alias/_stats", http.StatusOK},
		{http.MethodGet, "/_ml/trained_models/cov2_tm_alias/_stats", http.StatusOK},
		{http.MethodGet, "/_ml/trained_models/_all?allow_no_match=bad", http.StatusBadRequest},
		{http.MethodGet, "/_ml/trained_models/_all?include=definition_status", http.StatusBadRequest},
		{http.MethodGet, "/_ml/trained_models/cov2_tm_fm2?include=definition_status", http.StatusBadRequest},
		{http.MethodGet, "/_ml/trained_models/cov2_tm_fm?include=definition_status&include_model_definition=true&decompress_definition=false", http.StatusOK},
		{http.MethodGet, "/_ml/trained_models/_all?tags=nonexistent_tag", http.StatusOK},
		{http.MethodGet, "/_ml/trained_models/_all?size=-1", http.StatusBadRequest},
		{http.MethodHead, "/_ml/trained_models/no_such_tm", http.StatusNotFound},
		{http.MethodHead, "/_ml/trained_models/cov2_tm_fm", http.StatusOK},
		{http.MethodDelete, "/_ml/trained_models/cov2_tm_fm", http.StatusConflict},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, ``); code != tc.code {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodDelete, "/_ml/trained_models/cov2_tm_fm?force=true", ``); code != http.StatusOK {
		t.Fatalf("force DELETE trained model failed: %d", code)
	}

	// Calendars & Filters & _ml/* top-level error branches
	doMLParityReq(t, s, http.MethodPut, "/_ml/calendars/cov2_cal1", `{"description":"c1","job_ids":["cov2_df_job"]}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/calendars/cov2_cal2", `{"description":"c2"}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/calendars/cov2_cal2/events", `{"events":[{"event_id":"ev_other","start_time":1700000000000,"end_time":1700003600000}]}`)
	for _, tc := range []struct {
		method string
		path   string
		body   string
		code   int
	}{
		{http.MethodGet, "/_ml/calendars/cov2_cal1/bogus", ``, http.StatusNotFound},
		{http.MethodGet, "/_ml/calendars/_all/events?from=-1", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/calendars/_all/events?start=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/calendars/_all/events?end=bad", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/calendars/no_such_cal/events", ``, http.StatusNotFound},
		{http.MethodHead, "/_ml/calendars/_all/events", ``, http.StatusOK},
		{http.MethodGet, "/_ml/calendars/_all/events?job_id=cov2_df_job", ``, http.StatusOK},
		{http.MethodPost, "/_ml/calendars/cov2_cal1/events", `{"events":[]}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/calendars/cov2_cal1/events", `{"events":["bad"]}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/calendars/cov2_cal1/events", `{"events":[{"calendar_id":"other"}]}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/calendars/no_such_cal/events", `{"events":[{"start_time":1,"end_time":2}]}`, http.StatusNotFound},
		{http.MethodPut, "/_ml/calendars/no_such_cal/jobs/j1", ``, http.StatusNotFound},
		{http.MethodPut, "/_ml/calendars/cov2_cal1/jobs", ``, http.StatusBadRequest},
		{http.MethodDelete, "/_ml/calendars/cov2_cal1/jobs/not_in_cal", ``, http.StatusBadRequest},
		{http.MethodPatch, "/_ml/calendars/cov2_cal1/jobs/j1", ``, http.StatusMethodNotAllowed},
		{http.MethodDelete, "/_ml/calendars/cov2_cal1/events", ``, http.StatusBadRequest},
		{http.MethodDelete, "/_ml/calendars/cov2_cal1/events/ev_other", ``, http.StatusBadRequest},
		{http.MethodDelete, "/_ml/calendars/cov2_cal1/events/missing_ev", ``, http.StatusNotFound},
		{http.MethodDelete, "/_ml/calendars/cov2_cal2/events/ev_other", ``, http.StatusOK},
		{http.MethodPut, "/_ml/calendars/_bad_cal", `{}`, http.StatusBadRequest},
		{http.MethodPut, "/_ml/calendars/cov2_cal1", `{"calendar_id":"other"}`, http.StatusBadRequest},
		{http.MethodPut, "/_ml/calendars/cov2_cal1", `{}`, http.StatusBadRequest},
		{http.MethodGet, "/_ml/calendars/cov2_cal1?from=0", ``, http.StatusBadRequest},
		{http.MethodHead, "/_ml/calendars/no_such_cal", ``, http.StatusNotFound},
		{http.MethodHead, "/_ml/calendars/cov2_cal1", ``, http.StatusOK},
		{http.MethodDelete, "/_ml/calendars/no_such_cal", ``, http.StatusNotFound},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, tc.body); code != tc.code {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}

	// Filters error branches + delete in-use filter
	doMLParityReq(t, s, http.MethodPut, "/_ml/filters/cov2_f_used", `{"items":["a"]}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_j_uses_f", `{"analysis_config":{"detectors":[{"function":"count","custom_rules":[{"scope":{"svc":{"filter_id":"cov2_f_used"}}}]}]}}`)
	for _, tc := range []struct {
		method string
		path   string
		body   string
		code   int
	}{
		{http.MethodGet, "/_ml/filters/cov2_f_used/_update", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_ml/filters/cov2_f_used/_update", `{"filter_id":"other"}`, http.StatusBadRequest},
		{http.MethodPost, "/_ml/filters/no_such_f/_update", `{}`, http.StatusNotFound},
		{http.MethodPut, "/_ml/filters/_bad_f", `{}`, http.StatusBadRequest},
		{http.MethodPut, "/_ml/filters/cov2_f_used", `{"filter_id":"other"}`, http.StatusBadRequest},
		{http.MethodPut, "/_ml/filters/cov2_f_used", `{}`, http.StatusBadRequest},
		{http.MethodGet, "/_ml/filters?from=-1", ``, http.StatusBadRequest},
		{http.MethodHead, "/_ml/filters/no_such_f", ``, http.StatusNotFound},
		{http.MethodHead, "/_ml/filters/cov2_f_used", ``, http.StatusOK},
		{http.MethodDelete, "/_ml/filters/no_such_f", ``, http.StatusNotFound},
		{http.MethodDelete, "/_ml/filters/cov2_f_used", ``, http.StatusBadRequest},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, tc.body); code != tc.code {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}

	// _ml top-level edge branches
	for _, tc := range []struct {
		method string
		path   string
		code   int
	}{
		{http.MethodPost, "/_ml/info", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_ml/memory/bad", http.StatusNotFound},
		{http.MethodPost, "/_ml/memory/_stats", http.StatusMethodNotAllowed},
		{http.MethodHead, "/_ml/memory/_stats", http.StatusOK},
		{http.MethodGet, "/_ml/set_upgrade_mode", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_ml/set_upgrade_mode?enabled=bad", http.StatusBadRequest},
		{http.MethodGet, "/_ml/_delete_expired_data", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_ml/_delete_expired_data/no_such_job", http.StatusNotFound},
		{http.MethodPost, "/_ml/_delete_expired_data/cov2_df_job", http.StatusOK},
		{http.MethodGet, "/_ml/unknown_sub", http.StatusNotFound},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, ``); code != tc.code {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}

	// _cat/ml/* & _cat/ml_data_frame_analytics (help=true, short cols, pipeline ref count, concrete misses, HEAD)
	doMLParityReq(t, s, http.MethodPut, "/_ingest/pipeline/cov2_inf_pipe", `{"processors":[{"inference":{"model_id":"cov2_tm_fm2","field_map":{}}}]}`)
	for _, tc := range []struct {
		method string
		path   string
		code   int
	}{
		{http.MethodPost, "/_cat/ml_jobs", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_cat/ml/unknown_kind", http.StatusNotFound},
		{http.MethodHead, "/_cat/ml_jobs", http.StatusOK},
		{http.MethodGet, "/_cat/ml_jobs?allow_no_match=bad", http.StatusBadRequest},
		{http.MethodGet, "/_cat/ml_jobs/no_such_j", http.StatusNotFound},
		{http.MethodGet, "/_cat/ml_jobs?help=true", http.StatusOK},
		{http.MethodGet, "/_cat/ml_datafeeds/no_such_df", http.StatusNotFound},
		{http.MethodGet, "/_cat/ml_datafeeds?h=id,s,bc,sc,st", http.StatusOK},
		{http.MethodGet, "/_cat/ml_datafeeds?help=true", http.StatusOK},
		{http.MethodGet, "/_cat/ml_trained_models/no_such_tm", http.StatusNotFound},
		{http.MethodGet, "/_cat/ml_trained_models?help=true", http.StatusOK},
		{http.MethodGet, "/_cat/ml/data_frame/analytics/no_such_dfa", http.StatusNotFound},
		{http.MethodGet, "/_cat/ml/data_frame/analytics/cov2_dfa_reg?h=id,t,ct,s,fr,p,ae,si,di", http.StatusOK},
		{http.MethodGet, "/_cat/ml_data_frame_analytics?help=true", http.StatusOK},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, ``); code != tc.code {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}
}

func TestRound71Wave4_MLCov2_MLSearchAggsAndOpenSearchWire(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// 1. round71_ml_search_aggs.go helper & E2E coverage
	var nilSrv *Server
	if dims := nilSrv.collectDenseVectorDimsByFieldR71("x"); dims != nil {
		t.Fatal("expected nil dims on nil server")
	}
	doMLParityReq(t, s, http.MethodPut, "/cov2_vec_idx", `{"mappings":{"properties":{"vec":{"type":"dense_vector","dims":4},"sv":{"type":"sparse_vector"}}}}`)
	if dims := s.collectDenseVectorDimsByFieldR71("cov2_vec_idx"); dims["vec"] != 4 {
		t.Fatalf("expected dense_vector dims=4, got %+v", dims)
	}

	if emb := computeTrainedModelSparseEmbeddingR71(nil, "hi"); emb != nil {
		t.Fatal("expected nil for nil model")
	}
	if emb := computeTrainedModelSparseEmbeddingR71(map[string]any{"inference_config": map[string]any{"regression": map[string]any{}}}, "hi"); emb != nil {
		t.Fatal("expected nil for non-text_expansion model")
	}
	embSE := computeTrainedModelSparseEmbeddingR71(map[string]any{
		"inference_config": map[string]any{"sparse_embedding": map[string]any{}},
		"_vocabulary":      []string{"known"},
	}, "unknownword")
	if embSE["[UNK]"] != 1.0 {
		t.Fatalf("expected [UNK] fallback embedding, got %+v", embSE)
	}

	// collectSparseVectorSpecsR71 across all query wrappers
	svLeaf := esast.Query{SparseVector: &esast.SparseVectorQuerySpec{Field: "sv", QueryKind: "weighted_tokens", QueryText: "alpha beta", Filter: &esast.Query{Term: map[string]esast.TermEntry{"k": {Value: "v"}}}}}
	wrappedQ := &esast.Query{
		Bool: &esast.BoolQuery{
			Must:    []esast.Query{svLeaf},
			Should:  []esast.Query{svLeaf},
			Filter:  []esast.Query{{ConstantScore: &esast.ConstantScoreQuery{Filter: svLeaf}}},
			MustNot: []esast.Query{{Boosting: &esast.BoostingQuery{Positive: svLeaf, Negative: svLeaf}}},
		},
	}
	disQ := &esast.Query{DisMax: &esast.DisMaxQuery{Queries: []esast.Query{{FunctionScore: &esast.FunctionScoreQuery{Query: &svLeaf}}, {ScriptScore: &esast.ScriptScoreQuery{Query: &svLeaf}}, {Nested: &esast.NestedQuery{Path: "p", Query: svLeaf}}}}}
	var svOut []*esast.SparseVectorQuerySpec
	collectSparseVectorSpecsR71(wrappedQ, &svOut)
	collectSparseVectorSpecsR71(disQ, &svOut)
	if len(svOut) < 7 {
		t.Fatalf("expected >=7 collected sparse_vector specs, got %d", len(svOut))
	}

	// populateSparseVectorPruningPartitionsR71 & evalSparseVectorQueryMatchesDocR71
	doMLParityReq(t, s, http.MethodPut, "/cov2_vec_idx/_doc/1?refresh=true", `{"sv":{"alpha":0.2,"beta":2.0}}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_vec_idx/_doc/2?refresh=true", `{"sv":{"alpha":0.1}}`)
	pruneTrue := true
	svQueryReq := &esast.SearchRequest{
		Query: &esast.Query{
			SparseVector: &esast.SparseVectorQuerySpec{
				Field:     "sv",
				QueryText: "alpha beta",
				Prune:     &pruneTrue,
			},
		},
	}
	scVec := s.getOrCompileReadOnlySchema(context.Background(), "cov2_vec_idx")
	s.populateSparseVectorPruningPartitionsR71(context.Background(), []string{"cov2_vec_idx"}, map[string]*schema.IndexSchema{"cov2_vec_idx": scVec}, svQueryReq)
	if !evalSparseVectorQueryMatchesDocR71(scVec, map[string]any{"sv": map[string]any{"beta": 2.0}}, svQueryReq.Query.SparseVector) {
		t.Fatal("expected QueryText pruned match on beta")
	}
	if evalSparseVectorQueryMatchesDocR71(scVec, map[string]any{"sv": map[string]any{"beta": 2.0}}, nil) {
		t.Fatal("expected false for nil sv")
	}
	if evalSparseVectorQueryMatchesDocR71(scVec, map[string]any{"sv": map[string]any{}}, svQueryReq.Query.SparseVector) {
		t.Fatal("expected false for empty doc token weights")
	}
	if evalSparseVectorQueryMatchesDocR71(scVec, map[string]any{"sv": map[string]any{"beta": 2.0}}, &esast.SparseVectorQuerySpec{
		Field: "sv", QueryText: "beta", Filter: &esast.Query{Term: map[string]esast.TermEntry{"missing": {Value: "x"}}},
	}) {
		t.Fatal("expected false when SparseVector.Filter does not match")
	}

	// aggsHavePValueSignificantTermsR71, aggsHaveCategorizeOrFISR71, stripFISProfileIfNotRequestedR71
	nestedAggs := map[string]esast.AggSpec{
		"t": {
			Terms: &esast.TermsAggSpec{Field: "k"},
			Aggs: map[string]esast.AggSpec{
				"st":  {SignificantTerms: &esast.TermsAggSpec{Field: "k", PValue: map[string]any{}}},
				"fis": {FrequentItemSets: &esast.FrequentItemSetsAggSpec{FromDeprecatedAlias: true, Fields: []esast.FrequentItemSetsFieldSpec{{Field: "k"}}}},
			},
		},
	}
	if !aggsHavePValueSignificantTermsR71(nestedAggs) || !aggsHaveCategorizeOrFISR71(nestedAggs) {
		t.Fatal("expected nested agg predicates true")
	}
	for _, bShape := range []any{
		[]map[string]any{{"fis": map[string]any{"profile": "x"}}},
		[]any{map[string]any{"fis": map[string]any{"profile": "x"}}},
		map[string]any{"k1": map[string]any{"fis": map[string]any{"profile": "x"}}},
	} {
		stripFISProfileIfNotRequestedR71(nestedAggs, map[string]any{"t": map[string]any{"buckets": bShape}})
	}
	stripFISProfileIfNotRequestedR71(nestedAggs, map[string]any{"t": map[string]any{"fis": map[string]any{"profile": "x"}}})
	if warns := collectMLSearchDeprecationWarningsR71(&esast.SearchRequest{
		Query: wrappedQ,
		Aggs:  nestedAggs,
	}); len(warns) < 2 {
		t.Fatalf("expected weighted_tokens + frequent_items warnings, got %+v", warns)
	}
	if warns := collectMLSearchDeprecationWarningsR71(nil); warns != nil {
		t.Fatal("expected nil warnings for nil SearchRequest")
	}

	// Pipeline agg validation & runtime error propagation
	pipeValidAggs := map[string]esast.AggSpec{
		"h":    {Histogram: &esast.HistogramAggSpec{Field: "v", Interval: 1}, Aggs: map[string]esast.AggSpec{"m": {Avg: &esast.MetricAggSpec{Field: "v"}}}},
		"cp":   {ChangePoint: &esast.ChangePointAggSpec{BucketsPath: "h>m"}},
		"ks":   {BucketCountKSTest: &esast.BucketCountKSTestAggSpec{BucketsPath: "h>_count", Alternative: []string{"less"}}},
		"corr": {BucketCorrelation: &esast.BucketCorrelationAggSpec{BucketsPath: "h>_count"}},
		"inf":  {Inference: &esast.InferenceAggSpec{BucketsPath: map[string]any{"x": "h>m"}}},
	}
	if msg := validateBucketsPathExistsR71(pipeValidAggs, ""); msg == "" {
		t.Fatal("expected empty buckets_path error")
	}
	if msg := validateBucketsPathExistsR71(pipeValidAggs, "m"); msg == "" {
		t.Fatal("expected non-bucket path error")
	}
	if !isSiblingMLPipelineTargetMetricR71(pipeValidAggs["cp"], "p_value") ||
		!isSiblingMLPipelineTargetMetricR71(pipeValidAggs["ks"], "two_sided") ||
		!isSiblingMLPipelineTargetMetricR71(pipeValidAggs["corr"], "value") {
		t.Fatal("expected isSiblingMLPipelineTargetMetricR71 true")
	}
	if msg := validateMLPipelineAggsR71("ks_bad", esast.AggSpec{BucketCountKSTest: &esast.BucketCountKSTestAggSpec{BucketsPath: "h>_count", Alternative: []string{"bogus"}}}, pipeValidAggs); msg == "" {
		t.Fatal("expected unknown alternative error")
	}
	if msg := validateMLPipelineAggsR71("inf_bad", esast.AggSpec{Inference: &esast.InferenceAggSpec{BucketsPath: nil}}, pipeValidAggs); msg == "" {
		t.Fatal("expected missing inference buckets_path error")
	}
	if msg := validateMLPipelineAggsR71("inf", pipeValidAggs["inf"], pipeValidAggs); msg != "" {
		t.Fatalf("unexpected inference validation error: %s", msg)
	}
	if err := validateMLPipelineRuntimeErrorsR71(nestedAggs, map[string]any{"t": map[string]any{"buckets": []map[string]any{{"st": map[string]any{"_ml_error": "boom"}}}}}); err == nil {
		t.Fatal("expected runtime error propagation for []map[string]any")
	}
	if err := validateMLPipelineRuntimeErrorsR71(nestedAggs, map[string]any{"t": map[string]any{"buckets": []any{map[string]any{"st": map[string]any{"_ml_error": "boom"}}}}}); err == nil {
		t.Fatal("expected runtime error propagation for []any")
	}
	if err := validateMLPipelineRuntimeErrorsR71(nestedAggs, map[string]any{"t": map[string]any{"buckets": map[string]any{"k": map[string]any{"st": map[string]any{"_ml_error": "boom"}}}}}); err == nil {
		t.Fatal("expected runtime error propagation for map[string]any")
	}

	// Statistical helpers edge branches
	_ = evalBucketCorrelationObjR71(nil, nil)
	_ = evalBucketCorrelationObjR71(&esast.BucketCorrelationAggSpec{Function: map[string]any{"other": map[string]any{}}}, []float64{1, 2})
	_ = evalBucketCorrelationObjR71(&esast.BucketCorrelationAggSpec{Function: map[string]any{"count_correlation": map[string]any{}}}, []float64{1, 2})
	// Flat vector chi-square fallback + fractions key
	flatCorr := evalBucketCorrelationObjR71(&esast.BucketCorrelationAggSpec{Function: map[string]any{"count_correlation": map[string]any{"indicator": map[string]any{"fractions": []any{2.0, 2.0, 2.0}}}}}, []float64{1, 2, 3})
	if flatCorr["value"] == nil {
		t.Fatalf("expected chi-square fallback value, got %+v", flatCorr)
	}
	_ = evalBucketCountKSTestObjR71(&esast.BucketCountKSTestAggSpec{Fractions: []float64{1}}, []float64{1, 2})
	_ = evalBucketCountKSTestObjR71(&esast.BucketCountKSTestAggSpec{}, []float64{})
	_ = evalBucketCountKSTestObjR71(&esast.BucketCountKSTestAggSpec{Fractions: []float64{0, 0, 0}}, []float64{0, 0, 0})
	_ = evalBucketCountKSTestObjR71(&esast.BucketCountKSTestAggSpec{Fractions: []float64{1, 2, 3}}, []float64{1000, 1, 1})
	// Change point non_change_point with slight variance (p >= 0.05) + extractChangePointPValueFromMapR71
	noisyFlat := make([]float64, 24)
	for i := range noisyFlat {
		if i%2 == 0 {
			noisyFlat[i] = 100.0
		} else {
			noisyFlat[i] = 101.0
		}
	}
	cpNoisy := evalChangePointObjR71(noisyFlat)
	if pv, ok := extractChangePointPValueFromMapR71(cpNoisy); !ok || pv != 1.0 {
		t.Fatalf("expected non_change_point p=1.0, got %v %v", pv, ok)
	}
	if _, ok := extractChangePointPValueFromMapR71(nil); ok {
		t.Fatal("expected false for nil change point map")
	}
	if _, ok := extractChangePointPValueFromMapR71(map[string]any{}); ok {
		t.Fatal("expected false for missing type in change point map")
	}
	if pv, ok := extractChangePointPValueFromMapR71(map[string]any{"type": map[string]any{"indeterminable": map[string]any{}}}); !ok || pv != 1.0 {
		t.Fatalf("expected indeterminable p=1.0, got %v %v", pv, ok)
	}

	// p_value extreme & edge cases
	if v := computePValueSignificanceScoreR71(0, 10, 5, 10, false); v != 0 {
		t.Fatalf("expected 0 when fgCount=0, got %v", v)
	}
	if v := computePValueSignificanceScoreR71(10, 10, 10, 10, true); v != 0 {
		t.Fatalf("expected 0 when otherTotal=0, got %v", v)
	}
	if v := computePValueSignificanceScoreR71(10000, 10000, 10000, 20000, true); v != 700.0 {
		t.Fatalf("expected 700.0 clamp for extreme p_value, got %v", v)
	}

	// categorize_text & frequent_item_sets edge branches
	maxTok := 2
	minDC := 2
	szOne := 1
	var ctRows []AggRow
	emitRuntimeCategorizeTextAggRowsR71("ct", "parent", esast.AggSpec{
		CategorizeText: &esast.CategorizeTextAggSpec{
			Field:            "msg",
			MaxMatchedTokens: &maxTok,
			MinDocCount:      &minDC,
			Size:             &szOne,
		},
		Aggs: map[string]esast.AggSpec{"c": {Avg: &esast.MetricAggSpec{Field: "v"}}},
	}, []runtimeMatchedDoc{
		{doc: map[string]any{"msg": "server alpha started ok", "v": 1.0}},
		{doc: map[string]any{"msg": "server alpha started now", "v": 2.0}},
		{doc: map[string]any{"msg": "server beta stopped", "v": 3.0}},
		{doc: map[string]any{"msg": "server beta stopped", "v": 4.0}},
		{doc: map[string]any{"msg": "unique singleton line", "v": 5.0}},
	}, &ctRows, nil)
	if len(ctRows) == 0 {
		t.Fatal("expected categorize_text rows")
	}

	incRe := regexp.MustCompile("^(?:a|b|c)$")
	excRe := regexp.MustCompile("^(?:c)$")
	gotFIS := extractFISFieldStringsR71(map[string]any{
		"arr": []any{map[string]any{"x": "a"}, map[string]any{"x": "b"}, map[string]any{"x": "c"}},
	}, esast.FrequentItemSetsFieldSpec{
		Field:   "arr.x",
		Include: []string{"a", "b"},
		Exclude: []string{"b"},
	}, incRe, excRe)
	if len(gotFIS) != 1 || gotFIS[0] != "a" {
		t.Fatalf("extractFISFieldStringsR71 = %+v", gotFIS)
	}
	var fisRows []AggRow
	minSupLow := 0.3
	minSz1 := 1
	emitRuntimeFrequentItemSetsAggRowsR71("fis", "parent", esast.AggSpec{
		FrequentItemSets: &esast.FrequentItemSetsAggSpec{
			MinimumSupport: &minSupLow,
			MinimumSetSize: &minSz1,
			Size:           &szOne,
			Filter:         &esast.Query{Term: map[string]esast.TermEntry{"keep": {Value: true}}},
			Fields: []esast.FrequentItemSetsFieldSpec{
				{Field: "tags", IncludePattern: ".*", ExcludePattern: "skip"},
			},
		},
	}, []runtimeMatchedDoc{
		{doc: map[string]any{"keep": true, "tags": []any{"x", "y", "skip"}}},
		{doc: map[string]any{"keep": true, "tags": []any{"x", "y"}}},
		{doc: map[string]any{"keep": true, "tags": []any{"x"}}},
		{doc: map[string]any{"keep": false, "tags": []any{"z"}}},
	}, &fisRows, nil)
	if isSortedSubsetIntR71([]int{1, 2}, []int{1}) || isSortedSubsetIntR71([]int{1}, []int{2, 3}) {
		t.Fatal("expected false from isSortedSubsetIntR71")
	}
	fisObj := map[string]any{}
	attachFISProfileToAggObjectR71("fis", "parent", map[string][]AggRow{
		"fis.__fis_profile": {{BucketKey: "parent\x1f__FIS_PROFILE__", DocCount: 2, Weight: 2}},
	}, fisObj)
	if fisObj["profile"] == nil {
		t.Fatal("expected profile attached with parentBucketKey")
	}

	// evaluateTrainedModelTreeOrEnsembleR71 decision types gt / gte / missing node
	for _, dec := range []string{"gt", "gte"} {
		sc := evaluateTrainedModelTreeOrEnsembleR71(map[string]any{
			"tree": map[string]any{
				"feature_names": []any{"f1"},
				"tree_structure": []any{
					map[string]any{"node_index": 0, "split_feature": 0, "threshold": 5.0, "decision_type": dec, "left_child": 1, "right_child": 2},
					map[string]any{"node_index": 1, "leaf_value": 10.0},
					map[string]any{"node_index": 2, "leaf_value": 20.0},
				},
			},
		}, map[string]float64{"f1": 5.0})
		if (dec == "gt" && sc != 20.0) || (dec == "gte" && sc != 10.0) {
			t.Fatalf("decision_type %s returned %v", dec, sc)
		}
	}
	if sc := evaluateTrainedModelTreeOrEnsembleR71(map[string]any{"tree": map[string]any{"tree_structure": []any{map[string]any{"node_index": 0, "left_child": 99}}}}, nil); sc != 0 {
		t.Fatalf("expected 0 for missing child node, got %v", sc)
	}

	// 2. round71_opensearch_wire.go remaining branches
	s.SetESDistribution("opensearch")
	doMLParityReq(t, s, http.MethodPut, "/cov2_os_idx", `{"mappings":{"properties":{"old_f":{"type":"keyword"},"new_f":{"type":"keyword"},"status":{"type":"keyword"},"val":{"type":"double"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_os_idx/_doc/1?refresh=true", `{"old_f":"v1","new_f":"v1","status":"ok","val":10.0}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_os_idx/_doc/2?refresh=true", `{"old_f":"v2","new_f":"v2","status":"ok","val":20.0}`)

	// Search pipeline CRUD + error branches + E2E search_pipeline interception
	for _, tc := range []struct {
		method string
		path   string
		body   string
		code   int
	}{
		{http.MethodGet, "/_search/pipeline/a/b", ``, http.StatusNotFound},
		{http.MethodPut, "/_search/pipeline/*", `{}`, http.StatusBadRequest},
		{http.MethodGet, "/_search/pipeline/missing_sp", ``, http.StatusNotFound},
		{http.MethodHead, "/_search/pipeline/missing_sp", ``, http.StatusNotFound},
		{http.MethodDelete, "/_search/pipeline", ``, http.StatusBadRequest},
		{http.MethodDelete, "/_search/pipeline/missing_sp", ``, http.StatusNotFound},
		{http.MethodPatch, "/_search/pipeline/sp1", ``, http.StatusMethodNotAllowed},
		{http.MethodPut, "/_search/pipeline/cov2_sp", `{
			"request_processors": [
				{"filter_query": {"term": {"status": "ok"}}},
				{"rename_field": {"field": "old_f", "target_field": "new_f"}}
			],
			"response_processors": [
				{"rename_field": {"field": "new_f", "target_field": "renamed_out"}},
				{"normalization-processor": {}}
			]
		}`, http.StatusOK},
		{http.MethodHead, "/_search/pipeline/cov2_sp", ``, http.StatusOK},
		{http.MethodGet, "/_search/pipeline/cov2_sp", ``, http.StatusOK},
		{http.MethodHead, "/_search/pipeline", ``, http.StatusOK},
		{http.MethodGet, "/_search/pipeline", ``, http.StatusOK},
		{http.MethodPost, "/cov2_os_idx/_search?search_pipeline=missing_sp", `{"query":{"match_all":{}}}`, http.StatusNotFound},
		{http.MethodPost, "/cov2_os_idx/_search?search_pipeline=cov2_sp", `{"query":{"term":{"old_f":"v1"}},"_source":["old_f","new_f"]}`, http.StatusOK},
		{http.MethodDelete, "/_search/pipeline/cov2_*", ``, http.StatusOK},
	} {
		if code, _, _ := doMLCov2RawReq(t, s, tc.method, tc.path, tc.body, nil); code != tc.code {
			t.Fatalf("search pipeline %s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}

	// normalizeSearchHitScoresR71 & renameQueryMapFieldR71 direct branches
	hitsWrap := map[string]any{
		"max_score": 5.0,
		"hits": []any{
			nil,
			map[string]any{"_score": json.Number("2.0"), "fields": map[string]any{"old_f": []any{"x"}}},
			map[string]any{"_score": int(4)},
		},
	}
	applySearchPipelineResponseProcessorsWithBodyR75([]any{
		map[string]any{"rename_field": map[string]any{"field": "old_f", "target_field": "new_f"}},
		map[string]any{"normalization-processor": map[string]any{}},
	}, nil, hitsWrap)
	normalizeSearchHitScoresR71(hitsWrap, nil)
	normalizeSearchHitScoresR71(hitsWrap, []any{map[string]any{"_id": "1"}})
	renameQueryMapFieldR71([]any{map[string]any{"field": "old_f"}}, "old_f", "new_f")
	unwrapSearchProcessorConfigR71("bad", "x")

	// OpenSearch _plugins/_sql and _plugins/_ism routes
	for _, tc := range []struct {
		method string
		path   string
		body   string
		code   int
	}{
		{http.MethodGet, "/_plugins", ``, http.StatusNotFound},
		{http.MethodGet, "/_plugins/unknown", ``, http.StatusNotFound},
		{http.MethodPost, "/_plugins/_sql/_explain", `{"query":"SELECT * FROM cov2_os_idx"}`, http.StatusOK},
		{http.MethodPost, "/_plugins/_sql/extra/seg", `{}`, http.StatusNotFound},
		{http.MethodDelete, "/_plugins/_sql", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_plugins/_sql", `{"query":"SELECT status FROM cov2_os_idx"}`, http.StatusOK},
		{http.MethodGet, "/_plugins/_ism", ``, http.StatusNotFound},
		{http.MethodGet, "/_plugins/_ism/unknown", ``, http.StatusNotFound},
		{http.MethodGet, "/_plugins/_ism/policies/a/b", ``, http.StatusNotFound},
		{http.MethodPut, "/_plugins/_ism/policies", `{}`, http.StatusBadRequest},
		{http.MethodGet, "/_plugins/_ism/policies/no_such_p", ``, http.StatusNotFound},
		{http.MethodDelete, "/_plugins/_ism/policies", ``, http.StatusBadRequest},
		{http.MethodDelete, "/_plugins/_ism/policies/no_such_p", ``, http.StatusNotFound},
		{http.MethodPatch, "/_plugins/_ism/policies/p1", ``, http.StatusMethodNotAllowed},
		{http.MethodPut, "/_plugins/_ism/policies/cov2_p1", `{"policy":{"description":"d"}}`, http.StatusCreated},
		{http.MethodGet, "/_plugins/_ism/add/cov2_os_idx", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_plugins/_ism/add", `{}`, http.StatusBadRequest},
		{http.MethodPost, "/_plugins/_ism/add/cov2_os_idx", `{}`, http.StatusBadRequest},
		{http.MethodPost, "/_plugins/_ism/add/cov2_os_idx", `{"policy_id":"missing_p"}`, http.StatusNotFound},
		{http.MethodPost, "/_plugins/_ism/add/cov2_os_idx", `{"policy_id":"cov2_p1"}`, http.StatusOK},
		{http.MethodPost, "/_plugins/_ism/explain/cov2_os_idx", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/_plugins/_ism/explain/no_such_idx", ``, http.StatusNotFound},
		{http.MethodGet, "/_plugins/_ism/explain", ``, http.StatusOK},
		{http.MethodPost, "/_plugins/_ism/remove/cov2_os_idx", ``, http.StatusOK},
	} {
		if code, _, _ := doMLCov2RawReq(t, s, tc.method, tc.path, tc.body, nil); code != tc.code {
			t.Fatalf("OpenSearch %s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}
}

func TestRound71Wave4_MLCov2_PostDataClosedIndexAndRemainingEdges(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// 1. mlProcessPostData full branches: invalid params, closed/missing job, invalid dates, skip_time, OOO, multiple buckets, array payload
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_pd_job", `{
		"analysis_config": {
			"bucket_span": "5m",
			"categorization_field_name": "msg",
			"influencers": ["svc"],
			"detectors": [{"function": "max", "field_name": "rt", "by_field_name": "svc"}]
		},
		"data_description": {"time_field": "time", "time_format": "epoch_ms"}
	}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_pd_job/_data", `[]`); code != http.StatusConflict {
		t.Fatalf("expected 409 posting data to closed job, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/no_such_pd/_data", `[]`); code != http.StatusNotFound {
		t.Fatalf("expected 404 posting data to unknown job, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_pd_job/_data?reset_end=bad", `[]`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad reset_end, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_pd_job/_data", `{bad json`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid JSON post_data, got %d", code)
	}
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_pd_job/_open", ``)

	// Set skip_time = 1700000100000 via flush, then post NDJSON with missing time, invalid time, <= skip_time, OOO, and 2 distinct buckets
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_pd_job/_flush?skip_time=1700000100000", `{}`)
	ndjsonMixed := "{\"rt\":5.0,\"svc\":\"a\",\"msg\":\"no time\"}\n" +
		"{\"time\":\"bad_date\",\"rt\":5.0,\"svc\":\"a\",\"msg\":\"bad time\"}\n" +
		"{\"time\":1700000000000,\"rt\":5.0,\"svc\":\"a\",\"msg\":\"before skip\"}\n" +
		"{\"time\":1700000600000,\"rt\":15.0,\"svc\":\"a\",\"msg\":\"bucket 1\"}\n" +
		"{\"time\":1700000300000,\"rt\":12.0,\"svc\":\"a\",\"msg\":\"ooo bucket\"}\n" +
		"{\"time\":1700000900000,\"rt\":25.0,\"svc\":\"b\",\"msg\":\"bucket 2\"}\n"
	if code, resp, hdr := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_pd_job/_data", ndjsonMixed); code != http.StatusOK || resp["invalid_date_count"] != float64(2) || hdr.Get("Warning") == "" {
		t.Fatalf("post_data mixed failed: code=%d resp=%+v warn=%q", code, resp, hdr.Get("Warning"))
	}
	// Second batch as JSON array hitting existing finalized bucket + creating final bucket
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_pd_job/_data", `[{"time":1700000600000,"rt":18.0,"svc":"a","msg":"bucket 1b"},{"time":1700001200000,"rt":30.0,"svc":"a","msg":"bucket 3"}]`); code != http.StatusOK {
		t.Fatalf("post_data array failed: %d", code)
	}

	// Results on cov2_pd_job: buckets, categories/1, snapshots/1
	for _, path := range []string{
		"/_ml/anomaly_detectors/cov2_pd_job/results/buckets?desc=false&from=0&size=2",
		"/_ml/anomaly_detectors/cov2_pd_job/results/categories/1",
		"/_ml/anomaly_detectors/cov2_pd_job/model_snapshots/1",
		"/_ml/anomaly_detectors/cov2_pd_job/model_snapshots?desc=false&from=0&size=1",
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodGet, path, ``); code != http.StatusOK {
			t.Fatalf("GET %s failed: %d", path, code)
		}
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_pd_job/model_snapshots/1/_update", `{bad`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid snapshot _update JSON, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/cov2_pd_job/model_snapshots", `{bad`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid snapshot POST JSON, got %d", code)
	}

	// Separate datafeed attached to cov2_pd_job so GET job embeds datafeed_config + _cat/ml* short cols
	doMLParityReq(t, s, http.MethodPut, "/cov2_pd_src", `{"mappings":{"properties":{"time":{"type":"date"},"rt":{"type":"double"},"svc":{"type":"keyword"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/datafeeds/cov2_pd_df", `{"job_id":"cov2_pd_job","indices":["cov2_pd_src"]}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_pd_df/_start", `{}`)
	if code, resp, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/cov2_pd_job", ``); code != http.StatusOK || resp["jobs"] == nil {
		t.Fatalf("GET cov2_pd_job failed: %d", code)
	}
	for _, cp := range []string{
		"/_cat/ml/anomaly_detectors/cov2_pd_job?h=id,state,opened_time",
		"/_cat/ml/jobs?h=id,state,data.processed_records",
		"/_cat/ml/datafeeds?h=id,state,s,bc,sc,st",
		"/_cat/ml/trained_models?h=id,type,ops",
		"/_cat/ml_datafeeds/cov2_pd_df?v=true",
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodGet, cp, ``); code != http.StatusOK {
			t.Fatalf("GET %s failed: %d", cp, code)
		}
	}

	// Closed .ml-anomalies-shared index -> 403 cluster_block_exception on results, snapshots, and _stats
	doMLParityReq(t, s, http.MethodPost, "/.ml-anomalies-shared/_close", ``)
	for _, p := range []string{
		"/_ml/anomaly_detectors/cov2_pd_job/_stats",
		"/_ml/anomaly_detectors/cov2_pd_job/results/buckets",
		"/_ml/anomaly_detectors/cov2_pd_job/results/buckets/1700000600000",
		"/_ml/anomaly_detectors/cov2_pd_job/results/overall_buckets",
		"/_ml/anomaly_detectors/cov2_pd_job/results/records",
		"/_ml/anomaly_detectors/cov2_pd_job/results/influencers",
		"/_ml/anomaly_detectors/cov2_pd_job/results/categories",
		"/_ml/anomaly_detectors/cov2_pd_job/model_snapshots",
		"/_ml/anomaly_detectors/cov2_pd_job/model_snapshots/1/_upgrade/_stats",
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodGet, p, ``); code != http.StatusForbidden {
			t.Fatalf("expected 403 on closed results index for %s, got %d", p, code)
		}
	}
	doMLParityReq(t, s, http.MethodPost, "/.ml-anomalies-shared/_open", ``)

	// 2. handleMLAnomalyDetectors, handleMLDatafeeds, handleMLCalendars, handleMLTrainedModels missing edge branches
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_dup_j", `{"analysis_config":{"detectors":[{"function":"count"}]}}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_dup_j", `{"analysis_config":{"detectors":[{"function":"count"}]}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate job, got %d", code)
	}
	// Missing/empty IDs and allow_no_indices datafeed start
	for _, tc := range []struct {
		method string
		path   string
		body   string
		code   int
	}{
		{http.MethodPut, "/_ml/datafeeds", `{}`, http.StatusBadRequest},
		{http.MethodDelete, "/_ml/datafeeds", ``, http.StatusBadRequest},
		{http.MethodGet, "/_ml/datafeeds/_preview", ``, http.StatusBadRequest},
		{http.MethodHead, "/_ml/datafeeds/_preview", ``, http.StatusOK},
		{http.MethodPost, "/_ml/datafeeds/cov2_pd_df/_update?allow_no_indices=true&ignore_unavailable=false", `{"indices":["cov2_missing_allowed"]}`, http.StatusOK},
		{http.MethodPut, "/_ml/calendars", `{}`, http.StatusBadRequest},
		{http.MethodDelete, "/_ml/calendars", ``, http.StatusBadRequest},
		{http.MethodPut, "/_ml/trained_models", `{}`, http.StatusBadRequest},
		{http.MethodDelete, "/_ml/trained_models", ``, http.StatusBadRequest},
		{http.MethodDelete, "/_ml/trained_models/no_such_tm", ``, http.StatusNotFound},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, tc.body); code != tc.code {
			t.Fatalf("%s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}
	// Start datafeed with allow_no_indices=true on missing index
	doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_pd_df/_stop", `{}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/datafeeds/cov2_pd_df/_start", `{}`); code != http.StatusOK {
		t.Fatalf("expected 200 starting datafeed with allow_no_indices=true, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodDelete, "/_ml/datafeeds/cov2_pd_df?force=true", ``); code != http.StatusOK {
		t.Fatalf("force DELETE started datafeed failed: %d", code)
	}

	// Calendar events range filtering + auto event_id + job add/remove
	doMLParityReq(t, s, http.MethodPut, "/_ml/calendars/cov2_ev_cal", `{}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/calendars/cov2_ev_cal/events", `{"events":[{"start_time":"2020-01-01T00:00:00Z","end_time":"2020-01-01T01:00:00Z"},{"start_time":"2025-01-01T00:00:00Z","end_time":"2025-01-01T01:00:00Z"},{"start_time":"2023-06-01T00:00:00Z","end_time":"2023-06-01T01:00:00Z"}]}`)
	if code, resp, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/calendars/cov2_ev_cal/events?start=2023-01-01T00:00:00Z&end=2024-01-01T00:00:00Z", ``); code != http.StatusOK || resp["count"] != float64(1) {
		t.Fatalf("calendar events range filter failed: %d %+v", code, resp)
	}
	doMLParityReq(t, s, http.MethodPut, "/_ml/calendars/cov2_ev_cal/jobs/cov2_pd_job", ``)
	doMLParityReq(t, s, http.MethodDelete, "/_ml/calendars/cov2_ev_cal/jobs/cov2_pd_job", ``)

	// Trained models: duplicate PUT, decompress_definition=false from raw definition, DELETE missing
	doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_tm_raw", `{
		"inference_config": {"regression": {}},
		"definition": {"trained_model": {"tree": {"feature_names": ["f1"], "target_type": "regression", "tree_structure": [{"node_index": 0, "leaf_value": 1.0}]}}}
	}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_tm_raw", `{"inference_config":{"regression":{}}}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 duplicate trained model, got %d", code)
	}
	if code, resp, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/trained_models/cov2_tm_raw?include=definition&decompress_definition=false", ``); code != http.StatusOK || resp["count"] != float64(1) {
		t.Fatalf("GET trained model compressed fallback failed: %d %+v", code, resp)
	}

	// 3. round71_ml_search_aggs.go remaining uncovered lines:
	// - SparseVector pruning with Tokens + PruningConfig (actually pruning a high-freq low-weight token!)
	// - PostFilter + Rescore sparse_vector collection
	// - Pearson correlation & chi-square & KS extremes
	// - Apriori k=2, k=3 candidate generation + subset check + closed pruning
	// - applyLTRRescoreWindowR71 with multiple extractors & validateTSDBAndLTRConstraintsR71
	doMLParityReq(t, s, http.MethodPut, "/cov2_sv2", `{"mappings":{"properties":{"sv":{"type":"sparse_vector"},"tag":{"type":"keyword"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_sv2/_doc/1?refresh=true", `{"sv":{"common":0.5,"rare":2.0},"tag":"ok"}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_sv2/_doc/2?refresh=true", `{"sv":{"common":0.5},"tag":"ok"}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_sv2/_doc/3?refresh=true", `{"sv":{"common":0.5},"tag":"no"}`)
	scSV2 := s.getOrCompileReadOnlySchema(context.Background(), "cov2_sv2")
	svSpecPrune := &esast.SparseVectorQuerySpec{
		Field:  "sv",
		Tokens: map[string]float64{"common": 0.1, "rare": 2.0},
		PruningConfig: map[string]any{
			"tokens_weight_threshold":     0.5,
			"tokens_freq_ratio_threshold": 1.5,
			"only_score_pruned_tokens":    false,
		},
	}
	reqPrune := &esast.SearchRequest{
		Query:      &esast.Query{SparseVector: svSpecPrune},
		PostFilter: &esast.Query{SparseVector: svSpecPrune},
		Rescore:    esast.RescoreSlice{{Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{SparseVector: svSpecPrune}}}},
	}
	s.populateSparseVectorPruningPartitionsR71(context.Background(), []string{"cov2_sv2"}, map[string]*schema.IndexSchema{"cov2_sv2": scSV2}, reqPrune)
	if !evalSparseVectorQueryMatchesDocR71(scSV2, map[string]any{"sv": map[string]any{"rare": 1.0}}, svSpecPrune) {
		t.Fatal("expected pruned kept token 'rare' to match")
	}
	svSpecPrune.PruningConfig["only_score_pruned_tokens"] = true
	if !evalSparseVectorQueryMatchesDocR71(scSV2, map[string]any{"sv": map[string]any{"common": 1.0}}, svSpecPrune) {
		t.Fatal("expected only_score_pruned_tokens=true to match 'common'")
	}

	// Pearson correlation (varying vectors + zero correlation) & KS clamping
	corrVary := evalBucketCorrelationObjR71(&esast.BucketCorrelationAggSpec{
		Function: map[string]any{"count_correlation": map[string]any{"indicator": map[string]any{"expectations": []any{1.0, 2.0, 3.0}}}},
	}, []float64{2.0, 4.0, 6.0})
	if v, _ := toFloat64(corrVary["value"]); v < 0.99 {
		t.Fatalf("expected correlation ~1.0, got %+v", corrVary)
	}
	corrZero := evalBucketCorrelationObjR71(&esast.BucketCorrelationAggSpec{
		Function: map[string]any{"count_correlation": map[string]any{"indicator": map[string]any{"expectations": []any{1.0, 2.0, 1.0}}}},
	}, []float64{1.0, 0.0, -1.0})
	if corrZero["value"] == nil {
		t.Fatalf("expected non-nil value for orthogonal vectors, got %+v", corrZero)
	}
	_ = evalBucketCountKSTestObjR71(&esast.BucketCountKSTestAggSpec{Fractions: []float64{1, 1, 1}}, []float64{1, 1, 1})
	_ = evalBucketCountKSTestObjR71(&esast.BucketCountKSTestAggSpec{Fractions: []float64{1, 1, 1}}, []float64{100000, 0, 0})

	// Apriori k=2, k=3 + remKey extraction + non-closed superset pruning
	if vals := extractPathValuesAnyR71(map[string]any{"a": map[string]any{"b.c": "hit"}}, "a.b.c"); len(vals) != 1 || vals[0] != "hit" {
		t.Fatalf("extractPathValuesAnyR71 remKey failed: %+v", vals)
	}
	var fisMulti []AggRow
	minSup02 := 0.2
	sz10 := 10
	emitRuntimeFrequentItemSetsAggRowsR71("fis", "", esast.AggSpec{
		FrequentItemSets: &esast.FrequentItemSetsAggSpec{
			MinimumSupport: &minSup02,
			Size:           &sz10,
			Fields:         []esast.FrequentItemSetsFieldSpec{{Field: "items"}},
		},
	}, []runtimeMatchedDoc{
		{doc: map[string]any{"items": []any{"a", "b", "c", "d"}}},
		{doc: map[string]any{"items": []any{"a", "b", "c"}}},
		{doc: map[string]any{"items": []any{"a", "b", "d"}}},
		{doc: map[string]any{"items": []any{"a", "c", "d"}}},
		{doc: map[string]any{"items": []any{"b", "c", "e"}}},
	}, &fisMulti, nil)
	if len(fisMulti) < 3 {
		t.Fatalf("expected >= 3 FIS rows for multi-level Apriori, got %d", len(fisMulti))
	}

	// applyLTRRescoreWindowR71 with multiple extractors + validateTSDBAndLTRConstraintsR71
	doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_ltr_full", `{
		"inference_config": {
			"learning_to_rank": {
				"feature_extractors": [
					null,
					{"other": {}},
					{"query_extractor": {"feature_name": "f_hit", "query": {"term": {"tag": "ok"}}}},
					{"query_extractor": {"feature_name": "f_miss", "query": {"term": {"tag": "nope"}}}}
				]
			}
		},
		"definition": {
			"trained_model": {
				"tree": {
					"feature_names": ["f_hit", "f_miss"],
					"target_type": "regression",
					"tree_structure": [
						{"node_index": 0, "split_feature": 0, "threshold": 0.1, "decision_type": "gt", "left_child": 1, "right_child": 2},
						{"node_index": 1, "leaf_value": 10.0},
						{"node_index": 2, "leaf_value": 1.0}
					]
				}
			}
		}
	}`)
	ltrHits := []HitRow{
		{Index: "cov2_sv2", ID: "1", Source: []byte(`{"tag":"ok"}`), Score: 1.0, Schema: scSV2},
		{Index: "cov2_sv2", ID: "3", Source: []byte(`{"tag":"no"}`), Score: 1.0, Schema: scSV2},
	}
	s.applyLTRRescoreWindowR71(esast.RescoreSpec{LearningToRank: &esast.LearningToRankRescoreSpec{ModelID: "cov2_ltr_full"}}, ltrHits, 2, map[string]*schema.IndexSchema{"cov2_sv2": scSV2}, scSV2)
	if ltrHits[0].Score == 0 {
		t.Fatal("expected non-zero LTR rescore score")
	}
	if st, _, _ := s.validateTSDBAndLTRConstraintsR71(nil, "cov2_sv2", &esast.SearchRequest{
		Rescore: esast.RescoreSlice{
			{LearningToRank: &esast.LearningToRankRescoreSpec{ModelID: "cov2_ltr_full"}},
			{Query: &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{MatchAll: map[string]any{}}}},
		},
	}); st != 0 {
		t.Fatalf("expected 0 from validateTSDBAndLTRConstraintsR71, got %d", st)
	}

	// 4. round71_opensearch_wire.go remaining uncovered lines
	s.SetESDistribution("opensearch")
	_ = applySearchPipelineRequestProcessorsR71(map[string]any{
		"request_processors": []any{
			map[string]any{"filter_query": map[string]any{"term": map[string]any{"status": "ok"}}},
			map[string]any{"rename_field": map[string]any{"field": "old_f", "target_field": "new_f"}},
		},
	}, []byte(`{}`))
	_ = applySearchPipelineRequestProcessorsR71(map[string]any{
		"request_processors": []any{map[string]any{"filter_query": map[string]any{}}},
	}, []byte(`{bad json`))

	doMLCov2RawReq(t, s, http.MethodPost, "/_search/pipeline", `{}`, nil)
	doMLCov2RawReq(t, s, http.MethodPut, "/_search/pipeline/cov2_sp2", `{"request_processors":[{"filter_query":{"term":{"status":"ok"}}}]}`, nil)
	doMLCov2RawReq(t, s, http.MethodGet, "/_search/pipeline/cov2_*", ``, nil)
	// Search error passthrough with search_pipeline
	doMLCov2RawReq(t, s, http.MethodPost, "/missing_os_idx/_search?search_pipeline=cov2_sp2", `{"query":{"match_all":{}}}`, nil)
	doMLCov2RawReq(t, s, http.MethodDelete, "/_search/pipeline/cov2_sp2", ``, nil)

	// OpenSearch SQL error passthrough + ISM policy update with valid if_seq_no & explain when managed + delete
	doMLCov2RawReq(t, s, http.MethodPost, "/_plugins/_sql", `{"query":"SELECT * FROM missing_sql_idx"}`, nil)
	doMLCov2RawReq(t, s, http.MethodPut, "/_plugins/_ism/policies/cov2_p2", `{"description":"unwrapped"}`, nil)
	doMLCov2RawReq(t, s, http.MethodPut, "/_plugins/_ism/policies/cov2_p2?if_seq_no=0&if_primary_term=1", `{"policy":{"description":"updated"}}`, nil)
	doMLCov2RawReq(t, s, http.MethodPost, "/_plugins/_ism/add/cov2_sv2", `{"policy_id":"cov2_p2"}`, nil)
	doMLCov2RawReq(t, s, http.MethodGet, "/_plugins/_ism/explain/cov2_sv2", ``, nil)
	doMLCov2RawReq(t, s, http.MethodPost, "/_plugins/_ism/remove/cov2_sv2", ``, nil)
	doMLCov2RawReq(t, s, http.MethodPost, "/_plugins/_ism/remove/cov2_sv2", ``, nil)
	doMLCov2RawReq(t, s, http.MethodGet, "/_plugins/_ism/explain/cov2_sv2", ``, nil)
	doMLCov2RawReq(t, s, http.MethodDelete, "/_plugins/_ism/policies/cov2_p2", ``, nil)
}

func TestRound71Wave4_MLCov2_DeepTailAndSLM(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	// 1. round71_ml_rest_parity.go tail helpers
	for _, expr := range []string{"now+1h /y", "now+1d /d", "now-1m/m", "now/s"} {
		if _, err := evalMLDateMathNow(expr); err != nil {
			t.Fatalf("evalMLDateMathNow(%q) failed: %v", expr, err)
		}
	}
	if _, err := applyMLDateMathOps(1700000000000, "+"); err == nil {
		t.Fatal("expected error for trailing +")
	}
	if _, err := applyMLDateMathOps(1700000000000, "/"); err == nil {
		t.Fatal("expected error for trailing /")
	}
	if _, err := applyMLDateMathOps(1700000000000, "/z"); err == nil {
		t.Fatal("expected error for unknown unit /z")
	}
	if got := resolveMLResultsIndexName(map[string]any{"results_index_name": "custom"}); got != ".ml-anomalies-custom" {
		t.Fatalf("resolveMLResultsIndexName(custom) = %q", got)
	}
	if got := resolveMLResultsIndexName(map[string]any{"results_index_name": ".ml-anomalies-my"}); got != ".ml-anomalies-my" {
		t.Fatalf("resolveMLResultsIndexName(.ml-anomalies-my) = %q", got)
	}
	for _, tc := range []struct {
		sec  int64
		want string
	}{
		{0, "5m"},
		{86400, "1d"},
		{3600, "1h"},
		{17, "17s"},
	} {
		if got := formatESBucketSpan(tc.sec); got != tc.want {
			t.Fatalf("formatESBucketSpan(%d) = %q, want %q", tc.sec, got, tc.want)
		}
	}
	af := normalizeMLDFAAnalyzedFields([]string{"f1", "f2"})
	if inc, _ := af["includes"].([]any); len(inc) != 2 {
		t.Fatalf("normalizeMLDFAAnalyzedFields([]string) = %+v", af)
	}
	if _, st, _, _ := validateAndBuildMLDFAConfig(s, nil, nil, "dfa_s", map[string]any{
		"source":   map[string]any{"index": []string{"no_such_src"}},
		"dest":     map[string]any{"index": "bad/dest"},
		"analysis": map[string]any{"outlier_detection": map[string]any{}},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid dest chars, got %d", st)
	}
	if _, st, _, _ := validateAndBuildMLDFAConfig(s, nil, nil, "dfa_s2", map[string]any{
		"source":   map[string]any{"index": []string{}},
		"dest":     map[string]any{"index": "dst"},
		"analysis": map[string]any{"outlier_detection": map[string]any{}},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty []string source.index, got %d", st)
	}
	if _, st, _, _ := validateAndBuildMLDFAConfig(s, nil, nil, "dfa_s3", map[string]any{
		"source":   map[string]any{"index": []string{""}},
		"dest":     map[string]any{"index": "dst"},
		"analysis": map[string]any{"outlier_detection": map[string]any{}},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for blank []string source.index, got %d", st)
	}
	if _, st, _, _ := validateAndBuildMLDFAConfig(s, nil, nil, "dfa_s4", map[string]any{
		"source":   map[string]any{"index": []string{"*"}},
		"dest":     map[string]any{"index": "UpperDest"},
		"analysis": map[string]any{"outlier_detection": map[string]any{}},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for uppercase dest.index, got %d", st)
	}

	// validateMLPutTrainedModel conflicts with active deployment ID and model alias
	doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_base_tm", `{"inference_config":{"regression":{}}}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_base_tm/model_aliases/cov2_clash_alias", `{}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/trained_models/cov2_base_tm/deployment/_start", `{"deployment_id":"cov2_clash_dep"}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_clash_dep", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 model ID clashing with deployment ID, got %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/cov2_clash_alias", `{}`); code != http.StatusBadRequest {
		t.Fatalf("expected 400 model ID clashing with model alias, got %d", code)
	}

	// mlForecastJob direct error paths (bad duration, bad expires_in, bad max_model_memory, >500mb, unknown job, closed job)
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_fc_j", `{"analysis_config":{"detectors":[{"function":"count"}]}}`)
	for _, badFC := range []map[string]any{
		{"duration": "-5m"},
		{"duration": "4000d"},
		{"expires_in": "-2h"},
		{"max_model_memory": "bad"},
		{"max_model_memory": "600mb"},
	} {
		if _, st, _, _ := mlForecastJob(s, "cov2_fc_j", nil, badFC); st != http.StatusBadRequest {
			t.Fatalf("expected 400 mlForecastJob(%+v), got %d", badFC, st)
		}
	}
	if _, st, _, _ := mlForecastJob(s, "no_such_fc", nil, nil); st != http.StatusNotFound {
		t.Fatalf("expected 404 mlForecastJob unknown, got %d", st)
	}
	if _, st, _, _ := mlForecastJob(s, "cov2_fc_j", nil, nil); st != http.StatusConflict {
		t.Fatalf("expected 409 mlForecastJob closed, got %d", st)
	}

	// mlHandleJobResultsRoute: in-memory _buckets fallback (when no docs indexed in .ml-anomalies-shared), multi-job overall_buckets with tie & 2d bucket_span, records/influencers tie-break
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_mem_j1", `{"analysis_config":{"bucket_span":"2d","detectors":[{"function":"count"}]}}`)
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/cov2_mem_j2", `{"analysis_config":{"bucket_span":"1h","detectors":[{"function":"count"}]}}`)
	s.mu.Lock()
	s.mlJobs["cov2_mem_j1"]["_buckets"] = map[string]any{
		"1700000000000": map[string]any{"job_id": "cov2_mem_j1", "result_type": "bucket", "timestamp": int64(1700000000000), "anomaly_score": 50.0, "is_interim": false},
		"1700172800000": map[string]any{"job_id": "cov2_mem_j1", "result_type": "bucket", "timestamp": int64(1700172800000), "anomaly_score": 50.0, "is_interim": true},
		"1700345600000": map[string]any{"job_id": "cov2_mem_j1", "result_type": "bucket", "timestamp": int64(1700345600000), "anomaly_score": 10.0, "is_interim": false},
	}
	s.mu.Unlock()
	if code, resp, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/cov2_mem_j1/results/buckets?start=1700000000001&end=1700345600000&exclude_interim=false&anomaly_score=5&sort=anomaly_score&desc=false", ``); code != http.StatusOK || resp["count"] != float64(1) {
		t.Fatalf("in-memory _buckets fallback failed: %d %+v", code, resp)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/anomaly_detectors/cov2_mem_j1/results/buckets/1700000000000", ``); code != http.StatusOK {
		t.Fatalf("in-memory single bucket lookup failed: %d", code)
	}
	// Seed bucket docs for overall_buckets with 2 jobs and 2d span + records/influencers tie-break
	_ = indexMLDocument(s, ".ml-anomalies-shared", "ob_b1", map[string]any{"job_id": "cov2_mem_j1", "result_type": "bucket", "timestamp": int64(1700000000000), "anomaly_score": 60.0, "is_interim": false})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "ob_b2", map[string]any{"job_id": "cov2_mem_j2", "result_type": "bucket", "timestamp": int64(1700000000000), "anomaly_score": 90.0, "is_interim": true})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "ob_b3", map[string]any{"job_id": "cov2_mem_j2", "result_type": "bucket", "timestamp": int64(1700500000000), "anomaly_score": 5.0, "is_interim": false})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "tie_r1", map[string]any{"job_id": "cov2_mem_j1", "result_type": "record", "timestamp": int64(1700000000000), "record_score": 50.0, "is_interim": false})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "tie_r2", map[string]any{"job_id": "cov2_mem_j1", "result_type": "record", "timestamp": int64(1700000300000), "record_score": 50.0, "is_interim": false})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "tie_i1", map[string]any{"job_id": "cov2_mem_j1", "result_type": "influencer", "timestamp": int64(1700000000000), "influencer_score": 50.0, "is_interim": false})
	_ = indexMLDocument(s, ".ml-anomalies-shared", "tie_i2", map[string]any{"job_id": "cov2_mem_j1", "result_type": "influencer", "timestamp": int64(1700000300000), "influencer_score": 50.0, "is_interim": false})

	for _, rp := range []string{
		"/_ml/anomaly_detectors/cov2_mem_j1,cov2_mem_j2/results/overall_buckets?start=1700000000001&end=1700600000000&overall_score=50&exclude_interim=false",
		"/_ml/anomaly_detectors/cov2_mem_j1/results/records?start=1700000000000&end=1700000900000&desc=true&record_score=10",
		"/_ml/anomaly_detectors/cov2_mem_j1/results/records?desc=false",
		"/_ml/anomaly_detectors/cov2_mem_j1/results/influencers?start=1700000000000&end=1700000900000&desc=true&influencer_score=10",
		"/_ml/anomaly_detectors/cov2_mem_j1/results/influencers?desc=false",
	} {
		if code, _, _ := doMLParityReq(t, s, http.MethodGet, rp, ``); code != http.StatusOK {
			t.Fatalf("GET %s failed: %d", rp, code)
		}
	}

	// evaluateMLDataFrame numeric/string actual_bool & constant regression r_squared (ssTot==0)
	doMLParityReq(t, s, http.MethodPut, "/cov2_ev2", `{"mappings":{"properties":{"af":{"type":"double"},"pf":{"type":"double"},"ac":{"type":"keyword"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_ev2/_doc/1?refresh=true", `{"af":1,"pf":0.8,"ac":"a"}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_ev2/_doc/2?refresh=true", `{"af":0,"pf":0.2,"ac":"b"}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{"index":"cov2_ev2","evaluation":{"outlier_detection":{"actual_field":"af","predicted_field":"pf"}}}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{"index":"cov2_ev2","query":{"term":{"af":1}},"evaluation":{"regression":{"actual_field":"af","predicted_field":"pf","metrics":{"r_squared":{}}}}}`)
	// Direct evaluateMLDataFrame with int/int64/json.Number/string actuals
	if _, st, _, _ := evaluateMLDataFrameWithReq(s, nil, map[string]any{
		"index":      "cov2_ev2",
		"evaluation": map[string]any{"classification": map[string]any{"actual_field": "ac", "metrics": map[string]any{"auc_roc": map[string]any{"class_name": "a"}}}},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 classification missing top_classes, got %d", st)
	}

	// 2. round49_features.go SLM & Inference & Datafeed/Calendar extra branches
	for _, tc := range []struct {
		method string
		path   string
		body   string
		code   int
	}{
		{http.MethodGet, "/_slm/_execute_retention", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/_execute_retention", ``, http.StatusOK},
		{http.MethodPost, "/_slm/status", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/_slm/status", ``, http.StatusOK},
		{http.MethodGet, "/_slm/start", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/start", ``, http.StatusOK},
		{http.MethodGet, "/_slm/stop", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_slm/stop", ``, http.StatusOK},
		{http.MethodPost, "/_slm/stats", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/_slm/stats", ``, http.StatusOK},
		{http.MethodGet, "/_slm/unknown_act", ``, http.StatusNotFound},
		{http.MethodGet, "/_inference/no_such_ep", ``, http.StatusNotFound},
		{http.MethodGet, "/_inference/text_embedding", ``, http.StatusOK},
		{http.MethodHead, "/_inference/text_embedding", ``, http.StatusOK},
		{http.MethodPut, "/_inference/unknown_task/ep1", `{"service":"openai"}`, http.StatusBadRequest},
		{http.MethodPut, "/_inference/text_embedding/ep1", `{}`, http.StatusBadRequest},
		{http.MethodHead, "/_license", ``, http.StatusOK},
		{http.MethodPut, "/_license", ``, http.StatusBadRequest},
		{http.MethodPut, "/_license", `{bad`, http.StatusBadRequest},
		{http.MethodPut, "/_license", `{"foo":"bar"}`, http.StatusBadRequest},
		{http.MethodPut, "/_license", `{"license":{"type":"basic"}}`, http.StatusBadRequest},
		{http.MethodPut, "/_license", `{"licenses":[{"type":"trial","expiry_date_in_millis":9999999999999}]}`, http.StatusOK},
		{http.MethodDelete, "/_license", ``, http.StatusOK},
		{http.MethodPost, "/_health_report", ``, http.StatusMethodNotAllowed},
		{http.MethodHead, "/_health_report", ``, http.StatusOK},
		{http.MethodGet, "/_health_report", ``, http.StatusOK},
		{http.MethodPost, "/_cat/component_templates", ``, http.StatusMethodNotAllowed},
		{http.MethodPut, "/_component_template/cov2_ct", `{"version":1,"_meta":{"owner":"ml"},"template":{"aliases":{"a1":{}},"settings":{"number_of_shards":1},"mappings":{"properties":{"f":{"type":"keyword"}}}}}`, http.StatusOK},
		{http.MethodPut, "/_index_template/cov2_it", `{"index_patterns":["cov2_it_*"],"composed_of":["cov2_ct"]}`, http.StatusOK},
		{http.MethodGet, "/_cat/component_templates/cov2_*?v=true", ``, http.StatusOK},
		{http.MethodPost, "/_data_stream/_stats", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/_data_stream/missing_ds/_stats", ``, http.StatusNotFound},
		{http.MethodGet, "/_data_stream/_stats", ``, http.StatusOK},
		{http.MethodDelete, "/_query/async/no_such", ``, http.StatusNotFound},
		{http.MethodPost, "/_query/async/no_such/_stop", ``, http.StatusNotFound},
		{http.MethodGet, "/_query/async/no_such", ``, http.StatusNotFound},
		{http.MethodHead, "/_query/async/no_such", ``, http.StatusNotFound},
		{http.MethodPut, "/_query/async/id1", ``, http.StatusMethodNotAllowed},
		{http.MethodDelete, "/_query", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_query", `{bad`, http.StatusBadRequest},
		{http.MethodGet, "/_sql/close", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_sql/close", `{}`, http.StatusBadRequest},
		{http.MethodPost, "/_sql/close", `{"cursor":"c1"}`, http.StatusOK},
		{http.MethodPost, "/_sql/async/status/no_such", ``, http.StatusMethodNotAllowed},
		{http.MethodHead, "/_sql/async/status/no_such", ``, http.StatusNotFound},
		{http.MethodGet, "/_sql/async/status/no_such", ``, http.StatusNotFound},
		{http.MethodPost, "/_profiling/status", ``, http.StatusMethodNotAllowed},
		{http.MethodHead, "/_profiling/status", ``, http.StatusOK},
		{http.MethodGet, "/_profiling/status?wait_for_resources_created=true", ``, http.StatusOK},
		{http.MethodDelete, "/_profiling/flamegraph", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_profiling/flamegraph", `{}`, http.StatusOK},
		{http.MethodDelete, "/_profiling/stacktraces", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_profiling/stacktraces", `{"indices":["profiling-events-all"],"stacktrace_ids_field":"Stacktrace.id","limit":5}`, http.StatusOK},
		{http.MethodDelete, "/_profiling/topn_functions", ``, http.StatusMethodNotAllowed},
		{http.MethodPost, "/_profiling/topn_functions", `{"limit":5}`, http.StatusOK},
		{http.MethodGet, "/_profiling/topn/bad", ``, http.StatusNotFound},
		{http.MethodDelete, "/_profiling/topn/functions", ``, http.StatusMethodNotAllowed},
		{http.MethodGet, "/_profiling/topn/functions", ``, http.StatusOK},
		{http.MethodGet, "/_profiling/unknown_ep", ``, http.StatusNotFound},
		{http.MethodDelete, "/_graph/explore", ``, http.StatusMethodNotAllowed},
	} {
		if code, _, _ := doMLParityReq(t, s, tc.method, tc.path, tc.body); code != tc.code {
			t.Fatalf("Extra round49 %s %s = %d, want %d", tc.method, tc.path, code, tc.code)
		}
	}
	doMLParityReq(t, s, http.MethodPut, "/cov2_graph_idx", `{"mappings":{"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_graph_idx/_doc/1?refresh=true", `{"a":"x","b":"y"}`)
	doMLParityReq(t, s, http.MethodPut, "/cov2_graph_idx/_doc/2?refresh=true", `{"a":"x","b":"y"}`)
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/cov2_graph_idx/_graph/explore", `{"controls":{"sample_size":10},"vertices":[{"field":"a","min_doc_count":1,"size":5},{"field":"b","min_doc_count":1,"size":5}]}`); code != http.StatusOK {
		t.Fatalf("graph explore failed: %d", code)
	}
	s.mu.Lock()
	s.esqlAsyncQueries = map[string]map[string]any{"cov2_eq": {"id": "cov2_eq", "is_running": true, "__delete_on_get": true}}
	s.sqlAsyncSearches = map[string]map[string]any{"cov2_sq": {"id": "cov2_sq"}}
	s.mu.Unlock()
	doMLParityReq(t, s, http.MethodHead, "/_query/async/cov2_eq", ``)
	doMLParityReq(t, s, http.MethodPost, "/_query/async/cov2_eq/_stop", ``)
	doMLParityReq(t, s, http.MethodGet, "/_query/async/cov2_eq", ``)
	doMLParityReq(t, s, http.MethodHead, "/_sql/async/status/cov2_sq", ``)
	doMLParityReq(t, s, http.MethodGet, "/_sql/async/status/cov2_sq", ``)

	// 3. round71_ml_search_aggs.go & round71_opensearch_wire.go final remaining lines
	_ = validateBucketsPathExistsR71(map[string]esast.AggSpec{
		"h": {Histogram: &esast.HistogramAggSpec{Field: "v", Interval: 1}, Aggs: map[string]esast.AggSpec{"m": {Avg: &esast.MetricAggSpec{Field: "v"}}}},
	}, "h>missing")
	_ = validateBucketsPathExistsR71(map[string]esast.AggSpec{
		"cp": {ChangePoint: &esast.ChangePointAggSpec{BucketsPath: "h>m"}},
	}, "cp>p_value")
	if err := validateMLPipelineRuntimeErrorsR71(map[string]esast.AggSpec{
		"t": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{"st": {Terms: &esast.TermsAggSpec{Field: "k"}}}},
	}, map[string]any{
		"t": map[string]any{"st": map[string]any{"_ml_error": "boom"}},
	}); err == nil {
		t.Fatal("expected runtime error in default subagg branch")
	}
	if s.getSearchPipelineCopyR71("no_such_sp") != nil {
		t.Fatal("expected nil for missing search pipeline")
	}
}

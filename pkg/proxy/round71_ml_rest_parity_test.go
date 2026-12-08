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
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doMLParityReq(t *testing.T, s *Server, method, path, body string) (int, map[string]any, http.Header) {
	t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out, res.Header
}

func TestRound71MLRestParityHelpers(t *testing.T) {
	t.Parallel()
	if b, err := parseMLByteSize("512mb"); err != nil || b != 512*1024*1024 {
		t.Fatalf("parseMLByteSize(512mb) = %d, %v", b, err)
	}
	if b, err := parseMLByteSize("2gb"); err != nil || b != 2*1024*1024*1024 {
		t.Fatalf("parseMLByteSize(2gb) = %d, %v", b, err)
	}
	if _, err := parseMLByteSize("-5mb"); err == nil {
		t.Fatal("expected error for negative byte size")
	}

	if s, err := parseMLDurationSeconds("1h"); err != nil || s != 3600 {
		t.Fatalf("parseMLDurationSeconds(1h) = %d, %v", s, err)
	}
	if ms, err := parseMLDateMillis("2016-06-01T00:00:00Z"); err != nil || ms != 1464739200000 {
		t.Fatalf("parseMLDateMillis ISO = %d, %v", ms, err)
	}
	if _, err := parseMLDateMillis("now-1h/h"); err != nil {
		t.Fatalf("parseMLDateMillis(now-1h/h) failed: %v", err)
	}
	if err := validateMLJobID("valid_job-1"); err != nil {
		t.Fatalf("expected valid job_id, got %v", err)
	}
	if err := validateMLJobID("_invalid"); err == nil {
		t.Fatal("expected invalid leading underscore job_id")
	}

	est, st, et, _ := estimateMLModelMemory(map[string]any{
		"analysis_config": map[string]any{
			"bucket_span": "15m",
			"detectors":   []any{map[string]any{"function": "max", "field_name": "responsetime", "by_field_name": "airline"}},
		},
		"overall_cardinality": map[string]any{"airline": float64(50000)},
	})
	if st != http.StatusOK || et != "" || est != "1573mb" {
		t.Fatalf("expected 1573mb estimate, got status=%d errType=%q est=%q", st, et, est)
	}
	_, stMissing, etMissing, _ := estimateMLModelMemory(map[string]any{
		"analysis_config": map[string]any{
			"bucket_span": "15m",
			"detectors":   []any{map[string]any{"function": "max", "field_name": "responsetime", "by_field_name": "airline"}},
		},
		"overall_cardinality": map[string]any{},
	})
	if stMissing != http.StatusBadRequest || etMissing == "" {
		t.Fatalf("expected 400 on missing overall_cardinality, got %d (%s)", stMissing, etMissing)
	}
}

func TestRound71MLRestParityLifecycleAndEvaluate(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})

	// Job creation auto-creates .ml-anomalies-shared & filtered alias
	code, resp, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/r71_job1", `{
		"groups": ["r71_group"],
		"analysis_config": {"bucket_span": "1h", "detectors": [{"function": "metric", "field_name": "rt", "by_field_name": "svc"}]},
		"data_description": {"time_field": "time"}
	}`)
	if code != http.StatusOK || resp["job_id"] != "r71_job1" {
		t.Fatalf("put job failed: %d %+v", code, resp)
	}
	s.mu.RLock()
	_, hasShared := s.indices[".ml-anomalies-shared"]
	aliasTargets := s.aliases[".ml-anomalies-r71_job1"]
	s.mu.RUnlock()
	if !hasShared || len(aliasTargets) == 0 || aliasTargets[0] != ".ml-anomalies-shared" {
		t.Fatalf("expected .ml-anomalies-shared and alias .ml-anomalies-r71_job1, got shared=%v targets=%v", hasShared, aliasTargets)
	}

	// Persistent tasks tracked during open and cleared during upgrade mode
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/r71_job1/_open", ``); code != http.StatusOK {
		t.Fatalf("open job failed: %d", code)
	}
	if code, tasksResp, _ := doMLParityReq(t, s, http.MethodGet, "/_tasks?actions=xpack/ml/job*", ``); code != http.StatusOK {
		t.Fatalf("get tasks failed: %d %+v", code, tasksResp)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/set_upgrade_mode?enabled=true", ``); code != http.StatusOK {
		t.Fatalf("set_upgrade_mode failed: %d", code)
	}
	if code, _, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/set_upgrade_mode?enabled=false", ``); code != http.StatusOK {
		t.Fatalf("set_upgrade_mode=false failed: %d", code)
	}

	// Regression evaluation with float32 precision matching ES dynamic floats
	doMLParityReq(t, s, http.MethodPut, "/r71_eval_idx", `{"mappings":{"properties":{"act":{"type":"float"},"pred":{"type":"float"}}}}`)
	doMLParityReq(t, s, http.MethodPut, "/r71_eval_idx/_doc/1?refresh=true", `{"act":12.0,"pred":9.9,"is_out":false,"score":0.1}`)
	doMLParityReq(t, s, http.MethodPut, "/r71_eval_idx/_doc/2?refresh=true", `{"act":20.9,"pred":5.9,"is_out":true,"score":0.9}`)
	code, evalOut, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/data_frame/_evaluate", `{
		"index": "r71_eval_idx",
		"evaluation": {"regression": {"actual_field": "act", "predicted_field": "pred", "metrics": {"mse": {}}}}
	}`)
	if code != http.StatusOK {
		t.Fatalf("evaluate failed: %d %+v", code, evalOut)
	}
	regMap, _ := evalOut["regression"].(map[string]any)
	mseObj, _ := regMap["mse"].(map[string]any)
	mseVal, _ := mseObj["value"].(float64)
	if math.Abs(mseVal-114.7049936485) > 1e-6 {
		t.Fatalf("unexpected float32 MSE value: %v", mseVal)
	}

	// Prepackaged lang_ident_model_1 exists automatically
	if code, tmResp, _ := doMLParityReq(t, s, http.MethodGet, "/_ml/trained_models/lang_ident_model_1", ``); code != http.StatusOK || tmResp["count"] != float64(1) {
		t.Fatalf("expected prepackaged lang_ident_model_1, got %d %+v", code, tmResp)
	}
}

func TestRound71MLBatch3Parity(t *testing.T) {
	t.Parallel()
	mb := NewMemoryBackend(false)
	s := NewServer("es_db", mb, transpiler.TranspilerOptions{})

	// learning_to_rank rejects input.field_names, allows target_type=regression
	code, errResp, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/ltr_bad", `{
		"input": {"field_names": ["f1"]},
		"inference_config": {"learning_to_rank": {}}
	}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ltr with field_names, got %d %+v", code, errResp)
	}
	code, okResp, _ := doMLParityReq(t, s, http.MethodPut, "/_ml/trained_models/ltr_ok", `{
		"inference_config": {"learning_to_rank": {}},
		"definition": {"trained_model": {"tree": {"feature_names": ["f1"], "target_type": "regression", "tree_structure": [{"node_index": 0, "leaf_value": 1.0}]}}}
	}`)
	if code != http.StatusOK || okResp["definition"] != nil {
		t.Fatalf("expected 200 without definition in PUT response, got %d %+v", code, okResp)
	}

	// Deprecated bucket_span warning on job id containing dot
	code, _, hdr := doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/job-deprecated-bucket-span-1.5d", `{
		"analysis_config": {"bucket_span": "36h", "detectors": [{"function": "count"}]},
		"data_description": {"time_field": "time"}
	}`)
	if code != http.StatusOK {
		t.Fatalf("expected 200 on dotted job_id, got %d", code)
	}
	if !strings.Contains(strings.Join(hdr.Values("Warning"), "\n"), "bucket_span 1.5d [129600s]") {
		t.Fatalf("expected 1.5d bucket_span warning, got %v", hdr.Values("Warning"))
	}

	// post_data + flush with skip_time in epoch seconds
	doMLParityReq(t, s, http.MethodPut, "/_ml/anomaly_detectors/r71_flush_job", `{
		"analysis_config": {"bucket_span": "1h", "detectors": [{"function": "count"}]},
		"data_description": {"time_field": "time"}
	}`)
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/r71_flush_job/_open", ``)
	doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/r71_flush_job/_data", "{\"time\":1403481600}\n{\"time\":1403485200}\n")
	code, flushResp, _ := doMLParityReq(t, s, http.MethodPost, "/_ml/anomaly_detectors/r71_flush_job/_flush?skip_time=1403488700", `{}`)
	if code != http.StatusOK || flushResp["last_finalized_bucket_end"] != float64(1403488800000) {
		t.Fatalf("unexpected flush response: %d %+v", code, flushResp)
	}
}

func TestRound71EvaluateDataFrameExactEmpiricalAucRoc(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	if code, out, _ := doMLParityReq(t, srv, http.MethodPut, "/utopia_auc", `{"mappings":{"properties":{"ml.top_classes":{"type":"nested"}}}}`); code != http.StatusOK {
		t.Fatalf("create utopia_auc failed: %d %+v", code, out)
	}
	docs := []string{
		`{"is_outlier":false,"outlier_score":0.0,"act":"dog","ml.top_classes":[{"class_name":"cat","class_probability":0.1},{"class_name":"dog","class_probability":0.9}]}`,
		`{"is_outlier":false,"outlier_score":0.2,"act":"cat","ml.top_classes":[{"class_name":"cat","class_probability":0.8},{"class_name":"dog","class_probability":0.2}]}`,
		`{"is_outlier":false,"outlier_score":0.3,"act":"mouse","ml.top_classes":[{"class_name":"cat","class_probability":0.3},{"class_name":"dog","class_probability":0.1}]}`,
		`{"is_outlier":true,"outlier_score":0.3,"act":"dog","ml.top_classes":[{"class_name":"cat","class_probability":0.6},{"class_name":"dog","class_probability":0.3}]}`,
		`{"is_outlier":true,"outlier_score":0.4,"act":"cat","ml.top_classes":[{"class_name":"cat","class_probability":0.3},{"class_name":"dog","class_probability":0.7}]}`,
		`{"is_outlier":true,"outlier_score":0.5,"act":"dog","ml.top_classes":[{"class_name":"cat","class_probability":0.1},{"class_name":"dog","class_probability":0.9}]}`,
		`{"is_outlier":true,"outlier_score":0.9,"act":"cat","ml.top_classes":[{"class_name":"cat","class_probability":0.8},{"class_name":"dog","class_probability":0.2}]}`,
		`{"is_outlier":true,"outlier_score":0.95,"act":"mouse","ml.top_classes":[{"class_name":"cat","class_probability":0.8},{"class_name":"dog","class_probability":0.2}]}`,
	}
	for i, doc := range docs {
		if code, out, _ := doMLParityReq(t, srv, http.MethodPut, fmt.Sprintf("/utopia_auc/_doc/%d?refresh=true", i+1), doc); code != http.StatusCreated {
			t.Fatalf("index doc %d failed: %d %+v", i+1, code, out)
		}
	}

	// Exact empirical trapezoidal ROC AUC for outlier_detection: 14.5 / 15 = 0.9666666666666667
	code, outResp, _ := doMLParityReq(t, srv, http.MethodPost, "/_ml/data_frame/_evaluate",
		`{"index":"utopia_auc","evaluation":{"outlier_detection":{"actual_field":"is_outlier","predicted_probability_field":"outlier_score","metrics":{"auc_roc":{"include_curve":true}}}}}`)
	if code != http.StatusOK {
		t.Fatalf("outlier evaluate failed: %d %+v", code, outResp)
	}
	odMap, _ := outResp["outlier_detection"].(map[string]any)
	odAUC, _ := odMap["auc_roc"].(map[string]any)
	odVal, _ := odAUC["value"].(float64)
	wantOut := 14.5 / 15.0
	if math.Abs(odVal-wantOut) > 1e-12 {
		t.Fatalf("outlier auc_roc = %.16f, want %.16f", odVal, wantOut)
	}
	if odCurve, _ := odAUC["curve"].([]any); len(odCurve) == 0 {
		t.Fatalf("expected non-empty auc_roc curve when include_curve=true, got %+v", odAUC)
	}

	// Exact empirical trapezoidal ROC AUC for classification ("cat"): 11.5 / 15 = 0.7666666666666666
	code, clsResp, _ := doMLParityReq(t, srv, http.MethodPost, "/_ml/data_frame/_evaluate",
		`{"index":"utopia_auc","evaluation":{"classification":{"actual_field":"act.keyword","top_classes_field":"ml.top_classes","metrics":{"auc_roc":{"class_name":"cat"}}}}}`)
	if code != http.StatusOK {
		t.Fatalf("classification evaluate failed: %d %+v", code, clsResp)
	}
	clsMap, _ := clsResp["classification"].(map[string]any)
	clsAUC, _ := clsMap["auc_roc"].(map[string]any)
	clsVal, _ := clsAUC["value"].(float64)
	wantCls := 11.5 / 15.0
	if math.Abs(clsVal-wantCls) > 1e-12 {
		t.Fatalf("classification auc_roc = %.16f, want %.16f", clsVal, wantCls)
	}
	if _, hasCurve := clsAUC["curve"]; hasCurve {
		t.Fatalf("expected omitted auc_roc curve when include_curve=false, got %+v", clsAUC)
	}
}

func TestValidateTSDBSearchConstraints_LTRNilQueryRescore(t *testing.T) {
	t.Parallel()
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	st, et, er := srv.validateTSDBSearchConstraintsR61CRUD(nil, "store", &esast.SearchRequest{
		Query: &esast.Query{Term: map[string]esast.TermEntry{"product": {Value: "Speaker"}}},
		Rescore: esast.RescoreSlice{
			{LearningToRank: &esast.LearningToRankRescoreSpec{ModelID: "ltr-model"}},
		},
	})
	if st != 0 {
		t.Fatalf("unexpected error status=%d type=%s reason=%s", st, et, er)
	}
}

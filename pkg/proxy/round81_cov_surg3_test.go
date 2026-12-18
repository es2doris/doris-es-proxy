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
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func ptrBoolR81S3(v bool) *bool { return &v }
func ptrIntR81S3(v int) *int    { return &v }

func newTestServerR81S3() (*Server, *MemoryBackend) {
	mb := NewMemoryBackend(false)
	srv := NewServer("es_db", mb, transpiler.TranspilerOptions{ES8Compat: true})
	return srv, mb
}

func mustMappingR81S3(t *testing.T, raw string) *esast.MappingSpec {
	t.Helper()
	var m esast.MappingSpec
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal MappingSpec failed: %v\n%s", err, raw)
	}
	return &m
}

func mustAggR81S3(t *testing.T, raw string) esast.AggSpec {
	t.Helper()
	var a esast.AggSpec
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatalf("unmarshal AggSpec failed: %v\n%s", err, raw)
	}
	return a
}

func mustQueryR81S3(t *testing.T, raw string) *esast.Query {
	t.Helper()
	var q esast.Query
	if err := json.Unmarshal([]byte(raw), &q); err != nil {
		t.Fatalf("unmarshal Query failed: %v\n%s", err, raw)
	}
	return &q
}

func mustSearchReqR81S3(t *testing.T, raw string) *esast.SearchRequest {
	t.Helper()
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatalf("unmarshal SearchRequest failed: %v\n%s", err, raw)
	}
	return &req
}

func TestRound81S3_Round63DataStreamLifecycleWildcardsAndRefresh(t *testing.T) {
	t.Parallel()

	srv, _ := newTestServerR81S3()
	srv.mu.Lock()
	srv.dataStreams["logs-a"] = map[string]any{
		"name":      "logs-a",
		"lifecycle": map[string]any{"data_retention": "7d"},
	}
	srv.dataStreams["logs-b"] = map[string]any{
		"name": "logs-b",
	}
	srv.dataStreams[".hidden-ds"] = map[string]any{
		"name":      ".hidden-ds",
		"lifecycle": map[string]any{"data_retention": "1d"},
	}
	srv.dataStreams["logs-hidden"] = map[string]any{
		"name":   "logs-hidden",
		"hidden": true,
	}
	srv.dataStreams["nil-ds"] = nil
	srv.mu.Unlock()

	// GET wildcard excludes hidden unless expand_wildcards=all or dot-prefix
	req := httptest.NewRequest(http.MethodGet, "/_data_stream/logs-*/_lifecycle?include_defaults=true", nil)
	rec := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(rec, req, "logs-*")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET wildcard expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	dsList, _ := resp["data_streams"].([]any)
	if len(dsList) != 2 {
		t.Fatalf("expected 2 visible logs-* streams, got %d: %v", len(dsList), dsList)
	}
	if _, hasGR := resp["global_retention"]; !hasGR {
		t.Fatalf("expected global_retention in response: %v", resp)
	}

	// GET dot-prefix includes hidden
	reqDot := httptest.NewRequest(http.MethodGet, "/_data_stream/.hidden*/_lifecycle", nil)
	recDot := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recDot, reqDot, ".hidden*")
	if recDot.Code != http.StatusOK {
		t.Fatalf("GET dot-prefix expected 200, got %d: %s", recDot.Code, recDot.Body.String())
	}

	// GET missing concrete with wildcard -> 404, with ignore_unavailable -> 200
	reqMiss := httptest.NewRequest(http.MethodGet, "/_data_stream/logs-*,missing-ds/_lifecycle", nil)
	recMiss := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recMiss, reqMiss, "logs-*,missing-ds")
	if recMiss.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing concrete stream, got %d", recMiss.Code)
	}
	reqIgn := httptest.NewRequest(http.MethodGet, "/_data_stream/logs-*,missing-ds/_lifecycle?ignore_unavailable=true", nil)
	recIgn := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recIgn, reqIgn, "logs-*,missing-ds")
	if recIgn.Code != http.StatusOK {
		t.Fatalf("expected 200 with ignore_unavailable=true, got %d", recIgn.Code)
	}

	// PUT valid wildcard & PUT invalid body (400 propagated from sub-handler)
	reqPutOK := httptest.NewRequest(http.MethodPut, "/_data_stream/logs-*/_lifecycle", strings.NewReader(`{"data_retention":"14d"}`))
	recPutOK := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recPutOK, reqPutOK, "logs-*")
	if recPutOK.Code != http.StatusOK {
		t.Fatalf("PUT valid wildcard expected 200, got %d: %s", recPutOK.Code, recPutOK.Body.String())
	}
	reqPutBad := httptest.NewRequest(http.MethodPut, "/_data_stream/logs-*/_lifecycle", strings.NewReader(`{"data_retention":"not_a_duration"}`))
	recPutBad := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recPutBad, reqPutBad, "logs-*")
	if recPutBad.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid wildcard expected 400, got %d: %s", recPutBad.Code, recPutBad.Body.String())
	}

	// HEAD falls into default branch
	reqHead := httptest.NewRequest(http.MethodHead, "/_data_stream/logs-*/_lifecycle", nil)
	recHead := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recHead, reqHead, "logs-*")
	if recHead.Code != http.StatusOK {
		t.Fatalf("HEAD wildcard expected 200, got %d", recHead.Code)
	}

	// DELETE wildcard
	reqDel := httptest.NewRequest(http.MethodDelete, "/_data_stream/logs-*/_lifecycle", nil)
	recDel := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recDel, reqDel, "logs-*")
	if recDel.Code != http.StatusOK {
		t.Fatalf("DELETE wildcard expected 200, got %d: %s", recDel.Code, recDel.Body.String())
	}

	// RBAC configured: unauthorized concrete token and filtered wildcard match
	srv.authMu.Lock()
	srv.basicAuthUser = "admin"
	srv.basicAuthPass = "secret"
	srv.authMu.Unlock()

	partialPrincipal := &securityPrincipalR67{
		username:           "limited",
		authType:           "api_key",
		roles:              []string{"superuser"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"r1": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{"logs-a"},
						"privileges": []any{"read", "manage", "delete_index"},
					},
				},
			},
		},
	}
	reqAuthWild := httptest.NewRequest(http.MethodGet, "/_data_stream/logs-*/_lifecycle", nil)
	reqAuthWild = reqAuthWild.WithContext(context.WithValue(reqAuthWild.Context(), securityPrincipalCtxKeyR67{}, partialPrincipal))
	recAuthWild := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recAuthWild, reqAuthWild, "logs-*")
	if recAuthWild.Code != http.StatusOK {
		t.Fatalf("RBAC wildcard expected 200, got %d: %s", recAuthWild.Code, recAuthWild.Body.String())
	}
	reqAuthDeny := httptest.NewRequest(http.MethodPut, "/_data_stream/logs-b,logs-*/_lifecycle", strings.NewReader(`{"data_retention":"7d"}`))
	reqAuthDeny = reqAuthDeny.WithContext(context.WithValue(reqAuthDeny.Context(), securityPrincipalCtxKeyR67{}, partialPrincipal))
	recAuthDeny := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recAuthDeny, reqAuthDeny, "logs-b,logs-*")
	if recAuthDeny.Code != http.StatusForbidden {
		t.Fatalf("RBAC concrete denied expected 403, got %d", recAuthDeny.Code)
	}
	reqAuthDelDeny := httptest.NewRequest(http.MethodDelete, "/_data_stream/logs-b,logs-*/_lifecycle", nil)
	reqAuthDelDeny = reqAuthDelDeny.WithContext(context.WithValue(reqAuthDelDeny.Context(), securityPrincipalCtxKeyR67{}, partialPrincipal))
	recAuthDelDeny := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(recAuthDelDeny, reqAuthDelDeny, "logs-b,logs-*")
	if recAuthDelDeny.Code != http.StatusForbidden {
		t.Fatalf("RBAC DELETE concrete denied expected 403, got %d", recAuthDelDeny.Code)
	}

	// refreshDataStreamLifecycleManagedByLockedR63
	refreshDataStreamLifecycleManagedByLockedR63(nil, nil)
	srv.mu.Lock()
	cpEmptyName := map[string]any{
		"name": "",
		"indices": []any{
			"bad_entry",
			map[string]any{"index_name": ""},
			map[string]any{"index_name": "b_idx", "ilm_policy": "p1"},
		},
	}
	refreshDataStreamLifecycleManagedByLockedR63(srv, cpEmptyName)
	cpNamed := map[string]any{
		"name":       "ds_unmanaged",
		"ilm_policy": "legacy_pol",
		"indices": []any{
			map[string]any{"index_name": "b_idx2", "prefer_ilm": false},
		},
	}
	refreshDataStreamLifecycleManagedByLockedR63(srv, cpNamed)
	srv.mu.Unlock()
	if cpNamed["ilm_policy"] != "legacy_pol" {
		t.Fatalf("expected ilm_policy preserved on cpNamed, got %v", cpNamed["ilm_policy"])
	}
}

func TestRound81S3_Round63KeepValuesAndPreNormalize(t *testing.T) {
	t.Parallel()

	// validateAndApplyKeepValuesScriptPipelinesR63
	buckets := []map[string]any{
		{
			"key":       "k1",
			"doc_count": int64(2),
			"m1":        map[string]any{"value": nil},
			"m2":        map[string]any{"value": 10.0},
		},
		{
			"key":       "k2",
			"doc_count": int64(3),
			"m1":        map[string]any{"value": 5.0},
			"m2":        map[string]any{"value": 20.0},
		},
	}
	unboxSubAggs := map[string]esast.AggSpec{
		"bs_unbox": {
			BucketScript: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"a": "m1"},
				Script:      map[string]any{"source": "params.a + 1"},
				GapPolicy:   "keep_values",
			},
		},
	}
	if _, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, unboxSubAggs); err == nil {
		t.Fatal("expected NullPointerException when unboxing null param")
	}

	nestedNullSubAggs := map[string]esast.AggSpec{
		"bs_nested_unbox": {
			BucketScript: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"n.x": "m1"},
				Script:      map[string]any{"source": "params.n.x + 1"},
				GapPolicy:   "keep_values",
			},
		},
	}
	if _, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, nestedNullSubAggs); err == nil {
		t.Fatal("expected NullPointerException for nested null param")
	}

	errScriptSubAggs := map[string]esast.AggSpec{
		"bs_err": {
			BucketScript: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"a": "m1"},
				Script:      map[string]any{"source": "/* null */ Integer.parseInt('bad')"},
				GapPolicy:   "keep_values",
			},
		},
	}
	if _, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, errScriptSubAggs); err == nil {
		t.Fatal("expected error from failing Painless eval in bucket_script")
	}

	selErrSubAggs := map[string]esast.AggSpec{
		"sel_err": {
			BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"a": "m1"},
				Script:      map[string]any{"source": "/* null */ Integer.parseInt('bad') > 0"},
				GapPolicy:   "keep_values",
			},
		},
	}
	if _, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, selErrSubAggs); err == nil {
		t.Fatal("expected error from failing Painless eval in bucket_selector")
	}

	okSubAggs := map[string]esast.AggSpec{
		"bs_ok": {
			BucketScript: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"a": "m1", "b": "m2"},
				Script:      map[string]any{"source": "params.a == null ? params.b : params.a + params.b"},
				GapPolicy:   "keep_values",
			},
		},
		"sel_ok": {
			BucketSelector: &esast.BucketSelectorAggSpec{
				BucketsPath: map[string]string{"a": "m1"},
				Script:      map[string]any{"source": "params.a == null ? true : params.a > 1"},
				GapPolicy:   "keep_values",
			},
		},
	}
	kept, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, okSubAggs)
	if err != nil {
		t.Fatalf("unexpected error in keep_values pipeline: %v", err)
	}
	if len(kept) != 2 {
		t.Fatalf("expected 2 kept buckets, got %d", len(kept))
	}

	// preNormalizeSearchBodyR63
	if out, st, _, _ := preNormalizeSearchBodyR63([]byte("   "), true); st != 0 || string(out) != "   " {
		t.Fatalf("empty body mismatch: st=%d out=%q", st, string(out))
	}
	if _, st, _, _ := preNormalizeSearchBodyR63([]byte(`{"aggs":{"r":{"random_sampler":`), true); st != 0 {
		t.Fatalf("invalid json should pass through with st=0, got %d", st)
	}
	es7Body := []byte(`{"query":{"bool":{"must":[{"percolate":{"document_type":"doc","field":"q"}}]}}}`)
	normES7, st, _, _ := preNormalizeSearchBodyR63(es7Body, false)
	if st != 0 || bytes.Contains(normES7, []byte("document_type")) {
		t.Fatalf("expected document_type stripped in ES7 mode, got st=%d body=%s", st, string(normES7))
	}
	probOneBody := []byte(`{"aggregations":{"rs":null,"sub":{"aggs":{"inner":{"random_sampler":{"probability":1.0}}}}}}`)
	normProb, st, _, _ := preNormalizeSearchBodyR63(probOneBody, true)
	if st != 0 || !bytes.Contains(normProb, []byte("0.4999999")) {
		t.Fatalf("expected probability 1.0 normalized, got st=%d body=%s", st, string(normProb))
	}
	if _, st, et, _ := preNormalizeSearchBodyR63([]byte(`{"aggs":{"s":{"random_sampler":{"probability":0}}}}`), true); st != http.StatusBadRequest || et != "illegal_argument_exception" {
		t.Fatalf("expected 400 for probability=0, got %d %s", st, et)
	}
	if _, st, et, _ := preNormalizeSearchBodyR63([]byte(`{"aggs":{"s":{"random_sampler":{"probability":0.8}}}}`), true); st != http.StatusBadRequest || et != "illegal_argument_exception" {
		t.Fatalf("expected 400 for probability=0.8, got %d %s", st, et)
	}
	if _, st, et, msg := preNormalizeSearchBodyR63([]byte(`{"aggregations":{"wrap":{"aggregations":{"esb":{"extended_stats_bucket":{"buckets_path":"x","sigma":-1}}}}}}`), true); st != http.StatusBadRequest || et != "illegal_argument_exception" || !strings.Contains(msg, "[esb]") {
		t.Fatalf("expected 400 for negative sigma, got %d %s %s", st, et, msg)
	}
}

func TestRound81S3_Round63HelpersIgnoredScriptsSortHighlightAndPartialFailures(t *testing.T) {
	t.Parallel()

	// extractIgnoredFieldValuesMapR63
	if got := extractIgnoredFieldValuesMapR63(HitRow{}, nil); got != nil {
		t.Fatalf("expected nil for nil schema, got %v", got)
	}
	igSchema := schema.CompileIndexSchema("es_db", "ig_idx", mustMappingR81S3(t, `{
		"properties": {
			"num_i": {"type": "long", "ignore_malformed": true},
			"num_f": {"type": "double", "ignore_malformed": true},
			"obj_s": {"type": "keyword", "ignore_malformed": true}
		}
	}`))
	if got := extractIgnoredFieldValuesMapR63(HitRow{Source: []byte(`{bad`)}, igSchema); got != nil {
		t.Fatalf("expected nil for invalid json, got %v", got)
	}
	bigOverflow := strings.Repeat("9", 400)
	igDoc := []byte(`{"_ignored":["num_i","num_f"],"num_i":1.5,"num_f":` + bigOverflow + `}`)
	igMap := extractIgnoredFieldValuesMapR63(HitRow{ID: "1", Source: igDoc}, igSchema)
	if len(igMap) == 0 {
		t.Fatalf("expected malformed/overflow number captured, got %v", igMap)
	}

	// enrichRuntimeScriptDocBindingsR63
	enrichRuntimeScriptDocBindingsR63(nil, nil, nil, nil)
	tcSchema := schema.CompileIndexSchema("es_db", "tc_idx", mustMappingR81S3(t, `{
		"properties": {
			"const_k": {"type": "constant_keyword", "value": "fixed_v"},
			"src_txt": {"type": "text", "copy_to": "tc_copy"},
			"tc_copy": {"type": "token_count", "analyzer": "standard", "enable_position_increments": false},
			"tc_unk":  {"type": "token_count", "analyzer": "custom_unknown_analyzer_r81"},
			"tc_done": {"type": "token_count"}
		}
	}`))
	cp := map[string]any{"tc_done": int64(9)}
	docTC := map[string]any{"src_txt": "hello world", "tc_unk": "one two three"}
	ftMap := map[string]string{
		"tc_done": "token_count",
		"tc_copy": "token_count",
		"tc_unk":  "token_count",
	}
	enrichRuntimeScriptDocBindingsR63(tcSchema, docTC, cp, ftMap)
	if cp["tc_done"] != int64(9) || cp["tc_copy"] != int64(2) || cp["tc_unk"] != int64(3) {
		t.Fatalf("unexpected token_count bindings: %v", cp)
	}
	if constM, _ := cp["__constant_keyword_values"].(map[string]string); constM["const_k"] != "fixed_v" {
		t.Fatalf("expected __constant_keyword_values populated, got %v", cp["__constant_keyword_values"])
	}

	// evalIndexTimeFieldScriptWithSchemaR63Search + evalSingleIndexTimeOrRuntimePropWithOptsR63Search
	cycSchema := schema.CompileIndexSchema("es_db", "cyc_idx", mustMappingR81S3(t, `{
		"properties": {
			"f1": {"type": "keyword", "script": {"source": "emit(doc['f2'].value)"}},
			"f2": {"type": "keyword", "script": {"source": "emit(doc['f1'].value)"}}
		}
	}`))
	if _, err := evalIndexTimeFieldScriptWithSchemaR63Search(cycSchema, "f1", "keyword", nil, "", map[string]any{}); err == nil {
		t.Fatal("expected cyclic dependency error")
	}
	depContinueSchema := schema.CompileIndexSchema("es_db", "dep_idx", mustMappingR81S3(t, `{
		"properties": {
			"bad_dep": {"type": "long", "on_script_error": "continue", "script": {"source": "emit(Integer.parseInt('bad'))"}},
			"ok_leaf": {"type": "long", "script": {"source": "if (doc['bad_dep'].size() == 0) { emit(7); } else { emit(1); }"}}
		}
	}`))
	valsDep, errDep := evalIndexTimeFieldScriptWithSchemaR63Search(depContinueSchema, "ok_leaf", "long", nil, "", map[string]any{})
	if errDep != nil || len(valsDep) != 1 {
		t.Fatalf("expected ok_leaf to succeed after on_script_error=continue dep, got vals=%v err=%v", valsDep, errDep)
	}
	emptyVals, emptyErr := evalSingleIndexTimeOrRuntimePropWithOptsR63Search(
		depContinueSchema, "x", esast.FieldProperty{Script: map[string]any{"source": "   "}},
		map[string]any{}, map[string]any{}, nil, map[string]string{}, true, time.Now().UTC(), true,
	)
	if emptyErr != nil || emptyVals != nil {
		t.Fatalf("expected nil, nil for empty script, got %v, %v", emptyVals, emptyErr)
	}
	sliceVals, sliceErr := evalSingleIndexTimeOrRuntimePropWithOptsR63Search(
		depContinueSchema, "x",
		esast.FieldProperty{Type: "keyword", Format: "strict_date", Script: map[string]any{"source": "return ['a', 'b'];", "params": map[string]any{"p1": "v1"}}},
		map[string]any{}, map[string]any{}, map[string]any{}, map[string]string{}, true, time.Now().UTC(), true,
	)
	if sliceErr != nil || len(sliceVals) != 2 {
		t.Fatalf("expected 2 slice vals, got %v err=%v", sliceVals, sliceErr)
	}

	// enrichMapperFieldErrorWithDocIDAndPreviewR63
	if got := enrichMapperFieldErrorWithDocIDAndPreviewR63("failed to parse field [x", "1", nil); got != "failed to parse field [x" {
		t.Fatalf("expected unchanged for unclosed field bracket, got %q", got)
	}
	if got := enrichMapperFieldErrorWithDocIDAndPreviewR63("failed to parse field [x] bad", "1", nil); got != "failed to parse field [x] bad" {
		t.Fatalf("expected unchanged without ' of type [', got %q", got)
	}
	if got := enrichMapperFieldErrorWithDocIDAndPreviewR63("failed to parse field [x] of type [long", "1", nil); got != "failed to parse field [x] of type [long" {
		t.Fatalf("expected unchanged for unclosed type bracket, got %q", got)
	}
	enriched := enrichMapperFieldErrorWithDocIDAndPreviewR63("failed to parse field [a.b] of type [long]", "doc1", []byte(`{"a":"not_obj"}`))
	if !strings.Contains(enriched, "in document with id 'doc1'") {
		t.Fatalf("expected doc id in enriched error, got %q", enriched)
	}

	// validateCrossIndexSortTypesR63
	scSortA := schema.CompileIndexSchema("es_db", "sa", mustMappingR81S3(t, `{"properties":{"k":{"type":"keyword"},"n":{"type":"nested"}}}`))
	scSortB := schema.CompileIndexSchema("es_db", "sb", mustMappingR81S3(t, `{"properties":{"k":{"type":"long"},"n":{"type":"nested"}}}`))
	scSortRaw := &schema.IndexSchema{
		IndexName:  "sc_raw",
		Fields:     map[string]schema.FieldBinding{},
		RawMapping: mustMappingR81S3(t, `{"properties":{"k":{"type":"long"}}}`),
	}
	sorts := []esast.SortSpec{{Entry: esast.SortFieldSpec{Field: "n"}}, {Entry: esast.SortFieldSpec{Field: "missing"}}, {Entry: esast.SortFieldSpec{Field: "k"}}}
	if st, _, _ := validateCrossIndexSortTypesR63(sorts, []*schema.IndexSchema{nil, scSortA, scSortRaw}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on keyword vs raw long mismatch, got %d", st)
	}
	if st, _, _ := validateCrossIndexSortTypesR63(sorts, []*schema.IndexSchema{scSortA, scSortB}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 on keyword vs long mismatch, got %d", st)
	}

	// buildHighlightedSnippetsModeAwareWithFieldTypeR63
	reHL := regexp.MustCompile(`(?i)foo-bar|life|ab`)
	plainSnips := buildHighlightedSnippetsModeAwareWithFieldTypeR63(
		[]string{"hello foo-bar world extra truncated", "ab abcd"},
		reHL, "<em>", "</em>", true, 50, 5, 10, 20, "plain", false,
	)
	if len(plainSnips) == 0 {
		t.Fatal("expected plain snippets")
	}
	unifiedSnips := buildHighlightedSnippetsModeAwareWithFieldTypeR63(
		[]string{"  this is life.  "},
		reHL, "<em>", "</em>", false, 100, 1, 0, -1, "unified", false,
	)
	if len(unifiedSnips) != 1 || !strings.HasSuffix(unifiedSnips[0], "</em>.") {
		t.Fatalf("expected punctuation moved outside tag, got %v", unifiedSnips)
	}

	// extractTopHitsSourceMetricR63
	thSortAny := map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"sort": []any{42.5}, "_score": nil}}}}
	if v, ok := extractTopHitsSourceMetricR63(thSortAny, []string{"_sort"}); !ok || v != 42.5 {
		t.Fatalf("expected 42.5 from []any sort, got %v %v", v, ok)
	}
	if _, ok := extractTopHitsSourceMetricR63(thSortAny, []string{"_score"}); ok {
		t.Fatal("expected false for nil _score")
	}
	if _, ok := extractTopHitsSourceMetricR63(thSortAny, []string{"other"}); ok {
		t.Fatal("expected false for unknown 1-seg tail")
	}
	thSortFloat := map[string]any{"hits": map[string]any{"hits": []map[string]any{{"sort": []float64{9.5}, "_source": json.RawMessage(`{"p":3.5}`)}}}}
	if v, ok := extractTopHitsSourceMetricR63(thSortFloat, []string{"_sort"}); !ok || v != 9.5 {
		t.Fatalf("expected 9.5 from []float64 sort, got %v %v", v, ok)
	}
	if v, ok := extractTopHitsSourceMetricR63(thSortFloat, []string{"_source.p"}); !ok || v != 3.5 {
		t.Fatalf("expected 3.5 from json.RawMessage _source, got %v %v", v, ok)
	}
	thNilSrc := map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_source": "invalid"}}}}
	if _, ok := extractTopHitsSourceMetricR63(thNilSrc, []string{"_source.p"}); ok {
		t.Fatal("expected false for non-map _source")
	}

	// evalMultiIndexScriptFieldsWithPartialFailuresR63
	scSF1 := schema.CompileIndexSchema("es_db", "sf_idx1", mustMappingR81S3(t, `{"properties":{"raw":{"type":"keyword"}}}`))
	scSF2 := schema.CompileIndexSchema("es_db", "sf_idx2", mustMappingR81S3(t, `{"properties":{"raw":{"type":"keyword"}}}`))
	sfReq := &esast.SearchRequest{
		ScriptFields: map[string]any{
			"parsed": map[string]any{
				"script": map[string]any{"source": "Integer.parseInt(params._source.raw)"},
			},
		},
	}
	allHitsSF := []HitRow{
		{Index: "sf_idx1", ID: "1", Source: []byte(`{"raw":"42"}`), Schema: scSF1},
		{Index: "", ID: "2", Source: []byte(`{"raw":"bad"}`), Schema: scSF2},
	}
	keptSF, preSF, failedCount, failures, fatalSt, _ := evalMultiIndexScriptFieldsWithPartialFailuresR63(
		nil, httptest.NewRequest(http.MethodGet, "/sf_idx1,sf_idx2/_search", nil),
		[]string{"sf_idx1", "sf_idx2"}, "sf_idx2", allHitsSF,
		map[string]*schema.IndexSchema{"sf_idx1": scSF1, "sf_idx2": scSF2}, sfReq,
	)
	if fatalSt != 0 || failedCount != 1 || len(failures) != 1 || len(keptSF) != 1 || preSF[0]["parsed"] == nil {
		t.Fatalf("unexpected partial failure result: fatalSt=%d failed=%d kept=%d pre=%v", fatalSt, failedCount, len(keptSF), preSF)
	}
}

func TestRound81S3_SearchRuntimeEvalQueriesMetricsAndAggs(t *testing.T) {
	t.Parallel()

	idxSchema := schema.CompileIndexSchema("es_db", "rt_idx", mustMappingR81S3(t, `{
		"properties": {
			"tag":        {"type": "keyword"},
			"price":      {"type": "double"},
			"ts_counter": {"type": "double", "time_series_metric": "counter"},
			"@timestamp": {"type": "date"},
			"__tsid":     {"type": "keyword"},
			"loc":        {"type": "geo_point"},
			"items": {
				"type": "nested",
				"properties": {
					"name":   {"type": "keyword"},
					"weight": {"type": "double"}
				}
			}
		}
	}`))

	// evalGeoDistanceSortValue edge branches
	if v := evalGeoDistanceSortValue(map[string]any{}, esast.SortSpec{Entry: esast.SortFieldSpec{Script: "bad"}}); v != nil {
		t.Fatalf("expected nil for non-map script, got %v", v)
	}
	if v := evalGeoDistanceSortValue(map[string]any{}, esast.SortSpec{Entry: esast.SortFieldSpec{Script: map[string]any{"unit": "km"}}}); v != nil {
		t.Fatalf("expected nil when only reserved keys present, got %v", v)
	}
	if v := evalGeoDistanceSortValue(map[string]any{}, esast.SortSpec{Entry: esast.SortFieldSpec{Script: map[string]any{"loc": "not_a_geo"}}}); v != nil {
		t.Fatalf("expected nil for invalid origin, got %v", v)
	}
	if v := evalGeoDistanceSortValue(map[string]any{}, esast.SortSpec{Entry: esast.SortFieldSpec{Missing: "12.5", Script: map[string]any{"loc": "40.7,-74.0"}}}); v != 12.5 {
		t.Fatalf("expected 12.5 missing fallback, got %v", v)
	}

	// evalQueryScriptFilterOnDocWithScore & evalQueryScriptScoreOnDocWithSchema
	doc1 := map[string]any{
		"__meta_id": "d1",
		"tag":       "alpha",
		"price":     10.0,
		"items":     []any{map[string]any{"name": "x", "weight": 3.0}, map[string]any{"name": "y", "weight": 5.0}},
	}
	qBoolFailMust := mustQueryR81S3(t, `{"bool":{"must":[{"script":{"script":"doc['price'].value > 100"}}]}}`)
	if evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qBoolFailMust, 1.0) {
		t.Fatal("expected bool.must failing script to return false")
	}
	qBoolMustNot := mustQueryR81S3(t, `{"bool":{"must_not":[{"script":{"script":"doc['price'].value == 10"}}]}}`)
	if evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qBoolMustNot, 1.0) {
		t.Fatal("expected bool.must_not matching script to return false")
	}
	qBoolShould := mustQueryR81S3(t, `{"bool":{"should":[{"script":{"script":"doc['price'].value > 100"}}],"minimum_should_match":1}}`)
	if evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qBoolShould, 1.0) {
		t.Fatal("expected bool.should failing script to return false")
	}
	qConstFail := mustQueryR81S3(t, `{"constant_score":{"filter":{"script":{"script":"doc['price'].value > 100"}}}}`)
	if evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qConstFail, 1.0) {
		t.Fatal("expected constant_score failing script to return false")
	}
	qDisMaxFail := mustQueryR81S3(t, `{"dis_max":{"queries":[{"script":{"script":"doc['price'].value > 100"}}]}}`)
	if evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qDisMaxFail, 1.0) {
		t.Fatal("expected dis_max failing script to return false")
	}
	qBoostingFail := mustQueryR81S3(t, `{"boosting":{"positive":{"script":{"script":"doc['price'].value > 100"}},"negative":{"term":{"tag":"alpha"}},"negative_boost":0.2}}`)
	if evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qBoostingFail, 1.0) {
		t.Fatal("expected boosting failing positive script to return false")
	}
	qScriptScoreFail := mustQueryR81S3(t, `{"script_score":{"query":{"script":{"script":"doc['price'].value > 100"}},"script":{"source":"_score * 2"}}}`)
	if evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qScriptScoreFail, 1.0) {
		t.Fatal("expected script_score failing inner query to return false")
	}
	qWrapper := &esast.Query{
		Wrapper: &esast.WrapperQuery{
			Query:   base64.StdEncoding.EncodeToString([]byte(`{"script":{"script":"doc['price'].value == 10"}}`)),
			Decoded: mustQueryR81S3(t, `{"script":{"script":"doc['price'].value == 10"}}`),
		},
	}
	if !evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qWrapper, 1.0) {
		t.Fatal("expected wrapper query to match")
	}
	qPinnedMiss := mustQueryR81S3(t, `{"pinned":{"ids":["other"],"organic":{"match_none":{}}}}`)
	_ = evalQueryScriptFilterOnDocWithScore(idxSchema, doc1, qPinnedMiss, 1.0)

	// Score branches: Pinned (large rank clamp + organic script), FunctionScore ScriptScore, Nested score_mode none/sum/max/min
	manyIDs := make([]string, 1002)
	for i := range manyIDs {
		manyIDs[i] = "pad"
	}
	manyIDs[1001] = "d1"
	qPinnedClamped := &esast.Query{Pinned: &esast.PinnedQuery{IDs: manyIDs, Organic: mustQueryR81S3(t, `{"match_all":{}}`)}}
	if sc := evalQueryScriptScoreOnDocWithSchema(idxSchema, doc1, qPinnedClamped, 1.0); sc != 1000.0 {
		t.Fatalf("expected clamped rankWeight 1000.0, got %v", sc)
	}
	qPinnedOrgScript := mustQueryR81S3(t, `{"pinned":{"ids":["other"],"organic":{"script_score":{"query":{"match_all":{}},"script":{"source":"4.5"}}}}}`)
	if sc := evalQueryScriptScoreOnDocWithSchema(idxSchema, doc1, qPinnedOrgScript, 1.0); sc != 4.5 {
		t.Fatalf("expected organic script score 4.5, got %v", sc)
	}
	qFuncScript := mustQueryR81S3(t, `{"function_score":{"query":{"match_all":{}},"script_score":{"script":{"source":"doc['price'].value"}},"weight":2,"boost_mode":"replace"}}`)
	if sc := evalQueryScriptScoreOnDocWithSchema(idxSchema, doc1, qFuncScript, 1.0); sc != 20.0 {
		t.Fatalf("expected function_score 20.0, got %v", sc)
	}
	for mode, want := range map[string]float64{"none": 0.0, "sum": 8.0, "max": 5.0, "min": 3.0} {
		qNested := &esast.Query{
			Nested: &esast.NestedQuery{
				Path:      "items",
				ScoreMode: mode,
				Query:     *mustQueryR81S3(t, `{"script_score":{"query":{"match_all":{}},"script":{"source":"doc['weight'].value"}}}`),
			},
		}
		if sc := evalQueryScriptScoreOnDocWithSchema(idxSchema, doc1, qNested, 1.0); sc != want {
			t.Fatalf("nested score_mode=%s expected %v, got %v", mode, want, sc)
		}
	}

	// extractDocRawValuesForMetric
	if got := extractDocRawValuesForMetric(runtimeMatchedDoc{}, nil); got != nil {
		t.Fatalf("expected nil for nil mSpec, got %v", got)
	}
	if got := extractDocRawValuesForMetric(runtimeMatchedDoc{doc: doc1}, &esast.MetricAggSpec{Script: map[string]any{"source": ""}}); got != nil {
		t.Fatalf("expected nil for empty script, got %v", got)
	}
	md1 := runtimeMatchedDoc{hit: HitRow{ID: "d1", Schema: idxSchema, Score: 1.0}, doc: doc1}
	gotMetricArr := extractDocRawValuesForMetric(md1, &esast.MetricAggSpec{
		Field:  "price",
		Script: map[string]any{"source": "return [_value, _value + 1];", "params": map[string]any{"k": 1}},
	})
	if len(gotMetricArr) != 2 {
		t.Fatalf("expected 2 metric values from slice script, got %v", gotMetricArr)
	}
	gotMissingDocRef := extractDocRawValuesForMetric(md1, &esast.MetricAggSpec{
		Missing: 99.0,
		Script:  map[string]any{"source": "doc['no_such_field'].value + 1"},
	})
	if len(gotMissingDocRef) != 1 {
		t.Fatalf("expected 1 value from missing fallback, got %v", gotMissingDocRef)
	}
	if fv, okF := toFloat64(gotMissingDocRef[0]); !okF || fv != 100.0 {
		t.Fatalf("expected 100 from missing fallback, got %v", gotMissingDocRef)
	}

	// emitRuntimeMetricAggRows counter rate
	rateSpec := esast.AggSpec{Rate: &esast.RateAggSpec{Field: "ts_counter", Unit: "second", Mode: "counter"}}
	var rateRows []AggRow
	rateDocs := []runtimeMatchedDoc{
		{hit: HitRow{Schema: idxSchema}, doc: map[string]any{"__tsid": "s1"}}, // missing @timestamp
		{hit: HitRow{Schema: idxSchema}, doc: map[string]any{"__tsid": "s1", "@timestamp": "bad_date", "ts_counter": 1.0}},
		{hit: HitRow{Schema: idxSchema}, doc: map[string]any{"__tsid": "s1", "@timestamp": "2024-01-01T00:00:00Z"}}, // missing ts_counter
		{hit: HitRow{Schema: idxSchema}, doc: map[string]any{"__tsid": "s2", "@timestamp": "2024-01-01T00:00:00Z", "ts_counter": 5.0}},
		{hit: HitRow{Schema: idxSchema}, doc: map[string]any{"__tsid": "s3", "@timestamp": "2024-01-01T00:00:00Z", "ts_counter": 5.0}},
		{hit: HitRow{Schema: idxSchema}, doc: map[string]any{"__tsid": "s3", "@timestamp": "2024-01-01T00:00:00Z", "ts_counter": 8.0}}, // dtMs == 0
		{hit: HitRow{Schema: idxSchema}, doc: map[string]any{"__tsid": "s4", "@timestamp": "2024-01-01T00:00:00Z", "ts_counter": 10.0}},
		{hit: HitRow{Schema: idxSchema}, doc: map[string]any{"__tsid": "s4", "@timestamp": "2024-01-01T00:00:02Z", "ts_counter": 4.0}}, // counter reset
	}
	emitRuntimeMetricAggRows("r_agg", "", rateSpec, rateDocs, &rateRows)
	if len(rateRows) != 1 || rateRows[0].Value <= 0 {
		t.Fatalf("expected positive counter rate, got %+v", rateRows)
	}
	var emptyRateRows []AggRow
	emitRuntimeMetricAggRows("r_empty", "", rateSpec, rateDocs[:4], &emptyRateRows)
	if len(emptyRateRows) != 1 || emptyRateRows[0].Weight != -1 {
		t.Fatalf("expected Weight=-1 when no valid series, got %+v", emptyRateRows)
	}

	// regularizedBetaR65
	if v := regularizedBetaR65(0.8, 2.0, 2.0); math.Abs(v-0.896) > 1e-3 {
		t.Fatalf("regularizedBetaR65(0.8, 2, 2) expected ~0.896, got %v", v)
	}
	if v := regularizedBetaR65(0.2, 0.5, 5.0); v <= 0 || v >= 1 {
		t.Fatalf("expected value in (0,1), got %v", v)
	}

	// formatRuntimeBucketAggObjectWithSchema
	mtAgg := mustAggR81S3(t, `{"multi_terms":{"terms":[{"field":"tag"},{"field":"price"}],"show_term_doc_count_error":true}}`)
	mtObj := formatRuntimeBucketAggObjectWithSchema("rt_idx", "mt", "p1", mtAgg, []AggRow{
		{AggName: "mt", BucketKey: "other\x1fskip", DocCount: 1},
		{AggName: "mt", BucketKey: "p1\x1falpha|10", DocCount: 2},
		{AggName: "mt", BucketKey: "p1\x1fsub\x1fnested", DocCount: 1},
	}, map[string][]AggRow{}, nil, idxSchema)
	if bs, _ := mtObj["buckets"].([]map[string]any); len(bs) != 1 || bs[0]["key_as_string"] != "alpha|10" {
		t.Fatalf("unexpected multi_terms buckets: %v", mtObj)
	}
	gdAgg := mustAggR81S3(t, `{"geo_distance":{"field":"loc","origin":{"lat":0,"lon":0},"ranges":[{"to":100}]}}`)
	gdObj := formatRuntimeBucketAggObjectWithSchema("rt_idx", "gd", "", gdAgg, []AggRow{{AggName: "gd", BucketKey: "unmatched_key", DocCount: 1}}, map[string][]AggRow{}, nil, idxSchema)
	if bs, _ := gdObj["buckets"].([]map[string]any); len(bs) != 1 || bs[0]["key"] != "unmatched_key" {
		t.Fatalf("unexpected geo_distance unmatched key: %v", gdObj)
	}
	rareDateAgg := mustAggR81S3(t, `{"rare_terms":{"field":"@timestamp"}}`)
	rareObj := formatRuntimeBucketAggObjectWithSchema("rt_idx", "rt", "", rareDateAgg, []AggRow{{AggName: "rt", BucketKey: "1704067200000", DocCount: 1}}, map[string][]AggRow{}, nil, idxSchema)
	if bs, _ := rareObj["buckets"].([]map[string]any); len(bs) != 1 || bs[0]["key_as_string"] == nil {
		t.Fatalf("expected key_as_string on rare_terms date bucket, got %v", rareObj)
	}
	adjAgg := mustAggR81S3(t, `{"adjacency_matrix":{"keyed":true,"filters":{"a":{"term":{"tag":"alpha"}}}}}`)
	adjObj := formatRuntimeBucketAggObjectWithSchema("rt_idx", "am", "", adjAgg, []AggRow{{AggName: "am", BucketKey: "a", DocCount: 1}}, map[string][]AggRow{}, nil, idxSchema)
	if _, ok := adjObj["buckets"].(map[string]any); !ok {
		t.Fatalf("expected keyed map buckets for adjacency_matrix, got %T", adjObj["buckets"])
	}

	// emitRuntimeCompositeAggRows
	var compOut []AggRow
	emitRuntimeCompositeAggRows("c_nil", "", esast.AggSpec{}, nil, &compOut, idxSchema)
	compSpec := esast.AggSpec{
		Composite: &esast.CompositeAggSpec{
			Sources: []map[string]esast.AggSpec{
				{"t": {Terms: &esast.TermsAggSpec{Field: "tag", MissingBucket: true, Script: map[string]any{"source": "return [null, 'v1'];"}}}},
				{"h": {Histogram: &esast.HistogramAggSpec{Field: "price", Interval: 0}}},
				{"g": {GeotileGrid: &esast.GeoGridAggSpec{Field: "loc", MissingBucket: true, Bounds: map[string]any{"top_left": map[string]any{"lat": 45.0, "lon": -80.0}, "bottom_right": map[string]any{"lat": 35.0, "lon": -70.0}}}}},
			},
		},
	}
	compDocs := []runtimeMatchedDoc{
		{hit: HitRow{ID: "c1", Schema: idxSchema}, doc: map[string]any{"price": 5.0, "loc": map[string]any{"lat": 10.0, "lon": 10.0}}},
	}
	emitRuntimeCompositeAggRows("c_full", "p1", compSpec, compDocs, &compOut, idxSchema)
	if len(compOut) == 0 || !strings.HasPrefix(compOut[0].BucketKey, "p1\x1f") {
		t.Fatalf("expected composite rows with parent prefix p1, got %+v", compOut)
	}

	// validateStatsDateFormattingOverflowR65
	overflowOut := map[string]any{
		"wrap": map[string]any{
			"buckets": []any{
				map[string]any{
					"s1": map[string]any{"count": 1, "max": 3e14},
				},
			},
		},
	}
	overflowAggs := map[string]esast.AggSpec{
		"wrap": {
			Terms: &esast.TermsAggSpec{Field: "tag"},
			Aggs: map[string]esast.AggSpec{
				"s1": {Stats: &esast.MetricAggSpec{Field: "@timestamp"}},
			},
		},
	}
	if err := validateStatsDateFormattingOverflowR65(overflowOut, overflowAggs, map[string]*schema.IndexSchema{"rt_idx": idxSchema}, nil, true); err == nil {
		t.Fatal("expected date stats overflow error")
	}
	keyedOverflowOut := map[string]any{
		"wrap#wrap": map[string]any{
			"buckets": map[string]any{
				"b1": map[string]any{"s1": map[string]any{"count": 1, "min": -7e13}},
			},
		},
	}
	if err := validateStatsDateFormattingOverflowR65(keyedOverflowOut, overflowAggs, map[string]*schema.IndexSchema{"rt_idx": idxSchema}, nil, true); err == nil {
		t.Fatal("expected date stats negative overflow error")
	}

	// applyRuntimeScriptAggsForMap
	hdrSchema := schema.CompileIndexSchema("es_db", "hdr_idx", mustMappingR81S3(t, `{
		"properties": {
			"lat": {"type": "histogram"},
			"tag": {"type": "keyword"},
			"items": {"type": "nested", "properties": {"w": {"type": "double"}}}
		}
	}`))
	rtDocs := []runtimeMatchedDoc{
		{
			hit: HitRow{ID: "r1", Schema: hdrSchema},
			doc: map[string]any{
				"tag":   "a",
				"lat":   map[string]any{"values": []any{1.0, 2.0}, "counts": []any{1, 1}},
				"items": []any{map[string]any{"w": 4.0}},
			},
		},
	}
	mapAggs := map[string]esast.AggSpec{
		"flt": {
			Filter: mustQueryR81S3(t, `{"script":{"script":"doc['tag'].value == 'a'"}}`),
			Aggs: map[string]esast.AggSpec{
				"gl": {GeoLine: &esast.GeoLineAggSpec{Point: esast.GeoLinePointSpec{Field: "loc"}, Sort: &esast.GeoLinePointSpec{Field: "price"}}},
			},
		},
		"flts": {
			Filters: mustAggR81S3(t, `{"filters":{"other_bucket":true,"filters":{"f1":{"term":{"tag":"a"}}}}}`).Filters,
			Aggs: map[string]esast.AggSpec{
				"sc": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "1"}}},
			},
		},
		"anon_flts": {
			Filters: mustAggR81S3(t, `{"filters":{"filters":[{"term":{"tag":"a"}}]}}`).Filters,
			Aggs: map[string]esast.AggSpec{
				"sc": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "1"}}},
			},
		},
		"hdr_p": {Percentiles: &esast.PercentilesAggSpec{Field: "lat", HDR: &esast.HDRConfig{NumberOfSignificantValueDigits: ptrIntR81S3(2)}}},
		"g_wrap": {
			Global: map[string]any{},
			Aggs:   map[string]esast.AggSpec{"sc": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "1"}}}},
		},
		"n_wrap": {
			Nested: &esast.NestedAggSpec{Path: "items"},
			Aggs:   map[string]esast.AggSpec{"sc": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['w'].value"}}}},
		},
		"rn_wrap": {
			ReverseNested: map[string]any{},
			Aggs:          map[string]esast.AggSpec{"sc": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "1"}}}},
		},
		"smp_wrap": {
			Sampler: &esast.SamplerAggSpec{ShardSize: 5},
			Aggs:    map[string]esast.AggSpec{"sc": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "1"}}}},
		},
	}
	resRows := applyRuntimeScriptAggsForMap("", "parent1", mapAggs, rtDocs, nil, nil, hdrSchema)
	if len(resRows) == 0 {
		t.Fatal("expected agg rows from applyRuntimeScriptAggsForMap")
	}
}

func TestRound81S3_AggsResponsePipelinesBucketsAndTopHits(t *testing.T) {
	t.Parallel()

	idxSchema := schema.CompileIndexSchema("es_db", "ar_idx", mustMappingR81S3(t, `{
		"properties": {
			"tag":        {"type": "keyword"},
			"price":      {"type": "double"},
			"@timestamp": {"type": "date"}
		}
	}`))

	// compareCompositeSourceValWithSchema
	if c := compareCompositeSourceValWithSchema(nil, nil, esast.AggSpec{}, idxSchema); c != 0 {
		t.Fatalf("expected 0 for nil, nil, got %d", c)
	}
	descTerms := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "price", Order: "desc"}}
	if c := compareCompositeSourceValWithSchema("10", 2.0, descTerms, idxSchema); c != -1 {
		t.Fatalf("expected -1 for desc 10 vs 2, got %d", c)
	}
	if c := compareCompositeSourceValWithSchema("abc", 2.0, descTerms, idxSchema); c == 0 {
		t.Fatal("expected non-zero for non-numeric string vs float")
	}

	// compareBucketKeyExact64
	if cmp, ok := compareBucketKeyExact64("5", "18446744073709551615"); !ok || cmp != -1 {
		t.Fatalf("expected -1, true; got %d, %v", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("18446744073709551615", "5"); !ok || cmp != 1 {
		t.Fatalf("expected 1, true; got %d, %v", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("18446744073709551615", "18446744073709551615"); !ok || cmp != 0 {
		t.Fatalf("expected 0, true; got %d, %v", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("10", "10"); !ok || cmp != 0 {
		t.Fatalf("expected 0, true; got %d, %v", cmp, ok)
	}
	if _, ok := compareBucketKeyExact64("5", "not_a_num"); ok {
		t.Fatal("expected false for invalid uint64")
	}

	// validatePipelineAggs
	if msg := validatePipelineAggs(map[string]esast.AggSpec{
		"f": {Filters: mustAggR81S3(t, `{"filters":{"filters":{"k1":{"match_all":{}}}}}`).Filters},
		"p": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "f>k1"}},
	}); msg == "" {
		t.Fatal("expected error when keyed bucket path ends at bucket key")
	}
	if msg := validatePipelineAggs(map[string]esast.AggSpec{
		"t": {Terms: &esast.TermsAggSpec{Field: "tag"}},
		"p": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "t"}},
	}); !strings.Contains(msg, "LongTerms") {
		t.Fatalf("expected LongTerms error, got %q", msg)
	}
	if msg := validatePipelineAggs(map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "tag"},
			Aggs: map[string]esast.AggSpec{
				"inner": {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "missing"}},
			},
		},
	}); msg == "" {
		t.Fatal("expected recursive subAgg validation error")
	}

	// evaluateBucketSortPipelineAggs
	bsBuckets := []map[string]any{
		{"key": map[string]any{"a": "x", "b": 1}, "doc_count": 2, "lbl": "z"},
		{"key": map[string]any{"a": "x", "b": 2}, "doc_count": 3, "lbl": "a"},
		{"key": map[string]any{"a": "y", "b": 1}, "doc_count": 1},
	}
	bsSpec := map[string]esast.AggSpec{
		"bs": {
			BucketSort: &esast.BucketSortAggSpec{
				Sort: esast.SortSlice{
					{Entry: esast.SortFieldSpec{Field: "_key", Order: "desc"}},
					{Entry: esast.SortFieldSpec{Field: "lbl", Order: "desc"}},
					{Entry: esast.SortFieldSpec{Field: "opt_num", Missing: "_first"}},
				},
			},
		},
	}
	sortedBS := evaluateBucketSortPipelineAggs(bsBuckets, bsSpec)
	if len(sortedBS) != 3 {
		t.Fatalf("expected 3 buckets after sort, got %d", len(sortedBS))
	}
	emptyFromBS := evaluateBucketSortPipelineAggs(bsBuckets, map[string]esast.AggSpec{
		"bs": {BucketSort: &esast.BucketSortAggSpec{From: ptrIntR81S3(10)}},
	})
	if len(emptyFromBS) != 0 {
		t.Fatalf("expected 0 buckets when from >= len(buckets), got %d", len(emptyFromBS))
	}

	// evaluateSiblingPipelineAggsWithStrict (strict percentiles_bucket)
	pctOut := map[string]any{
		"hist": map[string]any{
			"buckets": []map[string]any{
				{"key": 1, "doc_count": 1, "m": map[string]any{"value": 10.0}},
				{"key": 2, "doc_count": 1, "m": map[string]any{"value": 20.0}},
				{"key": 3, "doc_count": 1, "m": map[string]any{"value": 30.0}},
			},
		},
		"empty_hist": map[string]any{"buckets": []map[string]any{}},
	}
	pctAggs := map[string]esast.AggSpec{
		"pb_arr": {
			PercentilesBucket: &esast.PercentilesBucketAggSpec{
				BucketsPath: "hist>m",
				Percents:    []float64{0, 50, 100},
				Keyed:       ptrBoolR81S3(false),
				Format:      "0.0",
			},
		},
		"pb_empty": {
			PercentilesBucket: &esast.PercentilesBucketAggSpec{
				BucketsPath: "empty_hist>m",
				Percents:    []float64{50},
				Keyed:       ptrBoolR81S3(false),
			},
		},
		"pb_map": {
			PercentilesBucket: &esast.PercentilesBucketAggSpec{
				BucketsPath: "hist>m",
				Percents:    []float64{50},
				Format:      "0.0",
			},
		},
	}
	evaluateSiblingPipelineAggsWithStrict(true, pctAggs, pctOut)
	if pbMap, _ := pctOut["pb_map"].(map[string]any); pbMap["values"] == nil {
		t.Fatalf("expected pb_map values, got %v", pctOut["pb_map"])
	}

	// extractBucketMetricBySegs
	bComplex := map[string]any{
		"buckets": []map[string]any{
			{"key": "k0", "doc_count": 0, "m": map[string]any{"value": 5.0}},
			{"key": "k1", "doc_count": 2},
		},
		"cp": map[string]any{"type": map[string]any{"trend_change": map[string]any{"p_value": 0.02}}},
		"ms": map[string]any{"fields": []any{map[string]any{"name": "f1", "mean": 7.5}}},
		"sub": map[string]any{
			"buckets": []map[string]any{
				{"key": "s0", "doc_count": 0, "m": map[string]any{"value": 1.0}},
				{"key": "s1", "doc_count": 4, "m": map[string]any{"value": 8.0}},
			},
		},
		"pct": map[string]any{
			"values": []map[string]any{{"key": 99.0, "value": 123.0}},
		},
	}
	if _, ok := extractBucketMetricBySegs(bComplex, []string{"k0", "m"}); ok {
		t.Fatal("expected false for 0 doc_count keyed bucket non-count tail")
	}
	if v, ok := extractBucketMetricBySegs(bComplex, []string{"sub", "s1", "_count"}); !ok || v != 4.0 {
		t.Fatalf("expected 4.0 for sub s1 _count, got %v %v", v, ok)
	}
	if v, ok := extractBucketMetricBySegs(bComplex, []string{"cp", "p_value"}); !ok || v != 0.02 {
		t.Fatalf("expected 0.02 for change_point p_value, got %v %v", v, ok)
	}
	if v, ok := extractBucketMetricBySegs(bComplex, []string{"ms", "f1", "means"}); !ok || v != 7.5 {
		t.Fatalf("expected 7.5 for matrix_stats mean, got %v %v", v, ok)
	}
	if _, ok := extractBucketMetricBySegs(bComplex, []string{"sub", "s0", "m"}); ok {
		t.Fatal("expected false for sub bucket doc_count=0")
	}
	if v, ok := extractBucketMetricBySegs(bComplex, []string{"sub", "s1", "m"}); !ok || v != 8.0 {
		t.Fatalf("expected 8.0, got %v %v", v, ok)
	}
	if v, ok := extractBucketMetricBySegs(bComplex, []string{"pct", "99"}); !ok || v != 123.0 {
		t.Fatalf("expected 123.0 for float percentile key, got %v %v", v, ok)
	}

	// evalBucketSelectorExprDepth & evalBucketArithmeticExprDepth
	vars := map[string]float64{"a": 2, "b": 4}
	if _, ok := evalBucketSelectorExprDepth("a > 1", vars, 65); ok {
		t.Fatal("expected false on depth > 64")
	}
	if v, ok := evalBucketSelectorExprDepth("", vars, 0); !ok || !v {
		t.Fatal("expected true, true for empty selector expr")
	}
	if v, ok := evalBucketSelectorExprDepth("a > 5 ? a > 1 : b > 2", vars, 0); !ok || !v {
		t.Fatal("expected true from ternary false branch")
	}
	if _, ok := evalBucketSelectorExprDepth("bad > 1 ? true : false", vars, 0); ok {
		t.Fatal("expected error from bad ternary cond")
	}
	if v, ok := evalBucketSelectorExprDepth("a > 10 || b > 10", vars, 0); !ok || v {
		t.Fatal("expected false, true for || all false")
	}
	if _, ok := evalBucketSelectorExprDepth("bad > 1 || b > 1", vars, 0); ok {
		t.Fatal("expected false, false on || error")
	}
	if _, ok := evalBucketSelectorExprDepth("bad > 1 && b > 1", vars, 0); ok {
		t.Fatal("expected false, false on && error")
	}
	if _, ok := evalBucketSelectorExprDepth("!(bad > 1)", vars, 0); ok {
		t.Fatal("expected false, false on ! error")
	}
	if _, ok := evalBucketArithmeticExprDepth("a + bad", vars, 0); ok {
		t.Fatal("expected false on + error")
	}
	if _, ok := evalBucketArithmeticExprDepth("a - bad", vars, 0); ok {
		t.Fatal("expected false on - error")
	}
	if _, ok := evalBucketArithmeticExprDepth("a * bad", vars, 0); ok {
		t.Fatal("expected false on * error")
	}
	if _, ok := evalBucketArithmeticExprDepth("a / bad", vars, 0); ok {
		t.Fatal("expected false on / error")
	}
	if _, ok := evalBucketArithmeticExprDepth("Math.min(1)", vars, 0); ok {
		t.Fatal("expected false on Math.min bad arity")
	}

	// synthesizeFixedTZDateHistogramBucketsWithBudgetR67 & synthesizeHistogramBucketsWithBudgetR67
	nyLoc, _ := time.LoadLocation("America/New_York")
	dhSpecTZ := &esast.DateHistogramAggSpec{
		Field:         "@timestamp",
		FixedInterval: "1d",
		TimeZone:      "America/New_York",
	}
	dhEmpty := synthesizeFixedTZDateHistogramBucketsWithBudgetR67(nil, dhSpecTZ, nyLoc, newHistBucketBudgetR67(10))
	if len(dhEmpty) != 0 {
		t.Fatalf("expected 0 rows for empty input, got %d", len(dhEmpty))
	}
	t0 := time.Date(2024, 3, 9, 5, 0, 0, 0, time.UTC).UnixMilli()
	t2 := time.Date(2024, 3, 12, 4, 0, 0, 0, time.UTC).UnixMilli()
	dhSynth := synthesizeFixedTZDateHistogramBucketsWithBudgetR67([]AggRow{
		{BucketKey: "1710216000000", DocCount: 1}, // out-of-order intermediate
		{BucketKey: "1709960400000", DocCount: 1},
		{BucketKey: "1710216000001", DocCount: 1},
	}, &esast.DateHistogramAggSpec{
		Field:          "@timestamp",
		FixedInterval:  "1d",
		TimeZone:       "America/New_York",
		ExtendedBounds: &esast.HistogramBoundsSpec{Min: t0, Max: t2},
	}, nyLoc, newHistBucketBudgetR67(2))
	if len(dhSynth) > 2 {
		t.Fatalf("expected budget cap <= 2, got %d", len(dhSynth))
	}

	if got := synthesizeHistogramBucketsWithBudgetR67([]AggRow{{BucketKey: "0"}}, nil, nil); len(got) != 1 {
		t.Fatal("expected passthrough for nil HistogramAggSpec")
	}
	bigRows := synthesizeHistogramBucketsWithBudgetR67([]AggRow{
		{BucketKey: "9007199254740992", DocCount: 1},
		{BucketKey: "9007199254740994", DocCount: 2},
	}, &esast.HistogramAggSpec{
		Field:    "id",
		Interval: 2,
		Offset:   math.NaN(),
	}, newHistBucketBudgetR67(10))
	if len(bigRows) != 2 {
		t.Fatalf("expected 2 exact large int histogram buckets, got %d", len(bigRows))
	}

	// buildTopHitsList
	synSchema := schema.CompileIndexSchema("es_db", "syn_idx", mustMappingR81S3(t, `{
		"_source": {"mode": "synthetic"},
		"properties": {"tag": {"type": "keyword"}}
	}`))
	thScope := &activeSearchScope{
		rawBody: []byte(`{"aggs":{"th":{"top_hits":{"version":true,"seq_no_primary_term":true,"explain":true}}}}`),
		searchReq: &esast.SearchRequest{
			Version:          true,
			SeqNoPrimaryTerm: true,
			Explain:          true,
		},
	}
	thHits := map[string]*HitRow{
		"1": {Index: "syn_idx", ID: "1", Version: 2, HasSeqNo: false, Source: []byte(`{"tag":"a"}`), Schema: synSchema, SearchScope: thScope, Query: mustQueryR81S3(t, `{"term":{"tag":{"value":"a","_name":"q1"}}}`)},
		"2": {Index: "syn_idx", ID: "2", Version: 0, HasSeqNo: false, Source: []byte(`{"tag":"b"}`), Schema: synSchema, SearchScope: thScope},
	}
	thList := buildTopHitsList("syn_idx", []AggRow{{BucketKey: "1"}, {BucketKey: "2"}}, &esast.TopHitsAggSpec{
		Fields: []esast.FieldRequestSpec{{Field: "tag"}},
	}, func(k string) *HitRow {
		if k == r63DocLookupScopeSentinel {
			return &HitRow{SearchScope: thScope}
		}
		return thHits[k]
	})
	if len(thList) != 2 || thList[0]["_version"] == nil || thList[0]["_seq_no"] == nil || thList[0]["_explanation"] == nil {
		t.Fatalf("unexpected top_hits output: %+v", thList)
	}
	if emptyTH := buildTopHitsList("syn_idx", []AggRow{{BucketKey: "1"}}, &esast.TopHitsAggSpec{From: 5}, func(k string) *HitRow { return thHits[k] }); len(emptyTH) != 0 {
		t.Fatalf("expected 0 top_hits when from >= len, got %d", len(emptyTH))
	}

	// attachSubAggsToBucketIndexedWithSchemaR72
	bucketMap := map[string]any{"key": "a", "doc_count": int64(2)}
	subAggsR72 := map[string]esast.AggSpec{
		"pct_arr":  {Percentiles: &esast.PercentilesAggSpec{Field: "price", Percents: []float64{50, 95}, Keyed: ptrBoolR81S3(false)}},
		"pct_map":  {Percentiles: &esast.PercentilesAggSpec{Field: "price", Percents: []float64{50, 95}}},
		"box_ok":   {Boxplot: &esast.MetricAggSpec{Field: "price"}},
		"box_miss": {Boxplot: &esast.MetricAggSpec{Field: "price"}},
		"pr_arr":   {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "price", Values: []float64{10, 20}, Keyed: ptrBoolR81S3(false)}},
		"pr_map":   {PercentileRanks: &esast.PercentileRanksAggSpec{Field: "price", Values: []float64{10, 20}}},
		"sstats":   {StringStats: &esast.MetricAggSpec{Field: "tag"}},
		"stats":    {Stats: &esast.MetricAggSpec{Field: "price"}},
		"sm":       {ScriptedMetric: &esast.ScriptedMetricAggSpec{InitScript: "state.v=0", CombineScript: "return 0", ReduceScript: "return 0"}},
		"rate_nul": {Rate: &esast.RateAggSpec{Field: "price"}},
	}
	bucketsByAggR72 := map[string][]AggRow{
		"t.pct_arr.50.0":           {{BucketKey: "a", Value: 10.0}},
		"t.pct_map.50.0":           {{BucketKey: "a", Value: 10.0}},
		"t.box_ok.0.0":             {{BucketKey: "a", Value: 1.0}},
		"t.box_ok.25.0":            {{BucketKey: "a", Value: 2.0}},
		"t.box_ok.50.0":            {{BucketKey: "a", Value: 5.0}},
		"t.box_ok.75.0":            {{BucketKey: "a", Value: 8.0}},
		"t.box_ok.100.0":           {{BucketKey: "a", Value: 10.0}},
		"t.pr_arr.10.0":            {{BucketKey: "a", Value: 50.0}},
		"t.pr_map.10.0":            {{BucketKey: "a", Value: 50.0}},
		"t.sstats._sstats_count":   {{BucketKey: "a", DocCount: 2}},
		"t.sstats._sstats_min":     {{BucketKey: "a", Value: 3.0}},
		"t.sstats._sstats_max":     {{BucketKey: "a", Value: 5.0}},
		"t.sstats._sstats_avg":     {{BucketKey: "a", Value: 4.0}},
		"t.sstats._sstats_entropy": {{BucketKey: "a", Value: 1.0}},
		"t.sstats._sstats_dist:a":  {{BucketKey: "a", DocCount: 2}},
		"t.stats._stats_count":     {{BucketKey: "a", DocCount: 2}},
		"t.stats._stats_sum":       {{BucketKey: "a", Value: 20.0}},
		"t.rate_nul":               {{BucketKey: "a", Weight: -1}},
	}
	attachSubAggsToBucketIndexedWithSchemaR72("ar_idx", bucketMap, "t", "a", subAggsR72, bucketsByAggR72, nil, nil, idxSchema)
	if bucketMap["box_ok"] == nil || bucketMap["sstats"] == nil || bucketMap["pct_arr"] == nil || bucketMap["pr_arr"] == nil {
		t.Fatalf("expected all subAggs attached, got %v", bucketMap)
	}
}

func TestRound81S3_Round62EvalAndProfileHelpers(t *testing.T) {
	t.Parallel()

	// evalIndexTimeMappedFieldsForHitR62Search
	if got := evalIndexTimeMappedFieldsForHitR62Search(nil, nil); got != nil {
		t.Fatalf("expected nil for nil schema, got %v", got)
	}
	mappedSchema := schema.CompileIndexSchema("es_db", "mp_idx", mustMappingR81S3(t, `{
		"properties": {
			"obj": {
				"properties": {
					"sub": {"type": "keyword", "script": {"source": "emit('v1')"}}
				}
			}
		}
	}`))
	if got := evalIndexTimeMappedFieldsForHitR62Search(mappedSchema, map[string]any{}); len(got["obj.sub"]) != 1 {
		t.Fatalf("expected obj.sub mapped field value, got %v", got)
	}

	// resolveLazyRuntimeMappingsOrderR62Search
	if ord, err := resolveLazyRuntimeMappingsOrderR62Search(nil, nil); err != nil || ord != nil {
		t.Fatalf("expected nil, nil; got %v, %v", ord, err)
	}
	deepRT := map[string]esast.FieldProperty{
		"f1": {Script: map[string]any{"source": "doc['f2'].value"}},
		"f2": {Script: map[string]any{"source": "doc['f3'].value"}},
		"f3": {Script: map[string]any{"source": "doc['f4'].value"}},
		"f4": {Script: map[string]any{"source": "doc['f5'].value"}},
		"f5": {Script: map[string]any{"source": "doc['f6'].value"}},
		"f6": {Script: map[string]any{"source": "emit('ok')"}},
	}
	if _, err := resolveLazyRuntimeMappingsOrderR62Search(deepRT, []string{"missing_root", "f1"}); err == nil {
		t.Fatal("expected too many dependent fields error")
	}

	// buildTimeSeriesAggObjectR62Search
	tsSpec := &esast.TimeSeriesAggSpec{Size: ptrIntR81S3(1)}
	tsObj := buildTimeSeriesAggObjectR62Search("ts_idx", "ts", "p1", tsSpec, nil, []AggRow{
		{BucketKey: "other\x1fa", DocCount: 1},
		{BucketKey: "p1\x1f", DocCount: 1},
		{BucketKey: "p1\x1ftsid1", DocCount: 2},
		{BucketKey: "p1\x1ftsid2", DocCount: 3},
	}, map[string][]AggRow{}, nil, nil)
	if bs, _ := tsObj["buckets"].(map[string]any); len(bs) != 1 {
		t.Fatalf("expected Size=1 truncated bucket, got %v", tsObj)
	}

	// validateCompositeAggSourcesR62Search
	badHistComp := map[string]esast.AggSpec{
		"c": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"h": {Histogram: &esast.HistogramAggSpec{Field: "p", Interval: 10, MissingOrder: "first"}}}}}},
	}
	if st, _, _ := validateCompositeAggSourcesR62Search(badHistComp); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for histogram missingOrder without missingBucket, got %d", st)
	}
	badDHComp := map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "tag"},
			Aggs: map[string]esast.AggSpec{
				"c": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "@timestamp", CalendarInterval: "1d", Format: "YYYY-MM-dd"}}}}}},
			},
		},
	}
	if st, _, _ := validateCompositeAggSourcesR62Search(badDHComp); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for YYYY week-year format in nested composite, got %d", st)
	}
	badDHNoDay := map[string]esast.AggSpec{
		"c": {Composite: &esast.CompositeAggSpec{Sources: []map[string]esast.AggSpec{{"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "@timestamp", FixedInterval: "1h", Format: "yyyy-MM"}}}}}},
	}
	if st, _, _ := validateCompositeAggSourcesR62Search(badDHNoDay); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for date format missing day on <=1d interval, got %d", st)
	}

	// computeSignificantScoreWithSupersetR62Search
	if v := computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "gnd"}, 5, 10, 0, 100, false); v <= 0 {
		t.Fatalf("expected positive gnd score, got %v", v)
	}
	if v := computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "mutual_information"}, 5, 10, 10, 100, true); v <= 0 {
		t.Fatalf("expected positive mutual_information score, got %v", v)
	}
	if v := computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "chi_square"}, 1, 10, 50, 100, false); v != 0 {
		t.Fatalf("expected 0 when fgFreq <= bgFreq without include_negatives, got %v", v)
	}
	if v := computeSignificantScoreWithSupersetR62Search(sigHeuristicSpecR62Search{kind: "p_value"}, 5, 10, 10, 100, true); v < 0 {
		t.Fatalf("expected non-negative p_value score, got %v", v)
	}

	// validateNoLookupFieldsInQueryOrAggsR62Search
	if st, _, _ := validateNoLookupFieldsInQueryOrAggsR62Search(nil, nil); st != 0 {
		t.Fatalf("expected 0 for nil req, got %d", st)
	}
	lkSchema := &schema.IndexSchema{
		IndexName:  "lk_s",
		Fields:     map[string]schema.FieldBinding{},
		RawMapping: mustMappingR81S3(t, `{"runtime":{"lk_f":{"type":"lookup","target_index":"t","input_field":"k","target_field":"_id","fetch_fields":["v"]}}}`),
	}
	if st, _, _ := validateNoLookupFieldsInQueryOrAggsR62Search([]*schema.IndexSchema{lkSchema}, &esast.SearchRequest{
		PostFilter: mustQueryR81S3(t, `{"term":{"lk_f":"x"}}`),
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for lookup field in post_filter, got %d", st)
	}
	if st, _, _ := validateNoLookupFieldsInQueryOrAggsR62Search([]*schema.IndexSchema{lkSchema}, &esast.SearchRequest{
		DocvalueFields: []esast.FieldRequestSpec{{Field: "lk_f"}},
	}); st != http.StatusBadRequest {
		t.Fatalf("expected 400 for lookup field in docvalue_fields, got %d", st)
	}

	// extractRangeOrJoinFieldObjectsR62Search
	if _, handled, st, _, _ := extractRangeOrJoinFieldObjectsR62Search(map[string]any{}, "r", schema.FieldBinding{}, "integer_range", "0.0", true); !handled || st != http.StatusBadRequest {
		t.Fatalf("expected handled=true and 400 for integer_range docvalue with format, got %v %d", handled, st)
	}
	rangeVals, handled, st, _, _ := extractRangeOrJoinFieldObjectsR62Search(
		map[string]any{"r": []any{map[string]any{"gte": json.Number("10"), "lte": json.Number("12.5"), "raw": json.Number("badnum")}}},
		"r", schema.FieldBinding{}, "double_range", "", false,
	)
	if !handled || st != 0 || len(rangeVals) != 1 {
		t.Fatalf("expected 1 parsed range map, got %v %d", rangeVals, st)
	}
	jVals, handledJ, _, _, _ := extractRangeOrJoinFieldObjectsR62Search(map[string]any{"rel": map[string]any{"name": "child"}}, "rel", schema.FieldBinding{}, "join", "", true)
	if !handledJ || len(jVals) != 1 || jVals[0] != "child" {
		t.Fatalf("expected join name 'child', got %v", jVals)
	}
	if jMiss, handledJM, _, _, _ := extractRangeOrJoinFieldObjectsR62Search(map[string]any{}, "rel", schema.FieldBinding{}, "join", "", false); !handledJM || jMiss != nil {
		t.Fatalf("expected nil, true for missing join field, got %v %v", jMiss, handledJM)
	}

	// extractIntSettingR62Search
	if _, ok := extractIntSettingR62Search(nil, "a"); ok {
		t.Fatal("expected false for empty map")
	}
	if n, ok := extractIntSettingR62Search(map[string]any{"index": map[string]any{"max_win": "250"}}, "max_win"); !ok || n != 250 {
		t.Fatalf("expected 250, true; got %d, %v", n, ok)
	}

	// enrichSearchProfilePayloadR62Search + computeSignificantTextProfileDebugR66 + profileAggClassR62Search
	srv, _ := newTestServerR81S3()
	srv.mu.Lock()
	srv.clusterTransientSettings["search.aggs.rewrite_to_filter_by_filter"] = true
	srv.mu.Unlock()

	profSchema := schema.CompileIndexSchema("es_db", "prof_idx", mustMappingR81S3(t, `{
		"_routing": {"required": true},
		"properties": {
			"tag":    {"type": "keyword"},
			"body":   {"type": "annotated_text"},
			"ts":     {"type": "date"},
			"num":    {"type": "long"},
			"dbl":    {"type": "double"},
			"txt":    {"type": "text"},
			"dc_col": {"type": "long"}
		}
	}`))
	profSchema.Fields["_doc_count"] = schema.FieldBinding{ESFieldPath: "_doc_count", ESType: "long", ColumnName: "_doc_count"}

	profReq := mustSearchReqR81S3(t, `{
		"size": 0,
		"aggs": {
			"t_filt": {"terms": {"field": "tag"}},
			"t_parent": {
				"terms": {"field": "tag"},
				"aggs": {
					"sig": {"significant_text": {"field": "body"}}
				}
			},
			"adh": {"auto_date_histogram": {"field": "ts", "buckets": 5}},
			"c_direct": {"cardinality": {"field": "tag", "execution_hint": "direct"}},
			"c_num": {"cardinality": {"field": "num"}},
			"flts": {"filters": {"filters": {"a": {"term": {"tag": "x"}}, "b": {"term": {"tag": "y"}}}}},
			"ms": {"matrix_stats": {"fields": ["num", "dbl"]}},
			"tt": {"t_test": {"a": {"field": "num"}, "b": {"field": "dbl"}, "type": "paired"}}
		}
	}`)
	aggsOut := map[string]any{
		"t_filt": map[string]any{"buckets": []map[string]any{}},
		"t_parent": map[string]any{
			"buckets": []map[string]any{
				{"key": "x", "doc_count": int64(1), "sig": map[string]any{"buckets": []map[string]any{}}},
			},
		},
	}
	profPayload := map[string]any{
		"shards": []map[string]any{
			{
				"fetch": map[string]any{
					"debug": map[string]any{
						"stored_fields": []string{"_id"},
					},
				},
			},
		},
	}
	profHits := []HitRow{
		{Index: "prof_idx", ID: "1", Routing: "r1", Schema: profSchema, Source: []byte(`{"tag":["x","y"],"body":"[hello](greet) world","ts":"2024-01-01T00:00:00Z","num":1,"_doc_count":2}`)},
	}
	enrichedProf := enrichSearchProfilePayloadR62Search(srv, profPayload, profSchema, profReq, aggsOut, 1, profHits)
	if enrichedProf["shards"] == nil {
		t.Fatal("expected shards in enriched profile")
	}
	if cls := profileAggClassR62Search(esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "dc_col"}}, nil, profSchema, false, false, false); cls != "NumericTermsAggregator" {
		t.Fatalf("expected NumericTermsAggregator, got %s", cls)
	}
}

func TestRound81S3_MemBackendExpressionsAndSubqueries(t *testing.T) {
	t.Parallel()

	// coerceSQLBool
	for _, tc := range []struct {
		in   any
		want bool
		ok   bool
	}{
		{nil, false, false},
		{true, true, true},
		{int(2), true, true},
		{int64(0), false, true},
		{math.NaN(), false, false},
		{1.5, true, true},
		{json.Number("bad"), false, false},
		{json.Number("1"), true, true},
		{"true", true, true},
		{"0", false, true},
		{"maybe", false, false},
		{struct{}{}, false, false},
	} {
		got, ok := coerceSQLBool(tc.in)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("coerceSQLBool(%v) = (%v, %v), want (%v, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}

	// resolveVectorValue
	vRow := map[string]any{"flag": true, "vec_s": "[1.0, 2.0]", "bad_s": "nope"}
	if v := resolveVectorValue(vRow, "IF(`flag` = true, CAST([3.0, 4.0] AS ARRAY<FLOAT>), [5.0, 6.0])"); len(v) != 2 || v[0] != 3.0 {
		t.Fatalf("expected [3,4] from IF true, got %v", v)
	}
	if v := resolveVectorValue(vRow, "IF(`flag` = false, [3.0, 4.0], `vec_s`)"); len(v) != 2 || v[1] != 2.0 {
		t.Fatalf("expected [1,2] from IF false string vec, got %v", v)
	}
	if v := resolveVectorValue(vRow, "COALESCE(`missing`, `bad_s`)"); v != nil {
		t.Fatalf("expected nil from COALESCE non-vector, got %v", v)
	}

	// evalBucketKeyExprs & evalBucketKeyExpr
	bkRow := map[string]any{"a": "v1", "b": "", "ts": int64(1000), "n": 15.0}
	if got := evalBucketKeyExprs(bkRow, "CONCAT_WS(',', `a`, `b`)"); len(got) != 0 {
		t.Fatalf("expected empty slice when CONCAT_WS has empty arg, got %v", got)
	}
	if got := evalBucketKeyExprs(bkRow, "CONCAT(`a`, '\\x1f', `b`)"); len(got) != 0 {
		t.Fatalf("expected empty slice when CONCAT has empty arg, got %v", got)
	}
	if got := evalBucketKeyExprs(bkRow, "COALESCE(`missing`, '')"); got != nil {
		t.Fatalf("expected nil for COALESCE empty literal, got %v", got)
	}
	if got := evalBucketKeyExprs(bkRow, "CAST(CAST(FLOOR(`missing` / 0) * 0 AS BIGINT) AS STRING)"); got != nil {
		t.Fatalf("expected nil for missing col date_hist, got %v", got)
	}
	if got := evalBucketKeyExprs(bkRow, "CAST(FLOOR((`missing` - 0) / 0) * 0 + 0 AS STRING)"); got != nil {
		t.Fatalf("expected nil for missing col hist, got %v", got)
	}
	if got := evalBucketKeyExpr(bkRow, "CONCAT_WS(',', `a`, `b`)"); got != "" {
		t.Fatalf("expected empty string for CONCAT_WS, got %q", got)
	}
	if got := evalBucketKeyExpr(bkRow, "CAST(CAST(FLOOR(`missing` / 0) * 0 AS BIGINT) AS STRING)"); got != "" {
		t.Fatalf("expected empty string for missing date_hist, got %q", got)
	}
	if got := evalBucketKeyExpr(bkRow, "CAST(FLOOR((`missing` - 0) / 0) * 0 + 0 AS STRING)"); got != "" {
		t.Fatalf("expected empty string for missing hist, got %q", got)
	}

	// evalNumericExpr & evalWhereExpr
	numRow := map[string]any{"x": 10.0, "arr": []any{nil, "hi"}}
	if evalNumericExpr(numRow, "") != 0 {
		t.Fatal("expected 0 for empty numeric expr")
	}
	if v := evalNumericExpr(numRow, "IF(`x` > 0, NULL, 5)"); v != 0 {
		t.Fatalf("expected 0 for IF returning NULL, got %v", v)
	}
	if v := evalNumericExpr(numRow, "MICROSECOND(`missing`) + TIMESTAMPDIFF(SECOND, `missing`, `missing`) + UNIX_TIMESTAMP(`missing`)"); v != 0 {
		t.Fatalf("expected 0 for missing time functions, got %v", v)
	}
	if v := evalNumericExpr(numRow, "COALESCE(`missing`, 4 + 3)"); v != 7 {
		t.Fatalf("expected 7 from COALESCE last arg, got %v", v)
	}
	if v := evalNumericExpr(numRow, "CONV(SUBSTRING(MD5(CONCAT('a', 'b')), 1, 8), 16, 10)"); v <= 0 {
		t.Fatalf("expected positive MD5 hash float, got %v", v)
	}
	if evalWhereExpr(numRow, "`x` = COALESCE(`missing`, NULL)") {
		t.Fatal("expected false when rhsIsExpr evaluates to nil")
	}
	if !evalWhereExpr(numRow, "`arr` = 'hi'") {
		t.Fatal("expected true skipping nil element in array")
	}

	// evalDoris4SearchDSLR80Mem
	dslRow := map[string]any{"title": "quick brown fox", "body": "lazy dog"}
	if evalDoris4SearchDSLR80Mem(dslRow, "", "title", "OR") {
		t.Fatal("expected false for empty DSL")
	}
	if !evalDoris4SearchDSLR80Mem(dslRow, `:(quick OR missing) AND body:"lazy dog" AND NOT absent`, "title", "OR") {
		t.Fatal("expected grouped :() + phrase + NOT DSL to match")
	}
	if evalDoris4SearchDSLR80Mem(dslRow, `+quick -fox`, "title", "AND") {
		t.Fatal("expected false when excluded term matches")
	}
	if evalDoris4SearchDSLR80Mem(dslRow, `AND ) OR`, "title", "OR") {
		t.Fatal("expected false for stray operators")
	}

	// evalColumnFuncR62Mem
	cfRow := map[string]any{"_source": `{"a":{"b":"found"}}`, "n": int64(1)}
	if v, ok := evalColumnFuncR62Mem(cfRow, "`_doc`['a']['b']"); !ok || v != "found" {
		t.Fatalf("expected 'found' from _source fallback, got %v %v", v, ok)
	}
	if v, ok := evalColumnFuncR62Mem(cfRow, "REPLACE(`n`)"); !ok || v != nil {
		t.Fatalf("expected nil for bad REPLACE arity, got %v %v", v, ok)
	}
	if v, ok := evalColumnFuncR62Mem(cfRow, "CONV(`n`)"); !ok || v != nil {
		t.Fatalf("expected nil for bad CONV arity, got %v %v", v, ok)
	}
	if v, ok := evalColumnFuncR62Mem(cfRow, "IPV4_NUM_TO_STRING(16777216 + 1)"); !ok || v != "1.0.0.1" {
		t.Fatalf("expected 1.0.0.1 from arithmetic IPV4_NUM_TO_STRING, got %v %v", v, ok)
	}
	if v, ok := evalColumnFuncR62Mem(cfRow, "IPV6_STRING_TO_NUM_OR_NULL('not_ip')"); !ok || v != nil {
		t.Fatalf("expected nil for invalid ipv6, got %v %v", v, ok)
	}
	if v, ok := evalColumnFuncR62Mem(cfRow, "MURMUR_HASH3_32(`missing`)"); !ok || v != nil {
		t.Fatalf("expected nil for missing murmur arg, got %v %v", v, ok)
	}

	// resolveDirectKNNTopKSubqueriesR80 & resolveKNNTopKSubqueriesRowsR70
	knnRows := []map[string]any{
		{"_id": "a", "sc": 5.0},
		{"_id": "b", "sc": 5.0},
		{"_id": "c", "sc": 1.0},
	}
	dirAsc := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `sc` ASC, `_id` ASC LIMIT 2) `_knn_top`)"
	if res := resolveDirectKNNTopKSubqueriesR80(knnRows, false, dirAsc); res != "`_id` IN ('c', 'a')" {
		t.Fatalf("unexpected ASC direct KNN result: %s", res)
	}
	dirZero := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND TRUE ORDER BY `sc` DESC, `_id` ASC LIMIT 0) `_knn_top`)"
	if res := resolveDirectKNNTopKSubqueriesR80(knnRows, false, dirZero); res != "FALSE" {
		t.Fatalf("expected FALSE for LIMIT 0, got %s", res)
	}
	winSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (ORDER BY `sc` DESC, `_id` ASC) AS `_rn` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND `sc` > 2) `_w` WHERE `_rn` <= 1)"
	if res := resolveKNNTopKSubqueriesRowsR70(knnRows, false, winSQL); res != "`_id` IN ('a')" {
		t.Fatalf("unexpected window KNN result: %s", res)
	}
	winEmpty := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (ORDER BY `sc` DESC, `_id` ASC) AS `_rn` FROM `t` WHERE `__DORIS_DELETE_SIGN__` = 0 AND `sc` > 999) `_w` WHERE `_rn` <= 1)"
	if res := resolveKNNTopKSubqueriesRowsR70(knnRows, false, winEmpty); res != "FALSE" {
		t.Fatalf("expected FALSE for empty window KNN, got %s", res)
	}

	// resolveRound62AggSubqueriesR62Mem
	aggSubRows := []map[string]any{
		{"_id": "p1", "grp": "g1", "pid": ""},
		{"_id": "c1", "grp": "g1", "pid": "p1"},
	}
	smpSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id` FROM `base_matched` WHERE TRUE ORDER BY CAST(1 AS DOUBLE) DESC, `_id` ASC LIMIT 1) `_s`)"
	if res := resolveRound62AggSubqueriesR62Mem(aggSubRows, smpSQL); !strings.Contains(res, "'c1'") {
		t.Fatalf("unexpected sampler subquery result: %s", res)
	}
	divSQL := "`_id` IN (SELECT `_id` FROM (SELECT `_id`, ROW_NUMBER() OVER (PARTITION BY `_ds_key` ORDER BY `_ds_score` DESC, `_id` ASC) AS `_ds_rn` FROM (SELECT `_id`, `grp` AS `_ds_key`, CAST(1 AS DOUBLE) AS `_ds_score` FROM `base_matched` WHERE TRUE ORDER BY `_ds_score` DESC, `_id` ASC LIMIT 2) `_d1`) `_d2` WHERE `_ds_rn` <= 1)"
	if res := resolveRound62AggSubqueriesR62Mem(aggSubRows, divSQL); !strings.Contains(res, "'c1'") {
		t.Fatalf("unexpected diversified_sampler subquery result: %s", res)
	}
	childSQL := "`pid` IN (SELECT `_id` FROM `base_matched` WHERE `grp` = 'g1')"
	if res := resolveRound62AggSubqueriesR62Mem(aggSubRows, childSQL); !strings.Contains(res, "`pid` IN (") {
		t.Fatalf("unexpected children subquery result: %s", res)
	}
	parentSQL := "`_id` IN (SELECT DISTINCT `pid` FROM `base_matched` WHERE `pid` != '')"
	if res := resolveRound62AggSubqueriesR62Mem(aggSubRows, parentSQL); !strings.Contains(res, "'p1'") {
		t.Fatalf("unexpected parent subquery result: %s", res)
	}

	// expandRound62LeadingJoinR62Mem & evalRound62AggBranchR62Mem
	tsJoinRows := []map[string]any{
		{"_id": "1", "__tsid": "t2", "__tsid_key": "b", "ord": "2"},
		{"_id": "2", "__tsid": "t1", "__tsid_key": "a", "ord": "1"},
	}
	fromTS := "`base_matched` INNER JOIN (SELECT `__tsid` AS `_ts_id_1`, `__tsid_key` AS `_ts_bkey_1` FROM `base_matched` WHERE TRUE GROUP BY `__tsid`, `__tsid_key` ORDER BY `ord` ASC LIMIT 1) `_ts_top_1` ON `base_matched`.`__tsid` = `_ts_top_1`.`_ts_id_1`"
	if joined, _, ok := expandRound62LeadingJoinR62Mem(tsJoinRows, tsJoinRows, fromTS); !ok || len(joined) != 1 || joined[0]["_ts_bkey_1"] != "a" {
		t.Fatalf("unexpected _ts_top_1 join result: ok=%v joined=%v", ok, joined)
	}

	jpFrom := "`base_matched` INNER JOIN (SELECT DISTINCT `_id` AS `_jp_id_1`, `grp` AS `_jp_bkey_1` FROM `base_matched` WHERE `pid` = '') `_jp_1` ON (`base_matched`.`pid` = `_jp_1`.`_jp_id_1`)"
	if joined, _, ok := expandRound62LeadingJoinR62Mem(aggSubRows, aggSubRows, jpFrom); !ok || len(joined) != 1 || joined[0]["_jp_bkey_1"] != "g1" {
		t.Fatalf("unexpected _jp_1 join result: ok=%v joined=%v", ok, joined)
	}

	jcFrom := "`base_matched` INNER JOIN (SELECT DISTINCT `pid` AS `_jc_pid_1`, `grp` AS `_jc_bkey_1` FROM `base_matched` WHERE `pid` != '') `_jc_1` ON `base_matched`.`_id` = `_jc_1`.`_jc_pid_1`"
	if joined, _, ok := expandRound62LeadingJoinR62Mem(aggSubRows, aggSubRows, jcFrom); !ok || len(joined) != 1 || joined[0]["_jc_bkey_1"] != "g1" {
		t.Fatalf("unexpected _jc_1 join result: ok=%v joined=%v", ok, joined)
	}

	if rows, ok := evalRound62AggBranchR62Mem(aggSubRows, "SELECT 'a1' AS `_agg_name`, `grp` AS `_bucket_key`, CAST(0 AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE FALSE GROUP BY `_bucket_key`", func(r []AggRow) []AggRow { return r }); !ok || len(rows) != 0 {
		t.Fatalf("expected empty ok=true for empty grouped join agg, got %v %v", rows, ok)
	}
	wrappedBranch := "SELECT `_agg_name`, `_bucket_key`, `_doc_count` FROM (SELECT 'a1' AS `_agg_name`, `grp` AS `_bucket_key`, CAST(COUNT(DISTINCT `_id`) AS DOUBLE) AS `_doc_count` FROM `base_matched` WHERE TRUE GROUP BY `_bucket_key` ORDER BY `_bucket_key` DESC LIMIT 1) `_agg_sub_1`"
	if rows, ok := evalRound62AggBranchR62Mem(aggSubRows, wrappedBranch, func(r []AggRow) []AggRow { return r }); !ok || len(rows) != 1 || rows[0].DocCount != 2 {
		t.Fatalf("unexpected wrapped ordered agg result: ok=%v rows=%+v", ok, rows)
	}
	groupedCountBranch := "SELECT 'a2' AS `_agg_name`, `_jp_1`.`_jp_bkey_1` AS `_bucket_key`, CAST(COUNT(DISTINCT `base_matched`.`_id`) AS DOUBLE) AS `_doc_count` FROM " + jpFrom + " GROUP BY `_bucket_key`"
	if rows, ok := evalRound62AggBranchR62Mem(aggSubRows, groupedCountBranch, func(r []AggRow) []AggRow { return r }); !ok || len(rows) != 1 || rows[0].DocCount != 1 {
		t.Fatalf("unexpected grouped join count agg result: ok=%v rows=%+v", ok, rows)
	}
}

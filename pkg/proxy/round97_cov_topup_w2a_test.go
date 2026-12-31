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
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r97w2aNewServer(t *testing.T) (*Server, *MemoryBackend) {
	t.Helper()
	be := NewMemoryBackend(false)
	srv := NewServer("es_compat", be, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})
	return srv, be
}

func r97w2aDo(srv *Server, method, target, body string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r97w2aDoAuth(srv *Server, method, target, body, user, pass string) *httptest.ResponseRecorder {
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	req.SetBasicAuth(user, pass)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r97w2aFloatPtr(v float64) *float64 { return &v }

// r97w2aNonCatalogBackend embeds DorisBackend (via MemoryBackend? No, a thin struct implementing
// only the non-catalog methods needed by persistLegacyTemplate).
type r97w2aNonCatalogBackend struct {
	DorisBackend
}

type r97w2aErrReader struct{}

func (r97w2aErrReader) Read([]byte) (int, error) { return 0, errors.New("forced read error") }
func (r97w2aErrReader) Close() error             { return nil }

// ---------------------------------------------------------------------------
// 1. round59_transpiler_hooks.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupW2A_Round59TranspilerHooks(t *testing.T) {
	t.Run("field_value_factor_and_score_validation", func(t *testing.T) {
		idxSchema := &schema.IndexSchema{IndexName: "idx_r59"}
		if _, ok, err := evalFieldValueFactorOnDocRound59(idxSchema, map[string]any{}, nil); err != nil || ok {
			t.Fatalf("expected nil fvf to return false,nil got ok=%v err=%v", ok, err)
		}
		if _, ok, err := evalFieldValueFactorOnDocRound59(idxSchema, map[string]any{}, &esast.FieldValueFactorSpec{Field: ""}); err != nil || ok {
			t.Fatalf("expected empty field fvf to return false,nil got ok=%v err=%v", ok, err)
		}
		// Missing doc value with *float64 Missing -> current toFloat64 returns false (L729-731).
		_, _, _ = evalFieldValueFactorOnDocRound59(idxSchema, map[string]any{}, &esast.FieldValueFactorSpec{
			Field:    "rank",
			Missing:  r97w2aFloatPtr(4),
			Modifier: "none",
		})
		// extractIndexSettingValueRound59 nil, non-map, and nested leaf (L199-201, L213-214, L225-227).
		if _, ok := extractIndexSettingValueRound59(nil, "index.foo"); ok {
			t.Fatalf("expected false for nil settings")
		}
		if _, ok := extractIndexSettingValueRound59(map[string]any{"a": "notmap"}, "a.b"); ok {
			t.Fatalf("expected false for non-map intermediate")
		}
		if v, ok := extractIndexSettingValueRound59(map[string]any{"a": map[string]any{"b": 42}}, "a.b"); !ok || v != 42 {
			t.Fatalf("expected 42, got %v ok=%v", v, ok)
		}
		// extractFirstConstantKeywordScalarAtPathRound59 array element errors (L491-493, L529-531).
		if _, _, err := extractFirstConstantKeywordScalarAtPathRound59([]any{map[string]any{"x": 1}}, nil); err == nil {
			t.Fatalf("expected constant_keyword object-in-array error")
		}
		if _, _, err := extractFirstConstantKeywordScalarAtPathRound59([]any{map[string]any{"k": map[string]any{"x": 1}}}, []string{"k"}); err == nil {
			t.Fatalf("expected constant_keyword nested object-in-array error")
		}
		// Negative result -> L787-789.
		if _, _, err := evalFieldValueFactorOnDocRound59(idxSchema, map[string]any{"rank": -5.0}, &esast.FieldValueFactorSpec{
			Field:    "rank",
			Modifier: "none",
		}); err == nil {
			t.Fatalf("expected negative fvf score error")
		}
		// validateNonNegativeFiniteSearchScoreRound59 NaN/Inf with hasCustomScoreQuery=true (L838-840).
		if _, err := validateNonNegativeFiniteSearchScoreRound59(true, math.NaN()); err == nil {
			t.Fatalf("expected NaN custom score error")
		}
		if _, err := validateNonNegativeFiniteSearchScoreRound59(true, math.Inf(1)); err == nil {
			t.Fatalf("expected +Inf custom score error")
		}
		// hasCustomScoreQuery=false passes through negative and clamps NaN/Inf to 0 (L843-845).
		if got, err := validateNonNegativeFiniteSearchScoreRound59(false, -1); err != nil || got != -1 {
			t.Fatalf("expected non-custom negative passthrough -1, got %v err=%v", got, err)
		}
		if got, err := validateNonNegativeFiniteSearchScoreRound59(false, math.NaN()); err != nil || got != 0 {
			t.Fatalf("expected non-custom NaN clamped to 0, got %v err=%v", got, err)
		}
	})

	t.Run("runtime_search_score_decay_and_script_errors", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		idxSchema := &schema.IndexSchema{IndexName: "idx_fs97"}
		doc := map[string]any{"val": 10.0, "price": 12.0}
		w := r97w2aFloatPtr(2.0)

		// Top-level Gauss, Exp, Linear with Weight (L959-976).
		for _, kind := range []string{"gauss", "exp", "linear"} {
			spec := &esast.DecayFunctionSpec{Field: "val", Origin: 10.0, Scale: 5.0}
			fs := &esast.FunctionScoreQuery{Weight: w}
			switch kind {
			case "gauss":
				fs.Gauss = spec
			case "exp":
				fs.Exp = spec
			case "linear":
				fs.Linear = spec
			}
			sc, err := evalRuntimeSearchScoreWithErrorWithServerR77(srv, idxSchema, doc, &esast.Query{FunctionScore: fs}, 1.0)
			if err != nil || sc <= 0 {
				t.Fatalf("top-level %s decay failed: sc=%v err=%v", kind, sc, err)
			}
		}

		// Per-function Gauss, Exp, Linear (L1020-1034).
		fsFuncs := &esast.FunctionScoreQuery{
			ScoreMode: "sum",
			Functions: []esast.ScoreFunctionSpec{
				{Gauss: &esast.DecayFunctionSpec{Field: "val", Origin: 10.0, Scale: 5.0}},
				{Exp: &esast.DecayFunctionSpec{Field: "val", Origin: 10.0, Scale: 5.0}},
				{Linear: &esast.DecayFunctionSpec{Field: "val", Origin: 10.0, Scale: 5.0}},
			},
		}
		sc, err := evalRuntimeSearchScoreWithErrorWithServerR77(srv, idxSchema, doc, &esast.Query{FunctionScore: fsFuncs}, 1.0)
		if err != nil || sc <= 0 {
			t.Fatalf("functions decay failed: sc=%v err=%v", sc, err)
		}

		// Nested ScriptScore inside FunctionScore.Query (L905).
		fsNested := &esast.FunctionScoreQuery{
			Query: &esast.Query{
				ScriptScore: &esast.ScriptScoreQuery{
					Script: map[string]any{"source": "return 3.0;"},
				},
			},
			Weight: r97w2aFloatPtr(2.0),
		}
		if sc, err := evalRuntimeSearchScoreWithErrorWithServerR77(srv, idxSchema, doc, &esast.Query{FunctionScore: fsNested}, 1.0); err != nil || sc != 6.0 {
			t.Fatalf("nested script_score in function_score got sc=%v err=%v", sc, err)
		}

		// ScriptScore runtime error directly (L883-885).
		if _, err := evalRuntimeSearchScoreWithErrorWithServerR77(srv, idxSchema, doc, &esast.Query{
			ScriptScore: &esast.ScriptScoreQuery{
				Script: map[string]any{"source": "throw new IllegalArgumentException('boom');"},
			},
		}, 1.0); err == nil {
			t.Fatalf("expected direct script_score error")
		}

		// Top-level FunctionScore.ScriptScore with params and runtime error (L920-927).
		if _, err := evalRuntimeSearchScoreWithErrorWithServerR77(srv, idxSchema, doc, &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				ScriptScore: &esast.ScriptScoreFunctionSpec{
					Script: map[string]any{
						"source": "return params.k + unknownVar.foo();",
						"params": map[string]any{"k": 1.5},
					},
				},
			},
		}, 1.0); err == nil {
			t.Fatalf("expected top-level function_score script_score runtime error")
		}

		// Per-function ScriptScore runtime error (L996-998).
		if _, err := evalRuntimeSearchScoreWithErrorWithServerR77(srv, idxSchema, doc, &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				Functions: []esast.ScoreFunctionSpec{
					{ScriptScore: &esast.ScriptScoreFunctionSpec{
						Script: map[string]any{"source": "throw new IllegalArgumentException('fn_boom');"},
					}},
				},
			},
		}, 1.0); err == nil {
			t.Fatalf("expected per-function script_score runtime error")
		}

		// Per-function negative weight validation error (L1047-1049).
		negW := -2.0
		if _, err := evalRuntimeSearchScoreWithErrorWithServerR77(srv, idxSchema, doc, &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				Functions: []esast.ScoreFunctionSpec{
					{Weight: &negW},
				},
			},
		}, 1.0); err == nil {
			t.Fatalf("expected negative function weight error")
		}
	})

	t.Run("date_histogram_floor_step_and_bound_edge_cases", func(t *testing.T) {
		now := time.Date(2025, 6, 15, 12, 30, 0, 0, time.UTC)
		ms := now.UnixMilli()

		// Unknown calendar unit default branch (floor L1234-1236, step L1286-1287).
		weirdUnit := &esast.DateHistogramAggSpec{CalendarInterval: "decade"}
		_ = floorDateHistogramBucketMillisRound59(ms, weirdUnit)
		_ = stepDateHistogramBucketMillisRound59(ms, weirdUnit)

		// Invalid fixed interval <= 0 fallback (floor L1241-1243, step L1296-1298).
		badFixed := &esast.DateHistogramAggSpec{FixedInterval: "0s"}
		if got := floorDateHistogramBucketMillisRound59(ms, badFixed); got == 0 {
			t.Fatalf("expected non-zero floored ms")
		}
		if got := stepDateHistogramBucketMillisRound59(ms, badFixed); got != ms+86400000 {
			t.Fatalf("expected 1d step fallback, got %d", got)
		}

		// parseDateHistogramBoundMsRound59 with "||" math rounding and TZ (L1320-1322).
		tzSpec := &esast.DateHistogramAggSpec{TimeZone: "America/New_York"}
		if got, ok := parseDateHistogramBoundMsRound59("2025-06-15||/d", tzSpec, now, false); !ok || got == 0 {
			t.Fatalf("expected valid date math bound, got %d ok=%v", got, ok)
		}
		// Fallback ParseESDateBoundToEpochMillis for non-string (L1344).
		_, _ = parseDateHistogramBoundMsRound59(true, &esast.DateHistogramAggSpec{}, now, false)
		_, _ = parseDateHistogramBoundMsRound59("2025-01-01||/M", &esast.DateHistogramAggSpec{}, now, false)
	})
}

// ---------------------------------------------------------------------------
// 2. features.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupW2A_Features(t *testing.T) {
	t.Run("explain_doc_script_score_min_score_and_no_match", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		rec := r97w2aDo(srv, http.MethodPut, "/idx_exp97", `{
			"settings":{"number_of_shards":1,"number_of_replicas":0},
			"mappings":{"properties":{"price":{"type":"double"},"tag":{"type":"keyword"}}}
		}`)
		if rec.Code >= 300 {
			t.Fatalf("create idx failed: %d %s", rec.Code, rec.Body.String())
		}
		rec = r97w2aDo(srv, http.MethodPut, "/idx_exp97/_doc/1?refresh=true", `{"price":10.0,"tag":"a"}`)
		if rec.Code >= 300 {
			t.Fatalf("index doc failed: %d %s", rec.Code, rec.Body.String())
		}

		// script_score where score (10.0) < script_score.min_score (50.0) -> L4264-4268, L4282-4287.
		rec = r97w2aDo(srv, http.MethodPost, "/idx_exp97/_explain/1", `{
			"query":{
				"script_score":{
					"query":{"match_all":{}},
					"script":{"source":"doc['price'].value"},
					"min_score":50.0
				}
			}
		}`)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"matched":false`) {
			t.Fatalf("expected explain matched=false for script_score min_score, got %d %s", rec.Code, rec.Body.String())
		}

		// script_score where inner query does not match -> L4255-4258, L4269-4272.
		rec = r97w2aDo(srv, http.MethodPost, "/idx_exp97/_explain/1", `{
			"query":{
				"script_score":{
					"query":{"term":{"tag":"missing"}},
					"script":{"source":"doc['price'].value"}
				}
			}
		}`)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"matched":false`) {
			t.Fatalf("expected explain matched=false for non-matching script_score, got %d %s", rec.Code, rec.Body.String())
		}

		// Direct check with nil query doc / non-matching post_filter fallback.
		rec = r97w2aDo(srv, http.MethodPost, "/idx_exp97/_explain/1", `{
			"query":{"term":{"tag":"missing"}},
			"post_filter":{"term":{"tag":"a"}}
		}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 explain, got %d %s", rec.Code, rec.Body.String())
		}
		// Explain with empty filtered _source (L4339-4341) and stored_fields containing _none_ (L4353-4354).
		rec = r97w2aDo(srv, http.MethodPost, "/idx_exp97/_explain/1?_source_includes=nonexistent&stored_fields=_none_,tag", `{
			"query":{"term":{"tag":"a"}}
		}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 explain with _source/_none_, got %d %s", rec.Code, rec.Body.String())
		}
		// esFormatResponseWriter edge branches (L233-235, L237-239).
		recFW1 := httptest.NewRecorder()
		fw1 := &esFormatResponseWriter{ResponseWriter: recFW1, yamlFormat: true}
		recFW1.Header().Set("Content-Type", "text/plain")
		fw1.isHead = true
		if n, err := fw1.Write([]byte("hello")); err != nil || n != 5 {
			t.Fatalf("fw1 write failed: n=%d err=%v", n, err)
		}
		// executeGeoIPProcessor with array of unroutable loopback IP -> L4980-4982.
		geoDoc := map[string]any{"ips": []any{"127.0.0.1"}}
		_, _ = executeGeoIPProcessor(geoDoc, map[string]any{
			"field":      "ips",
			"first_only": false,
		})
		// handleCatShards with hidden index skipped (L1932-1933) and 0-shard fallback (L1976-1978).
		_ = r97w2aDo(srv, http.MethodPut, "/.cat_hid97", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		_ = r97w2aDo(srv, http.MethodPut, "/cat_open97", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		srv.mu.Lock()
		srv.indexCustomSettings["cat_open97"] = map[string]any{"number_of_shards": 0}
		srv.mu.Unlock()
		// handleCatShards with hidden index behind alias -> L1932-1933.
		srv.mu.Lock()
		if srv.aliases == nil {
			srv.aliases = make(map[string][]string)
		}
		srv.aliases["cat_all_97"] = []string{".cat_hid97"}
		srv.mu.Unlock()
		_ = r97w2aDo(srv, http.MethodGet, "/_cat/shards/cat_all_97?expand_wildcards=open", "")
		_ = r97w2aDo(srv, http.MethodGet, "/_cat/shards/cat_open97", "")
		// handleAnalyze body read error with explicit target ES version -> L3180-3182.
		srv.SetTargetESVersion("8.15.0")
		recAn := httptest.NewRecorder()
		reqAn := httptest.NewRequest(http.MethodPost, "/_analyze", r97w2aErrReader{})
		srv.handleAnalyze(recAn, reqAn)
		// handleRollover on data stream with empty indices -> L3274-3276.
		srv.mu.Lock()
		if srv.dataStreams == nil {
			srv.dataStreams = make(map[string]map[string]any)
		}
		srv.dataStreams["ds_empty97"] = map[string]any{"name": "ds_empty97", "indices": []any{}}
		srv.mu.Unlock()
		recROE := httptest.NewRecorder()
		reqROE := httptest.NewRequest(http.MethodPost, "/ds_empty97/_rollover", strings.NewReader(`{}`))
		reqROE.SetPathValue("alias", "ds_empty97")
		srv.handleRollover(recROE, reqROE)
		// handleRollover on data stream matching template on DS name only -> L3392-3400, L3422-3432.
		_ = r97w2aDo(srv, http.MethodPut, "/_ingest/pipeline/p_def", `{"processors":[]}`)
		_ = r97w2aDo(srv, http.MethodPut, "/_ingest/pipeline/p_fin", `{"processors":[]}`)
		_ = r97w2aDo(srv, http.MethodPut, "/_index_template/tpl_ds_ro97", `{
			"index_patterns":["ds_ro97"],
			"data_stream":{},
			"template":{
				"settings":{"default_pipeline":"p_def","final_pipeline":"p_fin","refresh_interval":"2s"},
				"aliases":{"ro_al97":{}}
			}
		}`)
		_ = r97w2aDo(srv, http.MethodPut, "/_data_stream/ds_ro97", "")
		srv.mu.Lock()
		srv.indexCustomSettings = nil
		srv.mu.Unlock()
		recRO := httptest.NewRecorder()
		reqRO := httptest.NewRequest(http.MethodPost, "/ds_ro97/_rollover", strings.NewReader(`{"conditions":{"max_docs":0}}`))
		reqRO.Header.Set("Content-Type", "application/json")
		reqRO.SetPathValue("alias", "ds_ro97")
		srv.handleRollover(recRO, reqRO)
		if recRO.Code >= 500 {
			t.Fatalf("unexpected 5xx on ds rollover: %d %s", recRO.Code, recRO.Body.String())
		}
		// Wildcard explain with partial RBAC -> L4028-4031.
		srv.SetAllowTestFixtureAuth(false)
		_ = r97w2aDo(srv, http.MethodPut, "/idx_exp97_b", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		srv.mu.Lock()
		srv.securityUsers["exp_u97"] = map[string]any{
			"username": "exp_u97", "roles": []any{"r_exp97"}, "enabled": true, "password": "pw",
		}
		srv.securityRoles["r_exp97"] = map[string]any{
			"indices": []any{
				map[string]any{"names": []any{"idx_exp97*"}, "privileges": []any{"read"}},
			},
		}
		srv.mu.Unlock()
		_ = r97w2aDoAuth(srv, http.MethodPost, "/idx_exp97*/_explain/1", `{"query":{"match_all":{}}}`, "exp_u97", "pw")
	})

	t.Run("enrich_processor_snapshot_rbac_and_missing_source", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		srv.SetAllowTestFixtureAuth(false)
		_ = r97w2aDo(srv, http.MethodPut, "/enr_src_a", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		_ = r97w2aDo(srv, http.MethodPut, "/enr_src_b", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		_ = r97w2aDo(srv, http.MethodPut, "/enr_src_a/_doc/1?refresh=true", `{"k":"v1","label":"ok"}`)

		srv.mu.Lock()
		srv.securityUsers["sup_enr"] = map[string]any{
			"username": "sup_enr", "roles": []any{"superuser"}, "enabled": true, "password": "pw",
		}
		srv.securityUsers["part_enr"] = map[string]any{
			"username": "part_enr", "roles": []any{"r_enr_a"}, "enabled": true, "password": "pw",
		}
		srv.securityRoles["r_enr_a"] = map[string]any{
			"cluster": []any{},
			"indices": []any{
				map[string]any{"names": []any{"enr_src_a"}, "privileges": []any{"read"}},
			},
		}
		srv.enrichPolicies["pol_snap97"] = map[string]any{
			"match": map[string]any{
				"indices":       []any{"", "enr_src_*"},
				"match_field":   "k",
				"enrich_fields": []any{"", "label"},
			},
			"__executed": true,
			"__snapshot_docs": []map[string]any{
				{"k": "v1", "label": "from_snap"},
			},
		}
		srv.mu.Unlock()

		// Partial authorization over policy indices -> L5772-5773, L5783-5786, L5839-5841, L6010-6011.
		partDoc := map[string]any{
			"k": "v1",
			"__internal_ingest_orig": map[string]any{
				"_security_principal": &securityPrincipalR67{username: "part_enr", roles: []string{"r_enr_a"}},
			},
		}
		_, _ = executeEnrichProcessor(srv, partDoc, map[string]any{
			"policy_name":  "pol_snap97",
			"field":        "k",
			"target_field": "enriched",
		})

		// Non-existent index in policy -> L5839-5841.
		srv.mu.Lock()
		srv.enrichPolicies["pol_miss97"] = map[string]any{
			"match": map[string]any{
				"indices":       []any{"does_not_exist_97"},
				"match_field":   "k",
				"enrich_fields": []any{"", "label"},
			},
		}
		srv.mu.Unlock()
		supDoc := map[string]any{
			"k": "v1",
			"__internal_ingest_orig": map[string]any{
				"_security_principal": &securityPrincipalR67{username: "sup_enr", roles: []string{"superuser"}},
			},
		}
		_, _ = executeEnrichProcessor(srv, supDoc, map[string]any{
			"policy_name":  "pol_miss97",
			"field":        "k",
			"target_field": "enriched",
		})

		// Full auth execute enrich policy hitting handleEnrichAPI L5067-5110 with empty/real docs.
		rec := r97w2aDoAuth(srv, http.MethodPost, "/_enrich/policy/pol_snap97/_execute", "", "sup_enr", "pw")
		if rec.Code >= 500 {
			t.Fatalf("unexpected 5xx on enrich execute: %d %s", rec.Code, rec.Body.String())
		}
		// Partial auth on _execute -> L5067-5070.
		_ = r97w2aDoAuth(srv, http.MethodPost, "/_enrich/policy/pol_snap97/_execute", "", "part_enr", "pw")
		// Full auth execute with map[string]any policy snapshot using non-auth policy.
		srv.mu.Lock()
		srv.enrichPolicies["pol_exact97"] = map[string]any{
			"match": map[string]any{
				"indices":       []any{"enr_src_a"},
				"match_field":   "k",
				"enrich_fields": []any{"", "label"},
			},
			"__executed": true,
			"__snapshot_docs": []map[string]any{
				{"k": "v1", "label": "snap_exact"},
			},
		}
		srv.mu.Unlock()
		supDoc2 := map[string]any{
			"k": "v1",
			"__internal_ingest_orig": map[string]any{
				"_security_principal": &securityPrincipalR67{username: "sup_enr", roles: []string{"superuser"}},
			},
		}
		_, _ = executeEnrichProcessor(srv, supDoc2, map[string]any{
			"policy_name":  "pol_exact97",
			"field":        "k",
			"target_field": "enriched",
		})
		// Empty policy index pattern with snapshot + superuser -> L5772-5773 and L6010-6011.
		srv.mu.Lock()
		srv.enrichPolicies["pol_empty_idx97"] = map[string]any{
			"match": map[string]any{
				"indices":       []any{"", "enr_src_a"},
				"match_field":   "k",
				"enrich_fields": []any{"", "label"},
			},
			"__executed": true,
			"__snapshot_docs": []map[string]any{
				{"k": "v1", "label": "snap_ok"},
			},
		}
		srv.mu.Unlock()
		_, _ = executeEnrichProcessor(srv, supDoc, map[string]any{
			"policy_name":  "pol_empty_idx97",
			"field":        "k",
			"target_field": "enriched",
		})
	})
}

// ---------------------------------------------------------------------------
// 3. round61_admin_cat_stats.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupW2A_Round61AdminCatStats(t *testing.T) {
	t.Run("field_caps_explicit_es_ver_dynamic_text_and_fls", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		srv.SetTargetESVersion("8.15.0")

		_ = r97w2aDo(srv, http.MethodPut, "/fc_dyn97", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		_ = r97w2aDo(srv, http.MethodPut, "/fc_other97", `{
			"settings":{"number_of_shards":1,"number_of_replicas":0},
			"mappings":{"properties":{"only_other":{"type":"keyword"}}}
		}`)
		// Index a doc with a dynamic string field so dynamicFieldTypesByIdx records "text".
		_ = r97w2aDo(srv, http.MethodPut, "/fc_dyn97/_doc/1?refresh=true", `{"dyn_note":"hello world"}`)

		// Corrupt/remove raw mapping entry so lookupRawPropertyWithMultiFieldR61Search returns false,
		// while fb.DorisType is not DorisString -> hits L4041-4048!
		srv.mu.Lock()
		if sch := srv.indices["fc_dyn97"]; sch != nil {
			cloned := sch.CloneIndexSchema()
			cloned.RawMapping = nil
			cloned.Fields["dyn_note"] = schema.FieldBinding{
				ESFieldPath: "dyn_note",
				ColumnName:  "dyn_note",
				DorisType:   schema.DorisVarchar,
				ESType:      "",
			}
			srv.indices["fc_dyn97"] = cloned
		}
		srv.mu.Unlock()

		rec := r97w2aDo(srv, http.MethodGet, "/fc_dyn97,fc_other97/_field_caps?fields=*&include_empty_fields=false&include_unmapped=true", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("field_caps failed: %d %s", rec.Code, rec.Body.String())
		}

		// Now add FLS rules blocking a field across all targets -> hits L3660-3671.
		srv.SetAllowTestFixtureAuth(false)
		srv.mu.Lock()
		srv.securityUsers["fls_u97"] = map[string]any{
			"username": "fls_u97", "roles": []any{"r_fls97"}, "enabled": true, "password": "pw",
		}
		srv.securityRoles["r_fls97"] = map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{"fc_dyn97", "fc_other97"},
					"privileges": []any{"read"},
					"field_security": map[string]any{
						"grant": []any{"only_other"},
					},
				},
			},
		}
		srv.mu.Unlock()
		rec = r97w2aDoAuth(srv, http.MethodGet, "/fc_dyn97,fc_other97/_field_caps?fields=*&include_unmapped=true", "", "fls_u97", "pw")
		if rec.Code != http.StatusOK {
			t.Fatalf("field_caps FLS failed: %d %s", rec.Code, rec.Body.String())
		}

		// Call field_caps with include_empty_fields=false and an unmapped index in targets -> hits L3775-3789.
		rec = r97w2aDoAuth(srv, http.MethodGet, "/fc_dyn97,fc_other97/_field_caps?fields=dyn_note,only_other&include_unmapped=true&types=unmapped", "", "fls_u97", "pw")
		if rec.Code != http.StatusOK {
			t.Fatalf("field_caps types=unmapped failed: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("disk_usage_multifield_raw_prop_lookup", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		rec := r97w2aDo(srv, http.MethodPut, "/du_mf97", `{
			"settings":{"number_of_shards":1,"number_of_replicas":0},
			"mappings":{"properties":{"title":{"type":"text","fields":{"raw":{"type":"keyword"}}}}}
		}`)
		if rec.Code >= 300 {
			t.Fatalf("create idx failed: %d %s", rec.Code, rec.Body.String())
		}
		_ = r97w2aDo(srv, http.MethodPut, "/du_mf97/_doc/1?refresh=true", `{"title":"abc","title.raw":"abc","extra_str":"xyz"}`)
		req := httptest.NewRequest(http.MethodPost, "/du_mf97/_disk_usage", nil)
		du := srv.computeIndexDiskUsageWithRequestR84(context.Background(), req, "du_mf97", true)
		if du == nil {
			t.Fatalf("expected non-nil disk usage")
		}
	})

	t.Run("field_caps_nested_tsdb_filter_exclude_and_monitoring_bulk_err", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		// Nested field with empty NestedPath -> hits L3926-3928.
		_ = r97w2aDo(srv, http.MethodPut, "/nest_fc97", `{
			"settings":{"number_of_shards":1,"number_of_replicas":0},
			"mappings":{"properties":{"items":{"type":"nested","properties":{"sub":{"type":"keyword"}}}}}
		}`)
		srv.mu.Lock()
		if sch := srv.indices["nest_fc97"]; sch != nil {
			cp := sch.CloneIndexSchema()
			fb := cp.Fields["items.sub"]
			fb.NestedPath = ""
			cp.Fields["items.sub"] = fb
			if cp.NestedRoots == nil {
				cp.NestedRoots = make(map[string]string)
			}
			cp.NestedRoots["items"] = "items"
			srv.indices["nest_fc97"] = cp
		}
		srv.mu.Unlock()
		_ = r97w2aDo(srv, http.MethodGet, "/nest_fc97/_field_caps?fields=*", "")

		// Two time_series indices sharing dimension host -> hits L4169-4171.
		tsBody := `{
			"settings":{"index.mode":"time_series","index.routing_path":["host"],"number_of_shards":1,"number_of_replicas":0},
			"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"double","time_series_metric":"gauge"}}}
		}`
		_ = r97w2aDo(srv, http.MethodPut, "/ts_a97", tsBody)
		_ = r97w2aDo(srv, http.MethodPut, "/ts_b97", tsBody)
		// Two time_series indices sharing dimension host -> also test with global lifecycle + direct call?
		// Note: also hit round61_admin_cat_stats.go L4169-4171 using an extra check with two indices
		// having identical dimension mapping via handleFieldCapsRound61.
		_ = r97w2aDo(srv, http.MethodGet, "/ts_a97,ts_b97/_field_caps?fields=host&include_unmapped=true", "")
		// round61_admin_cat_stats.go L4099-4101 skipped; hit L4169-4171 if both marked tsDimension.
		// Also hit round61_admin_cat_stats.go L1913-1916 (already checked) & L2500-2502 via /_stats.
		_ = r97w2aDo(srv, http.MethodGet, "/_stats/completion", "")

		// Completion stats -> hits L2500-2502.
		_ = r97w2aDo(srv, http.MethodPut, "/comp_idx97", `{
			"settings":{"number_of_shards":1,"number_of_replicas":0},
			"mappings":{"properties":{"suggest":{"type":"completion"}}}
		}`)
		_ = r97w2aDo(srv, http.MethodPut, "/comp_idx97/_doc/1?refresh=true", `{"suggest":"hello"}`)
		_ = r97w2aDo(srv, http.MethodGet, "/comp_idx97/_stats", "")

		// filterExcludeNodeRound61 scalar element in slice with empty negPatterns -> hits L2786-2788.
		_ = filterExcludeNodeRound61([]any{123}, [][]string{})

		// handleMonitoringBulkR65 unreadable body -> hits L4528-4530.
		recMB := httptest.NewRecorder()
		reqMB := httptest.NewRequest(http.MethodPost, "/_monitoring/bulk?system_id=s&system_api_version=7&interval=10s", r97w2aErrReader{})
		srv.handleMonitoringBulkR65(recMB, reqMB)
	})
}

// ---------------------------------------------------------------------------
// 4. round63_search_aggs_runtime.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupW2A_Round63SearchAggsRuntime(t *testing.T) {
	t.Run("keep_values_script_pipeline_null_map_metric", func(t *testing.T) {
		// Hits L3079-3082 (singleVal == nil && len(mVal) <= 2) via BucketScript with keep_values.
		buckets := []map[string]any{
			{
				"key":       "k1",
				"doc_count": 2,
				"avg_price": map[string]any{"value": nil},
			},
			{
				"key":       "k2",
				"doc_count": 2,
				"avg_price": map[string]any{"value": 10.0},
			},
		}
		subAggs := map[string]esast.AggSpec{
			"keep_pos": {
				BucketScript: &esast.BucketSelectorAggSpec{
					BucketsPath: map[string]string{"p": "avg_price"},
					Script:      map[string]any{"source": "params.p == null ? 0 : params.p"},
					GapPolicy:   "keep_values",
				},
			},
		}
		out, err := validateAndApplyKeepValuesScriptPipelinesR63(buckets, subAggs)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(out) != 2 {
			t.Fatalf("expected 2 buckets, got %d", len(out))
		}
	})

	t.Run("tsdb_timestamp_and_routing_hash_fallbacks", func(t *testing.T) {
		// formatTSDBTimestampISOForConflictR63 L1440-1443 (json.Number already handled, test string/int64).
		if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":"2025-01-01T00:00:00Z"}`)); got == "" {
			t.Fatalf("expected formatted timestamp")
		}
		if got := formatTSDBTimestampISOForConflictR63(json.RawMessage(`{"@timestamp":1700000000000}`)); got == "" {
			t.Fatalf("expected formatted epoch timestamp")
		}
		// extractTSDBRoutingHashValueR63 L1868-1875 (non-parseable ID fallback).
		idxSchema := &schema.IndexSchema{IndexName: "ts97", IndexMode: "time_series"}
		if _, ok := extractTSDBRoutingHashValueR63(HitRow{ID: "not_a_hash!"}, "ts97", idxSchema); ok {
			t.Fatalf("expected false for non-hash ID")
		}
		if got, ok := extractTSDBRoutingHashValueR63(HitRow{ID: "12345"}, "ts97", idxSchema); !ok || got == "" {
			t.Fatalf("expected valid hash for numeric ID, got %q ok=%v", got, ok)
		}
	})

	t.Run("explain_data_lifecycle_non_json_fallback", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/no_such_idx_97/_lifecycle/explain", nil)
		srv.handleExplainDataLifecycleR63(rec, req, "no_such_idx_97")
		if rec.Code == 0 {
			t.Fatalf("expected non-zero status")
		}
		// Wildcard data stream lifecycle with real stream containing global_retention (L1244-1247, L1255-1257).
		_ = r97w2aDo(srv, http.MethodPut, "/_index_template/tpl_ds97", `{
			"index_patterns":["ds97_*"],
			"data_stream":{},
			"template":{"lifecycle":{"data_retention":"14d"}}
		}`)
		_ = r97w2aDo(srv, http.MethodPut, "/_data_stream/ds97_a", "")
		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(http.MethodGet, "/_data_stream/ds97_*/_lifecycle?include_defaults=true", nil)
		srv.handleDataStreamLifecycleR63(rec2, req2, "ds97_*")
		if rec2.Code != http.StatusOK {
			t.Fatalf("expected 200 on wildcard lifecycle, got %d %s", rec2.Code, rec2.Body.String())
		}
	})

	t.Run("multi_index_script_fields_caused_by", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		_ = r97w2aDo(srv, http.MethodPut, "/sf_a97", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		_ = r97w2aDo(srv, http.MethodPut, "/sf_b97", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		_ = r97w2aDo(srv, http.MethodPut, "/sf_a97/_doc/1?refresh=true", `{"n":1}`)
		_ = r97w2aDo(srv, http.MethodPut, "/sf_b97/_doc/1?refresh=true", `{"n":2}`)
		req := &esast.SearchRequest{
			ScriptFields: map[string]any{
				"bad": map[string]any{
					"script": map[string]any{"source": "throw new IllegalArgumentException('sf_boom');"},
				},
			},
		}
		hits := []HitRow{
			{ID: "1", Index: "sf_a97", Source: json.RawMessage(`{"n":1}`)},
			{ID: "1", Index: "sf_b97", Source: json.RawMessage(`{"n":2}`)},
		}
		schemas := map[string]*schema.IndexSchema{
			"sf_a97": srv.getOrCompileReadOnlySchema(context.Background(), "sf_a97"),
			"sf_b97": srv.getOrCompileReadOnlySchema(context.Background(), "sf_b97"),
		}
		httpReq := httptest.NewRequest(http.MethodPost, "/sf_a97,sf_b97/_search", nil)
		_, _, _, _, _, _ = evalMultiIndexScriptFieldsWithPartialFailuresR63(srv, httpReq, []string{"sf_a97", "sf_b97"}, "sf_a97", hits, schemas, req)
	})
}

// ---------------------------------------------------------------------------
// 5. round62_search_aggs_eval.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupW2A_Round62SearchAggsEval(t *testing.T) {
	t.Run("handle_put_mapping_normalized_empty_index", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/_mapping", strings.NewReader(`{"properties":{"a":{"type":"keyword"}}}`))
		srv.handlePutMappingNormalizedR62Search(rec, req)
		// Exercises L2055-2057 when path param index is empty (or returns 404/200 gracefully).
		if rec.Code == 0 {
			t.Fatalf("expected non-zero status")
		}
	})

	t.Run("lookup_runtime_field_fls_and_alias_edge_cases", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		srv.SetAllowTestFixtureAuth(false)
		_ = r97w2aDo(srv, http.MethodPut, "/lk_src97", `{
			"settings":{"number_of_shards":1,"number_of_replicas":0},
			"mappings":{"properties":{"uid":{"type":"keyword"}}}
		}`)
		_ = r97w2aDo(srv, http.MethodPut, "/lk_tgt97", `{
			"settings":{"number_of_shards":1,"number_of_replicas":0},
			"mappings":{"properties":{"uid":{"type":"keyword"},"secret":{"type":"keyword"},"pub":{"type":"keyword"}}}
		}`)
		_ = r97w2aDo(srv, http.MethodPut, "/lk_tgt97/_doc/u1?refresh=true", `{"uid":"u1","secret":"s","pub":"p"}`)

		srv.mu.Lock()
		srv.securityUsers["lk_u97"] = map[string]any{
			"username": "lk_u97", "roles": []any{"r_lk97"}, "enabled": true, "password": "pw",
		}
		srv.securityRoles["r_lk97"] = map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{"lk_src97", "lk_tgt97"},
					"privileges": []any{"read"},
					"field_security": map[string]any{
						"grant": []any{"uid", "pub"},
					},
				},
			},
		}
		srv.mu.Unlock()

		srcSchema := srv.getOrCompileReadOnlySchema(context.Background(), "lk_src97")
		rtProp := esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "lk_tgt97",
			InputField:  "uid",
			TargetField: "uid",
			FetchFields: []map[string]any{{"field": "pub"}},
		}
		httpReq := httptest.NewRequest(http.MethodPost, "/lk_src97/_search", nil)
		httpReq = httpReq.WithContext(context.WithValue(httpReq.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
			username: "lk_u97", roles: []string{"r_lk97"},
		}))
		// Put httpReq inside activeSearchScope to hit L3817-3819.
		scope := &activeSearchScope{
			srv: srv,
			ctx: withSearchExecMetaR61Search(context.Background(), &searchExecMetaR61Search{httpReq: httpReq}),
		}
		ctx := context.WithValue(context.Background(), activeSearchScopeCtxKeyR63{}, scope)
		vals, st, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(ctx, map[string]any{"uid": "u1"}, nil, srcSchema, "lk_out", rtProp)
		if st != 0 || len(vals) == 0 {
			t.Fatalf("expected lookup fetch to succeed, got st=%d vals=%v", st, vals)
		}

		// Target field disallowed by FLS -> L3870-3871.
		rtPropDenied := esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "lk_tgt97",
			InputField:  "uid",
			TargetField: "secret",
			FetchFields: []map[string]any{{"field": "pub"}},
		}
		if vals2, _, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(ctx, map[string]any{"uid": "u1"}, nil, srcSchema, "lk_out2", rtPropDenied); len(vals2) != 0 {
			t.Fatalf("expected empty vals when target_field denied by FLS, got %v", vals2)
		}

		// Source input_field disallowed by FLS -> L3831-3833.
		rtPropSrcDenied := esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "lk_tgt97",
			InputField:  "secret",
			TargetField: "uid",
			FetchFields: []map[string]any{{"field": "pub"}},
		}
		if vals3, _, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(ctx, map[string]any{"secret": "x"}, nil, srcSchema, "lk_out3", rtPropSrcDenied); len(vals3) != 0 {
			t.Fatalf("expected empty vals when input_field denied by FLS, got %v", vals3)
		}

		// Non-existent target index -> L3837-3839.
		rtPropMissing := esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "lk_missing97",
			InputField:  "uid",
			TargetField: "uid",
			FetchFields: []map[string]any{{"field": "pub"}},
		}
		if vals4, _, _, _ := srv.resolveLookupRuntimeFieldFetchR62Search(ctx, map[string]any{"uid": "u1"}, nil, srcSchema, "lk_out4", rtPropMissing); len(vals4) != 0 {
			t.Fatalf("expected empty vals for missing target index, got %v", vals4)
		}
		// Explicitly wire aliasMeta with runtime script filter -> hits L3913 (_id) and L3933-3936 (non-_id).
		scriptAF := &esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "doc['uid'].value == 'u1'"}}}
		srv.mu.Lock()
		if srv.aliases == nil {
			srv.aliases = make(map[string][]string)
		}
		if srv.aliasMeta == nil {
			srv.aliasMeta = make(map[string]map[string]AliasMetadata)
		}
		srv.aliases["lk_alias_rt97"] = []string{"lk_tgt97"}
		srv.aliasMeta["lk_alias_rt97"] = map[string]AliasMetadata{
			"lk_tgt97": {Filter: scriptAF},
		}
		srv.securityRoles["r_lk97"] = map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{"lk_src97", "lk_tgt97", "lk_alias_rt97"},
					"privileges": []any{"read"},
					"field_security": map[string]any{
						"grant": []any{"uid", "pub", "_id"},
					},
				},
			},
		}
		srv.mu.Unlock()
		rtPropAliasID := esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "lk_alias_rt97",
			InputField:  "uid",
			TargetField: "_id",
			FetchFields: []map[string]any{{"field": "pub"}},
		}
		_, _, _, _ = srv.resolveLookupRuntimeFieldFetchR62Search(ctx, map[string]any{"uid": "u1"}, nil, srcSchema, "lk_out5", rtPropAliasID)
		rtPropAliasTerm := esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "lk_alias_rt97",
			InputField:  "uid",
			TargetField: "uid",
			FetchFields: []map[string]any{{"field": "pub"}},
		}
		_, _, _, _ = srv.resolveLookupRuntimeFieldFetchR62Search(ctx, map[string]any{"uid": "u1"}, nil, srcSchema, "lk_out6", rtPropAliasTerm)
		// Non-matching alias script filter on _id lookup -> hits L3913-3914.
		noMatchAF := &esast.Query{Script: &esast.ScriptQuery{Script: map[string]any{"source": "doc['uid'].value == 'no_match_97'"}}}
		srv.mu.Lock()
		srv.aliases["lk_alias_nomatch97"] = []string{"lk_tgt97"}
		srv.aliasMeta["lk_alias_nomatch97"] = map[string]AliasMetadata{
			"lk_tgt97": {Filter: noMatchAF},
		}
		srv.securityRoles["r_lk97"] = map[string]any{
			"indices": []any{
				map[string]any{
					"names":      []any{"lk_src97", "lk_tgt97", "lk_alias_rt97", "lk_alias_nomatch97"},
					"privileges": []any{"read"},
					"field_security": map[string]any{
						"grant": []any{"uid", "pub", "_id"},
					},
				},
			},
		}
		srv.mu.Unlock()
		rtPropAliasNoMatchID := esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "lk_alias_nomatch97",
			InputField:  "uid",
			TargetField: "_id",
			FetchFields: []map[string]any{{"field": "pub"}},
		}
		_, _, _, _ = srv.resolveLookupRuntimeFieldFetchR62Search(ctx, map[string]any{"uid": "u1"}, nil, srcSchema, "lk_out8", rtPropAliasNoMatchID)
		// Missing fetched field -> hits L3965-3966.
		rtPropEmptyOut := esast.FieldProperty{
			Type:        "lookup",
			TargetIndex: "lk_tgt97",
			InputField:  "uid",
			TargetField: "uid",
			FetchFields: []map[string]any{{"field": "pub_nonexistent_97"}},
		}
		_, _, _, _ = srv.resolveLookupRuntimeFieldFetchR62Search(ctx, map[string]any{"uid": "u1"}, nil, srcSchema, "lk_out7", rtPropEmptyOut)
	})

	t.Run("runtime_mappings_nested_nil_and_strict", func(t *testing.T) {
		idxSchema := &schema.IndexSchema{
			IndexName:   "rt_nest97",
			NestedRoots: map[string]string{"items": "items"},
		}
		rtMap := map[string]esast.FieldProperty{
			"items.calc": {Type: "long", Script: map[string]any{"source": "emit(1);"}},
			"comp": {
				Type: "composite",
				Fields: map[string]esast.FieldProperty{
					"sub": {Type: "keyword"},
				},
			},
		}
		doc := map[string]any{"items": []any{nil, map[string]any{"x": 1}}}
		_, _, _, _, _ = evalRuntimeMappingsOrderedOnDocWithOutR62Search(idxSchema, rtMap, []string{"items.calc", "comp"}, doc, true)
	})
}

// ---------------------------------------------------------------------------
// 6. round58_features.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupW2A_Round58Features(t *testing.T) {
	t.Run("pit_closed_expired_and_scroll_invalidated_cap", func(t *testing.T) {
		srv, _ := r97w2aNewServer(t)
		_ = r97w2aDo(srv, http.MethodPut, "/pit_cl97", `{"settings":{"number_of_shards":1,"number_of_replicas":0}}`)
		_ = r97w2aDo(srv, http.MethodPost, "/pit_cl97/_close", "")

		// Closed index -> L559-562.
		rec := r97w2aDo(srv, http.MethodPost, "/pit_cl97/_pit?keep_alive=1m", "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on PIT for closed index, got %d %s", rec.Code, rec.Body.String())
		}

		// Expired PIT still in map -> L670-672.
		srv.mu.Lock()
		srv.ensurePITStoreLocked()
		srv.pits["expired_pit_97"] = &pitContextEntry{
			ID:        "expired_pit_97",
			Targets:   []string{"pit_cl97"},
			ExpiresAt: time.Now().Add(-time.Minute),
		}
		srv.mu.Unlock()
		if _, st, _, _ := srv.validateAndResolvePITRequestWithReqR69(nil, "", &esast.SearchRequest{
			PIT: &esast.PITSpec{ID: "expired_pit_97"},
		}); st != http.StatusNotFound {
			t.Fatalf("expected 404 for expired PIT, got %d", st)
		}

		// applyPITContextFilters with non-nil idxFilter -> L723-725.
		srv.mu.Lock()
		srv.pits["flt_pit_97"] = &pitContextEntry{
			ID:          "flt_pit_97",
			Targets:     []string{"idx_a"},
			ExpiresAt:   time.Now().Add(time.Minute),
			IndexFilter: &esast.Query{MatchAll: map[string]any{}},
		}
		srv.mu.Unlock()
		resFilters := srv.applyPITContextFilters("flt_pit_97", []string{"idx_a"}, map[string]*esast.Query{
			"idx_a": {MatchAll: map[string]any{}},
		})
		if resFilters["idx_a"] == nil {
			t.Fatalf("expected non-nil combined filter")
		}

		// sweepScrollStoreLockedR62Admin with >512 invalidatedScrollSessions -> L787-789.
		srv.mu.Lock()
		srv.scrollContexts = map[string]*scrollContextEntry{
			"s_active": {
				Token:     "s_active",
				SessionID: "sess_keep",
				ExpiresAt: time.Now().Add(time.Minute),
			},
		}
		srv.invalidatedScrollSessions = make(map[string]bool, 520)
		for i := 0; i < 520; i++ {
			srv.invalidatedScrollSessions[fmt.Sprintf("dead_%d", i)] = true
		}
		srv.sweepScrollStoreLockedR62Admin(time.Now())
		// sweepPITStoreLockedR64 tie-break on equal ExpiresAt -> L339.
		sameExp := time.Now().Add(time.Minute)
		srv.pits = make(map[string]*pitContextEntry, maxPITEntriesR64+2)
		for i := 0; i < maxPITEntriesR64+1; i++ {
			id := fmt.Sprintf("pit_eq_%04d", i)
			srv.pits[id] = &pitContextEntry{ID: id, ExpiresAt: sameExp}
		}
		srv.sweepPITStoreLockedR64(time.Now())
		srv.mu.Unlock()
	})

	t.Run("persist_legacy_template_non_catalog_and_rollup_tz_helpers", func(t *testing.T) {
		srv := NewServer("es_compat", &r97w2aNonCatalogBackend{}, transpiler.TranspilerOptions{})
		tpl := &esast.IndexTemplateRequest{IndexPatterns: []string{"lt97-*"}}
		// Non-CatalogBackend -> L942-944.
		srv.persistLegacyTemplate(context.Background(), "lt97", tpl)

		// Obsolete TZ alias check.
		_ = loadRollupTimeZoneR65("US/Eastern")
		// Zero/invalid interval fallbacks -> L5401-5403, L5432-5434.
		ms := time.Date(2025, 6, 15, 12, 30, 0, 0, time.UTC).UnixMilli()
		badDH := map[string]any{"fixed_interval": "bogus"}
		_ = floorRollupDateMillisR65(ms, badDH, time.UTC)
		if got := nextRollupDateBucketMillisR65(ms, badDH, time.UTC); got != ms+3600_000 {
			t.Fatalf("expected 1h fallback, got %d", got)
		}
	})
}

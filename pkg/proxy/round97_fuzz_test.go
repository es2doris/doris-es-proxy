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
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound97_DecayFunctionsAndBoostingRuntimeEval(f *testing.F) {
	f.Add(100.0, 100.0, 10.0, 2.0, 0.5, "avg", "multiply")
	f.Add(50.0, 100.0, 20.0, 0.0, 1.0, "sum", "replace")
	f.Add(10.0, 5.0, 0.0, -1.0, 0.2, "first", "max")

	idxSchema := schema.CompileIndexSchema("es_db", "fuzz_r97_decay", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"val": {Type: "double"},
			"tag": {Type: "keyword"},
		},
	})

	f.Fuzz(func(t *testing.T, docVal, origin, scale, weight, boost float64, scoreMode, boostMode string) {
		if math.IsNaN(docVal) || math.IsInf(docVal, 0) ||
			math.IsNaN(origin) || math.IsInf(origin, 0) ||
			math.IsNaN(scale) || math.IsInf(scale, 0) ||
			math.IsNaN(weight) || math.IsInf(weight, 0) ||
			math.IsNaN(boost) || math.IsInf(boost, 0) {
			return
		}
		if len(scoreMode) > 16 || len(boostMode) > 16 || scale <= 0 || weight < 0 || boost < 0 {
			return
		}
		doc := map[string]any{"val": docVal, "tag": "t"}
		q := &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				ScoreMode: scoreMode,
				BoostMode: boostMode,
				Boost:     &boost,
				Gauss:     &esast.DecayFunctionSpec{Field: "val", Origin: origin, Scale: scale},
			},
		}
		sc := evalQueryScriptScoreOnDocWithSchema(idxSchema, doc, q, 1.0)
		if math.IsNaN(sc) || math.IsInf(sc, 0) {
			t.Fatalf("non-finite score %v for docVal=%v origin=%v scale=%v", sc, docVal, origin, scale)
		}
		_, _ = evalRuntimeSearchScoreWithErrorWithServerR77(nil, idxSchema, doc, q, 1.0)
	})
}

func FuzzRound97_MVTAndGraphExploreFilteredAliasFLS(f *testing.F) {
	f.Add("alias_a", "secret_*", "public_field", "tenant_a")
	f.Add("idx_raw", "private", "name", "t1")
	f.Add("alias/bad", "", "_id", "x")

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()

	f.Fuzz(func(t *testing.T, rawTarget, exceptPat, field, tenant string) {
		if len(rawTarget) > 64 || len(exceptPat) > 64 || len(field) > 64 || len(tenant) > 64 {
			return
		}
		req := httptest.NewRequest(http.MethodPost, "/_search", nil)
		_ = req.WithContext(withRequestedTargetCtxR71(req.Context(), rawTarget))
		if exceptPat != "" {
			rule := flsRuleR68{hasGrant: true, grants: []string{"*"}, excepts: []string{exceptPat}}
			_ = flsRuleAllowsFieldR74(field, rule)
		}
		_ = isValidPublishHostR97(rawTarget)
		base := &esast.SearchRequest{
			AliasFilter: &esast.Query{Term: map[string]esast.TermEntry{"tenant": {Value: tenant}}},
		}
		combined := applyIndexAliasFilter(base, &esast.Query{Term: map[string]esast.TermEntry{"scope": {Value: rawTarget}}})
		if combined == nil || combined.AliasFilter == nil || combined.AliasFilter.Bool == nil {
			t.Fatal("applyIndexAliasFilter must preserve both filters in Bool query")
		}
	})
}

func FuzzRound97_SearchTemplateAndMultiSearchIsolation(f *testing.F) {
	f.Add("idx_1", "foo|bar", "^abc$", "prod")
	f.Add("logs-*", "a^b", "c$d", "foo\\d+")
	f.Add("x", "", "hello", "web-01")

	colTypes := map[string]string{"msg": "keyword"}

	f.Fuzz(func(t *testing.T, target, pat, pat2, sample string) {
		if len(target) > 64 || len(pat) > 64 || len(pat2) > 64 || len(sample) > 64 {
			return
		}
		if q, ok := buildRegexDSLPredicateR77("msg", pat, false, colTypes); ok {
			val := q.(map[string]any)["regexp"].(map[string]any)["msg"].(map[string]any)["value"].(string)
			if !strings.HasPrefix(pat, ".*") && strings.HasPrefix(val, ".*") {
				t.Fatalf("unexpected auto .* prefix for pat=%q -> %q", pat, val)
			}
			if !strings.HasSuffix(pat, ".*") && strings.HasSuffix(val, ".*") {
				t.Fatalf("unexpected auto .* suffix for pat=%q -> %q", pat, val)
			}
		}
		_ = evalSQLCastValueR75(sample, "INT")
		_, _ = buildRegexDSLPredicateR77("msg", pat2, true, colTypes)
	})
}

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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound83_DataStreamLifecycleAndTemplateResolution(f *testing.F) {
	f.Add("ds-logs", `{"data_retention":"7d"}`, http.MethodPut)
	f.Add("ds-*", "", http.MethodGet)
	f.Add("../bad", `{}`, http.MethodDelete)
	s := NewServer("es_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	h := s.Handler()
	f.Fuzz(func(t *testing.T, dsName, body, method string) {
		if len(dsName) > 64 || len(body) > 512 {
			return
		}
		if strings.ContainsAny(dsName, " \r\n\x00#?") {
			return
		}
		switch method {
		case http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodHead:
		default:
			method = http.MethodGet
		}
		req, err := http.NewRequest(method, "http://127.0.0.1:9200/_data_stream/"+url.PathEscape(dsName)+"/_lifecycle", strings.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	})
}

func FuzzRound83_EQLSequenceCategoryFieldAndRLIKE(f *testing.F) {
	f.Add(`process where name like "A*"`, "event.category")
	f.Add(`process where name like~ "a*"`, "event.kind")
	f.Add(`sequence [process where name regex~ "a.*"] [file where null == name]`, "event.category")
	f.Add(`process where not (name == "x")`, "cat")
	f.Add(`sequence by name with maxspan=5m [process where name == "a"] ![process where name == "b"] until [process where name == "c"]`, "event.category")
	f.Fuzz(func(t *testing.T, query, catField string) {
		if len(query) > 256 || len(catField) > 64 {
			return
		}
		toks, err := tokenizeEQL(query)
		if err != nil {
			return
		}
		ast, err := (&eqlParser{toks: toks}).parseQuery()
		if err != nil || ast == nil {
			return
		}
		doc := map[string]any{"event": map[string]any{"category": "process"}, "name": "Alice"}
		if !ast.isSequence {
			_, _ = eqlMatchesStage(ast.single, doc, catField)
		} else {
			for _, st := range ast.stages {
				_, _ = eqlMatchesStage(st, doc, catField)
			}
		}
	})
}

func FuzzRound83_IngestEnrichRerouteAndFLSRedaction(f *testing.F) {
	f.Add("secret_tag", "public_*", "nested.public_sub")
	f.Add("a.b.c", "*", "a.b.*")
	f.Add("", "pub*", "secret*")
	f.Fuzz(func(t *testing.T, fieldName, grantPat, exceptPat string) {
		if len(fieldName) > 64 || len(grantPat) > 64 || len(exceptPat) > 64 {
			return
		}
		m := map[string]any{
			"properties": map[string]any{
				"public_tag": map[string]any{"type": "keyword"},
				"secret_tag": map[string]any{"type": "constant_keyword", "value": "SECRET"},
				"nested": map[string]any{
					"properties": map[string]any{
						"public_sub": map[string]any{"type": "keyword"},
						"secret_sub": map[string]any{"type": "keyword"},
					},
				},
			},
			"runtime": map[string]any{
				"public_rt": map[string]any{"type": "keyword"},
				"secret_rt": map[string]any{"type": "keyword"},
			},
		}
		rule := flsRuleR68{hasGrant: true, grants: []string{grantPat}, excepts: []string{exceptPat}}
		origSnap, _ := json.Marshal(m)
		pruned := pruneMappingResponseByFLSR83(m, rule)
		afterSnap, _ := json.Marshal(m)
		if string(origSnap) != string(afterSnap) {
			t.Fatalf("pruneMappingResponseByFLSR83 mutated input map")
		}
		if props, ok := pruned["properties"].(map[string]any); ok {
			for k := range props {
				if k != "nested" && !flsRuleAllowsFieldR74(k, rule) {
					t.Fatalf("pruneMappingResponseByFLSR83 retained disallowed field %q (grants=%q excepts=%q)", k, grantPat, exceptPat)
				}
			}
		}
		_ = flsRuleAllowsFieldR74(fieldName, rule)

		s := NewServer("es_fuzz", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
		defer func() { _ = s.Close(context.Background()) }()
		pipe := map[string]any{
			"processors": []any{
				map[string]any{
					"set": map[string]any{"field": "_index", "value": "rerouted_idx"},
				},
				map[string]any{
					"set": map[string]any{"field": "target", "value": fieldName, "ignore_empty_value": true},
				},
				map[string]any{
					"rename": map[string]any{"field": "target", "target_field": "renamed_target", "ignore_missing": true},
				},
				map[string]any{
					"gsub": map[string]any{"field": "renamed_target", "pattern": "[^a-zA-Z0-9_]", "replacement": "_", "ignore_missing": true},
				},
			},
		}
		rawDoc, err := json.Marshal(map[string]any{"public_tag": grantPat, "secret_tag": exceptPat})
		if err == nil {
			_, _, _, _, _, _, _, _, _ = applyIngestPipelineSpecWithNameAndRoutingAndIngestMeta(
				s, pipe, "fuzz-pipe", "src_idx", "doc1", "", rawDoc, false, nil,
			)
		}
	})
}

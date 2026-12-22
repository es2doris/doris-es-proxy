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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func FuzzRound72FrequentItemSetsAndLTRDepthBounds(f *testing.F) {
	f.Add(`{"field":"tags","include":"[a-z]+","exclude":"skip.*"}`, uint8(12), float64(0.5))
	f.Add(`{"field":"tags","include":"(((((a+)+)+)+)+)"}`, uint8(45), float64(0.01))

	f.Fuzz(func(t *testing.T, fieldSpecJSON string, treeDepth uint8, minSup float64) {
		var fs esast.FrequentItemSetsFieldSpec
		_ = json.Unmarshal([]byte(fieldSpecJSON), &fs)
		if minSup <= 0 || minSup > 1 || minSup != minSup {
			minSup = 0.25
		}
		docs := []runtimeMatchedDoc{
			{doc: map[string]any{"tags": []any{"alpha", "beta"}}},
			{doc: map[string]any{"tags": []any{"alpha", "gamma"}}},
		}
		var out []AggRow
		emitRuntimeFrequentItemSetsAggRowsR71("fis", "", esast.AggSpec{
			FrequentItemSets: &esast.FrequentItemSetsAggSpec{
				Fields:         []esast.FrequentItemSetsFieldSpec{fs},
				MinimumSupport: &minSup,
			},
		}, docs, &out, nil)

		depth := int(treeDepth % 48)
		node := map[string]any{"tree": map[string]any{"feature_names": []any{}, "tree_structure": []any{map[string]any{"node_index": 0, "leaf_value": 1.0}}}}
		for range depth {
			node = map[string]any{"ensemble": map[string]any{"trained_models": []any{node}}}
		}
		_ = evaluateTrainedModelTreeOrEnsembleR71(node, nil)
	})
}

func FuzzRound72SQLTranslateAndMSearchRBAC(f *testing.F) {
	f.Add("SELECT * FROM restricted_idx WHERE k = 'a'", "restricted_idx")
	f.Add("SELECT k FROM allowed_idx", "*")

	f.Fuzz(func(t *testing.T, sqlQuery, targetIdx string) {
		if len(sqlQuery) > 1024 || len(targetIdx) > 128 || strings.ContainsAny(targetIdx, "\r\n\x00") {
			return
		}
		mb := NewMemoryBackend(false)
		s := NewServer("es_fuzz_r72", mb, transpiler.TranspilerOptions{})
		defer func() { _ = s.Close(context.Background()) }()
		s.mu.Lock()
		s.securityUsers["fuzz_u"] = map[string]any{
			"username": "fuzz_u",
			"roles":    []string{"reader"},
			"enabled":  true,
		}
		s.securityRoles["reader"] = map[string]any{
			"indices": []any{map[string]any{"names": []any{"allowed_idx"}, "privileges": []any{"read"}}},
		}
		s.mu.Unlock()
		h := s.Handler()
		sqlBody, _ := json.Marshal(map[string]any{"query": sqlQuery})
		sqlReq := syntheticRequestWithPrincipalR72(t.Context(), http.MethodPost, "/_sql/translate", &securityPrincipalR67{
			username: "fuzz_u",
			roles:    []string{"reader"},
		})
		sqlReq.Body = http.NoBody
		if len(sqlBody) > 0 {
			sqlReq = httptest.NewRequest(http.MethodPost, "/_sql/translate", bytes.NewReader(sqlBody)).WithContext(sqlReq.Context())
			sqlReq.Header.Set("Content-Type", "application/json")
		}
		sqlRec := httptest.NewRecorder()
		h.ServeHTTP(sqlRec, sqlReq)
		if sqlRec.Code >= 500 {
			t.Fatalf("unexpected 5xx on /_sql/translate for %q: %d %s", sqlQuery, sqlRec.Code, sqlRec.Body.String())
		}

		hdr, _ := json.Marshal(map[string]any{"index": targetIdx})
		ndjson := append(hdr, []byte("\n{\"query\":{\"match_all\":{}}}\n")...)
		msReq := httptest.NewRequest(http.MethodPost, "/_msearch", bytes.NewReader(ndjson)).WithContext(sqlReq.Context())
		msReq.Header.Set("Content-Type", "application/x-ndjson")
		msRec := httptest.NewRecorder()
		h.ServeHTTP(msRec, msReq)
		if msRec.Code >= 500 {
			t.Fatalf("unexpected 5xx on /_msearch for %q: %d %s", targetIdx, msRec.Code, msRec.Body.String())
		}
		if strings.TrimSpace(targetIdx) == "restricted_idx" && msRec.Code == http.StatusOK {
			var msOut struct {
				Responses []map[string]any `json:"responses"`
			}
			if err := json.Unmarshal(msRec.Body.Bytes(), &msOut); err == nil && len(msOut.Responses) == 1 {
				if hits, ok := msOut.Responses[0]["hits"].(map[string]any); ok && hits != nil {
					t.Fatalf("restricted_idx leaked hits in /_msearch: %s", msRec.Body.String())
				}
			}
		}
	})
}

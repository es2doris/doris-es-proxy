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
		if len(sqlQuery) > 1024 || len(targetIdx) > 128 {
			return
		}
		mb := NewMemoryBackend(false)
		s := NewServer("es_fuzz_r72", mb, transpiler.TranspilerOptions{})
		defer func() { _ = s.Close(context.Background()) }()
		s.mu.Lock()
		s.securityRoles["reader"] = map[string]any{
			"indices": []any{map[string]any{"names": []any{"allowed_idx"}, "privileges": []any{"read"}}},
		}
		s.mu.Unlock()
		req := syntheticRequestWithPrincipalR72(t.Context(), http.MethodPost, "/_sql/translate", &securityPrincipalR67{
			username: "fuzz_u",
			roles:    []string{"reader"},
		})
		if req != nil {
			targets := s.resolveTargetIndices(targetIdx)
			_, _, _, _ = s.filterAuthorizedTargetsStatusR68(req, targetIdx, targets, []string{"read", "manage", "all"})
		}
	})
}

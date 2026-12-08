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
	"net/http"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound71MLSearchAndAggsHelpers(t *testing.T) {
	t.Parallel()
	// 1. bucket_correlation: length mismatch + valid correlation
	bcSpec := &esast.BucketCorrelationAggSpec{
		BucketsPath: "ranged_cost>_count",
		Function: map[string]any{
			"count_correlation": map[string]any{
				"indicator": map[string]any{
					"expectations": []any{3.0, 4.0, 2.0},
					"doc_count":    9.0,
				},
			},
		},
	}
	resOK := evalBucketCorrelationObjR71(bcSpec, []float64{3, 1, 2})
	if v, ok := toFloat64(resOK["value"]); !ok || v == 0 {
		t.Fatalf("expected non-zero correlation value, got %+v", resOK)
	}
	resErr := evalBucketCorrelationObjR71(bcSpec, []float64{3, 1, 2, 0})
	if msg, _ := resErr["_ml_error"].(string); !strings.Contains(msg, "indicator.expectations [3] and number of buckets [4]") {
		t.Fatalf("expected mismatch error, got %+v", resErr)
	}

	// 2. bucket_count_ks_test: alternatives filtering & fractions
	ksRes := evalBucketCountKSTestObjR71(&esast.BucketCountKSTestAggSpec{
		BucketsPath: "ranged_cost>_count",
		Alternative: []string{"less"},
	}, []float64{3, 1, 2})
	if _, hasLess := ksRes["less"]; !hasLess {
		t.Fatalf("expected less key in ks result: %+v", ksRes)
	}
	if _, hasGreater := ksRes["greater"]; hasGreater {
		t.Fatalf("did not expect greater key when alternative=[less]: %+v", ksRes)
	}

	// 3. change_point: <22 -> indeterminable; constant -> non_change_point; step -> trend_change
	cpSmall := evalChangePointObjR71([]float64{1, 2, 3})
	if _, ok := cpSmall["type"].(map[string]any)["indeterminable"]; !ok {
		t.Fatalf("expected indeterminable for <22 buckets, got %+v", cpSmall)
	}
	unchanged := make([]float64, 24)
	changed := make([]float64, 24)
	for i := range unchanged {
		unchanged[i] = 600
		if i < 6 {
			changed[i] = 200
		} else {
			changed[i] = 600
		}
	}
	cpFlat := evalChangePointObjR71(unchanged)
	if _, ok := cpFlat["type"].(map[string]any)["non_change_point"]; !ok {
		t.Fatalf("expected non_change_point for flat series, got %+v", cpFlat)
	}
	if pv, ok := extractChangePointPValueFromMapR71(cpFlat); !ok || pv != 1.0 {
		t.Fatalf("expected p_value 1.0 for non_change_point, got %v (%v)", pv, ok)
	}
	cpTrend := evalChangePointObjR71(changed)
	if pv, ok := extractChangePointPValueFromMapR71(cpTrend); !ok || pv >= 0.05 {
		t.Fatalf("expected significant p_value < 0.05 for step change, got %v (%v)", pv, cpTrend)
	}

	// 4. categorize_text: default vs similarity_threshold=11
	ctDocs := []runtimeMatchedDoc{
		{doc: map[string]any{"text": "Node 2 stopping"}},
		{doc: map[string]any{"text": "Node 2 starting"}},
		{doc: map[string]any{"text": "Node 4 stopping"}},
		{doc: map[string]any{"text": "Node 5 stopping"}},
		{doc: map[string]any{"text": "User Foo logging on"}},
		{doc: map[string]any{"text": "User Foo logging on"}},
		{doc: map[string]any{"text": "User Foo logging off"}},
	}
	var ctRowsDefault []AggRow
	emitRuntimeCategorizeTextAggRowsR71("categories", "", esast.AggSpec{
		CategorizeText: &esast.CategorizeTextAggSpec{Field: "text"},
	}, ctDocs, &ctRowsDefault, nil)
	if len(ctRowsDefault) != 4 || ctRowsDefault[0].DocCount != 3 || !strings.HasPrefix(ctRowsDefault[0].BucketKey, "Node stopping\x00") {
		t.Fatalf("unexpected default categorize_text rows: %+v", ctRowsDefault)
	}
	var ctRows11 []AggRow
	th11 := 11
	sz10 := 10
	emitRuntimeCategorizeTextAggRowsR71("categories", "", esast.AggSpec{
		CategorizeText: &esast.CategorizeTextAggSpec{Field: "text", Size: &sz10, SimilarityThreshold: &th11},
	}, ctDocs, &ctRows11, nil)
	if len(ctRows11) != 2 || ctRows11[0].DocCount != 4 || ctRows11[1].DocCount != 3 {
		t.Fatalf("unexpected threshold=11 categorize_text rows: %+v", ctRows11)
	}

	// 5. frequent_item_sets + flattened dotted path + profile
	fisDocs := []runtimeMatchedDoc{
		{doc: map[string]any{"data": map[string]any{"features": []any{"a", "b", "c"}, "err": "e1"}}},
		{doc: map[string]any{"data": map[string]any{"features": []any{"a", "b", "d"}, "err": "e1"}}},
		{doc: map[string]any{"data": map[string]any{"features": []any{"a", "b"}, "err": "e2"}}},
	}
	var fisRows []AggRow
	minSz, minSup := 3, 0.5
	emitRuntimeFrequentItemSetsAggRowsR71("fi", "", esast.AggSpec{
		FrequentItemSets: &esast.FrequentItemSetsAggSpec{
			MinimumSetSize: &minSz,
			MinimumSupport: &minSup,
			Fields: []esast.FrequentItemSetsFieldSpec{
				{Field: "data.features"},
				{Field: "data.err"},
			},
		},
	}, fisDocs, &fisRows, nil)
	bucketCnt := 0
	for _, r := range fisRows {
		if r.AggName == "fi" {
			bucketCnt++
		}
	}
	if bucketCnt != 1 || fisRows[len(fisRows)-1].DocCount != 2 {
		t.Fatalf("unexpected frequent_item_sets rows: %+v", fisRows)
	}

	// 6. trained model tree ensemble evaluation
	tmDef := map[string]any{
		"ensemble": map[string]any{
			"target_type": "regression",
			"trained_models": []any{
				map[string]any{
					"tree": map[string]any{
						"feature_names": []any{"cost"},
						"tree_structure": []any{
							map[string]any{"node_index": 0, "split_feature": 0, "threshold": 400, "decision_type": "lte", "default_left": true, "left_child": 1, "right_child": 2},
							map[string]any{"node_index": 1, "leaf_value": 5.0},
							map[string]any{"node_index": 2, "leaf_value": 2.0},
						},
					},
				},
				map[string]any{
					"tree": map[string]any{
						"feature_names": []any{"type_tv"},
						"tree_structure": []any{
							map[string]any{"node_index": 0, "split_feature": 0, "threshold": 1, "decision_type": "lt", "default_left": true, "left_child": 1, "right_child": 2},
							map[string]any{"node_index": 1, "leaf_value": 1.0},
							map[string]any{"node_index": 2, "leaf_value": 12.0},
						},
					},
				},
			},
		},
	}
	if sc := evaluateTrainedModelTreeOrEnsembleR71(tmDef, map[string]float64{"cost": 300, "type_tv": 1}); sc != 17.0 {
		t.Fatalf("expected ensemble score 17.0, got %v", sc)
	}

	// 7. trained model sparse embedding & weighted_tokens JSON array parsing
	svMap := computeTrainedModelSparseEmbeddingR71(map[string]any{
		"inference_config": map[string]any{"text_expansion": map[string]any{}},
		"_vocabulary":      []any{"[PAD]", "octopus", "comforter", "smells"},
	}, "octopus comforter smells")
	if svMap["octopus"] != 1.0 || svMap["comforter"] != 1.0 || svMap["smells"] != 1.0 {
		t.Fatalf("unexpected trained model sparse embedding: %+v", svMap)
	}
	var wtQuery esast.Query
	if err := json.Unmarshal([]byte(`{"weighted_tokens":{"ml.tokens":{"tokens":[{"the":1.0},{"octopus":1.0},{"the":1.0}],"_name":"wt1"}}}`), &wtQuery); err != nil {
		t.Fatalf("failed to unmarshal weighted_tokens array syntax: %v", err)
	}
	if wtQuery.SparseVector == nil || wtQuery.SparseVector.QueryKind != "weighted_tokens" || wtQuery.Name != "wt1" {
		t.Fatalf("unexpected weighted_tokens AST: %+v", wtQuery.SparseVector)
	}
	if !evalSparseVectorQueryMatchesDocR71(&schema.IndexSchema{}, map[string]any{
		"ml": map[string]any{"tokens": map[string]any{"octopus": 2.0}},
	}, wtQuery.SparseVector) {
		t.Fatal("expected evalSparseVectorQueryMatchesDocR71 to match nested ml.tokens")
	}
}

func TestRound71SparsePruningE2EDebug(t *testing.T) {
	t.Parallel()
	srv := newRound65Server("8.15.5")
	h := srv.Handler()
	createBody := `{"settings":{"number_of_shards":1},"mappings":{"properties":{"source_text":{"type":"keyword"},"ml.tokens":{"type":"sparse_vector"}}}}`
	rec := doRound65Req(t, h, http.MethodPut, "/index-with-sparse-vector", createBody, nil)
	if rec.Code >= 300 {
		t.Fatalf("create failed: %d %s", rec.Code, rec.Body.String())
	}
	docs := []struct {
		id, body string
	}{
		{"1", `{"source_text":"my words comforter","ml.tokens":{"my":0.5,"words":1.0,"comforter":2.0}}`},
		{"2", `{"source_text":"the machine is leaking","ml.tokens":{"the":0.5,"machine":1.0,"is":0.5,"leaking":1.0}}`},
		{"3", `{"source_text":"these are my words","ml.tokens":{"these":0.5,"are":0.5,"my":0.5,"words":1.0}}`},
		{"4", `{"source_text":"the octopus comforter smells","ml.tokens":{"the":0.5,"octopus":2.0,"comforter":2.0,"smells":1.0}}`},
		{"5", `{"source_text":"the octopus comforter is leaking","ml.tokens":{"the":0.5,"octopus":2.0,"comforter":2.0,"is":0.5,"leaking":1.0}}`},
		{"6", `{"source_text":"washing machine smells","ml.tokens":{"washing":1.0,"machine":1.0,"smells":1.0}}`},
	}
	for _, d := range docs {
		rec = doRound65Req(t, h, http.MethodPut, "/index-with-sparse-vector/_doc/"+d.id, d.body, nil)
		if rec.Code >= 300 {
			t.Fatalf("index doc %s failed: %d %s", d.id, rec.Code, rec.Body.String())
		}
	}
	_ = doRound65Req(t, h, http.MethodPost, "/index-with-sparse-vector/_refresh", "", nil)

	q1 := `{"query":{"sparse_vector":{"field":"ml.tokens","query_vector":{"the":0.5,"comforter":2.0,"smells":1.0,"bad":1.0},"prune":true,"pruning_config":{"tokens_freq_ratio_threshold":1,"tokens_weight_threshold":0.9,"only_score_pruned_tokens":false}}}}`
	r1 := doRound65Req(t, h, http.MethodPost, "/index-with-sparse-vector/_search", q1, nil)
	if r1.Code != http.StatusOK {
		t.Fatalf("Q1 failed: %d %s", r1.Code, r1.Body.String())
	}
	var m1 map[string]any
	if err := json.Unmarshal(r1.Body.Bytes(), &m1); err != nil {
		t.Fatalf("unmarshal Q1: %v", err)
	}
	if tot, _ := m1["hits"].(map[string]any)["total"].(map[string]any)["value"].(float64); tot != 3 {
		t.Fatalf("expected Q1 total=3, got %v body=%s", tot, r1.Body.String())
	}
	q2 := `{"query":{"sparse_vector":{"field":"ml.tokens","query_vector":{"the":0.5,"comforter":2.0,"smells":1.0,"bad":1.0},"prune":true,"pruning_config":{"tokens_freq_ratio_threshold":1,"tokens_weight_threshold":0.4,"only_score_pruned_tokens":true}}}}`
	r2 := doRound65Req(t, h, http.MethodPost, "/index-with-sparse-vector/_search", q2, nil)
	if r2.Code != http.StatusOK {
		t.Fatalf("Q2 failed: %d %s", r2.Code, r2.Body.String())
	}
	var m2 map[string]any
	if err := json.Unmarshal(r2.Body.Bytes(), &m2); err != nil {
		t.Fatalf("unmarshal Q2: %v", err)
	}
	if tot, _ := m2["hits"].(map[string]any)["total"].(map[string]any)["value"].(float64); tot != 3 {
		t.Fatalf("expected Q2 total=3, got %v body=%s", tot, r2.Body.String())
	}

	// Verify p_value exact G-test score on (11, 14, 14, 21) and (11, 14, 3, 7).
	pv1 := computePValueSignificanceScoreR71(11, 14, 14, 21, true)
	pv2 := computePValueSignificanceScoreR71(11, 14, 3, 7, false)
	if pv1 < 1.957507 || pv1 > 1.957509 || pv2 < 1.957507 || pv2 > 1.957509 {
		t.Fatalf("unexpected p_value score: pv1=%v pv2=%v", pv1, pv2)
	}
}

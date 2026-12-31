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

package transpiler

import (
	"math"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func FuzzRound97_IntervalsRuleAndVectorScoreEvaluator(f *testing.F) {
	f.Add("quick brown fox jumps", "quick", "fox", 2, true, float64(1.0), float64(2.0), "cosine", "float")
	f.Add("alpha beta gamma delta", "alpha", "delta", 0, false, float64(0.0), float64(1.0), "dot_product", "float")
	f.Add("", "a", "b", 1, true, float64(-3.0), float64(4.0), "l2_norm", "byte")
	f.Add("foo bar baz foo", "foo", "baz", -1, false, float64(5.0), float64(0.0), "max_inner_product", "bit")

	f.Fuzz(func(t *testing.T, text, termA, termB string, maxGaps int, ordered bool, v1, v2 float64, metric, elemType string) {
		if len(text) > 512 {
			text = text[:512]
		}
		if len(termA) > 64 {
			termA = termA[:64]
		}
		if len(termB) > 64 {
			termB = termB[:64]
		}
		if maxGaps < -2 || maxGaps > 10 {
			maxGaps = 2
		}

		mg := maxGaps
		rule := &esast.IntervalsRule{
			AllOf: &esast.IntervalsAllOf{
				Ordered: ordered,
				MaxGaps: &mg,
				Intervals: []esast.IntervalsRule{
					{Match: &esast.IntervalsMatch{Query: termA}},
					{Match: &esast.IntervalsMatch{Query: termB}},
				},
			},
		}
		spans, _, err := EvaluateIntervalsRule(rule, text, "standard", nil)
		if err == nil {
			for _, sp := range spans {
				if sp.Start < 0 || sp.End < sp.Start {
					t.Fatalf("invalid interval span %+v for text=%q", sp, text)
				}
			}
			_ = ScoreIntervalsSpans(spans, 1.5)
		}

		if math.IsNaN(v1) || math.IsInf(v1, 0) {
			v1 = 0
		}
		if math.IsNaN(v2) || math.IsInf(v2, 0) {
			v2 = 0
		}
		score, ok := ComputeESVectorScore([]float64{v1, v2}, []float64{v2, v1}, metric, elemType)
		if ok && (math.IsNaN(score) || math.IsInf(score, 0)) {
			t.Fatalf("non-finite vector score %v for metric=%q elemType=%q (%v,%v)", score, metric, elemType, v1, v2)
		}
	})
}

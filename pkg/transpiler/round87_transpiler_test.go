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
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

// TestRound87_NativeDorisScoreGuards verifies Round 87 P1-1 fixes in
// QueryCanUseNativeDorisScoreR86.
func TestRound87_NativeDorisScoreGuards(t *testing.T) {
	t.Parallel()

	baseMatch := &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello"}}}

	// 1. AliasFilter containing fulltext match disables native Doris score.
	reqAF := &esast.SearchRequest{
		Query:       baseMatch,
		AliasFilter: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "secret"}}},
	}
	if QueryCanUseNativeDorisScoreR86(reqAF) {
		t.Fatalf("expected AliasFilter fulltext match to disable native Doris score")
	}

	// 2. Explicit boost: 0 on match disables native Doris score.
	reqB0 := &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"body": {Query: "hello", Boost: 0, HasBoost: true}}},
	}
	if QueryCanUseNativeDorisScoreR86(reqB0) {
		t.Fatalf("expected explicit match boost:0 to disable native Doris score")
	}

	// 3. Intervals and Span* disable native Doris score.
	reqSpan := &esast.SearchRequest{
		Query: &esast.Query{SpanTerm: map[string]esast.TermEntry{"body": {Value: "hello"}}},
	}
	if QueryCanUseNativeDorisScoreR86(reqSpan) {
		t.Fatalf("expected span_term to disable native Doris score")
	}
	reqBoolSpan := &esast.SearchRequest{
		Query: &esast.Query{Bool: &esast.BoolQuery{
			Must:   []esast.Query{*baseMatch},
			Filter: []esast.Query{{Intervals: map[string]esast.IntervalsRule{"body": {}}}},
		}},
	}
	if QueryCanUseNativeDorisScoreR86(reqBoolSpan) {
		t.Fatalf("expected intervals in bool.filter to disable native Doris score")
	}

	// 4. Explicit minimum_should_match: 0 disables native Doris score.
	reqMSM0 := &esast.SearchRequest{
		Query: &esast.Query{Bool: &esast.BoolQuery{
			Must:               []esast.Query{*baseMatch},
			Should:             []esast.Query{*baseMatch},
			MinimumShouldMatch: 0,
		}},
	}
	if QueryCanUseNativeDorisScoreR86(reqMSM0) {
		t.Fatalf("expected minimum_should_match:0 with should clause to disable native Doris score")
	}
}

// TestRound87_IPPrefixAndAutoPartitionUTC verifies Round 87 P1-4 (IPv4-only
// ip_prefix guard + TRY_CAST) and P1-6 (UTC-invariant TIMESTAMPDIFF).
func TestRound87_IPPrefixAndAutoPartitionUTC(t *testing.T) {
	t.Parallel()

	keySQL, _, validCond := buildIPPrefixBucketKeySQL("`f__ip`", &esast.IPPrefixAggSpec{PrefixLength: 24, IsIPv6: false})
	if !strings.Contains(validCond, "IS NOT NULL") {
		t.Fatalf("expected non-null check in validCondSQL, got %s", validCond)
	}
	if !strings.Contains(keySQL, "TRY_CAST(CONV(") || strings.Contains(keySQL, " CAST(CONV(") {
		t.Fatalf("expected TRY_CAST(CONV(...)) in ip_prefix keySQL, got %s", keySQL)
	}

	maskSQL, ok := BuildIPv6PrefixMaskWhereSQL("`f__ip`", "2001:db8::/32")
	if !ok || !strings.Contains(maskSQL, "TRY_CAST(CONV(") {
		t.Fatalf("expected TRY_CAST(CONV(...)) in BuildIPv6PrefixMaskWhereSQL, got %s (ok=%v)", maskSQL, ok)
	}

	sc := schema.CompileIndexSchema("es_compat", "r87_ap", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"ts": {Type: "date"}},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})
	expr := tr.autoPartitionEpochScaledSQLExpr("ts", sc.Fields["ts"], 1)
	if !strings.Contains(expr, "TIMESTAMPDIFF(SECOND, '1970-01-01 00:00:00'") || strings.Contains(expr, "UNIX_TIMESTAMP(") {
		t.Fatalf("expected UTC-invariant TIMESTAMPDIFF without UNIX_TIMESTAMP, got %s", expr)
	}
}

// TestRound87_SubAggCompositeDescAndAfter verifies Round 87 P1-5.
func TestRound87_SubAggCompositeDescAndAfter(t *testing.T) {
	t.Parallel()

	sc := schema.CompileIndexSchema("es_compat", "r87_subc", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"env": {Type: "keyword"},
			"day": {Type: "keyword"},
		},
	})
	tr := NewTranspiler(sc, TranspilerOptions{})
	req := &esast.SearchRequest{
		Size: new(int),
		Aggs: map[string]esast.AggSpec{
			"flt": {
				Filter: &esast.Query{MatchAll: map[string]any{}},
				Aggs: map[string]esast.AggSpec{
					"comp": {
						Composite: &esast.CompositeAggSpec{
							Size: 5,
							Sources: []map[string]esast.AggSpec{
								{"d": {Terms: &esast.TermsAggSpec{Field: "day", Order: "desc"}}},
							},
							After: map[string]any{"d": "2026-01-10"},
						},
					},
				},
			},
		},
	}
	plan, err := tr.BuildSearchPlan(req)
	if err != nil {
		t.Fatalf("BuildSearchPlan failed: %v", err)
	}
	if !strings.Contains(plan.AggsSQL, "DESC") || !strings.Contains(plan.AggsSQL, "2026-01-10") {
		t.Fatalf("expected sub-agg composite SQL to include DESC order and after cursor, got:\n%s", plan.AggsSQL)
	}
}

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
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
)

func TestRound74_Cov_SecurityFLSRewriteAndHelpers(t *testing.T) {
	t.Parallel()

	// 1. validatePPLSourceTargetR74 branches
	for _, tc := range []struct {
		src     string
		wantErr bool
	}{
		{"", true},
		{strings.Repeat("a", maxPPLSourceIndexLenR74+1), true},
		{"logs;drop", true},
		{"logs/../secret", true},
		{"METADATA", true},
		{"metadata:users", true},
		{"logs-2026", false},
	} {
		err := validatePPLSourceTargetR74(tc.src)
		if (err != nil) != tc.wantErr {
			t.Fatalf("validatePPLSourceTargetR74(%q) err=%v wantErr=%v", tc.src, err, tc.wantErr)
		}
	}

	// 2. boundedReplayWriterR74, resetAndPutGzipReaderR74, randomCryptoUint64R74, parseFilterMapToQueryR74
	bw := &boundedReplayWriterR74{max: 4}
	if n, err := bw.Write([]byte("ab")); err != nil || n != 2 {
		t.Fatalf("expected small write ok, n=%d err=%v", n, err)
	}
	if _, err := bw.Write([]byte("cde")); !errors.Is(err, errDeflateReplayTooLargeR74) {
		t.Fatalf("expected errDeflateReplayTooLargeR74, got %v", err)
	}
	resetAndPutGzipReaderR74(nil)
	if gz, err := gzip.NewReader(bytes.NewReader(emptyGzipPayloadR74)); err == nil {
		resetAndPutGzipReaderR74(gz)
	}
	if randomCryptoUint64R74() == 0 {
		t.Fatal("expected non-zero randomCryptoUint64R74")
	}
	if _, ok := parseFilterMapToQueryR74(nil); ok {
		t.Fatal("expected empty filter map to return false")
	}
	if _, ok := parseFilterMapToQueryR74(map[string]any{"bad": func() {}}); ok {
		t.Fatal("expected unmarshalable filter map to return false")
	}
	if _, ok := parseFilterMapToQueryR74(map[string]any{"term": 123}); ok {
		t.Fatal("expected invalid query JSON to return false")
	}
	if fq, ok := parseFilterMapToQueryR74(map[string]any{"term": map[string]any{"env": "prod"}}); !ok || fq == nil {
		t.Fatal("expected valid term filter map to parse")
	}

	// 3. rewriteQueryForFLSR74 and redactSearchRequestForFLSR74 over all query variants
	rule := flsRuleR68{
		grants:  []string{"pub", "pub_*"},
		excepts: []string{"pub_secret"},
	}
	if flsRuleAllowsFieldR74("_id", rule) != true {
		t.Fatal("expected metadata field _id allowed")
	}
	if flsRuleAllowsFieldR74("pub_secret", rule) {
		t.Fatal("expected pub_secret denied")
	}
	if _, allDenied := filterFieldListByFLSR74(nil, rule); allDenied {
		t.Fatal("expected empty field list not allDenied")
	}

	var bigReq esast.SearchRequest
	if err := json.Unmarshal([]byte(`{
		"query": {
			"bool": {
				"must": [
					{"dis_max": {"queries": [{"term": {"pub_secret": "x"}}, {"match": {"pub": "ok"}}]}},
					{"boosting": {"positive": {"exists": {"field": "pub_secret"}}, "negative": {"match_phrase": {"pub": "ok"}}}},
					{"constant_score": {"filter": {"terms": {"pub_secret": ["a"]}}}},
					{"function_score": {"query": {"range": {"pub_secret": {"gte": 1}}}, "functions": [{"filter": {"prefix": {"pub_secret": "a"}}, "weight": 2}]}},
					{"hybrid": {"queries": [{"wildcard": {"pub_secret": "a*"}}], "filter": {"regexp": {"pub_secret": ".*"}}}},
					{"nested": {"path": "pub_secret", "query": {"match_all": {}}}},
					{"nested": {"path": "pub", "query": {"fuzzy": {"pub_secret": {"value": "x"}}}}},
					{"has_child": {"type": "c", "query": {"match_phrase_prefix": {"pub_secret": "x"}}}},
					{"has_parent": {"parent_type": "p", "query": {"match_bool_prefix": {"pub_secret": "x"}}}}
				],
				"filter": [
					{"multi_match": {"query": "hi"}},
					{"multi_match": {"query": "hi", "fields": ["pub_secret"]}},
					{"multi_match": {"query": "hi", "fields": ["pub", "pub_secret"]}},
					{"combined_fields": {"query": "hi", "fields": ["pub_secret"]}},
					{"combined_fields": {"query": "hi", "fields": ["pub", "pub_secret"]}},
					{"query_string": {"query": "hi", "default_field": "pub_secret"}},
					{"query_string": {"query": "hi", "fields": ["pub_secret"]}},
					{"query_string": {"query": "hi", "fields": ["pub", "pub_secret"]}},
					{"query_string": {"query": "hi"}},
					{"simple_query_string": {"query": "hi", "fields": ["pub_secret"]}},
					{"simple_query_string": {"query": "hi", "fields": ["pub", "pub_secret"]}},
					{"simple_query_string": {"query": "hi"}},
					{"more_like_this": {"fields": ["pub_secret"], "like": "abc"}},
					{"more_like_this": {"fields": ["pub", "pub_secret"], "like": "abc"}},
					{"knn": {"field": "pub_secret", "query_vector": [1,0], "k": 1}},
					{"knn": {"field": "pub", "query_vector": [1,0], "k": 1, "filter": {"term": {"pub_secret": "x"}}}}
				],
				"should": [
					{"terms_set": {"pub_secret": {"terms": ["a"], "minimum_should_match_script": {"source": "1"}}}},
					{"common": {"pub_secret": {"query": "hi"}}},
					{"intervals": {"pub_secret": {"match": {"query": "hi"}}}},
					{"span_term": {"pub_secret": "hi"}},
					{"geo_distance": {"distance": "1km", "pub_secret": [0, 0]}},
					{"geo_bounding_box": {"pub_secret": {"top_left": [0, 0], "bottom_right": [1, 1]}}},
					{"geo_polygon": {"pub_secret": {"points": [[0,0],[1,1],[0,1]]}}},
					{"geo_shape": {"pub_secret": {"shape": {"type": "point", "coordinates": [0,0]}}}},
					{"geohash_grid": {"field": "pub_secret"}},
					{"rank_feature": {"field": "pub_secret"}},
					{"distance_feature": {"field": "pub_secret", "pivot": "1d", "origin": "now"}},
					{"percolate": {"field": "pub_secret", "document": {"a": 1}}},
					{"sparse_vector": {"field": "pub_secret", "query_vector": {"t": 1}}}
				]
			}
		},
		"post_filter": {"term": {"pub_secret": "x"}},
		"knn": [{"field": "pub_secret", "query_vector": [1,0], "k": 1, "filter": {"term": {"pub_secret": "x"}}}]
	}`), &bigReq); err != nil {
		// Unmarshal only what compiles cleanly in AST; verify individual typed structs directly too
		t.Logf("json partial note: %v", err)
	}
	reqDirect := &esast.SearchRequest{
		PostFilter: &esast.Query{Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}},
		KNN: esast.KNNSlice{{
			Field:  "pub_secret",
			Filter: esast.QuerySlice{{Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}},
		}},
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Must: esast.QuerySlice{
					{DisMax: &esast.DisMaxQuery{Queries: esast.QuerySlice{{Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}}}},
					{Boosting: &esast.BoostingQuery{Positive: esast.Query{Exists: &esast.ExistsQuery{Field: "pub_secret"}}, Negative: esast.Query{MatchPhrase: map[string]esast.PhraseEntry{"pub": {Query: "ok"}}}}},
					{ConstantScore: &esast.ConstantScoreQuery{Filter: esast.Query{Terms: &esast.TermsQuery{Fields: map[string][]any{"pub_secret": {"a"}}}}}},
					{FunctionScore: &esast.FunctionScoreQuery{Query: &esast.Query{Range: map[string]esast.RangeCond{"pub_secret": {}}}, Functions: []esast.ScoreFunctionSpec{{Filter: &esast.Query{Prefix: map[string]esast.PrefixEntry{"pub_secret": {Value: "a"}}}}}}},
					{Hybrid: &esast.HybridQuerySpec{Queries: esast.QuerySlice{{Wildcard: map[string]esast.WildcardEntry{"pub_secret": {Value: "a*"}}}}, Filter: &esast.Query{Regexp: map[string]esast.RegexpEntry{"pub_secret": {Value: ".*"}}}}},
					{Nested: &esast.NestedQuery{Path: "pub_secret", Query: esast.Query{}}},
					{Nested: &esast.NestedQuery{Path: "pub", Query: esast.Query{Fuzzy: map[string]esast.FuzzyEntry{"pub_secret": {Value: "x"}}}}},
					{HasChild: &esast.HasChildQuery{Query: esast.Query{MatchPhrasePrefix: map[string]esast.PhraseEntry{"pub_secret": {Query: "x"}}}}},
					{HasParent: &esast.HasParentQuery{Query: esast.Query{MatchBoolPrefix: map[string]esast.PhraseEntry{"pub_secret": {Query: "x"}}}}},
					{MultiMatch: &esast.MultiMatchQuery{Query: "hi"}},
					{MultiMatch: &esast.MultiMatchQuery{Query: "hi", Fields: []string{"pub_secret"}}},
					{MultiMatch: &esast.MultiMatchQuery{Query: "hi", Fields: []string{"pub", "pub_secret"}}},
					{CombinedFields: &esast.CombinedFieldsQuery{Query: "hi", Fields: []string{"pub_secret"}}},
					{CombinedFields: &esast.CombinedFieldsQuery{Query: "hi", Fields: []string{"pub", "pub_secret"}}},
					{QueryString: &esast.QueryStringQuery{Query: "hi", DefaultField: "pub_secret"}},
					{QueryString: &esast.QueryStringQuery{Query: "hi", Fields: []string{"pub_secret"}}},
					{QueryString: &esast.QueryStringQuery{Query: "hi", Fields: []string{"pub", "pub_secret"}}},
					{QueryString: &esast.QueryStringQuery{Query: "hi"}},
					{SimpleQueryString: &esast.QueryStringQuery{Query: "hi", Fields: []string{"pub_secret"}}},
					{SimpleQueryString: &esast.QueryStringQuery{Query: "hi", Fields: []string{"pub", "pub_secret"}}},
					{SimpleQueryString: &esast.QueryStringQuery{Query: "hi"}},
					{MoreLikeThis: &esast.MoreLikeThisQuery{Fields: []string{"pub_secret"}}},
					{MoreLikeThis: &esast.MoreLikeThisQuery{Fields: []string{"pub", "pub_secret"}}},
					{KNN: &esast.KNNQuery{Field: "pub_secret"}},
					{KNN: &esast.KNNQuery{Field: "pub", Filter: esast.QuerySlice{{Term: map[string]esast.TermEntry{"pub_secret": {Value: "x"}}}}}},
					{Match: map[string]esast.MatchEntry{"pub_secret": {Query: "hi"}}},
					{TermsSet: map[string]esast.TermsSetEntry{"pub_secret": {}}},
					{Common: map[string]esast.CommonTermsEntry{"pub_secret": {}}},
					{Intervals: map[string]esast.IntervalsRule{"pub_secret": {}}},
					{SpanTerm: map[string]esast.TermEntry{"pub_secret": {Value: "hi"}}},
					{GeoDistance: &esast.GeoDistanceQuery{Field: "pub_secret"}},
					{GeoBoundingBox: &esast.GeoBoundingBoxQuery{Field: "pub_secret"}},
					{GeoPolygon: &esast.GeoPolygonQuery{Field: "pub_secret"}},
					{GeoShape: &esast.GeoShapeQuery{Field: "pub_secret"}},
					{GeoGrid: &esast.GeoGridQuery{Field: "pub_secret"}},
					{RankFeature: &esast.RankFeatureQuery{Field: "pub_secret"}},
					{DistanceFeature: &esast.DistanceFeatureQuery{Field: "pub_secret"}},
					{Percolate: &esast.PercolateQuery{Field: "pub_secret"}},
					{SparseVector: &esast.SparseVectorQuerySpec{Field: "pub_secret"}},
				},
			},
		},
	}
	if redactSearchRequestForFLSR74(nil, "idx", map[string]flsRuleR68{"idx": rule}, nil) == nil &&
		redactSearchRequestForFLSR74(reqDirect, "", map[string]flsRuleR68{"idx": rule}, []string{"missing"}) != reqDirect {
		t.Fatal("expected unmatched target to return original req")
	}
	redacted := redactSearchRequestForFLSR74(reqDirect, "", map[string]flsRuleR68{"idx": rule}, []string{"idx"})
	if redacted == nil || redacted.KNN[0].Field != "__fls_denied_vector_field__" || redacted.PostFilter.MatchNone == nil {
		t.Fatalf("unexpected redacted request: %+v", redacted)
	}
	depthRedacted := rewriteQueryForFLSR74(&esast.Query{}, rule, maxExprDepthR74+1)
	if depthRedacted == nil || depthRedacted.MatchNone == nil {
		t.Fatalf("expected depth-capped query to fail closed to match_none, got %+v", depthRedacted)
	}
}

func TestRound74_Cov_PushdownIntervalsAndSQLHelpers(t *testing.T) {
	t.Parallel()

	// 1. parseBucketDateIntervalR74 & normalizeBucketDateUnitR74
	for _, tc := range []struct {
		raw   string
		key   string
		okExp bool
	}{
		{"1M", "calendar_interval", true},
		{"M", "calendar_interval", true},
		{"1 month", "calendar_interval", true},
		{"1 year", "calendar_interval", true},
		{"quarter", "calendar_interval", true},
		{"1 week", "calendar_interval", true},
		{"1 day", "calendar_interval", true},
		{"1 hour", "calendar_interval", true},
		{"1 minute", "calendar_interval", true},
		{"1 second", "calendar_interval", true},
		{"5 minutes", "fixed_interval", true},
		{"2 hours", "fixed_interval", true},
		{"30 seconds", "fixed_interval", true},
		{"100 ms", "fixed_interval", true},
		{"2 days", "fixed_interval", true},
		{"bogus", "", false},
	} {
		k, _, ok := parseBucketDateIntervalR74(tc.raw)
		if ok != tc.okExp || (tc.okExp && k != tc.key) {
			t.Fatalf("parseBucketDateIntervalR74(%q) got (%q,%v), want (%q,%v)", tc.raw, k, ok, tc.key, tc.okExp)
		}
		_ = normalizeBucketDateUnitR74(tc.raw)
	}

	// 2. formatPushedDateBucketKeyR74
	if formatPushedDateBucketKeyR74(nil) != nil {
		t.Fatal("expected nil for nil")
	}
	if formatPushedDateBucketKeyR74("2026-01-15T10:00:00Z") != "2026-01-15T10:00:00.000Z" {
		t.Fatalf("unexpected string date format: %v", formatPushedDateBucketKeyR74("2026-01-15T10:00:00Z"))
	}
	if formatPushedDateBucketKeyR74("plain") != "plain" {
		t.Fatalf("unexpected plain passthrough: %v", formatPushedDateBucketKeyR74("plain"))
	}
	if formatPushedDateBucketKeyR74(int64(1768471200000)) == nil ||
		formatPushedDateBucketKeyR74(float64(1768471200000)) == nil ||
		formatPushedDateBucketKeyR74(json.Number("1768471200000")) == nil {
		t.Fatal("expected numeric date key formatted")
	}
	type unknownKey struct{ X int }
	if _, ok := formatPushedDateBucketKeyR74(unknownKey{X: 1}).(unknownKey); !ok {
		t.Fatal("expected unknown type passthrough")
	}

	// 3. evalBucketOrHistogramR74, buildSQLGroupSourceEntryR74, parseBucketOrDateTruncCallStrR74, reverseComparisonOpR72, parseScalarLiteral
	if v, _ := evalBucketOrHistogramR74(nil); v != nil {
		t.Fatal("expected nil for short args")
	}
	if v, _ := evalBucketOrHistogramR74([]any{12.5, 5.0}); v != 10.0 {
		t.Fatalf("expected 10.0, got %v", v)
	}
	if v, _ := evalBucketOrHistogramR74([]any{"2026-01-15T10:45:00Z", "1 hour"}); v != "2026-01-15T10:00:00.000Z" {
		t.Fatalf("expected hour trunc, got %v", v)
	}
	if v, _ := evalBucketOrHistogramR74([]any{"not-a-date", "1 hour"}); v != nil {
		t.Fatalf("expected nil on non-date/non-num, got %v", v)
	}

	colTypes := map[string]string{"@timestamp": "date", "price": "double", "tag": "keyword"}
	if _, ok := buildSQLGroupSourceEntryR74("g0", &sqlFuncExpr{name: "DATE_TRUNC", args: []sqlExpr{&sqlLitExpr{val: "1M"}, &sqlColExpr{name: "@timestamp"}}}, colTypes); !ok {
		t.Fatal("expected DATE_TRUNC SQL group source")
	}
	if _, ok := buildSQLGroupSourceEntryR74("g0", &sqlFuncExpr{name: "HISTOGRAM", args: []sqlExpr{&sqlColExpr{name: "price"}, &sqlLitExpr{val: 0}}}, colTypes); ok {
		t.Fatal("expected 0 interval histogram rejected")
	}
	if _, ok := buildSQLGroupSourceEntryR74("g0", &sqlFuncExpr{name: "DATE_TRUNC", args: []sqlExpr{&sqlLitExpr{val: "1h"}, &sqlColExpr{name: "price"}}}, colTypes); ok {
		t.Fatal("expected DATE_TRUNC on double field rejected")
	}
	if _, ok := buildSQLGroupSourceEntryR74("g0", &sqlFuncExpr{name: "DATE_TRUNC", args: []sqlExpr{&sqlLitExpr{val: "bad"}, &sqlColExpr{name: "@timestamp"}}}, colTypes); ok {
		t.Fatal("expected DATE_TRUNC with bad interval rejected")
	}
	if _, ok := buildSQLGroupSourceEntryR74("g0", &sqlFuncExpr{name: "UPPER", args: []sqlExpr{&sqlColExpr{name: "tag"}, &sqlColExpr{name: "tag"}}}, colTypes); ok {
		t.Fatal("expected UPPER rejected")
	}
	if _, _, _, ok := parseBucketOrDateTruncCallStrR74("DATE_TRUNC('1M', `@timestamp`)"); !ok {
		t.Fatal("expected DATE_TRUNC parse ok")
	}
	if _, _, _, ok := parseBucketOrDateTruncCallStrR74("UPPER(x)"); ok {
		t.Fatal("expected UPPER parse false")
	}
	for _, op := range []string{"=", "!=", "<", "<=", ">", ">=", "??"} {
		_ = reverseComparisonOpR72(op)
	}
	for _, lit := range []string{`'abc'`, `"def"`, "true", "false", "null", "42", "-42", "3.14", "-3.14", "-bad", "invalid_ident"} {
		_, _ = (&esqlPushdownParserR72{toks: tokenizeESQLExpr(lit)}).parseScalarLiteral()
	}

	// 4. sqlExprLabel + sql parser error cases + extractDataStreamBackingIndicesR74 + isMissingDeleteSignSQLErrorR68
	_ = (&sqlStarExpr{}).sqlExprLabel()
	_ = (&sqlIsNullExpr{sub: &sqlColExpr{name: "a"}, negate: true}).sqlExprLabel()
	_ = (&sqlInExpr{left: &sqlColExpr{name: "a"}}).sqlExprLabel()
	_ = (&sqlBetweenExpr{val: &sqlColExpr{name: "a"}}).sqlExprLabel()
	_ = (&sqlLikeExpr{left: &sqlColExpr{name: "a"}}).sqlExprLabel()

	if len(extractDataStreamBackingIndicesR74(nil)) != 0 ||
		len(extractDataStreamBackingIndicesR74(map[string]any{"indices": []any{"ds-1", map[string]any{"index_name": "ds-2"}}})) != 2 ||
		len(extractDataStreamBackingIndicesR74(map[string]any{"indices": []map[string]any{{"index_name": "ds-3"}}})) != 1 ||
		len(extractDataStreamBackingIndicesR74(map[string]any{"indices": []string{"ds-4"}})) != 1 {
		t.Fatal("extractDataStreamBackingIndicesR74 mismatch")
	}
	if isMissingDeleteSignSQLErrorR68(nil) || !isMissingDeleteSignSQLErrorR68(errors.New("Error 1054: Unknown column '__DORIS_DELETE_SIGN__'")) || isMissingDeleteSignSQLErrorR68(errors.New("other")) {
		t.Fatal("isMissingDeleteSignSQLErrorR68 mismatch")
	}
}

func TestRound74_Cov_EcosystemHandlers_Explain_SLM_ISM_Security(t *testing.T) {
	t.Parallel()
	srv, h := newRound61AdminTestServer(t, "8.15.5")
	srv.SetESDistribution("opensearch")
	srv.SetTargetESVersion("2.15.0")
	seedRound74EcosystemIndex(t, h, "r74_cov_idx")

	// 1. decodeBufferedESErrorToMSearchItemR74 & extractNumericScoreR72 & extractSearchResponseHitsR72 & translatePPLStatsStageR74
	bw := newBufferedResponseWriter()
	bw.Code = http.StatusBadRequest
	_, _ = bw.Write([]byte(`{"error":{"type":"parsing_exception","reason":"bad"}}`))
	if res := decodeBufferedESErrorToMSearchItemR74(bw); res["status"] != http.StatusBadRequest {
		t.Fatalf("unexpected decoded err item: %v", res)
	}
	bwRaw := newBufferedResponseWriter()
	bwRaw.Code = http.StatusInternalServerError
	_, _ = bwRaw.Write([]byte("raw text failure"))
	if res := decodeBufferedESErrorToMSearchItemR74(bwRaw); res["status"] != http.StatusInternalServerError {
		t.Fatalf("unexpected raw decoded err item: %v", res)
	}
	for _, v := range []any{float64(1.5), float32(2.5), int(3), int64(4), json.Number("5.5"), "6.5", "nan", nil} {
		_, _ = extractNumericScoreR72(v)
	}
	if len(extractSearchResponseHitsR72(map[string]any{"hits": map[string]any{"hits": []map[string]any{{"_id": "1"}}}})) != 1 ||
		len(extractSearchResponseHitsR72(nil)) != 0 {
		t.Fatal("extractSearchResponseHitsR72 mismatch")
	}
	if translatePPLStatsStageR74("  ") == "" || translatePPLStatsStageR74("count() as c by env") == "" {
		t.Fatal("translatePPLStatsStageR74 unexpected empty")
	}

	// 2. executeRuleRetrieverSearchR74 edge branches: missing inner retriever, missing_pinned fetched, excluded, from>=len
	_, stErr, _, _ := srv.executeRuleRetrieverSearchR74(context.Background(), nil, "r74_cov_idx", []string{"r74_cov_idx"}, &esast.SearchRequest{
		Retriever: &esast.RetrieverSpec{Rule: &esast.RuleRetrieverSpec{}},
	}, time.Now().UTC())
	if stErr != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing inner retriever, got %d", stErr)
	}
	_, _, _ = doWireTestReq(t, h, http.MethodPut, "/_query_rules/cov-rules", `{
		"rules": [
			{"rule_id": "pin-4", "type": "pinned", "criteria": [{"type": "exact", "metadata": "q", "values": ["p"]}], "actions": {"ids": ["4"]}},
			{"rule_id": "ex-1", "type": "exclude", "criteria": [{"type": "exact", "metadata": "q", "values": ["p"]}], "actions": {"ids": ["1"]}}
		]
	}`, nil)
	code, res, _ := doWireTestReq(t, h, http.MethodPost, "/r74_cov_idx/_search", `{
		"from": 0,
		"size": 2,
		"profile": true,
		"retriever": {
			"rule": {
				"ruleset_ids": ["cov-rules"],
				"match_criteria": {"q": "p"},
				"retriever": {"standard": {"query": {"term": {"category": "books"}}}}
			}
		}
	}`, nil)
	if code != http.StatusOK || res["profile"] == nil {
		t.Fatalf("rule retriever with missing pinned + exclude + profile failed: %d %v", code, res)
	}

	// 3. _msearch error paths: missing pipeline 404, _none override, semantic bad endpoint
	mBodyMiss := "{\"index\":\"r74_cov_idx\",\"search_pipeline\":\"no-such-pipe\"}\n{\"query\":{\"match_all\":{}}}\n{\"index\":\"r74_cov_idx\",\"search_pipeline\":\"_none\"}\n{\"query\":{\"match_all\":{}}}\n"
	code, mRes, _ := doWireTestReq(t, h, http.MethodPost, "/_msearch", mBodyMiss, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK || !strings.Contains(mustMarshalJSONR74(mRes), "resource_not_found_exception") {
		t.Fatalf("expected per-item 404 in _msearch, got %d %v", code, mRes)
	}
	mBadNeural := "{\"index\":\"r74_cov_idx\"}\n{\"query\":{\"neural\":{\"vec\":{\"query_text\":\"hi\",\"model_id\":\"missing-ep\"}}}}\n"
	code, mNeuralRes, _ := doWireTestReq(t, h, http.MethodPost, "/_msearch", mBadNeural, map[string]string{"Content-Type": "application/x-ndjson"})
	if code != http.StatusOK || !strings.Contains(mustMarshalJSONR74(mNeuralRes), "error") {
		t.Fatalf("expected neural item error in _msearch, got %d %v", code, mNeuralRes)
	}

	// 4. OpenSearch Security dashboardsinfo / authinfo / account / tenantinfo & ISM actions
	for _, ep := range []struct {
		method string
		path   string
		body   string
		want   int
	}{
		{http.MethodGet, "/_plugins/_security/authinfo", "", http.StatusOK},
		{http.MethodPost, "/_plugins/_security/api/account", "", http.StatusOK},
		{http.MethodDelete, "/_plugins/_security/authinfo", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_plugins/_security/dashboardsinfo", "", http.StatusMethodNotAllowed},
		{http.MethodGet, "/_plugins/_security/tenantinfo", "", http.StatusOK},
		{http.MethodGet, "/_plugins/_ism/add/r74_cov_idx", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "/_plugins/_ism/change_policy/r74_cov_idx", `{}`, http.StatusBadRequest},
		{http.MethodPost, "/_plugins/_ism/change_policy/r74_cov_idx", `{"policy_id":"missing"}`, http.StatusNotFound},
		{http.MethodPut, "/_plugins/_ism/policies/p1", `{"policy":{"default_state":"hot","states":[{"name":"hot"}]}}`, http.StatusCreated},
		{http.MethodPost, "/_plugins/_ism/change_policy/r74_cov_idx", `{"policy_id":"p1","state":"hot"}`, http.StatusOK},
		{http.MethodPost, "/_plugins/_ism/retry/r74_cov_idx", `{"state":"hot"}`, http.StatusOK},
		{http.MethodPost, "/_plugins/_ism/remove/r74_cov_idx", ``, http.StatusOK},
	} {
		st, _ := doWireRawReqR74(t, h, ep.method, ep.path, ep.body, nil)
		if st != ep.want {
			t.Fatalf("%s %s status=%d want=%d", ep.method, ep.path, st, ep.want)
		}
	}

	// 5. SLM actions + _sql parse error & OFFSET + DESCRIBE errors + /_doris/explain + /_validate/query
	for _, slm := range []struct {
		m    string
		p    string
		want int
	}{
		{http.MethodGet, "/_slm/status", http.StatusOK},
		{http.MethodPost, "/_slm/start", http.StatusOK},
		{http.MethodPost, "/_slm/stop", http.StatusOK},
		{http.MethodPost, "/_slm/_execute_retention", http.StatusOK},
		{http.MethodGet, "/_slm/stats", http.StatusOK},
		{http.MethodDelete, "/_slm/status", http.StatusMethodNotAllowed},
	} {
		st, _ := doWireRawReqR74(t, h, slm.m, slm.p, "", nil)
		if st != slm.want {
			t.Fatalf("SLM %s %s got %d want %d", slm.m, slm.p, st, slm.want)
		}
	}
	for _, sqlQ := range []string{
		`SELECT * FROM r74_cov_idx OFFSET -1`,
		`SELECT * FROM r74_cov_idx FETCH BAD 1 ROW ONLY`,
		`SELECT * FROM r74_cov_idx FETCH FIRST 1 ROW BAD`,
		`SHOW COLUMNS FROM r74_cov_idx LIKE 123`,
		`SHOW COLUMNS FROM r74_cov_idx extra`,
	} {
		st, _ := doWireRawReqR74(t, h, http.MethodPost, "/_sql", `{"query":`+mustMarshalJSONR74(sqlQ)+`}`, nil)
		if st != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid SQL %q, got %d", sqlQ, st)
		}
	}
	// _doris/explain error branches & deprecated object indices_boost warning in ES7 mode
	srv.SetESDistribution("elasticsearch")
	srv.SetTargetESVersion("7.10.2")
	_, _ = doWireRawReqR74(t, h, http.MethodPost, "/r74_cov_idx/_doris/explain", `{"from":-1}`, nil)
	_, _ = doWireRawReqR74(t, h, http.MethodPost, "/r74_cov_idx/_doris/explain?from=-1", `{}`, nil)
	_, _ = doWireRawReqR74(t, h, http.MethodPost, "/r74_cov_idx/_doris/explain", `{"indices_boost":{"r74_cov_idx":1.2}}`, nil)
	_, _ = doWireRawReqR74(t, h, http.MethodPost, "/r74_cov_idx/_validate/query?explain=maybe", `{}`, nil)
	_, _ = doWireRawReqR74(t, h, http.MethodPost, "/r74_cov_idx/_validate/query?rewrite=maybe", `{}`, nil)
	_, _ = doWireRawReqR74(t, h, http.MethodPost, "/r74_cov_idx/_validate/query?all_shards=maybe", `{}`, nil)

	// validateChildBucketMetricDep branches
	subAggs := map[string]esast.AggSpec{
		"th": {TopHits: &esast.TopHitsAggSpec{}},
		"t":  {Terms: &esast.TermsAggSpec{Field: "category"}},
	}
	if validateChildBucketMetricDep("p", "c", "", subAggs) == "" ||
		validateChildBucketMetricDep("p", "c", "_count", subAggs) != "" ||
		validateChildBucketMetricDep("p", "c", "th._score", subAggs) == "" ||
		validateChildBucketMetricDep("p", "c", "t._count", subAggs) == "" ||
		validateChildBucketMetricDep("p", "c", "t", subAggs) == "" {
		t.Fatal("validateChildBucketMetricDep branch mismatch")
	}

	// Resize/clone validation failure branches
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodDelete, "/r74_cov_idx/_clone/t2", http.StatusMethodNotAllowed},
		{http.MethodPost, "/r74_cov_idx/_clone/BadTarget", http.StatusBadRequest},
		{http.MethodPost, "/r74_cov_idx/_clone/t2?copy_settings=false", http.StatusBadRequest},
		{http.MethodPost, "/r74_cov_idx/_clone/t2?copy_settings=maybe", http.StatusBadRequest},
	} {
		reqResize := httptest.NewRequest(tc.method, tc.path, nil)
		recResize := httptest.NewRecorder()
		h.ServeHTTP(recResize, reqResize)
		if recResize.Code != tc.want {
			t.Fatalf("%s %s status=%d want=%d (%s)", tc.method, tc.path, recResize.Code, tc.want, recResize.Body.String())
		}
	}
}

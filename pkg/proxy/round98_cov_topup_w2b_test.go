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
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r98w2bNewServer(t *testing.T, db string, backend DorisBackend) *Server {
	t.Helper()
	if backend == nil {
		backend = NewMemoryBackend(false)
	}
	srv := NewServer(db, backend, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv
}

func r98w2bDo(srv *Server, method, target, body string) *httptest.ResponseRecorder {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func r98w2bSeedDoc(t *testing.T, srv *Server, idx, id, body string) {
	t.Helper()
	rec := r98w2bDo(srv, http.MethodPut, "/"+idx+"/_doc/"+id+"?refresh=true", body)
	if rec.Code >= 300 {
		t.Fatalf("seed doc %s/%s failed (%d): %s", idx, id, rec.Code, rec.Body.String())
	}
}

func r98w2bCreateIndex(t *testing.T, srv *Server, idx, body string) {
	t.Helper()
	rec := r98w2bDo(srv, http.MethodPut, "/"+idx, body)
	if rec.Code >= 300 {
		t.Fatalf("create index %s failed (%d): %s", idx, rec.Code, rec.Body.String())
	}
}

func r98w2bPtrInt(v int) *int           { return &v }
func r98w2bPtrFloat(v float64) *float64 { return &v }

type r98w2bHookBackend struct {
	*MemoryBackend
	queryHitsHook func(ctx context.Context, q string) ([]HitRow, error)
	queryAggsHook func(ctx context.Context, q string) ([]AggRow, error)
}

func (b *r98w2bHookBackend) QueryHits(ctx context.Context, q string) ([]HitRow, error) {
	if b.queryHitsHook != nil {
		return b.queryHitsHook(ctx, q)
	}
	return b.MemoryBackend.QueryHits(ctx, q)
}

func (b *r98w2bHookBackend) QueryAggs(ctx context.Context, q string) ([]AggRow, error) {
	if b.queryAggsHook != nil {
		return b.queryAggsHook(ctx, q)
	}
	return b.MemoryBackend.QueryAggs(ctx, q)
}

type r98w2bErrReader struct{ err error }

func (e r98w2bErrReader) Read([]byte) (int, error) { return 0, e.err }

// ============================================================================
// round62_search_aggs_retrievers.go
// ============================================================================

func TestRound98CovW2B_Round62PhraseSuggest(t *testing.T) {
	srv := r98w2bNewServer(t, "r98w2b_ps", nil)
	r98w2bCreateIndex(t, srv, "ps_idx", `{
		"settings": {
			"analysis": {
				"filter": {
					"shg": {"type": "shingle", "output_unigrams": true}
				},
				"analyzer": {
					"my_shg": {
						"type": "custom",
						"tokenizer": "standard",
						"filter": ["lowercase", "shg"]
					}
				}
			}
		},
		"mappings": {"properties": {"title": {"type": "text", "analyzer": "my_shg"}}}
	}`)
	// Force filter entry to []any directly (replace map to avoid flat-key overwrite race) (covers L156-159).
	srv.mu.Lock()
	if srv.indexCustomSettings == nil {
		srv.indexCustomSettings = make(map[string]map[string]any)
	}
	srv.indexCustomSettings["ps_idx"] = map[string]any{
		"analysis": map[string]any{
			"filter": map[string]any{
				"shg": map[string]any{"type": "shingle", "output_unigrams": true},
			},
			"analyzer": map[string]any{
				"my_shg": map[string]any{
					"type":      "custom",
					"tokenizer": "standard",
					"filter":    []any{"lowercase", "shg"},
				},
			},
		},
	}
	srv.mu.Unlock()

	// Corpus that yields >= 5 distance-1 candidates per word so 5^4 = 625 >= 256 (covers L311-313).
	rawDocs := []string{
		"bata batb batc batd bate batf",
		"cata catb catc catd cate catf",
		"data datb datc datd date datf",
		"fata fatb fatc fatd fate fatf",
	}
	tok := func(s string) []string { return strings.Fields(strings.ToLower(s)) }
	lev := func(a, b string) int {
		ra, rb := []rune(a), []rune(b)
		dp := make([][]int, len(ra)+1)
		for i := range dp {
			dp[i] = make([]int, len(rb)+1)
			dp[i][0] = i
		}
		for j := range dp[0] {
			dp[0][j] = j
		}
		for i := 1; i <= len(ra); i++ {
			for j := 1; j <= len(rb); j++ {
				cost := 1
				if ra[i-1] == rb[j-1] {
					cost = 0
				}
				m := dp[i-1][j] + 1
				if dp[i][j-1]+1 < m {
					m = dp[i][j-1] + 1
				}
				if dp[i-1][j-1]+cost < m {
					m = dp[i-1][j-1] + cost
				}
				dp[i][j] = m
			}
		}
		return dp[len(ra)][len(rb)]
	}
	opts, st, _, _ := srv.evaluatePhraseSuggestR62Search(
		[]string{"ps_idx"},
		srv.indices["ps_idx"],
		&esast.PhraseSuggestSpec{Field: "title", Analyzer: "my_shg", Size: 5},
		"batz catz datz fatz",
		rawDocs,
		tok,
		lev,
	)
	if st != 0 || len(opts) == 0 {
		t.Fatalf("expected phrase suggest success, got st=%d opts=%v", st, opts)
	}
}

func TestRound98CovW2B_Round62RRFAndReranker(t *testing.T) {
	if got := minExplicitRRFRankWindowR70(nil); got != 0 {
		t.Fatalf("expected 0 for nil retriever, got %d", got)
	}

	mb := NewMemoryBackend(false)
	var panicHits atomic.Bool
	var failAggs atomic.Bool
	var failHits atomic.Bool
	hb := &r98w2bHookBackend{
		MemoryBackend: mb,
		queryHitsHook: func(ctx context.Context, q string) ([]HitRow, error) {
			if panicHits.Load() {
				panic("boom-rrf")
			}
			if failHits.Load() {
				return nil, errors.New("boom-hits")
			}
			return mb.QueryHits(ctx, q)
		},
		queryAggsHook: func(ctx context.Context, q string) ([]AggRow, error) {
			if failAggs.Load() {
				return nil, errors.New("boom-aggs")
			}
			return mb.QueryAggs(ctx, q)
		},
	}
	srv := r98w2bNewServer(t, "r98w2b_rrf", hb)
	r98w2bCreateIndex(t, srv, "rrf_idx", `{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"},"n":{"type":"long"}}}}`)
	r98w2bSeedDoc(t, srv, "rrf_idx", "1", `{"title":"alpha beta","tag":"a","n":1}`)
	r98w2bSeedDoc(t, srv, "rrf_idx", "2", `{"title":"alpha gamma","tag":"b","n":2}`)
	r98w2bSeedDoc(t, srv, "rrf_idx", "3", `{"title":"alpha delta","tag":"c","n":3}`)

	// Register rerank inference endpoint.
	srv.mu.Lock()
	if srv.inferenceEndpoints == nil {
		srv.inferenceEndpoints = make(map[string]map[string]any)
	}
	srv.inferenceEndpoints["ep_rr"] = map[string]any{
		"inference_id": "ep_rr",
		"task_type":    "rerank",
		"service":      "elser",
	}
	srv.mu.Unlock()

	ctx := context.Background()
	httpReq := httptest.NewRequest(http.MethodPost, "/rrf_idx/_search", nil)

	// 1. rank_constant < 1 (L985-988).
	_, st, _, _ := srv.executeRRFSearchR62Search(ctx, httpReq, "rrf_idx", []string{"rrf_idx"}, &esast.SearchRequest{
		Size: r98w2bPtrInt(2),
		Rank: &esast.RankSpec{RRF: &esast.RRFSpec{RankConstant: r98w2bPtrInt(0)}},
		Retriever: &esast.RetrieverSpec{
			RRF: &esast.RRFRetrieverSpec{
				Retrievers: []esast.RetrieverSpec{
					{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
				},
			},
		},
	}, time.Now())
	if st != http.StatusBadRequest {
		t.Fatalf("expected 400 for rank_constant < 1, got %d", st)
	}

	// 2. RRF with SearchAfter + TrackTotalHits cap + empty targets (totalTargetShards <= 0 -> 1).
	resp, st, _, er := srv.executeRRFSearchR62Search(ctx, httpReq, "rrf_idx", nil, &esast.SearchRequest{
		Size:           r98w2bPtrInt(2),
		TrackTotalHits: 1,
		SearchAfter:    []any{0.0},
		Rank:           &esast.RankSpec{RRF: &esast.RRFSpec{WindowSize: r98w2bPtrInt(10), RankConstant: r98w2bPtrInt(60)}},
		Retriever: &esast.RetrieverSpec{
			RRF: &esast.RRFRetrieverSpec{
				Retrievers: []esast.RetrieverSpec{
					{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
				},
			},
		},
	}, time.Now())
	if st != http.StatusOK || resp == nil {
		t.Fatalf("expected 200 for RRF SearchAfter/cap/empty-targets, got %d: %s", st, er)
	}

	// 3. RRF with failing agg (L1531-1533).
	failAggs.Store(true)
	_, st, _, _ = srv.executeRRFSearchR62Search(ctx, httpReq, "rrf_idx", []string{"rrf_idx"}, &esast.SearchRequest{
		Size: r98w2bPtrInt(2),
		Rank: &esast.RankSpec{RRF: &esast.RRFSpec{WindowSize: r98w2bPtrInt(10)}},
		Aggs: map[string]esast.AggSpec{
			"by_tag": {Terms: &esast.TermsAggSpec{Field: "tag"}},
		},
		Retriever: &esast.RetrieverSpec{
			RRF: &esast.RRFRetrieverSpec{
				Retrievers: []esast.RetrieverSpec{
					{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
				},
			},
		},
	}, time.Now())
	failAggs.Store(false)
	if st == http.StatusOK {
		t.Fatalf("expected non-200 when agg backend fails")
	}

	// 4. RRF panic recovery in sub-retriever goroutine (L1288-1295).
	panicHits.Store(true)
	_, st, _, er = srv.executeRRFSearchR62Search(ctx, httpReq, "rrf_idx", []string{"rrf_idx"}, &esast.SearchRequest{
		Size: r98w2bPtrInt(2),
		Rank: &esast.RankSpec{RRF: &esast.RRFSpec{WindowSize: r98w2bPtrInt(10)}},
		Retriever: &esast.RetrieverSpec{
			RRF: &esast.RRFRetrieverSpec{
				Retrievers: []esast.RetrieverSpec{
					{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
					{Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}}},
				},
			},
		},
	}, time.Now())
	panicHits.Store(false)
	if st != http.StatusInternalServerError || !strings.Contains(er, "panic") {
		t.Fatalf("expected 500 panic recovery, got %d: %s", st, er)
	}

	// 5. TextSimilarityReranker: size > 10000 with MinScore (L1947-1949), backend error (L1967-1969),
	//    rerank tail loop with & without MinScore (L2018-2024), SearchAfter (L2032-2034),
	//    trackTotalHits=false (L2048-2049), trackTotalHits=1 (L2050-2054).
	baseTSR := func(win int, from, size int, minScore *float64, tth any, sa []any) *esast.SearchRequest {
		return &esast.SearchRequest{
			From:           r98w2bPtrInt(from),
			Size:           r98w2bPtrInt(size),
			MinScore:       minScore,
			TrackTotalHits: tth,
			SearchAfter:    sa,
			Retriever: &esast.RetrieverSpec{
				TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
					InferenceID:    "ep_rr",
					InferenceText:  "alpha",
					Field:          "title",
					RankWindowSize: r98w2bPtrInt(win),
					MinScore:       minScore,
					Retriever: &esast.RetrieverSpec{
						Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}},
					},
				},
			},
		}
	}

	// Tail loop + MinScore filtering out tail hits + trackTotalHits=0 (deletes total, L2048-2049).
	resp, st, _, er = srv.executeTextSimilarityRerankerSearchR70(ctx, httpReq, "rrf_idx", []string{"rrf_idx"}, baseTSR(1, 0, 3, r98w2bPtrFloat(100.0), 0, nil), time.Now())
	if st != http.StatusOK || resp == nil {
		t.Fatalf("expected 200 TSR minScore+tth=false, got %d: %s", st, er)
	}
	// Tail loop appending hits + SearchAfter + trackTotalHits=1 (cap -> gte).
	resp, st, _, er = srv.executeTextSimilarityRerankerSearchR70(ctx, httpReq, "rrf_idx", []string{"rrf_idx"}, baseTSR(1, 0, 3, nil, 1, []any{0.0}), time.Now())
	if st != http.StatusOK || resp == nil {
		t.Fatalf("expected 200 TSR tail+SA+tth=1, got %d: %s", st, er)
	}
	// size > 10000 with tsr.MinScore (L1947-1949) + backend error (L1967-1969).
	failHits.Store(true)
	_, st, _, _ = srv.executeTextSimilarityRerankerSearchR70(ctx, httpReq, "rrf_idx", []string{"rrf_idx"}, &esast.SearchRequest{
		Size: r98w2bPtrInt(10005),
		Retriever: &esast.RetrieverSpec{
			TextSimilarityReranker: &esast.TextSimilarityRerankerRetrieverSpec{
				InferenceID:   "ep_rr",
				InferenceText: "alpha",
				Field:         "title",
				MinScore:      r98w2bPtrFloat(0.1),
				Retriever: &esast.RetrieverSpec{
					Standard: &esast.StandardRetrieverSpec{Query: &esast.Query{MatchAll: map[string]any{}}},
				},
			},
		},
	}, time.Now())
	failHits.Store(false)
	if st == http.StatusOK {
		t.Fatalf("expected error on TSR backend failure")
	}
}

// ============================================================================
// round63_search_aggs_runtime.go
// ============================================================================

func TestRound98CovW2B_Round63PureHelpers(t *testing.T) {
	// extractSigHeuristicForAggFromRawR63 non-map heuristic value (L774-776).
	hSpec := extractSigHeuristicForAggFromRawR63([]byte(`{"aggs":{"s":{"significant_text":{"jlh":true}}}}`), "s")
	if hSpec.kind != "jlh" || hSpec.params == nil {
		t.Fatalf("expected jlh with empty map, got %+v", hSpec)
	}

	// aggHasShowDistributionFromRawR65 non-bool/non-string show_distribution (L825).
	if aggHasShowDistributionFromRawR65([]byte(`{"aggs":{"s":{"string_stats":{"show_distribution":123}}}}`), "s") {
		t.Fatalf("expected false when show_distribution is non-bool")
	}

	// reEvaluatePercentilesBucketWithScopeR63 missing subMap (L898-899).
	reEvaluatePercentilesBucketWithScopeR63(&activeSearchScope{strictConformance: true}, map[string]esast.AggSpec{
		"parent": {
			Terms: &esast.TermsAggSpec{Field: "a"},
			Aggs: map[string]esast.AggSpec{
				"p": {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "x"}},
			},
		},
	}, map[string]any{"other": map[string]any{}})

	// isTSDBPositionGeoPointFieldR63 non-leaf parent path (L1809).
	tsSchema := &schema.IndexSchema{
		IndexName: "ts_pos",
		IndexMode: "time_series",
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"loc": {Type: "object", Properties: map[string]esast.FieldProperty{}},
			},
		},
	}
	if isTSDBPositionGeoPointFieldR63(tsSchema, "loc") {
		t.Fatalf("expected false for object field")
	}

	// extractIgnoredFieldValuesMapR63 malformed JSON (L2781-2783), nil element (L2794-2795), huge json.Number (L2802-2804).
	igTrue := true
	igSchema := &schema.IndexSchema{
		CanProduceIgnoredFields: true,
		Fields: map[string]schema.FieldBinding{
			"num": {ESType: "integer", IgnoreMalformed: &igTrue},
		},
	}
	if got := extractIgnoredFieldValuesMapR63(HitRow{
		Source: nil,
	}, igSchema); got != nil {
		t.Fatalf("expected nil on empty source, got %v", got)
	}
	igMap := extractIgnoredFieldValuesMapR63(HitRow{
		Source: []byte(`{"num":[null,99999999999999999999999999],"_ignored":["num"]}`),
	}, igSchema)
	if len(igMap["num"]) == 0 {
		t.Fatalf("expected huge overflow number captured as ignored value, got %v", igMap)
	}

	// clusterVariableWidthHistogramR63 Buckets <= 0 (L2906-2908).
	_ = clusterVariableWidthHistogramR63(nil, &esast.VariableWidthHistogramAggSpec{Field: "x", Buckets: -1})

	// validateAndApplyKeepValuesScriptPipelinesR63 null-value metric map (L3079-3082) + scriptUnboxesNullParam returning false (L3114).
	bsBuckets := []map[string]any{
		{"key": "a", "m": map[string]any{"value": nil}},
	}
	bsAggs := map[string]esast.AggSpec{
		"keep": {
			BucketSelector: &esast.BucketSelectorAggSpec{
				GapPolicy:   "keep_values",
				BucketsPath: map[string]string{"mv": "m"},
				Script:      map[string]any{"source": "params.mv > 0"},
			},
		},
	}
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63(bsBuckets, bsAggs)
	_, _ = validateAndApplyKeepValuesScriptPipelinesR63([]map[string]any{{"key": "a", "m": map[string]any{"nested": map[string]any{"x": 2.0}}}}, map[string]esast.AggSpec{
		"keep": {
			BucketSelector: &esast.BucketSelectorAggSpec{
				GapPolicy:   "keep_values",
				BucketsPath: map[string]string{"mv": "m", "mk": "no_such"},
				Script:      map[string]any{"source": "true"},
			},
		},
	})

	// formatSortValueWithEntryFormatR63 non-date field with format (L3251).
	nonDateSchema := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"tag": {ESType: "keyword", DorisType: schema.DorisVarchar},
		},
	}
	if v := formatSortValueWithEntryFormatR63("abc", esast.SortSpec{Entry: esast.SortFieldSpec{Field: "tag", Format: "0.00"}}, nonDateSchema); v != "abc" {
		t.Fatalf("expected unchanged non-date value, got %v", v)
	}

	// sortedRuntimeRangeAggIndicesAscR63 nil To / unparseable To (L3271, L3283).
	_ = sortedRuntimeRangeAggIndicesAscR63(&esast.RangeAggSpec{
		Field: "x",
		Ranges: []esast.RangeAggBucket{
			{From: 1, To: nil},
			{From: 1, To: "not-a-num"},
		},
	}, false, false, time.Now())

	// buildHighlightedSnippetsModeAwareWithFieldTypeR63 plain mode punctuation match (L3358-3360).
	_ = buildHighlightedSnippetsModeAwareWithFieldTypeR63(
		[]string{"foo---bar baz"},
		regexp.MustCompile(`---`),
		"<em>", "</em>", false, 0, 0, 0, -1, "plain", false,
	)

	// collectPercolateMultiDocMatchedQueriesMapR63 nil child query (L3813-3815) and zero matched queries (L3853-3854).
	_ = collectPercolateMultiDocMatchedQueriesMapR63(nil, map[string]any{"a": "b"}, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{Query: nil},
		Bool: &esast.BoolQuery{
			Must: []esast.Query{{Percolate: &esast.PercolateQuery{Field: "q"}}},
		},
	})

	// checkWeightedAvgMultiWeightOnDocsR63 hit with invalid JSON source (L3976-3977).
	_ = checkWeightedAvgMultiWeightOnDocsR63(
		map[string]esast.AggSpec{
			"wa": {WeightedAvg: &esast.WeightedAvgAggSpec{
				Value:  esast.WeightedAvgFieldSpec{Field: "v"},
				Weight: esast.WeightedAvgFieldSpec{Field: "w"},
			}},
		},
		[]HitRow{{Index: "idx1", Source: []byte(`{invalid`)}},
		map[string]*schema.IndexSchema{},
		nonDateSchema,
	)
}

func TestRound98CovW2B_Round63HandlersAndTombstones(t *testing.T) {
	srv := r98w2bNewServer(t, "r98w2b_r63", nil)
	r98w2bCreateIndex(t, srv, "open_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	r98w2bCreateIndex(t, srv, ".hidden_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	r98w2bCreateIndex(t, srv, "hid_nodot", `{"settings":{"index":{"hidden":true}},"mappings":{"properties":{"a":{"type":"keyword"}}}}`)
	r98w2bCreateIndex(t, srv, "ts_idx", `{
		"settings":{"index":{"mode":"time_series","routing_path":["host"]}},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"val":{"type":"long","time_series_metric":"gauge"}}}
	}`)

	// Create a data stream for handleReindexR63 + handleDataStreamLifecycleR63.
	rec := r98w2bDo(srv, http.MethodPut, "/_index_template/ds_tpl", `{
		"index_patterns": ["r98-ds*"],
		"data_stream": {},
		"template": {"mappings":{"properties":{"@timestamp":{"type":"date"}}}}
	}`)
	if rec.Code >= 300 {
		t.Fatalf("create template failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = r98w2bDo(srv, http.MethodPut, "/_data_stream/r98-ds1", "")
	if rec.Code >= 300 {
		t.Fatalf("create data stream failed (%d): %s", rec.Code, rec.Body.String())
	}

	// handleDataStreamLifecycleR63 readRequestBody error (L1197-1199).
	badReq := httptest.NewRequest(http.MethodPut, "/_data_stream/r98-ds*/_lifecycle", r98w2bErrReader{err: errors.New("read fail")})
	badRec := httptest.NewRecorder()
	srv.handleDataStreamLifecycleR63(badRec, badReq, "r98-ds*")
	if badRec.Code < 400 {
		t.Fatalf("expected error on unreadable body, got %d", badRec.Code)
	}

	// handleDataStreamLifecycleR63 wildcard GET & PUT (and keep handleIndexTemplateR63 call).
	_ = r98w2bDo(srv, http.MethodPut, "/_data_stream/r98-ds1/_lifecycle", `{"data_retention":"7d"}`)
	_ = r98w2bDo(srv, http.MethodGet, "/_data_stream/r98-ds*/_lifecycle", "")

	// handleReindexR63 targeting data stream with op_type != create (L1359-1363).
	riRec := r98w2bDo(srv, http.MethodPost, "/_reindex", `{"source":{"index":"open_idx"},"dest":{"index":"r98-ds1","op_type":"index"}}`)
	if riRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 reindex non-create to data stream, got %d: %s", riRec.Code, riRec.Body.String())
	}

	// handleIndexCloseR63: expand_wildcards=closed skips open index (L2127-2128), * skips hidden index (L2139-2140).
	clRec := r98w2bDo(srv, http.MethodPost, "/open_idx/_close?expand_wildcards=closed", "")
	_ = clRec
	clRec2 := r98w2bDo(srv, http.MethodPost, "/*/_close?expand_wildcards=open", "")
	_ = clRec2

	// validateTermsLookupsExistForReqR81: two lookups in same Terms.Lookups map; first fails, second hits missingIdx != "" (L2366-2368).
	if st, _, _ := srv.validateTermsLookupsExistForReqR81(nil, &esast.SearchRequest{
		Query: &esast.Query{
			Terms: &esast.TermsQuery{
				Lookups: map[string]esast.TermsLookupSpec{
					"a": {Index: "no_such_lk1", ID: "1", Path: "a"},
					"b": {Index: "no_such_lk2", ID: "2", Path: "a"},
				},
			},
		},
	}); st == 0 {
		t.Fatalf("expected missing lookup index error")
	}

	// recordTSDBTombstoneVersionR63 + applyTSDBTombstoneBatchR96 empty-index eviction (L1563-1565, L1648-1650).
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})
	seedMap := make(map[string]tsdbTombstoneEntryR63, maxTSDBTombstonesPerServerR63)
	now := time.Now().UnixNano()
	for i := 0; i < maxTSDBTombstonesPerServerR63-1; i++ {
		seedMap["d"+strconv.Itoa(i)] = tsdbTombstoneEntryR63{version: 1, updatedAt: now}
	}
	// Make a single oldest entry in a separate index so evicting 1 leaves docsMap empty and deletes the index key.
	tsdbTombstoneMuR63.Lock()
	tsdbTombstonesBySrvR63[srv] = map[string]map[string]tsdbTombstoneEntryR63{
		"ts_idx":      seedMap,
		"ts_oldest_1": {"d1": {version: 1, updatedAt: now - 10_000_000}},
		"ts_oldest_2": {"d2": {version: 1, updatedAt: now - 9_000_000}},
	}
	tsdbTombstoneMuR63.Unlock()
	srv.recordTSDBTombstoneVersionR63("ts_idx", "new1", 2)
	// Insert a second fresh entry in a batch so the oldest single-doc index (ts_oldest_2) is evicted (L1648-1650).
	tsdbTombstoneMuR63.Lock()
	tsdbTombstonesBySrvR63[srv]["ts_oldest_2"] = map[string]tsdbTombstoneEntryR63{
		"d2": {version: 1, updatedAt: now - 9_000_000},
	}
	tsdbTombstoneMuR63.Unlock()
	srv.applyTSDBTombstoneBatchR96([]tsdbTombstoneBatchOpR96{
		{indexName: "ts_idx", docID: "new2", ver: 3, deleted: true},
		{indexName: "ts_idx", docID: "new3", ver: 4, deleted: true},
	})

	// evalMultiIndexScriptFieldsWithPartialFailuresR63 caused_by branch (L4307-4309).
	r98w2bCreateIndex(t, srv, "sf_idx1", `{"mappings":{"properties":{"n":{"type":"long"}}}}`)
	r98w2bCreateIndex(t, srv, "sf_idx2", `{"mappings":{"properties":{"n":{"type":"long"}}}}`)
	reqSF := &esast.SearchRequest{
		ScriptFields: map[string]any{
			"bad": map[string]any{
				"script": map[string]any{
					"source": "if (params._source.n == 1) { throw new Exception('boom'); } return params._source.n;",
				},
			},
		},
	}
	httpSF := httptest.NewRequest(http.MethodPost, "/sf_idx1,sf_idx2/_search?allow_partial_search_results=true", nil)
	_, _, _, failures, _, _ := evalMultiIndexScriptFieldsWithPartialFailuresR63(
		srv,
		httpSF,
		[]string{"sf_idx1", "sf_idx2"},
		"sf_idx1",
		[]HitRow{
			{Index: "sf_idx1", ID: "1", Source: []byte(`{"n":1}`)},
			{Index: "sf_idx2", ID: "2", Source: []byte(`{"n":2}`)},
		},
		map[string]*schema.IndexSchema{
			"sf_idx1": srv.indices["sf_idx1"],
			"sf_idx2": srv.indices["sf_idx2"],
		},
		reqSF,
	)
	if len(failures) == 0 {
		t.Fatalf("expected shard failure for failing script_field on sf_idx1")
	}

	// populateMissingTokenCountValuesFromBackendR63 empty AggsSQL guard (L3576-3578).
	tcSchema := &schema.IndexSchema{
		IndexName:       "tc_idx",
		DorisTable:      "tbl_tc",
		SyntheticSource: true,
		Fields: map[string]schema.FieldBinding{
			"tc": {ESType: "token_count", ColumnName: "col_tc"},
		},
	}
	srv.populateMissingTokenCountValuesFromBackendR63(tcSchema, "1", map[string]any{}, "tc_idx", nil, nil)
}

// ============================================================================
// round72_search_runtime_scripts_aggs.go
// ============================================================================

func TestRound98CovW2B_Round72RuntimeScriptsAndRescore(t *testing.T) {
	srv := r98w2bNewServer(t, "r98w2b_r72", nil)
	r98w2bCreateIndex(t, srv, "r72_idx", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"},"text":{"type":"text"}}}}`)
	sc := srv.indices["r72_idx"]

	// hitsToRuntimeMatchedDocs + evalHitScriptFields FLS redaction via SearchScope (L60-62, L652-654).
	srv.mu.Lock()
	srv.securityUsers = map[string]map[string]any{
		"u1": {"username": "u1", "roles": []any{"fls_role"}, "enabled": true},
	}
	srv.securityRoles = map[string]map[string]any{
		"fls_role": {
			"indices": []any{
				map[string]any{
					"names":      []any{"r72_idx"},
					"privileges": []any{"read"},
					"field_security": map[string]any{
						"grant": []any{"n"},
					},
				},
			},
		},
	}
	srv.mu.Unlock()
	httpFLS := httptest.NewRequest(http.MethodPost, "/r72_idx/_search", nil)
	httpFLS = httpFLS.WithContext(context.WithValue(httpFLS.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{
		username: "u1",
		roles:    []string{"fls_role"},
	}))
	flsCtx := withHTTPRequestCtxR69(context.Background(), httpFLS)
	scope := newActiveSearchScopeR63(flsCtx, srv, nil, nil)
	withActiveSearchScopeR63(flsCtx, scope)
	flsHit := HitRow{Index: "r72_idx", ID: "1", Source: []byte(`{"tag":"secret","n":42}`), SearchScope: scope}
	docs := hitsToRuntimeMatchedDocs([]HitRow{flsHit}, sc)
	if len(docs) != 1 {
		t.Fatalf("expected 1 doc")
	}
	if _, hasTag := docs[0].doc["tag"]; hasTag {
		t.Fatalf("expected tag redacted by FLS")
	}
	_ = evalHitScriptFields(flsHit, map[string]any{"x": map[string]any{"source": "doc['n'].value"}}, sc)

	// applyRuntimeSearchScriptsWithMatchedAndGlobal:
	// - FunctionScore.MinScore skip (L270-271)
	// - ScriptScore.MinScore skip (L273-274)
	// - globalHits + AliasFilter script skip (L311-312)
	// - Collapse + SearchAfter skip (L389-390)
	h1 := HitRow{Index: "r72_idx", ID: "1", Score: 1.0, Source: []byte(`{"tag":"a","n":1}`)}
	h2 := HitRow{Index: "r72_idx", ID: "2", Score: 2.0, Source: []byte(`{"tag":"b","n":2}`)}
	fsMin := 999.0
	applyRuntimeSearchScriptsWithMatchedAndGlobal([]HitRow{h1}, nil, nil, 1, &esast.SearchRequest{
		Query: &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				MinScore: &fsMin,
				Query:    &esast.Query{MatchAll: map[string]any{}},
			},
		},
	}, sc, false)
	applyRuntimeSearchScriptsWithMatchedAndGlobal([]HitRow{h1}, nil, nil, 1, &esast.SearchRequest{
		Query: &esast.Query{
			ScriptScore: &esast.ScriptScoreQuery{
				MinScore: &fsMin,
				Script:   &esast.ScriptSpec{Source: "1.0"},
			},
		},
	}, sc, false)
	afScript := esast.Query{
		Script: &esast.ScriptQuery{Script: esast.ScriptSpec{Source: "doc['n'].value > 10"}},
	}
	applyRuntimeSearchScriptsWithMatchedAndGlobal([]HitRow{h1}, []HitRow{h1}, nil, 1, &esast.SearchRequest{
		AliasFilter: &afScript,
	}, sc, false)
	applyRuntimeSearchScriptsWithMatchedAndGlobal([]HitRow{h1, h2}, nil, nil, 2, &esast.SearchRequest{
		Collapse:    &esast.CollapseSpec{Field: "tag"},
		Sort:        esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "n", Order: "asc"}}},
		SearchAfter: []any{100},
	}, sc, false)

	// applyRescoreToHits negative WindowSize (L478-479).
	srv.applyRescoreToHits(&esast.SearchRequest{
		Rescore: []esast.RescoreSpec{{
			WindowSize: r98w2bPtrInt(-1),
			Query:      &esast.RescoreQuerySpec{RescoreQuery: &esast.Query{MatchAll: map[string]any{}}},
		}},
	}, []HitRow{h1}, map[string]*schema.IndexSchema{"r72_idx": sc}, sc, 10)

	// evalHitRescoreQuery:
	// - FunctionScore with Query: nil and MinScore (L612-614, L625-627)
	// - ScriptScore with MinScore (L628-630)
	_, _ = srv.evalHitRescoreQuery(h1, &esast.Query{
		FunctionScore: &esast.FunctionScoreQuery{
			MinScore: r98w2bPtrFloat(999.0),
		},
	}, sc)
	_, _ = srv.evalHitRescoreQuery(h1, &esast.Query{
		ScriptScore: &esast.ScriptScoreQuery{
			MinScore: r98w2bPtrFloat(999.0),
			Script:   &esast.ScriptSpec{Source: "1.0"},
		},
	}, sc)
}

func TestRound98CovW2B_Round72AggsAndHelpers(t *testing.T) {
	// evalMovingPercentilesFallbackWithTargetR65: empty pcts default (L873-875),
	// outValues[pk] = nil (L966-968), strMap[k] = nil (L975-977).
	mpBuckets := []map[string]any{
		{"key": 1, "pct": map[string]any{}},
		{"key": 2},
	}
	evalMovingPercentilesFallbackWithTargetR65(mpBuckets, "mp", &esast.MovingPercentilesAggSpec{
		BucketsPath: "pct",
		Window:      r98w2bPtrInt(1),
		Format:      "0.00",
	}, nil)
	evalMovingPercentilesFallbackWithTargetR65(mpBuckets, "mp2", &esast.MovingPercentilesAggSpec{
		BucketsPath: "pct",
		Window:      r98w2bPtrInt(1),
		Format:      "0.00",
		Percents:    []float64{50.0},
	}, nil)
	// Middle bucket has 99.0 but not 50.0 -> cnt==0 for 50.0 -> outValues[pk]=nil & strMap[k]=nil (L966-968, L975-977).
	mpBucketsGap := []map[string]any{
		{"key": 1, "pct": map[string]any{"values": map[string]any{"50.0": 10.0}}},
		{"key": 2, "pct": map[string]any{"values": map[string]any{"99.0": 20.0}}},
		{"key": 3, "pct": map[string]any{"values": map[string]any{"50.0": 30.0}}},
	}
	evalMovingPercentilesFallbackWithTargetR65(mpBucketsGap, "mp3", &esast.MovingPercentilesAggSpec{
		BucketsPath: "pct",
		Window:      r98w2bPtrInt(1),
		Shift:       r98w2bPtrInt(1),
		Format:      "0.00",
		Percents:    []float64{50.0},
	}, nil)

	// applyTrueCumulativeCardinalityWithHitsR65: map buckets non-numeric keys (L1123) and key_as_string only (L1171-1173).
	sc := &schema.IndexSchema{
		IndexName: "cc_idx",
		Fields: map[string]schema.FieldBinding{
			"tag": {ESType: "keyword"},
			"u":   {ESType: "unsigned_long"},
		},
	}
	ccAggs := map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "tag"},
			Aggs: map[string]esast.AggSpec{
				"cc": {CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "tag"}},
			},
		},
	}
	ccOut := map[string]any{
		"outer": map[string]any{
			"buckets": map[string]any{
				"b": map[string]any{"key_as_string": "b", "doc_count": int64(1)},
				"a": map[string]any{"key_as_string": "a", "doc_count": int64(1)},
			},
		},
	}
	applyTrueCumulativeCardinalityWithHitsR65(ccAggs, ccOut, []HitRow{
		{Index: "cc_idx", ID: "1", Source: []byte(`{"tag":"a"}`)},
		{Index: "cc_idx", ID: "2", Source: []byte(`{"tag":"b"}`)},
	}, sc)

	// resolveMultiTermsFieldTypeR65: unsigned_long + keyword -> unsigned_long (L1331-1333).
	scU := &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"u": {ESType: "unsigned_long"}}}
	scK := &schema.IndexSchema{Fields: map[string]schema.FieldBinding{"u": {ESType: "keyword"}}}
	if got := resolveMultiTermsFieldTypeR65(esast.MultiTermTermSpec{Field: "u"}, scK, map[string]*schema.IndexSchema{"a": scK, "b": scU}); got != "unsigned_long" {
		t.Fatalf("expected unsigned_long, got %q", got)
	}

	// recomputeMultiIndexMultiTermsR65: non-conflict skip (L1403-1404), unrelated agg row kept (L1411), sc==nil fallback (L1416-1418).
	scLong := &schema.IndexSchema{IndexName: "i1", Fields: map[string]schema.FieldBinding{"k": {ESType: "long"}}}
	scDouble := &schema.IndexSchema{IndexName: "i2", Fields: map[string]schema.FieldBinding{"k": {ESType: "double"}}}
	recomputeMultiIndexMultiTermsR65(
		map[string]esast.AggSpec{
			"same": {MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "u"}}}},
			"conf": {MultiTerms: &esast.MultiTermsAggSpec{Terms: []esast.MultiTermTermSpec{{Field: "k"}}}},
		},
		[]HitRow{
			{Index: "i1", ID: "1", Source: []byte(`{"k":1}`)},
			{Index: "i_nil", ID: "2", Source: []byte(`{"k":2}`)},
		},
		map[string]*schema.IndexSchema{"i1": scLong, "i2": scDouble},
		scLong,
		[]AggRow{{AggName: "other_agg", BucketKey: "x", DocCount: 1}},
	)

	// runtimeParentMatchedDocsR65 parent role mismatch (L1578-1579).
	joinSchema := &schema.IndexSchema{
		Fields: map[string]schema.FieldBinding{
			"rel": {ESType: "join", Relations: map[string]any{"question": []any{"answer"}}},
		},
	}
	_ = runtimeParentMatchedDocsR65(
		joinSchema,
		[]runtimeMatchedDoc{{hit: HitRow{Index: "j", ID: "c1"}, doc: map[string]any{"rel": map[string]any{"name": "answer", "parent": "p1"}}}},
		[]runtimeMatchedDoc{{hit: HitRow{Index: "j", ID: "p1"}, doc: map[string]any{"__meta_id": "p1", "rel": map[string]any{"name": "other_role"}}}},
		"answer",
	)

	// compareMultiTermsTuplesWithTypesR65 shorter slice (L1690-1692).
	if c := compareMultiTermsTuplesWithTypesR65([]any{"a"}, []any{"a", "b"}, "a", "a|b", nil); c != -1 {
		t.Fatalf("expected -1, got %d", c)
	}

	// sortMultiTermsBucketsWithSchemaR65 !okI (L1779-1781).
	_ = sortMultiTermsBucketsWithSchemaR65([]map[string]any{
		{"key": []any{"b"}, "doc_count": 1, "avg_x": map[string]any{"value": 5.0}},
		{"key": []any{"a"}, "doc_count": 1},
		{"key": []any{"c"}, "doc_count": 1, "avg_x": map[string]any{"value": 2.0}},
	}, map[string]any{"avg_x": "asc"}, nil, nil, nil)

	// topMetricsHasMetricFieldR65 empty prop (L1897-1899).
	if topMetricsHasMetricFieldR65(&esast.TopMetricsAggSpec{}, "metrics.") {
		t.Fatalf("expected false for empty metric prop")
	}

	// extractBucketAnyValueBySegsR65 nested metric path (L1948-1950).
	v, ok := extractBucketAnyValueBySegsR65(map[string]any{
		"tm": map[string]any{
			"top": []map[string]any{
				{"metrics": map[string]any{"nested": map[string]any{"x": 7}}},
			},
		},
	}, []string{"tm", "metrics", "nested", "x"})
	if !ok || v != 7 {
		t.Fatalf("expected nested metric 7, got %v (%v)", v, ok)
	}

	// validateTopHitsAndPipelineScriptErrorsR65:
	// - non-top_hits path / short segs (L2208-2210, L2220-2222)
	// - empty top_hits grpRows (L2302-2303)
	// - nested []map[string]any and []any error propagation (L2424-2426, L2441-2443)
	badPipeAggs := map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "tag"},
			Aggs: map[string]esast.AggSpec{
				"inner": {
					Terms: &esast.TermsAggSpec{Field: "tag"},
					Aggs: map[string]esast.AggSpec{
						"bs": {
							BucketScript: &esast.BucketSelectorAggSpec{
								BucketsPath: map[string]string{"x": "m"},
								Script:      map[string]any{"source": "throw new Exception('err')"},
							},
						},
					},
				},
			},
		},
	}
	_ = validateTopHitsAndPipelineScriptErrorsR65(badPipeAggs, nil, map[string]any{
		"outer": map[string]any{
			"buckets": []map[string]any{
				{"key": "a", "inner": map[string]any{"buckets": []map[string]any{{"key": "b", "m": map[string]any{"value": 1.0}}}}},
			},
		},
	}, nil)
	_ = validateTopHitsAndPipelineScriptErrorsR65(badPipeAggs, nil, map[string]any{
		"outer": map[string]any{
			"buckets": []any{
				map[string]any{"key": "a", "inner": map[string]any{"buckets": []map[string]any{{"key": "b", "m": map[string]any{"value": 1.0}}}}},
			},
		},
	}, nil)
	thAggs := map[string]esast.AggSpec{
		"outer": {
			Terms: &esast.TermsAggSpec{Field: "tag"},
			Aggs: map[string]esast.AggSpec{
				"th": {TopHits: &esast.TopHitsAggSpec{}},
				"bs": {
					BucketSelector: &esast.BucketSelectorAggSpec{
						BucketsPath: map[string]string{"x": "th.not_source.foo", "y": "other"},
						Script:      map[string]any{"source": "true"},
					},
				},
			},
		},
	}
	_ = validateTopHitsAndPipelineScriptErrorsR65(
		thAggs,
		[]AggRow{{AggName: "outer.th", BucketKey: "a\x1f1", DocCount: 1}},
		map[string]any{"outer": map[string]any{"buckets": []map[string]any{{"key": "a"}}}},
		func(string) *HitRow { return nil },
	)

	// extractRawHistBoundsFromBodyR65 with "aggregations" (L2619-2621).
	hb := extractRawHistBoundsFromBodyR65([]byte(`{"aggregations":{"h":{"histogram":{"field":"n","interval":10,"extended_bounds":{"min":0,"max":100}}}}}`))
	if len(hb) == 0 {
		t.Fatalf("expected histogram bounds from aggregations key")
	}

	// injectZeroFieldTermsAggRowsR65: missing field (L2656-2657) and null value (L2670-2671).
	srv := r98w2bNewServer(t, "r98w2b_zft", nil)
	r98w2bCreateIndex(t, srv, "zft_idx", `{"mappings":{"properties":{"tag":{"type":"keyword"}}}}`)
	r98w2bSeedDoc(t, srv, "zft_idx", "1", `{"tag":null}`)
	_ = srv.injectZeroFieldTermsAggRowsR65(context.Background(), &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"missing_f": {Terms: &esast.TermsAggSpec{Field: "nope", MinDocCount: r98w2bPtrInt(0)}},
			"null_f":    {Terms: &esast.TermsAggSpec{Field: "tag", MinDocCount: r98w2bPtrInt(0)}},
		},
	}, []string{"zft_idx"}, nil, nil)

	// schemaHasDerivedDocFieldsR68(nil) (L2691-2693).
	if schemaHasDerivedDocFieldsR68(nil) {
		t.Fatalf("expected false for nil schema")
	}
}

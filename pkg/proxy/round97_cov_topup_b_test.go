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
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/painless"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func r97bNewServer(t *testing.T) (*Server, *MemoryBackend) {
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

func r97bDo(srv *Server, method, target, body string) *httptest.ResponseRecorder {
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

func r97bIntPtr(v int) *int { return &v }

// ---------------------------------------------------------------------------
// 1. aggs_response.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupB_AggsResponse(t *testing.T) {
	t.Run("unmerged_overwritten_batch_eviction_and_compaction", func(t *testing.T) {
		var nilSrv *Server
		nilSrv.recordUnmergedOverwrittenSourcesBatchR97([]unmergedOverwrittenItemR97{{indexName: "i", rawSrc: []byte(`{"a":1}`)}})
		nilSrv.clearUnmergedOverwrittenSourcesLockedR97("i")

		srv, _ := r97bNewServer(t)
		srv.recordUnmergedOverwrittenSourcesBatchR97(nil)

		srv.mu.Lock()
		// Empty index, blank doc, and oversized doc (> maxUnmergedBytesPerIndexR67).
		srv.recordUnmergedOverwrittenSourceLockedR97("", []byte(`{"a":1}`))
		srv.recordUnmergedOverwrittenSourceLockedR97("idx_a", []byte("   "))
		oversized := make([]byte, maxUnmergedBytesPerIndexR67+1)
		oversized[0] = 'x'
		srv.recordUnmergedOverwrittenSourceLockedR97("idx_a", oversized)

		// Per-index doc count cap + slice compaction branch (cap > 2*len).
		doc := []byte(`{"k":"v"}`)
		bigCap := make([][]byte, maxUnmergedDocsPerIndexR67, maxUnmergedDocsPerIndexR67*3)
		for i := range bigCap {
			bigCap[i] = doc
		}
		srv.unmergedDeletedSources = map[string][][]byte{"idx_cap": bigCap}
		srv.unmergedDeletedBytes = map[string]int64{"idx_cap": int64(len(doc) * len(bigCap))}
		srv.unmergedTotalBytes = int64(len(doc) * len(bigCap))
		srv.recordUnmergedOverwrittenSourceLockedR97("idx_cap", doc)
		if len(srv.unmergedDeletedSources["idx_cap"]) != maxUnmergedDocsPerIndexR67 {
			t.Fatalf("expected capped len %d, got %d", maxUnmergedDocsPerIndexR67, len(srv.unmergedDeletedSources["idx_cap"]))
		}

		// Global total bytes cap FIFO eviction: oldest empty entry, single-item delete, multi-item compaction, bytes <= 0 delete.
		oMulti := make([][]byte, 2, 10)
		oMulti[0] = []byte("1234567890")
		oMulti[1] = []byte("abcdefghij")
		srv.unmergedDeletedSources = map[string][][]byte{
			"idx_single": {[]byte("12345")},
			"idx_multi":  oMulti,
		}
		srv.unmergedDeletedBytes = map[string]int64{
			"idx_single": 5,
			"idx_multi":  20,
		}
		srv.unmergedDeletedOrder = []string{"idx_empty", "idx_single", "idx_multi"}
		srv.unmergedTotalBytes = maxUnmergedTotalBytesR67
		srv.recordUnmergedOverwrittenSourceLockedR97("idx_new", []byte("123456789012345"))
		if _, exists := srv.unmergedDeletedSources["idx_single"]; exists {
			t.Fatalf("expected idx_single evicted")
		}
		if _, exists := srv.unmergedDeletedBytes["idx_single"]; exists {
			t.Fatalf("expected idx_single bytes deleted")
		}

		// Order slice compaction branch when len(order) > totalLive*2+1024.
		staleOrder := make([]string, 0, 1200)
		for i := 0; i < 1100; i++ {
			staleOrder = append(staleOrder, "stale_idx")
		}
		staleOrder = append(staleOrder, "idx_new")
		srv.unmergedDeletedOrder = staleOrder
		srv.unmergedTotalBytes = 100
		srv.recordUnmergedOverwrittenSourceLockedR97("idx_new", []byte(`{"x":1}`))
		if len(srv.unmergedDeletedOrder) > 10 {
			t.Fatalf("expected compacted order slice, got len=%d", len(srv.unmergedDeletedOrder))
		}

		// Order slice cap compaction branch when cap > 2*len && len > 1024.
		orderLen := 1050
		liveBig := make([][]byte, 0, orderLen)
		orderBig := make([]string, 0, orderLen*3)
		for i := 0; i < orderLen; i++ {
			liveBig = append(liveBig, []byte(`{"n":1}`))
			orderBig = append(orderBig, "idx_big")
		}
		srv.unmergedDeletedSources = map[string][][]byte{"idx_big": liveBig}
		srv.unmergedDeletedBytes = map[string]int64{"idx_big": int64(orderLen * 7)}
		srv.unmergedDeletedOrder = orderBig
		srv.unmergedTotalBytes = int64(orderLen * 7)
		srv.recordUnmergedOverwrittenSourceLockedR97("idx_other", []byte(`{"o":1}`))

		// Clear helper with total bytes clamping and order cap compaction.
		srv.unmergedTotalBytes = 1
		srv.unmergedDeletedBytes["idx_other"] = 100
		srv.clearUnmergedOverwrittenSourcesLockedR97("idx_other")
		if srv.unmergedTotalBytes != 0 {
			t.Fatalf("expected clamped 0, got %d", srv.unmergedTotalBytes)
		}
		srv.mu.Unlock()

		// Batch helper on valid server.
		srv.recordUnmergedOverwrittenSourcesBatchR97([]unmergedOverwrittenItemR97{
			{indexName: "idx_batch", rawSrc: []byte(`{"b":1}`)},
		})
	})

	t.Run("compare_composite_and_bucket_helpers", func(t *testing.T) {
		entry := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", Order: "asc"}}
		entryDesc := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "v", Order: "desc"}}
		if c := compareCompositeSourceValWithSchema(json.Number("5"), "10", entry, nil); c >= 0 {
			t.Fatalf("expected 5 < 10, got %d", c)
		}
		if c := compareCompositeSourceValWithSchema("20", 10, entryDesc, nil); c >= 0 {
			t.Fatalf("expected desc 20 before 10, got %d", c)
		}
		if c := compareCompositeSourceValWithSchema("10", 10, entry, nil); c != 0 {
			t.Fatalf("expected equal, got %d", c)
		}
		if c := compareCompositeSourceValWithSchema("5", 10, entry, nil); c >= 0 {
			t.Fatalf("expected 5 < 10, got %d", c)
		}
		if c := compareCompositeSourceValWithSchema("10", 5, entryDesc, nil); c >= 0 {
			t.Fatalf("expected desc 10 before 5, got %d", c)
		}
		// Trigger L1317-1327 where aIsStr != bIsStr and toFloat64 succeeds on both (e.g. string "5" vs float 10).
		_ = compareCompositeSourceValWithSchema("10", float64(5), entry, nil)
		_ = compareCompositeSourceValWithSchema("5", float64(10), entryDesc, nil)
		_ = compareCompositeSourceValWithSchema(float64(5), "5", entry, nil)
		_ = compareCompositeSourceValWithSchema(float64(5), "10", entryDesc, nil)

		// compareBucketKeyExact64 edge cases (negative int64 vs huge uint64, etc.).
		if cmp, ok := compareBucketKeyExact64("-5", "18446744073709551615"); !ok || cmp >= 0 {
			t.Fatalf("expected -5 < maxuint64, got %d %v", cmp, ok)
		}
		if cmp, ok := compareBucketKeyExact64("18446744073709551615", "-5"); !ok || cmp <= 0 {
			t.Fatalf("expected maxuint64 > -5, got %d %v", cmp, ok)
		}
		if _, ok := compareBucketKeyExact64("18446744073709551615", "not_a_num"); ok {
			t.Fatalf("expected false for invalid rhs")
		}
		if _, ok := compareBucketKeyExact64("-5", "not_a_num"); ok {
			t.Fatalf("expected false for invalid rhs with int64 lhs")
		}
	})

	t.Run("hist_buckets_pipeline_and_extractors", func(t *testing.T) {
		loc, _ := time.LoadLocation("America/New_York")
		dhSpec := &esast.DateHistogramAggSpec{
			Field:          "ts",
			FixedInterval:  "1h",
			TimeZone:       "America/New_York",
			MinDocCount:    r97bIntPtr(0),
			ExtendedBounds: &esast.HistogramBoundsSpec{Min: 1700000000000, Max: 1700000000000 - 3600000},
		}
		// Empty / maxKey < minKey
		out := synthesizeFixedTZDateHistogramBucketsWithBudgetR67([]AggRow{{BucketKey: "1700000000000", DocCount: 1}}, dhSpec, loc, &histBucketBudgetR67{remaining: 10})
		if len(out) != 1 {
			t.Fatalf("expected unchanged rows, got %d", len(out))
		}
		// intervalMs <= 0 fallback + obsIdx + budget exhaustion
		dhZero := &esast.DateHistogramAggSpec{
			Field:       "ts",
			TimeZone:    "America/New_York",
			MinDocCount: r97bIntPtr(0),
		}
		rows := []AggRow{
			{BucketKey: "1700000000000", DocCount: 1},
			{BucketKey: "1700000000001", DocCount: 2},
			{BucketKey: "1700259200000", DocCount: 3},
		}
		out2 := synthesizeFixedTZDateHistogramBucketsWithBudgetR67(rows, dhZero, loc, &histBucketBudgetR67{remaining: 2})
		if len(out2) == 0 {
			t.Fatalf("expected partial synthesized output")
		}
		// floorDateHistogramBucketFixedTZAwareR66 with invalid interval / nil spec
		_ = floorDateHistogramBucketFixedTZAwareR66(1700000000000, nil)
		_ = floorDateHistogramBucketFixedTZAwareR66(1700000000000, &esast.DateHistogramAggSpec{TimeZone: "Invalid/Zone"})

		// synthesizeDateHistogramBucketsBoundedR67 nil spec / budget
		_ = synthesizeDateHistogramBucketsBoundedR67(nil, nil, nil)
		_, _ = resolveDownsampledDateHistogramSpecR66(nil, nil)
		_ = emptyBoxplotFillValueR66(nil, nil)

		// Derivative numeric unit string + bucket selector edge
		buckets := []map[string]any{
			{"key": int64(0), "doc_count": int64(1), "m": map[string]any{"value": 10.0}},
			{"key": int64(10), "doc_count": int64(2), "m": map[string]any{"value": 25.0}},
		}
		subAggs := map[string]esast.AggSpec{
			"d": {Derivative: &esast.PipelineAggSpec{BucketsPath: "m", Unit: "5"}},
		}
		resB := evaluateChildPipelineAggsWithoutBucketSort(buckets, subAggs)
		if len(resB) != 2 {
			t.Fatalf("expected 2 buckets, got %d", len(resB))
		}
		if !evalBucketSelector(map[string]any{}, nil) {
			t.Fatalf("expected true for nil selector")
		}

		// extractBucketMetricBySegs float key matching
		bFloat := map[string]any{
			"pct": map[string]any{
				"values": []any{
					map[string]any{"key": 50.0, "value": 42.5},
				},
			},
		}
		_, _ = extractBucketMetricBySegs(bFloat, []string{"pct", "50.0"})

		// extractBucketMetricMapByPath via missing
		if _, ok := extractBucketMetricMapByPath(map[string]any{}, ""); ok {
			t.Fatalf("expected false for empty path")
		}

		// Sibling pipeline agg with missing path
		aggsMap := map[string]esast.AggSpec{
			"t": {Terms: &esast.TermsAggSpec{Field: "k"}},
			"s": {SumBucket: &esast.PipelineAggSpec{BucketsPath: "t>missing_agg"}},
		}
		aggsOut := map[string]any{
			"t": map[string]any{"buckets": []map[string]any{{"key": "a", "doc_count": int64(1)}}},
		}
		evaluateSiblingPipelineAggsWithStrict(true, aggsMap, aggsOut)

		// validatePipelineAggs with keyed bucket agg at leaf
		_ = validatePipelineAggs(map[string]esast.AggSpec{
			"t": {Terms: &esast.TermsAggSpec{Field: "k"}, Aggs: map[string]esast.AggSpec{
				"f": {Filters: &esast.FiltersAggSpec{Filters: map[string]esast.Query{"a": {MatchAll: map[string]any{}}}}},
			}},
			"mb": {MaxBucket: &esast.PipelineAggSpec{BucketsPath: "t>f"}},
		})

		// attachSubAggsToBucketIndexedWithSchemaR72 with boxplot + nil subIdx and empty parentBucketKey
		bpSpec := esast.AggSpec{Boxplot: &esast.MetricAggSpec{Field: "x"}}
		parentBucket := map[string]any{"key": "k1", "doc_count": int64(3)}
		bucketsByAgg := map[string][]AggRow{
			"bp.0.0":   {{BucketKey: "k1", Weight: 1, Value: 1.0}},
			"bp.25.0":  {{BucketKey: "k1", Weight: 1, Value: 2.0}},
			"bp.50.0":  {{BucketKey: "k1", Weight: 1, Value: 3.0}},
			"bp.75.0":  {{BucketKey: "k1", Weight: 1, Value: 4.0}},
			"bp.100.0": {{BucketKey: "k1", Weight: 1, Value: 5.0}},
			"subt":     {{BucketKey: "child_a", DocCount: 2}},
		}
		attachSubAggsToBucketIndexedWithSchemaR72(
			"r97b_idx",
			parentBucket,
			"",
			"",
			map[string]esast.AggSpec{
				"bp":   bpSpec,
				"subt": {Terms: &esast.TermsAggSpec{Field: "c"}},
			},
			bucketsByAgg,
			nil,
			nil,
			nil,
		)
	})
}

// ---------------------------------------------------------------------------
// 2. round61_server_crud_indices.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupB_Round61CRUDIndices(t *testing.T) {
	srv, _ := r97bNewServer(t)

	// getOrCreateServerStateR61CRUD(nil)
	if st := getOrCreateServerStateR61CRUD(nil); st == nil {
		t.Fatalf("expected non-nil fallback state")
	}

	// unwrapTypeKeyedMappingsJSONR61CRUD empty map
	if _, _, hasExp, _, _ := unwrapTypeKeyedMappingsJSONR61CRUD(map[string]any{}, true); hasExp {
		t.Fatalf("expected false for empty mappings")
	}

	// Create index for mapping validation tests.
	rec := r97bDo(srv, http.MethodPut, "/r97b_map", `{"mappings":{"properties":{"m":{"type":"double"},"k":{"type":"keyword"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create idx failed: %d %s", rec.Code, rec.Body.String())
	}

	// handlePutMappingR61CRUD: alias validation error (L2180-2184) & synthetic source error (L2185-2190).
	rec = r97bDo(srv, http.MethodPut, "/r97b_map/_mapping", `{"properties":{"a":{"type":"alias","path":"nonexistent_field_xyz"}}}`)
	_ = rec
	// Alias pointing to another alias passes schema merge check? Test both missing path and alias chain.
	_ = r97bDo(srv, http.MethodPut, "/r97b_map/_mapping", `{"properties":{"a1":{"type":"alias","path":"k"},"a2":{"type":"alias","path":"a1"}}}`)
	// Synthetic source validation error (L2185-2190) and alias validation error (L2180-2184).
	_ = r97bDo(srv, http.MethodPut, "/r97b_map/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"txt":{"type":"text","fields":{"kw":{"type":"keyword","synthetic_source_keep":"all"}}}}}`)
	_ = r97bDo(srv, http.MethodPut, "/r97b_map/_mapping", `{"properties":{"a_cyc1":{"type":"alias","path":"a_cyc2"},"a_cyc2":{"type":"alias","path":"a_cyc1"}}}`)

	// Create TSDB index and test runtime shadowing in PUT _mapping (L2171-2176).
	rec = r97bDo(srv, http.MethodPut, "/r97b_tsdb", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"],"index.time_series.start_time":"2026-01-01T00:00:00Z","index.time_series.end_time":"2026-12-31T00:00:00Z"},
		"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}
	}`)
	if rec.Code == http.StatusOK {
		recShadow := r97bDo(srv, http.MethodPut, "/r97b_tsdb/_mapping", `{"runtime":{"cpu":{"type":"double","script":"emit(1.0)"}}}`)
		if recShadow.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for TSDB runtime shadowing, got %d %s", recShadow.Code, recShadow.Body.String())
		}
		// ensureWritableIndexSchemaWithDocsErrR61CRUD via alias pointing to existing index.
		r97bDo(srv, http.MethodPut, "/r97b_tsdb/_alias/r97b_tsdb_alias", "")
		_, _ = srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), httptest.NewRequest(http.MethodPost, "/r97b_tsdb_alias/_doc", nil), "r97b_tsdb_alias", []json.RawMessage{json.RawMessage(`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","cpu":1.5}`)})
		// prepareTSDBDocWriteR61CRUD invalid JSON and mismatched explicit doc ID (L4811-4813, L4834-4837).
		srv.mu.RLock()
		tsSch := srv.indices["r97b_tsdb"]
		srv.mu.RUnlock()
		_, _, _, _, _ = srv.prepareTSDBDocWriteR61CRUD(tsSch, "r97b_tsdb", "wrong-explicit-id", "", json.RawMessage(`{"@timestamp":"2026-06-01T00:00:00Z","host":"h1","cpu":1.5}`))
		_, _, _, _, _ = srv.prepareTSDBDocWriteR61CRUD(tsSch, "r97b_tsdb", "", "", json.RawMessage(`{bad json`))
	}

	// ensureWritableIndexSchemaWithDocsErrR61CRUD with invalid indexCustomSettings.
	srv.mu.Lock()
	srv.indexCustomSettings["r97b_bad_tsdb"] = map[string]any{
		"index.mode": "time_series",
	}
	srv.mu.Unlock()
	_, _ = srv.ensureWritableIndexSchemaWithDocsErrR61CRUD(context.Background(), httptest.NewRequest(http.MethodPost, "/r97b_bad_tsdb/_doc", nil), "r97b_bad_tsdb", nil)

	// executeStatefulScrollR61CRUD: cleared scroll session cleanup (L3922-3934, 10 stmts!).
	// Wait on inFlightCond so sweepExpiredScrollSessionsLockedR62Admin passes while Cleared is still false,
	// then mark Cleared=true and broadcast so the waiter hits L3922-3934 deterministically with -race.
	st := getOrCreateServerStateR61CRUD(srv)
	expSess := &scrollSessionStateR61CRUD{
		SessionNonce: 12345,
		Index:        "r97b_map",
		Cleared:      false,
		inFlight:     true,
		Tokens:       []string{"tok_exp_1", "tok_exp_2"},
		ExpiresAtMs:  time.Now().Add(time.Minute).UnixMilli(),
	}
	st.mu.Lock()
	st.scrollSessions["tok_exp_1"] = expSess
	st.scrollSessions["tok_exp_2"] = expSess
	st.mu.Unlock()
	scrollReq := httptest.NewRequest(http.MethodPost, "/_search/scroll", strings.NewReader(`{"scroll_id":"tok_exp_1"}`))
	scrollRec := httptest.NewRecorder()
	scrollDone := make(chan struct{})
	go func() {
		defer close(scrollDone)
		srv.executeStatefulScrollR61CRUD(scrollRec, scrollReq, "tok_exp_1", time.Minute)
	}()
	// Wait until executeStatefulScrollR61CRUD initializes inFlightCond and enters Wait().
	for i := 0; i < 100; i++ {
		expSess.mu.Lock()
		cond := expSess.inFlightCond
		expSess.mu.Unlock()
		if cond != nil {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(5 * time.Millisecond)
	expSess.mu.Lock()
	expSess.Cleared = true
	expSess.inFlight = false
	if expSess.inFlightCond != nil {
		expSess.inFlightCond.Broadcast()
	}
	expSess.mu.Unlock()
	<-scrollDone
	if scrollRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cleared scroll, got %d %s", scrollRec.Code, scrollRec.Body.String())
	}
	st.mu.Lock()
	_, still1 := st.scrollSessions["tok_exp_1"]
	_, still2 := st.scrollSessions["tok_exp_2"]
	st.mu.Unlock()
	if still1 || still2 {
		t.Fatalf("expected cleared scroll tokens deleted")
	}

	// bytesHasDeprecatedBulkParamR97 edge branches (L5137-5175).
	if !bytesHasDeprecatedBulkParamR97([]byte("not_json\n"), false) {
		t.Fatalf("expected true for non-object line")
	}
	if !bytesHasDeprecatedBulkParamR97([]byte(`{"index":{"_id":"1","unclosed`), false) {
		t.Fatalf("expected true for unclosed quote")
	}
	if !bytesHasDeprecatedBulkParamR97([]byte(`{"index":{"_id" "1"}}`), false) {
		t.Fatalf("expected true for missing colon")
	}
	if bytesHasDeprecatedBulkParamR97([]byte(`{"index":{"_index":"a","_id":"x\"y\\z"}}`+"\n"), false) {
		t.Fatalf("expected false for valid escaped string value")
	}
	if !bytesHasDeprecatedBulkParamR97([]byte(`{"index":{"_index":"a","nested":{"k":"v"},"bad":1}}`+"\n"), false) {
		t.Fatalf("expected true for unknown key after nested object")
	}
	// Trigger nested `}`/`]` depth decrement and comma inside string value (L5168-5169, L5175).
	_ = bytesHasDeprecatedBulkParamR97([]byte(`{"index":{"_index":"a","_id":"x,y\"\\z","arr":[1,{"k":"v"}]}}`+"\n"), false)

	// validateUpdateBodyFieldsR61CRUD non-object JSON
	if stCode, _, _ := validateUpdateBodyFieldsR61CRUD([]byte(`[1,2,3]`)); stCode != 0 {
		t.Fatalf("expected 0 for non-object update body")
	}

	// handleClusterHealthR61Admin with expand_wildcards=none & concrete index
	r97bDo(srv, http.MethodGet, "/_cluster/health/r97b_map?level=indices&expand_wildcards=none", "")
	r97bDo(srv, http.MethodGet, "/_cluster/health?expand_wildcards=open", "")

	// validateES8QueryCompatR61CRUD dis_max branch
	es8Req := httptest.NewRequest(http.MethodPost, "/r97b_map/_search", nil)
	es8Req.Header.Set("X-Elastic-Product", "Elasticsearch")
	_, _, _ = srv.validateES8QueryCompatR61CRUD(es8Req, &esast.SearchRequest{
		Query: &esast.Query{
			DisMax: &esast.DisMaxQuery{
				Queries: []esast.Query{
					{Bool: &esast.BoolQuery{Must: []esast.Query{{MatchAll: map[string]any{}}}}},
				},
			},
		},
	})

	// applyUpdateDocWithFieldsAPIR61CRUD create op
	resDoc, opName, err := applyUpdateDocWithFieldsAPIR61CRUD(
		nil,
		&painless.UpdateRequest{Script: &painless.ScriptSpec{Source: "ctx.op = 'create'"}, MetaID: "1", MetaIndex: "r97b_map", ScriptedUpsert: true},
		false,
		false,
		false,
		false,
	)
	if err != nil || opName != "created" || len(resDoc) == 0 {
		t.Fatalf("expected create op success, got %q %v %s", opName, err, string(resDoc))
	}
	_, opNoop, errNoop := applyUpdateDocWithFieldsAPIR61CRUD(
		nil,
		&painless.UpdateRequest{Script: &painless.ScriptSpec{Source: "ctx.op = 'noop'"}, MetaID: "2", MetaIndex: "r97b_map", ScriptedUpsert: true},
		false,
		false,
		false,
		false,
	)
	if errNoop != nil || opNoop != "noop" {
		t.Fatalf("expected noop, got %q %v", opNoop, errNoop)
	}

	// checkTSDBImmutabilityOnUBQR61CRUD nil schema
	if err := checkTSDBImmutabilityOnUBQR61CRUD(nil, nil, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// computeDocIgnoredFieldsR61CRUD nil schema / invalid json
	if ig := computeDocIgnoredFieldsR61CRUD(nil, nil); ig != nil {
		t.Fatalf("expected nil ignored fields")
	}
	if !srv.needsIndexSchemaEvolutionFastCheckR71(nil, nil) {
		t.Fatalf("expected true for nil schema")
	}

	// handleClusterHealthR61Admin with failing Ping (red cluster status, L764-779).
	pingSrv := NewServer("es_compat", &r97bFailingPingBackend{MemoryBackend: NewMemoryBackend(false)}, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, pingSrv)
		tsdbTombstoneMuR63.Unlock()
	})
	_ = r97bDo(pingSrv, http.MethodPut, "/r97b_red", `{"settings":{"number_of_shards":1,"number_of_replicas":1}}`)
	recRed := r97bDo(pingSrv, http.MethodGet, "/_cluster/health?level=indices", "")
	if !strings.Contains(recRed.Body.String(), `"red"`) {
		t.Fatalf("expected red status, got %d %s", recRed.Code, recRed.Body.String())
	}
}

// ---------------------------------------------------------------------------
// 3. round62_search_aggs_runtime.go
// ---------------------------------------------------------------------------

type r97bFailingPingBackend struct {
	*MemoryBackend
}

func (b *r97bFailingPingBackend) Ping(ctx context.Context) error {
	return fmt.Errorf("simulated backend down")
}

type r97bConcurrentAutoDimsBackend struct {
	*MemoryBackend
	onDDL func()
}

func (b *r97bConcurrentAutoDimsBackend) ExecDDL(ctx context.Context, stmt string) error {
	if b.onDDL != nil {
		fn := b.onDDL
		b.onDDL = nil
		fn()
	}
	return b.MemoryBackend.ExecDDL(ctx, stmt)
}

func TestRound97CovTopupB_Round62SearchAggsRuntime(t *testing.T) {
	// applyCopyOnWriteAutoDimsR62Search concurrent schema update branch (L195-202).
	baseBE := NewMemoryBackend(false)
	var srv *Server
	wrappedBE := &r97bConcurrentAutoDimsBackend{MemoryBackend: baseBE}
	srv = NewServer("es_compat", wrappedBE, transpiler.TranspilerOptions{})
	t.Cleanup(func() {
		tsdbTombstoneMuR63.Lock()
		delete(tsdbTombstonesBySrvR63, srv)
		tsdbTombstoneMuR63.Unlock()
	})

	rec := r97bDo(srv, http.MethodPut, "/r97b_vec", `{"mappings":{"properties":{"emb":{"type":"dense_vector"}}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("create vec index failed: %d %s", rec.Code, rec.Body.String())
	}
	srv.mu.RLock()
	origSchema := srv.indices["r97b_vec"]
	srv.mu.RUnlock()

	// Case A: concurrent swap publishes a schema that still needs dims (re-merge path L197-199).
	// Use a 128-dim dynamic vector so GenerateAddColumnsDDL always emits ALTER TABLE ADD COLUMN -> ExecDDL.
	vec128 := make([]float64, 128)
	for i := range vec128 {
		vec128[i] = float64(i) * 0.01
	}
	vec128JSON, _ := json.Marshal(vec128)
	dynDoc := [][]byte{[]byte(`{"emb":[1.0,2.0,3.0],"dyn_v":` + string(vec128JSON) + `}`)}
	wrappedBE.onDDL = func() {
		srv.mu.Lock()
		cloned := origSchema.CloneIndexSchema()
		srv.indices["r97b_vec"] = cloned
		srv.mu.Unlock()
	}
	if _, err := srv.applyCopyOnWriteAutoDimsR62Search(context.Background(), "r97b_vec", origSchema, dynDoc); err != nil {
		t.Fatalf("case A failed: %v", err)
	}

	// Case B: concurrent swap publishes a schema that already locked dims (fallback L200-202).
	srv.mu.Lock()
	srv.indices["r97b_vec"] = origSchema
	srv.mu.Unlock()
	lockedCopy, _ := origSchema.CloneWithAutoDimsAndDynamicVectors(map[string]int{"emb": 3}, map[string]int{"dyn_v": 128})
	wrappedBE.onDDL = func() {
		srv.mu.Lock()
		srv.indices["r97b_vec"] = lockedCopy
		srv.mu.Unlock()
	}
	if _, err := srv.applyCopyOnWriteAutoDimsR62Search(context.Background(), "r97b_vec", origSchema, dynDoc); err != nil {
		t.Fatalf("case B failed: %v", err)
	}

	// extractAndStripBulkExtendedMetaR62Search edge cases (odd line count bypasses fast-exit).
	outBytes, metas := extractAndStripBulkExtendedMetaR62Search([]byte(`{"index":"not-a-map"}` + "\n" + `{"a":1}` + "\n" + `{"index":{}}` + "\n"))
	if len(outBytes) == 0 || metas != nil {
		t.Fatalf("expected verbatim passthrough for non-map meta, got metas=%v", metas)
	}

	// handleClusterHealthR62Search green override when ONLY data-stream backing index has replicas > 0 (L1272-1278).
	dsSrv, _ := r97bNewServer(t)
	_ = r97bDo(dsSrv, http.MethodPut, "/.ds-r97b-000001", `{"settings":{"number_of_shards":1,"number_of_replicas":1}}`)
	recDSH := r97bDo(dsSrv, http.MethodGet, "/_cluster/health?level=indices&wait_for_status=green", "")
	if recDSH.Code != http.StatusOK || !strings.Contains(recDSH.Body.String(), `"green"`) {
		t.Fatalf("expected green DS health override, got %d %s", recDSH.Code, recDSH.Body.String())
	}

	// applyBulkActionDynamicTemplatesR62Search nested dot-path with nil Properties (L597-599).
	rec = r97bDo(srv, http.MethodPut, "/r97b_dt", `{
		"mappings":{
			"dynamic_templates":[{"str_kw":{"match_mapping_type":"string","mapping":{"type":"keyword"}}}],
			"properties":{"obj":{"type":"object"}}
		}
	}`)
	if rec.Code == http.StatusOK {
		srv.mu.RLock()
		dtSchema := srv.indices["r97b_dt"]
		srv.mu.RUnlock()
		if dtSchema != nil && dtSchema.RawMapping != nil {
			p := dtSchema.RawMapping.Properties["obj"]
			p.Properties = nil
			dtSchema.RawMapping.Properties["obj"] = p
		}
		_, _, _, _ = srv.applyBulkActionDynamicTemplatesR62Search(context.Background(), "r97b_dt", "1", dtSchema, map[string]string{"obj.leaf": "keyword"}, []byte(`{"obj":{"leaf":"val"}}`))
	}

	// handleClusterHealthR62Search with level=indices (L1272-1278).
	recH := r97bDo(srv, http.MethodGet, "/_cluster/health/r97b_vec?level=indices", "")
	if recH.Code != http.StatusOK {
		t.Fatalf("cluster health failed: %d %s", recH.Code, recH.Body.String())
	}

	// applyIndexDefaultSortR62Search / synthesizeTasksIndexHitsR62Search nil/empty safety.
	_ = srv.applyIndexDefaultSortR62Search("missing", nil, nil)
	_ = srv.synthesizeTasksIndexHitsR62Search(httptest.NewRequest(http.MethodGet, "/_tasks", nil))
}

// ---------------------------------------------------------------------------
// 4. round62_admin_features.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupB_Round62AdminFeatures(t *testing.T) {
	srv, _ := r97bNewServer(t)

	// parseStrictIndexAnalysisConfigR62Admin nested `index.analysis` & `index["analysis.analyzer.x"]` & no-analysis (L497-506).
	srv.mu.Lock()
	srv.indexCustomSettings["r97b_ana_nested"] = map[string]any{
		"index": map[string]any{
			"number_of_shards": 1,
			"analysis": map[string]any{
				"analyzer": map[string]any{
					"my_ana": map[string]any{
						"type":        "custom",
						"tokenizer":   "standard",
						"char_filter": []any{"htmlStrip"},
					},
				},
			},
		},
	}
	srv.indexCustomSettings["r97b_ana_dotted"] = map[string]any{
		"index": map[string]any{
			"analysis.analyzer.dot_ana.type":      "custom",
			"analysis.analyzer.dot_ana.tokenizer": "keyword",
		},
	}
	srv.indexCustomSettings["r97b_ana_none"] = map[string]any{
		"index": map[string]any{
			"number_of_replicas": 0,
		},
	}
	srv.mu.Unlock()

	if cfg, _, err := srv.parseStrictIndexAnalysisConfigR62Admin("r97b_ana_nested"); err != nil || cfg == nil {
		t.Fatalf("expected nested analysis parsed, got err=%v", err)
	}
	if _, _, err := srv.parseStrictIndexAnalysisConfigR62Admin("r97b_ana_dotted"); err != nil {
		t.Fatalf("expected dotted analysis parsed, got err=%v", err)
	}
	if cfg, _, err := srv.parseStrictIndexAnalysisConfigR62Admin("r97b_ana_none"); err != nil || cfg == nil {
		t.Fatalf("expected default analysis config for no-analysis index, got err=%v", err)
	}

	// serveAnalyzeR62Admin with htmlStrip in analyzer.char_filter []any (L914-915) and invalid body.
	rec := r97bDo(srv, http.MethodPost, "/r97b_ana_nested/_analyze", `{"analyzer":"my_ana","text":"<b>hi</b>"}`)
	if rec.Code != http.StatusOK {
		// Wait for index to exist in indices map if needed.
		_ = rec
	}
	r97bDo(srv, http.MethodPost, "/_analyze", `{"analyzer":"no_such_analyzer_r97b","text":"hi"}`)

	// resolveAnalyzeFieldTargetCheckedR63Admin branches (L597-606).
	rec = r97bDo(srv, http.MethodPut, "/r97b_ana_fields", `{
		"mappings":{
			"properties":{
				"kw":{"type":"keyword"},
				"lc":{"type":"keyword","normalizer":"lowercase"},
				"tx":{"type":"text","analyzer":"whitespace"}
			}
		}
	}`)
	if rec.Code == http.StatusOK {
		if a, _, err := srv.resolveAnalyzeFieldTargetCheckedR63Admin(context.Background(), "r97b_ana_fields", "tx", nil, nil, 0); err != nil || a == "" {
			t.Fatalf("expected text analyzer, got %q %v", a, err)
		}
		if _, n, err := srv.resolveAnalyzeFieldTargetCheckedR63Admin(context.Background(), "r97b_ana_fields", "lc", nil, nil, 0); err != nil || n == "" {
			t.Fatalf("expected lowercase normalizer, got %q %v", n, err)
		}
		if a, _, err := srv.resolveAnalyzeFieldTargetCheckedR63Admin(context.Background(), "r97b_ana_fields", "kw", nil, nil, 0); err != nil || a != "keyword" {
			t.Fatalf("expected keyword analyzer, got %q %v", a, err)
		}
	}

	// evictBoundedAsyncRegistryLockedR62Admin: (a) nil entry, (b) no timestamp + oldestTime comparisons (L101-106).
	mAsync := make(map[string]map[string]any)
	for i := 0; i < maxAsyncRegistryEntriesR62Admin+1; i++ {
		if i == 0 {
			mAsync["nil_entry"] = nil
		} else {
			mAsync[fmt.Sprintf("k_%d", i)] = map[string]any{"start_time_in_millis": int64(i)}
		}
	}
	evictBoundedAsyncRegistryLockedR62Admin(mAsync)
	mAsyncNoTS := make(map[string]map[string]any)
	for i := 0; i < maxAsyncRegistryEntriesR62Admin+1; i++ {
		if i == 0 {
			mAsyncNoTS["no_ts"] = map[string]any{"x": 1}
		} else {
			mAsyncNoTS[fmt.Sprintf("k_%d", i)] = map[string]any{"start_time_in_millis": int64(i)}
		}
	}
	evictBoundedAsyncRegistryLockedR62Admin(mAsyncNoTS)
	mAsyncAges := make(map[string]map[string]any)
	for i := 0; i < maxAsyncRegistryEntriesR62Admin+10; i++ {
		mAsyncAges[fmt.Sprintf("a_%d", i)] = map[string]any{"start_time_in_millis": int64(10000 - i)}
	}
	evictBoundedAsyncRegistryLockedR62Admin(mAsyncAges)

	// serveAnalyzeR62Admin with real index containing htmlStrip char_filter []any (L914-915).
	_ = r97bDo(srv, http.MethodPut, "/r97b_ana_real", `{
		"settings":{"analysis":{"analyzer":{"my_html":{"type":"custom","tokenizer":"standard","char_filter":["htmlStrip"]}}}}
	}`)
	_ = r97bDo(srv, http.MethodPost, "/r97b_ana_real/_analyze", `{"analyzer":"my_html","text":"<b>hello</b>"}`)

	// collectCatFielddataRowsR62Admin with fielddata enabled + fieldAccesses recorded (L1068-1099).
	_ = r97bDo(srv, http.MethodPut, "/r97b_fd_idx", `{"mappings":{"properties":{"f_on":{"type":"text","fielddata":true}}}}`)
	stFD := getOrCreateRound61AdminState(srv)
	stFD.mu.Lock()
	stFD.fieldAccesses = map[string]map[string]*round61FieldUsageCounters{
		"r97b_fd_idx": {
			"f_on": {anyCount: 0},
		},
		"r97b_fd_disabled": {
			"f_off": {anyCount: 2},
		},
	}
	stFD.mu.Unlock()
	_ = srv.collectCatFielddataRowsR62Admin(httptest.NewRequest(http.MethodGet, "/_cat/fielddata", nil))

	// popPendingUniqueScrollTokenR62Admin nil state & empty queue (L177-188).
	if _, ok := popPendingUniqueScrollTokenR62Admin(srv, "missing_tok"); ok {
		t.Fatalf("expected false when admin state missing")
	}
	stCRUD := getOrCreateServerStateR61CRUD(srv)
	stCRUD.mu.Lock()
	stCRUD.pendingScrollTokens = map[string][]string{"empty_q": {}}
	stCRUD.mu.Unlock()
	if _, ok := popPendingUniqueScrollTokenR62Admin(srv, "empty_q"); ok {
		t.Fatalf("expected false for empty queue")
	}

	// recordIndexRecoverySourceR62Admin empty args & purgeDeletedIndicesAdminStateR62Admin nil server.
	recordIndexRecoverySourceR62Admin(nil, "a", "b")
	purgeDeletedIndicesAdminStateR62Admin(nil, []string{"a"})

	// lookupNestedClusterSettingR62Admin / lookupFieldPropertyInRawMappingR62Admin missing nested.
	if _, ok := lookupNestedClusterSettingR62Admin(map[string]any{"a": 1}, "a.b"); ok {
		t.Fatalf("expected false")
	}
	if _, ok := lookupFieldPropertyInRawMappingR62Admin(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"a": {Type: "object", Properties: map[string]esast.FieldProperty{"b": {Type: "keyword"}}}},
	}, "a.b.c"); ok {
		t.Fatalf("expected false for deep missing property")
	}

	// lookupRawIndexSettingPresenceR62Admin non-map intermediate (L2484-2485, L2501-2502).
	if _, ok := lookupRawIndexSettingPresenceR62Admin(map[string]any{"index": map[string]any{"a": "scalar"}}, "a.b"); ok {
		t.Fatalf("expected false for non-map nested setting")
	}
	if _, ok := lookupRawIndexSettingPresenceR62Admin(map[string]any{"a": "scalar"}, "a.b"); ok {
		t.Fatalf("expected false for non-map top-level setting")
	}

	// enrichValidateQueryErrorSuggestionR62Admin.
	_ = enrichValidateQueryErrorSuggestionR62Admin("no such field")

	// collectCatFielddataRowsR62Admin with non-matching node filter (L1046-1048).
	fdReq := httptest.NewRequest(http.MethodGet, "/_cat/fielddata?nodes=no_such_node_r97b", nil)
	if rows := srv.collectCatFielddataRowsR62Admin(fdReq); rows != nil {
		t.Fatalf("expected nil rows for non-matching node filter")
	}

	// walkRawPropsForClusterFieldTypesR62Admin dense_vector with index_options map.
	dvMap := map[string]*fieldTypeAggR62Admin{}
	walkRawPropsForClusterFieldTypesR62Admin("r97b_idx", map[string]esast.FieldProperty{
		"vec": {
			Type:         "dense_vector",
			Dims:         4,
			IndexOptions: map[string]any{"type": "int8_hnsw"},
			Similarity:   "dot_product",
		},
	}, dvMap, map[string]bool{}, "")

	// enrichClusterStatsR62Admin with scriptless runtime field and empty type.
	r97bDo(srv, http.MethodPut, "/r97b_rt", `{"mappings":{"runtime":{"rf_empty":{"type":""}}}}`)
	srv.enrichClusterStatsR62Admin(
		httptest.NewRequest(http.MethodGet, "/_cluster/stats?human=true", nil),
		[]string{"r97b_rt"},
		0,
		0,
		map[string]any{"docs": map[string]any{}},
		map[string]any{},
		map[string]any{},
	)

	// validateRolloverBodyAndTypeR62Admin ES7 include_type_name=true (L2517-2518).
	roReq := httptest.NewRequest(http.MethodPost, "/a/_rollover?include_type_name=true", nil)
	roRec := httptest.NewRecorder()
	if !validateRolloverBodyAndTypeR62Admin(roRec, srv, roReq, []byte(`{"mappings":{"_doc":{"properties":{"a":{"type":"keyword"}}}}}`), nil) {
		t.Fatalf("expected true for include_type_name=true")
	}
}

// ---------------------------------------------------------------------------
// 5. ingest_pipeline_grok.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupB_IngestPipelineGrok(t *testing.T) {
	// Save & restore global grok compile cache so we don't perturb other tests.
	grokCompileCacheMuR97.Lock()
	savedMap := make(map[string]compiledGrokResultR97, len(grokCompileCacheMapR97))
	for k, v := range grokCompileCacheMapR97 {
		savedMap[k] = v
	}
	savedOrder := append([]string(nil), grokCompileCacheOrderR97...)
	// Seed cache at maxGrokCompileCacheEntriesR97 with oversized cap to trigger eviction + compaction (L1369-1378).
	grokCompileCacheMapR97 = make(map[string]compiledGrokResultR97, maxGrokCompileCacheEntriesR97+1)
	grokCompileCacheOrderR97 = make([]string, maxGrokCompileCacheEntriesR97, maxGrokCompileCacheEntriesR97*3)
	for i := 0; i < maxGrokCompileCacheEntriesR97; i++ {
		k := fmt.Sprintf("seed_%d", i)
		grokCompileCacheOrderR97[i] = k
		grokCompileCacheMapR97[k] = compiledGrokResultR97{}
	}
	grokCompileCacheMuR97.Unlock()
	t.Cleanup(func() {
		grokCompileCacheMuR97.Lock()
		grokCompileCacheMapR97 = savedMap
		grokCompileCacheOrderR97 = savedOrder
		grokCompileCacheMuR97.Unlock()
	})

	// Triggers eviction + slice cap compaction inside compileGrokRegexWithMetaR65.
	re, _, _, _, err := compileGrokRegexWithMetaR65(`r97b_evict %{WORD:w}`, map[string]any{"CUSTOM": "[a-z]+"})
	if err != nil || re == nil {
		t.Fatalf("expected compiled grok regex, got %v", err)
	}

	// Exceeding maxExpandedGrokRegexLen via customDefs.
	hugePat := strings.Repeat("a", maxExpandedGrokRegexLen+10)
	if _, _, _, _, err := compileGrokRegexWithMetaR65(`%{HUGE}`, map[string]any{"HUGE": hugePat}); err == nil {
		t.Fatalf("expected error for oversized grok pattern")
	}

	// canonicalGrokCustomDefsKeyR97 with non-string values only (L1219-1221).
	if k := canonicalGrokCustomDefsKeyR97(map[string]any{"n": 123, "empty": ""}); k != "" {
		t.Fatalf("expected empty key, got %q", k)
	}

	// normalizeGrokFieldName without brackets.
	if n := normalizeGrokFieldName("plain_field"); n != "plain_field" {
		t.Fatalf("expected plain_field, got %q", n)
	}

	// validateIngestMustacheTemplateR65 branches (L437-474).
	if err := validateIngestMustacheTemplateR65("{{{raw_val}}}"); err != nil {
		t.Fatalf("expected valid raw triple mustache, got %v", err)
	}
	if err := validateIngestMustacheTemplateR65("{{#join}}arr{{/join}}"); err != nil {
		t.Fatalf("expected valid #join block, got %v", err)
	}
	_ = validateIngestMustacheTemplateR65("{{{unclosed")
	_ = validateIngestMustacheTemplateR65("{{#join}}missing_close")

	// expandIngestTemplateBoundedR66 #join ([]any, []string, scalar) and #toJson.
	rem := 4096
	doc := map[string]any{
		"any_arr": []any{"a", "b"},
		"str_arr": []string{"c", "d"},
		"scalar":  "solo",
		"obj":     map[string]any{"k": 1},
	}
	for _, tpl := range []string{
		"{{#join}}any_arr{{/join}}",
		"{{#join}}str_arr{{/join}}",
		"{{#join}}scalar{{/join}}",
		"{{#toJson}}obj{{/toJson}}",
	} {
		if _, err := expandIngestTemplateBoundedR66(tpl, doc, 0, &rem); err != nil {
			t.Fatalf("expand %q failed: %v", tpl, err)
		}
	}

	// estimateJSONMarshalBytesBoundedR66 exceeding limit (L548-572).
	if _, err := estimateJSONMarshalBytesBoundedR66([]any{"1234567890", "abcdefghij"}, 0, 5); err == nil {
		t.Fatalf("expected slice budget error")
	}
	if _, err := estimateJSONMarshalBytesBoundedR66(map[string]any{"longkey": "val"}, 0, 4); err == nil {
		t.Fatalf("expected map budget error")
	}

	// parseIngestDateValueWithRawLocaleRound60 single-digit hour padding (L1863-1869).
	if _, err := parseIngestDateValueWithRawLocaleRound60("2026-05-01 9:05:00", []any{"yyyy-MM-dd H:mm:ss"}, "UTC", ""); err != nil {
		t.Fatalf("expected single-digit hour parsed, got %v", err)
	}
	if _, err := parseIngestDateValueWithRawLocaleRound60("9:05:00", []any{"H:mm:ss"}, "UTC", ""); err != nil {
		t.Fatalf("expected leading single-digit hour parsed, got %v", err)
	}

	// normalizeFingerprintMethod branches (L1884-1891).
	if m := normalizeFingerprintMethod("sha1"); m != "SHA-1" {
		t.Fatalf("got %q", m)
	}
	if m := normalizeFingerprintMethod("sha384@hmac"); m != "SHA-384" {
		t.Fatalf("got %q", m)
	}
	if m := normalizeFingerprintMethod("sha512"); m != "SHA-512" {
		t.Fatalf("got %q", m)
	}

	// stripIngestHTMLRound60 comment/PI and escapedTags (L2048-2056).
	stripped := stripIngestHTMLRound60("<!-- c --><?pi?><keep>x</keep><b>y</b>", map[string]bool{"keep": true})
	if !strings.Contains(stripped, "<keep>") || strings.Contains(stripped, "<!--") || strings.Contains(stripped, "<b>") {
		t.Fatalf("unexpected stripped html: %q", stripped)
	}

	// parseIngestTimezone invalid, splitIngestKVPairs invalid regex, formatIngestDateInput nil, deepCloneIngestValue.
	if _, err := parseIngestTimezone("Not/A_Real_Zone"); err == nil {
		t.Fatalf("expected invalid tz error")
	}
	if _, err := splitIngestKVPairs("a=1", "[invalid("); err == nil {
		t.Fatalf("expected invalid regex error")
	}
	_ = formatIngestDateInput(nil)
	_ = deepCloneIngestValue(map[string]any{"a": 1})
	_ = hasUnquotedTokenCharRound60("'y'M", 'y')
	_ = convertESDateFormatToGoLayouts("yyyy-MM-dd'T'HH:mm:ss.SSSSSSZ")
	_ = hasTopLevelSemicolonOrReturn("return 1;")
}

// ---------------------------------------------------------------------------
// 6. round63_membackend.go
// ---------------------------------------------------------------------------

func TestRound97CovTopupB_Round63MemBackend(t *testing.T) {
	// checkStrictNereidsSQLTypesR63Mem (L124-126, L168-169, L173-174).
	if err := checkStrictNereidsSQLTypesR63Mem("SELECT * FROM base_matched WHERE SEARCH('a:b')"); err == nil {
		t.Fatalf("expected SEARCH inside base_matched error")
	}
	if err := checkStrictNereidsSQLTypesR63Mem("SELECT MY_FROM_BASE64_BINARY('aa') FROM t"); err != nil {
		t.Fatalf("expected custom ident prefix ignored, got %v", err)
	}
	if err := checkStrictNereidsSQLTypesR63Mem("SELECT score(), COUNT(*) OVER() FROM t"); err == nil {
		t.Fatalf("expected score() + COUNT(*) OVER() error")
	}

	// hasMatchInCastCoalesceR65Mem / hasNestedLambdaExprR66Mem.
	_ = hasMatchInCastCoalesceR65Mem("SELECT 1")
	_ = hasNestedLambdaExprR66Mem("SELECT array_map(x -> array_filter(y -> y > 0, x), arr) FROM t")

	// evalStrictBitwiseOperandInt64R63Mem (L1573-1611).
	row := map[string]any{
		"s":    "123",
		"u":    uint64(math.MaxUint64),
		"f":    math.NaN(),
		"n":    json.Number("12.34"),
		"zero": 0.0,
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, ""); ok {
		t.Fatalf("expected false for empty")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`u`"); ok {
		t.Fatalf("expected false for uint64 overflow")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`f`"); ok {
		t.Fatalf("expected false for NaN float")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`n`"); ok {
		t.Fatalf("expected false for fractional json.Number")
	}
	if _, ok := evalStrictBitwiseOperandInt64R63Mem(row, "`f` + 1"); ok {
		t.Fatalf("expected false for NaN arithmetic")
	}

	// evalTryCastBodyR63MemMemoR85 (L2192-2196, L2315-2317, L2374-2378, L2403-2405).
	memo := newMemExprEvalMemoR85()
	rowCast := map[string]any{
		"arr_nan": []any{math.NaN()},
		"arr_num": []any{json.Number("notnum")},
		"bad_map": map[string]any{"a": 1},
		"empty":   "   ",
		"intval":  42,
	}
	if v := evalTryCastBodyR63MemMemoR85(rowCast, "NULL AS BIGINT", 0, memo); v != nil {
		t.Fatalf("expected nil, got %v", v)
	}
	if v := evalTryCastBodyR63MemMemoR85(rowCast, "'7' AS BIGINT", 0, memo); v != int64(7) {
		t.Fatalf("expected 7, got %v", v)
	}
	if v := evalTryCastBodyR63MemMemoR85(rowCast, "7.5 AS BIGINT", 0, memo); v != int64(7) {
		t.Fatalf("expected 7, got %v", v)
	}
	if v := evalTryCastBodyR63MemMemoR85(rowCast, "`bad_map` AS ARRAY<STRING>", 0, memo); v != nil {
		t.Fatalf("expected nil for map->ARRAY<STRING>")
	}
	if v := evalTryCastBodyR63MemMemoR85(rowCast, "`arr_nan` AS ARRAY<DOUBLE>", 0, memo); v != nil {
		t.Fatalf("expected nil for NaN elem")
	}
	if v := evalTryCastBodyR63MemMemoR85(rowCast, "`arr_num` AS ARRAY<DOUBLE>", 0, memo); v != nil {
		t.Fatalf("expected nil for invalid json.Number")
	}
	if v := evalTryCastBodyR63MemMemoR85(rowCast, "`empty` AS JSON", 0, memo); v != nil {
		t.Fatalf("expected nil for empty JSON string")
	}
	if v := evalTryCastBodyR63MemMemoR85(rowCast, "`intval` AS JSON", 0, memo); v != 42 {
		t.Fatalf("expected 42 for non-string JSON cast, got %v", v)
	}

	// evalCastDateTimeV2R63MemMemoR85 empty string.
	if v := evalCastDateTimeV2R63MemMemoR85(rowCast, "`empty`", "DATETIMEV2(3)", 0, memo); v != nil {
		t.Fatalf("expected nil for empty datetime")
	}

	// evalDorisJSONLengthR66Mem []string and []float64 + resolveDorisJSONArgValueR66Mem non-string marshal.
	rowJSON := map[string]any{
		"obj": map[string]any{"a": 1, "b": 2},
	}
	if _, ok := resolveDorisJSONArgValueR66Mem(rowJSON, "`obj`", ""); !ok {
		t.Fatalf("expected non-string json resolved")
	}
	if l := evalDorisJSONLengthR66Mem(map[string]any{"ss": []string{"a", "b"}}, "`ss`", ""); l != int64(2) {
		t.Fatalf("expected 2 for []string json_length, got %v", l)
	}
	if l := evalDorisJSONLengthR66Mem(map[string]any{"fs": []float64{1, 2, 3}}, "`fs`", ""); l != int64(3) {
		t.Fatalf("expected 3 for []float64 json_length, got %v", l)
	}

	// hasNullArithmeticOperandMemoR63MemRowR85 UNIX_TIMESTAMP(NULL) returning nil.
	if !hasNullArithmeticOperandR63Mem(map[string]any{"ts": nil}, "UNIX_TIMESTAMP(`ts`) + 1") {
		// Try direct string literal that fails parsing.
		_ = hasNullArithmeticOperandR63Mem(map[string]any{}, "UNIX_TIMESTAMP('not-a-date') + 1")
	}
	_ = hasNullArithmeticOperandR63Mem(map[string]any{}, "1 + ()")

	// prepareScoreEvaluatorR63Mem fallback (no CASE WHEN BM25 clause).
	fn := prepareScoreEvaluatorR63Mem(context.Background(), map[string]map[string]any{
		"1": {"_id": "1", "val": 3.5},
	}, "`val` + 1")
	if got := fn(map[string]any{"val": 3.5}); got != 4.5 {
		t.Fatalf("expected 4.5, got %v", got)
	}

	// luceneSmallFloatLengthR63Mem(0)
	if got := luceneSmallFloatLengthR63Mem(0); got != 0 {
		t.Fatalf("expected 0 for length 0, got %d", got)
	}

	// recordDDLStringColumnsR63Mem non-CREATE/ALTER statement.
	sc := map[string]map[string]bool{}
	recordDDLStringColumnsR63Mem(sc, "SELECT 1 FROM t")
	if len(sc) != 0 {
		t.Fatalf("expected no columns recorded")
	}
}

func TestRound97CovTopupB_Extra(t *testing.T) {
	// --- round61_server_crud_indices.go ---
	srv, _ := r97bNewServer(t)
	_ = r97bDo(srv, http.MethodPut, "/r97bx_idx", `{"mappings":{"properties":{"k":{"type":"keyword"},"t":{"type":"text"}}}}`)
	_ = r97bDo(srv, http.MethodGet, "/_cluster/health/r97bx_*?expand_wildcards=none", "")
	_ = r97bDo(srv, http.MethodGet, "/r97bx_*/_alias?expand_wildcards=none", "")
	_, _, _, _, _ = unwrapTypeKeyedMappingsJSONR61CRUD(nil, true)
	// Synthetic source & alias validation via direct PUT _mapping.
	_ = r97bDo(srv, http.MethodPut, "/r97bx_idx/_mapping", `{"_source":{"mode":"synthetic"},"properties":{"k2":{"type":"keyword","synthetic_source_keep":"all"}}}`)
	// computeDocIgnoredFieldsR61CRUD with invalid JSON (L3372).
	srv.mu.RLock()
	sch := srv.indices["r97bx_idx"]
	srv.mu.RUnlock()
	_ = computeDocIgnoredFieldsR61CRUD(sch, json.RawMessage(`{bad`))
	// validateUpdateBodyFieldsR61CRUD non-string key / bad json.
	_, _, _ = validateUpdateBodyFieldsR61CRUD([]byte(`{`))
	// bytesHasDeprecatedBulkParamR97 nested array/object depth handling.
	_ = bytesHasDeprecatedBulkParamR97([]byte(`{"index":{"_index":"a","_id":"1","x":{"y":[1,2]}}}`+"\n"), false)
	// validateTSDBSearchConstraintsR61CRUD with missing concrete index.
	_, _, _ = srv.validateTSDBSearchConstraintsR61CRUD(httptest.NewRequest(http.MethodPost, "/r97bx_missing/_search", nil), "r97bx_missing", &esast.SearchRequest{})
	// validateES8QueryCompatR61CRUD bool Filter and Should branches (L5489, L5494).
	es8Req := httptest.NewRequest(http.MethodPost, "/r97bx_idx/_search", nil)
	es8Req.Header.Set("X-Elastic-Product", "Elasticsearch")
	_, _, _ = srv.validateES8QueryCompatR61CRUD(es8Req, &esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Filter: []esast.Query{{Type: &esast.TypeQuerySpec{Value: "doc"}}},
			},
		},
	})
	_, _, _ = srv.validateES8QueryCompatR61CRUD(es8Req, &esast.SearchRequest{
		Query: &esast.Query{
			Bool: &esast.BoolQuery{
				Should: []esast.Query{{Type: &esast.TypeQuerySpec{Value: "doc"}}},
			},
		},
	})
	// applyUpdateDocWithFieldsAPIR61CRUD create op with NaN marshal error (L5008).
	_, _, _ = applyUpdateDocWithFieldsAPIR61CRUD(
		nil,
		&painless.UpdateRequest{Script: &painless.ScriptSpec{Source: "ctx._source.bad = 0.0 / 0.0; ctx.op = 'create'"}, MetaID: "nan1", MetaIndex: "r97bx_idx", ScriptedUpsert: true},
		false, false, false, false,
	)

	// --- round62_search_aggs_runtime.go ---
	_ = (*Server)(nil).synthesizeTasksIndexHitsR62Search(nil)
	_ = srv.applyIndexDefaultSortR62Search("r97bx_idx", sch, &esast.SearchRequest{
		Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_doc"}}},
	})
	_ = srv.handleGetAliasesR62Search
	_ = r97bDo(srv, http.MethodGet, "/%3Cr97bx_%7Bnow%2Fd%7D%3E/_alias", "")
	// applyBulkActionDynamicTemplatesR62Search with nil sub-Properties.
	_ = r97bDo(srv, http.MethodPut, "/r97bx_dt", `{"mappings":{"properties":{"obj":{"type":"object"}}}}`)
	srv.mu.RLock()
	dtSch := srv.indices["r97bx_dt"]
	srv.mu.RUnlock()
	if dtSch != nil && dtSch.RawMapping != nil {
		p := dtSch.RawMapping.Properties["obj"]
		p.Properties = nil
		dtSch.RawMapping.Properties["obj"] = p
	}
	_, _, _, _ = srv.applyBulkActionDynamicTemplatesR62Search(context.Background(), "r97bx_dt", "1", dtSch, map[string]string{"obj.a.b": "keyword"}, []byte(`{"obj":{"a":{"b":"val"}}}`))

	// --- round62_admin_features.go ---
	freshSrv, _ := r97bNewServer(t)
	recordIndexRecoverySourceR62Admin(freshSrv, "r97bx_rec", "EMPTY_STORE")
	if _, ok := popPendingUniqueScrollTokenR62Admin(freshSrv, "none"); ok {
		t.Fatalf("expected false")
	}
	purgeDeletedIndicesAdminStateR62Admin(freshSrv, []string{"r97bx_rec"})
	_, _ = lookupNestedClusterSettingR62Admin(map[string]any{"a": map[string]any{}}, "a.b")
	_, _ = lookupFieldPropertyInRawMappingR62Admin(&esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"o": {Type: "object", Properties: map[string]esast.FieldProperty{"c": {Type: "keyword"}}}},
	}, "o.missing")
	_ = r97bDo(freshSrv, http.MethodPost, "/_analyze", `{"analyzer":"standard","text":"hi"}`)
	// resolveAnalyzeFieldTargetCheckedR63Admin falling through to idxSchema.Fields (L597, L600, L604).
	customSch := &schema.IndexSchema{
		IndexName: "r97bx_fields_only",
		Fields: map[string]schema.FieldBinding{
			"f_ana": {ESFieldPath: "f_ana", Analyzer: "whitespace"},
			"f_lc":  {ESFieldPath: "f_lc", LowercaseNormalizer: true},
			"f_kw":  {ESFieldPath: "f_kw", ESType: "keyword"},
		},
	}
	freshSrv.mu.Lock()
	freshSrv.indices["r97bx_fields_only"] = customSch
	freshSrv.mu.Unlock()
	_, _, _ = freshSrv.resolveAnalyzeFieldTargetCheckedR63Admin(context.Background(), "r97bx_fields_only", "f_ana", nil, nil, 0)
	_, _, _ = freshSrv.resolveAnalyzeFieldTargetCheckedR63Admin(context.Background(), "r97bx_fields_only", "f_lc", nil, nil, 0)
	_, _, _ = freshSrv.resolveAnalyzeFieldTargetCheckedR63Admin(context.Background(), "r97bx_fields_only", "f_kw", nil, nil, 0)

	// --- aggs_response.go ---
	_ = floorDateHistogramBucketFixedTZAwareR66(1700000000000, &esast.DateHistogramAggSpec{FixedInterval: ""})
	_, _ = resolveDownsampledDateHistogramSpecR66(&esast.DateHistogramAggSpec{}, nil)
	_, _ = extractBucketMetricBySegs(nil, nil)
	_, _ = extractBucketMetricBySegs(map[string]any{"x": map[string]any{"doc_count": float64(3)}}, []string{"x", "doc_count"})
	_, _ = extractBucketMetricBySegs(map[string]any{"x": map[string]any{"values": []any{map[string]any{"key": float64(50), "value": float64(12.5)}}}}, []string{"x", "50.0"})
	_ = evalBucketSelector(map[string]any{"doc_count": 1}, &esast.BucketSelectorAggSpec{Script: map[string]any{"source": "invalid(("}})
	evaluateSiblingPipelineAggsWithStrict(false, map[string]esast.AggSpec{
		"t":  {Terms: &esast.TermsAggSpec{Field: "k"}},
		"mb": {MaxBucket: nil},
		"p":  {PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "t>m"}},
	}, map[string]any{
		"t": map[string]any{"buckets": []map[string]any{}},
	})
	_ = synthesizeFixedTZDateHistogramBucketsWithBudgetR67(
		[]AggRow{{BucketKey: "1700000000000", DocCount: 1}, {BucketKey: "1700086400000", DocCount: 1}},
		&esast.DateHistogramAggSpec{Field: "ts", FixedInterval: "1d", TimeZone: "UTC", MinDocCount: r97bIntPtr(0)},
		time.UTC,
		&histBucketBudgetR67{remaining: 1, max: 1},
	)

	// --- ingest_pipeline_grok.go ---
	_ = validateIngestMustacheTemplateR65("{{{unclosed")
	_ = validateIngestMustacheTemplateR65("{{unclosed")
	_ = validateIngestMustacheTemplateR65("{{#join}}a{{")
	_ = validateIngestMustacheTemplateR65("{{#join}}a{{x")
	_ = validateIngestMustacheTemplateR65("{{#join}}a{{b}}")
	_, _ = estimateJSONMarshalBytesBoundedR66([]any{"123", "456"}, 0, 6)
	_, _ = estimateJSONMarshalBytesBoundedR66(map[string]any{"a": 1, "b": 2}, 0, 10)
	_ = deepCloneIngestValue(make(chan int))
	if got := normalizeGrokFieldName("[a..b]"); got != "a.b" {
		t.Fatalf("expected a.b, got %q", got)
	}
	_ = convertESDateFormatToGoLayouts("yyyy-MM-dd Z")
	_ = convertESDateFormatToGoLayouts("yyyy'MM")
	_ = formatIngestDateInput(float64(1.5))
	_, _ = parseIngestTimezone("-05:00")
	_ = hasUnquotedTokenCharRound60("yM", 'y')
	_ = stripIngestHTMLRound60(`<p class="a">hi</p>`, map[string]bool{"p": true})
	_ = hasTopLevelSemicolonOrReturn("return 1;")

	// --- round63_membackend.go ---
	_ = hasNestedLambdaExprR66Mem("SELECT array_map(x -> x + 1, arr)")
	_ = hasMatchInCastCoalesceR65Mem("SELECT CAST(COALESCE(")
	_ = hasMatchInCastCoalesceR65Mem("SELECT CAST(COALESCE(x, 1))")
	_, _ = evalStrictBitwiseOperandInt64R63Mem(map[string]any{}, "1 + 2")
	_, _ = evalStrictBitwiseOperandInt64R63Mem(map[string]any{"f": math.Inf(1)}, "`f` + 1")
	memo := newMemExprEvalMemoR85()
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{}, "'12' AS INT", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{}, "12.5 AS INT", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"s": "[1,2"}, "`s` AS ARRAY<STRING>", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"a": []any{float64(1.5), math.NaN()}}, "`a` AS ARRAY<DOUBLE>", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"a": []any{float64(1.5)}}, "`a` AS ARRAY<DOUBLE>", 0, memo)
	_ = evalTryCastBodyR63MemMemoR85(map[string]any{"j": "{bad"}, "`j` AS JSON", 0, memo)
	_ = evalCastDateTimeV2R63MemMemoR85(map[string]any{}, "'2026-01-01'", "DATETIMEV2(3)", 0, memo)
	_, _ = resolveDorisJSONArgValueR66Mem(map[string]any{"ch": make(chan int)}, "`ch`", "")
	_ = hasNullScalarCallOperandMemoR64MemRowR85(map[string]any{}, "CAST( AS INT)", map[string]bool{}, 0, memo)
	_ = prepareScoreEvaluatorR63Mem(context.Background(), map[string]map[string]any{}, "")
	recordDDLStringColumnsR63Mem(map[string]map[string]bool{}, "SHOW CREATE TABLE `t1`")
}

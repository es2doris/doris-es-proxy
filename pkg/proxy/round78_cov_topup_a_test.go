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
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func doReqR78A(t *testing.T, srv *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func doReqWithHeaderR78A(t *testing.T, srv *Server, method, path, body string, hdrs map[string]string, p *securityPrincipalR67) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if p != nil {
		req = req.WithContext(reqWithSecurityPrincipalR72(req.Context(), p))
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func mustStatusR78A(t *testing.T, srv *Server, method, path, body string, want int) map[string]any {
	t.Helper()
	rec := doReqR78A(t, srv, method, path, body)
	if rec.Code != want {
		t.Fatalf("%s %s: status=%d, want=%d, body=%s", method, path, rec.Code, want, rec.Body.String())
	}
	if rec.Body.Len() == 0 {
		return nil
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

type roundTripFuncR78A func(*http.Request) (*http.Response, error)

func (f roundTripFuncR78A) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type errBodyReaderR78A struct {
	onRead func()
	err    error
}

func (r *errBodyReaderR78A) Read(p []byte) (int, error) {
	if r.onRead != nil {
		r.onRead()
	}
	return 0, r.err
}

func (r *errBodyReaderR78A) Close() error { return nil }

type nonPhysErrBackendR78A struct {
	mem             *MemoryBackend
	streamLoadErr   error
	getDocsByIDsErr error
}

func (b *nonPhysErrBackendR78A) Ping(ctx context.Context) error { return b.mem.Ping(ctx) }
func (b *nonPhysErrBackendR78A) ExecDDL(ctx context.Context, ddl string) error {
	return b.mem.ExecDDL(ctx, ddl)
}
func (b *nonPhysErrBackendR78A) StreamLoad(ctx context.Context, table string, ndjson []byte, twoPhase bool) error {
	if b.streamLoadErr != nil {
		return b.streamLoadErr
	}
	return b.mem.StreamLoad(ctx, table, ndjson, twoPhase)
}
func (b *nonPhysErrBackendR78A) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	return b.mem.QueryHits(ctx, sqlStr)
}
func (b *nonPhysErrBackendR78A) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	return b.mem.QueryAggs(ctx, sqlStr)
}
func (b *nonPhysErrBackendR78A) GetDocByID(ctx context.Context, db, table, docID string) (*HitRow, bool, error) {
	return b.mem.GetDocByID(ctx, db, table, docID)
}
func (b *nonPhysErrBackendR78A) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	if b.getDocsByIDsErr != nil {
		return nil, b.getDocsByIDsErr
	}
	return b.mem.GetDocsByIDs(ctx, db, table, ids)
}

func TestRound78TopupA_Coalescer(t *testing.T) {
	t.Parallel()

	// 1. batchContainsAnyDocID when pendingDocIDs is nil (legacy submission scan).
	bLegacy := &coalesceBatch{
		submissions: []*coalesceSubmission{
			{data: []byte(`{"_id":"d1"}` + "\n" + `{"_id":"d2"}` + "\n"), docIDs: []string{"d1", "d2"}},
		},
	}
	if !batchContainsAnyDocID(bLegacy, []string{"d0", "d2"}, nil) {
		t.Fatalf("expected batchContainsAnyDocID to match d2")
	}
	if batchContainsAnyDocID(bLegacy, []string{"missing"}, nil) {
		t.Fatalf("expected batchContainsAnyDocID not to match missing")
	}

	// 2. normalizeCacheJSONValue json.Number float, overflow float, and big int-like string.
	if got := normalizeCacheJSONValue(json.Number("1.5")); got != float64(1.5) {
		t.Fatalf("expected float64(1.5), got %#v", got)
	}
	bigExp := json.Number("1e2000")
	if got := normalizeCacheJSONValue(bigExp); got != bigExp {
		t.Fatalf("expected overflow json.Number preserved, got %#v", got)
	}
	bigDigits := json.Number("99999999999999999999999999")
	if got := normalizeCacheJSONValue(bigDigits); got != bigDigits {
		t.Fatalf("expected non-int64 digits json.Number preserved, got %#v", got)
	}

	// 3. getOrCreateShard & pruneIdleShardsLocked when shard map hits maxCoalescerShardsR68.
	cPrune := newStreamLoadCoalescer(func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
		return nil
	})
	cPrune.Configure(time.Second, 1024)
	defer func() { _ = cPrune.Close(context.Background()) }()
	nowUnix := time.Now().UnixNano()
	cPrune.shardsMu.Lock()
	cPrune.shards["nil_shard"] = nil
	for i := 0; i < maxCoalescerShardsR68; i++ {
		sh := &tableCoalesceShard{inflight: make(map[*coalesceBatch]struct{})}
		sh.lastActiveUnix.Store(nowUnix)
		cPrune.shards[fmt.Sprintf("tbl_%d", i)] = sh
	}
	cPrune.shardsMu.Unlock()
	shNew := cPrune.getOrCreateShard("tbl_new")
	if shNew == nil {
		t.Fatalf("expected non-nil new shard")
	}

	// 4. SubmitWithDocIDs hitting c.closedFlag.Load() inside shard lock (L375-378).
	var directLoadCalls int
	var directMu sync.Mutex
	cClosedRace := newStreamLoadCoalescer(func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
		directMu.Lock()
		directLoadCalls++
		directMu.Unlock()
		return nil
	})
	cClosedRace.Configure(50*time.Millisecond, 4096)
	initUnix := time.Now().Add(-time.Hour).UnixNano()
	raceShard := &tableCoalesceShard{inflight: make(map[*coalesceBatch]struct{})}
	raceShard.lastActiveUnix.Store(initUnix)
	cClosedRace.shardsMu.Lock()
	cClosedRace.shards["t_race"] = raceShard
	cClosedRace.shardsMu.Unlock()

	raceShard.mu.Lock()
	errCh := make(chan error, 1)
	go func() {
		errCh <- cClosedRace.SubmitWithDocIDs(context.Background(), "t_race", []byte(`{"id":"1"}`), []string{"1"}, false)
	}()
	for raceShard.lastActiveUnix.Load() == initUnix {
		runtime.Gosched()
	}
	cClosedRace.closedFlag.Store(true)
	raceShard.mu.Unlock()
	if err := <-errCh; err != nil {
		t.Fatalf("unexpected error from closed-race SubmitWithDocIDs: %v", err)
	}
	directMu.Lock()
	if directLoadCalls != 1 {
		directMu.Unlock()
		t.Fatalf("expected 1 direct load call, got %d", directLoadCalls)
	}
	directMu.Unlock()

	// 5. FlushTable deadline expiry on flushSem for both sharded batch (L685-690) and legacy batch (L753-758).
	flushedDone := make(chan string, 4)
	cFlush := newStreamLoadCoalescer(func(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
		flushedDone <- table
		return nil
	})
	cFlush.Configure(5*time.Second, 65536)
	defer func() { _ = cFlush.Close(context.Background()) }()

	// Fill all flushSem slots so FlushTable blocks on sem <- struct{}{}.
	sem := cFlush.flushSem()
	semCap := cap(sem)
	for i := 0; i < semCap; i++ {
		sem <- struct{}{}
	}

	shBatch := cFlush.getOrCreateShard("t_shard_dl")
	shBatch.mu.Lock()
	shBatch.batch = &coalesceBatch{
		submissions:   []*coalesceSubmission{{data: []byte(`{"id":"1"}` + "\n"), docIDs: []string{"1"}}},
		pendingDocIDs: map[string]int{"1": 1},
		done:          make(chan struct{}),
	}
	shBatch.mu.Unlock()

	dlCtx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Millisecond)
	defer cancel1()
	err1 := cFlush.FlushTable(dlCtx1, "t_shard_dl")
	if !errors.Is(err1, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on sharded FlushTable, got %v", err1)
	}

	cFlush.mu.Lock()
	cFlush.batches["t_legacy_dl"] = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte(`{"id":"2"}` + "\n"), docIDs: []string{"2"}}},
		done:        make(chan struct{}),
	}
	cFlush.mu.Unlock()

	dlCtx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Millisecond)
	defer cancel2()
	err2 := cFlush.FlushTable(dlCtx2, "t_legacy_dl")
	if !errors.Is(err2, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on legacy FlushTable, got %v", err2)
	}

	// Release flushSem so detached flush goroutines finish cleanly.
	for i := 0; i < semCap; i++ {
		<-sem
	}
	seenTables := map[string]bool{}
	for len(seenTables) < 2 {
		tbl := <-flushedDone
		seenTables[tbl] = true
	}
}

func TestRound78TopupA_StreamLoad(t *testing.T) {
	t.Parallel()

	// 1. isKnownBackendHostForAuthR69 with configured non-loopback FE host.
	cAuth := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://fe-host.internal:8030",
		User:           "root",
		Database:       "es_db",
	})
	uFE, _ := url.Parse("http://fe-host.internal:8030/api/_load_error")
	if !cAuth.isKnownBackendHostForAuthR69(uFE) {
		t.Fatalf("expected configured FE host to be trusted for auth")
	}

	// 2. isTrustedTargetHostAnyFE with blocked host, empty normTarget, and nil entry.
	uValid, _ := url.Parse("http://127.0.0.1:8030")
	if cAuth.isTrustedTargetHostAnyFE([]*url.URL{uValid}, "169.254.169.254") {
		t.Fatalf("expected metadata IP to be rejected")
	}
	if cAuth.isTrustedTargetHostAnyFE([]*url.URL{uValid}, " ") {
		t.Fatalf("expected empty targetHost to be rejected")
	}
	if !cAuth.isTrustedTargetHostAnyFE([]*url.URL{nil, uValid}, "127.0.0.1") {
		t.Fatalf("expected nil feURL entry to be skipped and valid FE host accepted")
	}

	// 3. buildStreamLoadBatchLabelR68 with empty and >128 char table names.
	if lbl := buildStreamLoadBatchLabelR68(""); !strings.HasPrefix(lbl, "es_proxy_") || len(lbl) > 128 {
		t.Fatalf("unexpected label for empty table: %q", lbl)
	}
	if lblLong := buildStreamLoadBatchLabelR68(strings.Repeat("x", 160)); len(lblLong) > 128 {
		t.Fatalf("expected truncated label <= 128 bytes, got %d", len(lblLong))
	}

	// 4. loadSingleNDJSONBatchWithOptions: body read error with BE eviction + ctx cancel during read.
	cReadErr := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://127.0.0.1:8030",
		Database:       "es_db",
		MaxRetries:     -1,
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     time.Millisecond,
	})
	cReadErr.SetDiscoveredBEs([]string{"http://127.0.0.1:18040"})
	cReadErr.httpClient = &http.Client{
		Transport: roundTripFuncR78A(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       &errBodyReaderR78A{err: io.ErrUnexpectedEOF},
				Header:     make(http.Header),
			}, nil
		}),
	}
	if err := cReadErr.loadSingleNDJSONBatchWithOptions(context.Background(), "tbl1", []byte(`{"a":1}`+"\n"), false, StreamLoadOptions{}); err == nil {
		t.Fatalf("expected body read error")
	}

	ctxCancel, cancel := context.WithCancel(context.Background())
	cReadErr.SetDiscoveredBEs([]string{"http://127.0.0.1:18040"})
	cReadErr.httpClient = &http.Client{
		Transport: roundTripFuncR78A(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body: &errBodyReaderR78A{
					onRead: cancel,
					err:    io.ErrUnexpectedEOF,
				},
				Header: make(http.Header),
			}, nil
		}),
	}
	if err := cReadErr.loadSingleNDJSONBatchWithOptions(ctxCancel, "tbl1", []byte(`{"a":1}`+"\n"), false, StreamLoadOptions{}); err == nil {
		t.Fatalf("expected cancelled body read error")
	}

	// 5. fetchErrorURLDetail when errHTTPClient == nil (both with Transport and httpClient == nil + CheckRedirect).
	tsErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "redirect") {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("column length exceeded"))
	}))
	defer tsErr.Close()

	cFetchNil := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: tsErr.URL,
		User:           "root",
		Password:       "secret",
		Database:       "es_db",
	})
	cFetchNil.httpClient = nil
	cFetchNil.errHTTPClient = nil
	if got := cFetchNil.fetchErrorURLDetail(context.Background(), tsErr.URL+"/api/_load_error?file=x"); got != "column length exceeded" {
		t.Fatalf("expected error detail, got %q", got)
	}
	if got := cFetchNil.fetchErrorURLDetail(context.Background(), tsErr.URL+"/api/_load_error_redirect"); got != "" {
		t.Fatalf("expected empty detail on 302 redirect, got %q", got)
	}

	cFetchTr := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: tsErr.URL,
		Database:       "es_db",
	})
	cFetchTr.errHTTPClient = nil
	cFetchTr.httpClient = &http.Client{
		Transport: roundTripFuncR78A(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("transport detail")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	if got := cFetchTr.fetchErrorURLDetail(context.Background(), tsErr.URL+"/api/_load_error?t=1"); got != "transport detail" {
		t.Fatalf("expected transport detail, got %q", got)
	}
}

func TestRound78TopupA_AggsResponse(t *testing.T) {
	t.Parallel()

	// 1. compareCompositeSourceValWithSchema: mixed string/numeric asc & desc.
	ascCompEntry := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "f", Order: "asc"}}
	descCompEntry := esast.AggSpec{Terms: &esast.TermsAggSpec{Field: "f", Order: "desc"}}
	if cmp := compareCompositeSourceValWithSchema(int64(5), "10", ascCompEntry, nil); cmp >= 0 {
		t.Fatalf("expected 5 < '10', got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema(int64(5), "10", descCompEntry, nil); cmp <= 0 {
		t.Fatalf("expected desc 5 vs '10' > 0, got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema("10", int64(5), ascCompEntry, nil); cmp <= 0 {
		t.Fatalf("expected '10' > 5, got %d", cmp)
	}
	if cmp := compareCompositeSourceValWithSchema("5.5", float64(5.5), ascCompEntry, nil); cmp != 0 {
		t.Fatalf("expected '5.5' == 5.5, got %d", cmp)
	}

	// 2. compareBucketKeyExact64: int64 vs uint64 > MaxInt64 in both directions.
	maxU64 := strconv.FormatUint(math.MaxUint64, 10)
	if cmp, ok := compareBucketKeyExact64("100", maxU64); !ok || cmp >= 0 {
		t.Fatalf("expected 100 < MaxUint64, got (%d, %v)", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64(maxU64, "100"); !ok || cmp <= 0 {
		t.Fatalf("expected MaxUint64 > 100, got (%d, %v)", cmp, ok)
	}
	if cmp, ok := compareBucketKeyExact64("100", "100"); !ok || cmp != 0 {
		t.Fatalf("expected 100 == 100, got (%d, %v)", cmp, ok)
	}

	// 3. rateScaleFactor with Histogram (L1477-1480).
	histSpec := esast.AggSpec{Histogram: &esast.HistogramAggSpec{Field: "x", Interval: 4}}
	if scale := rateScaleFactor(&esast.RateAggSpec{Unit: "second"}, &histSpec); math.Abs(scale-0.25) > 1e-9 {
		t.Fatalf("expected scale 0.25, got %v", scale)
	}

	// 4. buildTopMetricsObject tie-breaker with sort and without sort (L1651, L1653-1656).
	tmRows := []AggRow{
		{AggName: "tm", BucketKey: "doc_b"},
		{AggName: "tm", BucketKey: "doc_a"},
	}
	docLookupTM := func(k string) *HitRow {
		return &HitRow{ID: k, Source: json.RawMessage(`{"k":1,"m":10}`)}
	}
	tmWithSort := buildTopMetricsObject(tmRows, &esast.TopMetricsAggSpec{
		Metrics: []esast.TopMetricsValSpec{{Field: "m"}},
		Sort:    []esast.SortSpec{{Entry: esast.SortEntry{Field: "k", Order: "asc"}}},
	}, docLookupTM)
	if topArr, _ := tmWithSort["top"].([]map[string]any); len(topArr) != 1 {
		t.Fatalf("expected 1 top metric hit, got %#v", tmWithSort)
	}
	tmNoSort := buildTopMetricsObject(tmRows, &esast.TopMetricsAggSpec{
		Metrics: []esast.TopMetricsValSpec{{Field: "m"}},
	}, docLookupTM)
	if topArr, _ := tmNoSort["top"].([]map[string]any); len(topArr) != 1 {
		t.Fatalf("expected 1 top metric hit without sort, got %#v", tmNoSort)
	}

	// 5. validateChildBucketMetricDep with greedy dotted sub-agg name (L2574-2579).
	subAggsGreedy := map[string]esast.AggSpec{
		"a.b": {Avg: &esast.MetricAggSpec{Field: "val"}},
	}
	if msg := validateChildBucketMetricDep("p", "deriv", "a.b", subAggsGreedy); msg != "" {
		t.Fatalf("expected greedy dotted path to validate, got %q", msg)
	}

	// 6. Composite agg srcMetas with DorisType fallback (L1010-1017).
	compSchema := &schema.IndexSchema{
		IndexName: "comp_idx",
		Fields: map[string]schema.FieldBinding{
			"f_large":  {ESFieldPath: "f_large", DorisType: schema.DorisLargeInt},
			"f_bigint": {ESFieldPath: "f_bigint", DorisType: schema.DorisBigInt},
			"f_double": {ESFieldPath: "f_double", DorisType: schema.DorisDouble},
			"f_bool":   {ESFieldPath: "f_bool", DorisType: schema.DorisBoolean},
		},
	}
	compAggs := map[string]esast.AggSpec{
		"comp": {
			Composite: &esast.CompositeAggSpec{
				Sources: []map[string]esast.AggSpec{
					{"s_large": {Terms: &esast.TermsAggSpec{Field: "f_large"}}},
					{"s_bigint": {Terms: &esast.TermsAggSpec{Field: "f_bigint"}}},
					{"s_double": {Terms: &esast.TermsAggSpec{Field: "f_double"}}},
					{"s_bool": {Terms: &esast.TermsAggSpec{Field: "f_bool"}}},
				},
			},
		},
	}
	compRows := map[string][]AggRow{
		"comp": {
			{AggName: "comp", BucketKey: "18446744073709551615\x1f42\x1f3.14\x1ftrue", DocCount: 1},
		},
	}
	compOut := buildAggsMapIndexedWithSchemaR72("comp_idx", "", compAggs, compRows, nil, 1, nil, compSchema)
	if compMap, ok := compOut["comp"].(map[string]any); !ok || len(compMap) == 0 {
		t.Fatalf("expected composite output, got %#v", compOut)
	}

	// 7. filterAndSortTermsRowsWithSubAggsIndexedR72 with isAnyMetric (top_metrics/scripted) order & okI != okJ (L2240-2248).
	ordSubAggs := map[string]esast.AggSpec{
		"tm": {TopMetrics: &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "m"}}}},
	}
	ordSpec := &esast.TermsAggSpec{
		Field: "tag",
		Order: map[string]any{"tm.m": "desc"},
	}
	ordRows := []AggRow{
		{AggName: "t", BucketKey: "a", DocCount: 1},
		{AggName: "t", BucketKey: "b", DocCount: 1},
		{AggName: "t", BucketKey: "c", DocCount: 1},
	}
	ordBuckets := map[string][]AggRow{
		"t.tm": {
			{AggName: "t.tm", BucketKey: "a\x1fd1", DocCount: 1},
			{AggName: "t.tm", BucketKey: "b\x1fd2", DocCount: 1},
		},
	}
	ordLookup := func(k string) *HitRow {
		if strings.HasSuffix(k, "d1") {
			return &HitRow{ID: "d1", Source: json.RawMessage(`{"m":5}`)}
		}
		return &HitRow{ID: "d2", Source: json.RawMessage(`{"m":10}`)}
	}
	sortedRows, _ := filterAndSortTermsRowsWithSubAggsIndexedR72(ordRows, ordSpec, "t", "", ordBuckets, nil, ordSubAggs, "idx", ordLookup, nil)
	if len(sortedRows) != 3 || sortedRows[0].BucketKey != "b" {
		t.Fatalf("expected bucket 'b' first by desc top_metrics, got %#v", sortedRows)
	}
	ordSpecAsc := &esast.TermsAggSpec{
		Field: "tag",
		Order: []any{map[string]any{"tm.m": "asc"}},
	}
	sortedAsc, _ := filterAndSortTermsRowsWithSubAggsIndexedR72(ordRows, ordSpecAsc, "t", "", ordBuckets, nil, ordSubAggs, "idx", ordLookup, nil)
	if len(sortedAsc) != 3 || sortedAsc[0].BucketKey != "a" {
		t.Fatalf("expected bucket 'a' first by asc top_metrics, got %#v", sortedAsc)
	}

	// 8. attachSubAggsToBucketIndexedWithSchemaR72 with parentBucketKey == "" for terms/significant_terms + __sig_bg (L6835-6843, L6861-6865).
	bucketMap := map[string]any{"doc_count": int64(5)}
	subAggs := map[string]esast.AggSpec{
		"sig": {
			SignificantTerms: &esast.TermsAggSpec{Field: "tag"},
		},
	}
	subBuckets := map[string][]AggRow{
		"root.sig": {
			{AggName: "root.sig", BucketKey: "alpha", DocCount: 3},
		},
		"root.sig.__sig_bg": {
			{AggName: "root.sig.__sig_bg", BucketKey: "", DocCount: 100},
		},
	}
	attachSubAggsToBucketIndexedWithSchemaR72("idx", bucketMap, "root", "", subAggs, subBuckets, nil, nil, nil)
	if sigOut, ok := bucketMap["sig"].(map[string]any); !ok || len(sigOut) == 0 {
		t.Fatalf("expected significant_terms output, got %#v", bucketMap)
	}

	// 9. top_hits with seq_no_primary_term=true and HasSeqNo=false (L6060-6065).
	thAggs := map[string]esast.AggSpec{
		"th": {
			TopHits: &esast.TopHitsAggSpec{
				SeqNoPrimaryTerm: true,
			},
		},
	}
	thBuckets := map[string][]AggRow{
		"th": {
			{AggName: "th", BucketKey: "doc1", DocCount: 1},
			{AggName: "th", BucketKey: "doc2", DocCount: 1},
		},
	}
	thLookup := func(k string) *HitRow {
		if k == "doc1" {
			return &HitRow{ID: "doc1", Index: "idx", Version: 3, HasSeqNo: false, Source: json.RawMessage(`{"x":1}`)}
		}
		return &HitRow{ID: "doc2", Index: "idx", Version: 0, HasSeqNo: false, Source: json.RawMessage(`{"x":2}`)}
	}
	thOut := buildAggsMapIndexedWithSchemaR72("idx", "", thAggs, thBuckets, nil, 2, thLookup, nil)
	if _, ok := thOut["th"].(map[string]any); !ok {
		t.Fatalf("expected top_hits output, got %#v", thOut)
	}

	// 10. Pipeline topological sort with bracketed buckets_path (L3516-3521).
	pipeAggs := map[string]esast.AggSpec{
		"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day"}},
		"s1": {
			CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "_count"},
		},
	}
	dhAggs := map[string]esast.AggSpec{
		"dh": {
			DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day"},
			Aggs: map[string]esast.AggSpec{
				"cnt": {Sum: &esast.MetricAggSpec{Field: "x"}},
			},
		},
		"p_stats": {StatsBucket: &esast.PipelineAggSpec{BucketsPath: "dh>cnt"}},
		"p_dep":   {AvgBucket: &esast.PipelineAggSpec{BucketsPath: "p_stats[avg]"}},
	}
	_ = pipeAggs
	dhRows := map[string][]AggRow{
		"dh":     {{AggName: "dh", BucketKey: "1704067200000", DocCount: 2}},
		"dh.cnt": {{AggName: "dh.cnt", BucketKey: "1704067200000", Value: 10, Weight: 2}},
	}
	dhOut := buildAggsMapIndexedWithSchemaR72("idx", "", dhAggs, dhRows, nil, 2, nil, nil)
	if _, ok := dhOut["p_dep"].(map[string]any); !ok {
		t.Fatalf("expected p_dep pipeline output, got %#v", dhOut)
	}

	// 11. Downsampled @timestamp fixed_interval validation helper (L5142-5155).
	dsSchemaBadFI := &schema.IndexSchema{
		IndexMode: "standard",
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date", Meta: map[string]string{"fixed_interval": ""}},
			},
		},
	}
	if _, ok := resolveDownsampledDateHistogramSpecR66(&esast.DateHistogramAggSpec{Field: "other"}, dsSchemaBadFI); ok {
		t.Fatalf("expected empty fixed_interval to fail downsampled check")
	}
	dsSchemaGood := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date", Meta: map[string]string{"fixed_interval": "1h"}},
			},
		},
	}
	if _, ok := resolveDownsampledDateHistogramSpecR66(&esast.DateHistogramAggSpec{Field: "not_ts"}, dsSchemaGood); ok {
		t.Fatalf("expected non-@timestamp field to fail downsampled check")
	}
	dsSchemaZero := &schema.IndexSchema{
		RawMapping: &esast.MappingSpec{
			Properties: map[string]esast.FieldProperty{
				"@timestamp": {Type: "date", Meta: map[string]string{"fixed_interval": "invalid_iv"}},
			},
		},
	}
	if _, ok := resolveDownsampledDateHistogramSpecR66(&esast.DateHistogramAggSpec{Field: "@timestamp"}, dsSchemaZero); ok {
		t.Fatalf("expected invalid fixed_interval to fail downsampled check")
	}

	// 12. percentiles_bucket with empty histogram buckets, both keyed=false and keyed=true (L3773-3778, L3799-3801).
	pbFalse := false
	pbTrue := true
	pbAggs := map[string]esast.AggSpec{
		"dh": {DateHistogram: &esast.DateHistogramAggSpec{Field: "ts", CalendarInterval: "day"}, Aggs: map[string]esast.AggSpec{"s": {Sum: &esast.MetricAggSpec{Field: "x"}}}},
		"pb_arr": {
			PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "dh>s", Percents: []float64{50}, Keyed: &pbFalse},
		},
		"pb_map": {
			PercentilesBucket: &esast.PercentilesBucketAggSpec{BucketsPath: "dh>s", Percents: []float64{50}, Keyed: &pbTrue},
		},
	}
	pbOut := buildAggsMapIndexedWithSchemaR72("idx", "", pbAggs, map[string][]AggRow{}, nil, 0, nil, nil)
	if _, ok := pbOut["pb_arr"].(map[string]any); !ok {
		t.Fatalf("expected pb_arr output, got %#v", pbOut)
	}
	if _, ok := pbOut["pb_map"].(map[string]any); !ok {
		t.Fatalf("expected pb_map output, got %#v", pbOut)
	}
}

func TestRound78TopupA_ServerAndHandlers(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_db", mb, transpiler.TranspilerOptions{})

	// 1. _cat/master, _cat/nodeattrs, _cat/plugins (2-seg and 3-seg L2715-2723), and _cat root json (L4421-4424).
	for _, ep := range []string{
		"/_cat?format=json",
		"/_cat/master?format=json",
		"/_cat/master/local?format=json",
		"/_cat/nodeattrs?format=json",
		"/_cat/nodeattrs/local?format=json",
		"/_cat/plugins?format=json",
		"/_cat/plugins/local?format=json",
	} {
		rec := doReqR78A(t, srv, http.MethodGet, ep, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: status=%d, body=%s", ep, rec.Code, rec.Body.String())
		}
	}
	mustStatusR78A(t, srv, http.MethodGet, "/_cat/indices?expand_wildcards=invalid_ew", ``, http.StatusBadRequest)
	mustStatusR78A(t, srv, http.MethodPost, "/_all/_flush/synced", ``, http.StatusOK)
	// _cluster/settings bad JSON & 405 (L3185-3188, L3224-3227), and _refresh on empty server (L4488-4491).
	srvEmpty := NewServer("es_empty", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	mustStatusR78A(t, srvEmpty, http.MethodPost, "/_refresh", ``, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/_cluster/settings", `{bad`, http.StatusBadRequest)
	mustStatusR78A(t, srv, http.MethodPost, "/_cluster/settings", `{}`, http.StatusMethodNotAllowed)

	// 2. _scripts/painless/_context/{context} (L2895-2899).
	recCtx := doReqR78A(t, srv, http.MethodGet, "/_scripts/painless/_context/filter", "")
	if recCtx.Code != http.StatusOK && recCtx.Code != http.StatusNotFound {
		t.Fatalf("GET /_scripts/painless/_context/filter: status=%d, body=%s", recCtx.Code, recCtx.Body.String())
	}

	// 3. ILM policy: PUT/DELETE missing policy, PUT bad JSON/nil body, GET builtin policy, _ilm/policy/only_errors (L3810-3827, L3860-3870, L3959-3963, L3980-3983).
	mustStatusR78A(t, srv, http.MethodPut, "/_ilm/policy/", `{}`, http.StatusBadRequest)
	mustStatusR78A(t, srv, http.MethodPut, "/_ilm/policy/bad_json", `{bad`, http.StatusBadRequest)
	mustStatusR78A(t, srv, http.MethodPut, "/_ilm/policy/empty_pol", ``, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodDelete, "/_ilm/policy/", ``, http.StatusBadRequest)
	mustStatusR78A(t, srv, http.MethodDelete, "/_ilm/policy/empty_*", ``, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodGet, "/_ilm/policy/logs", ``, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPost, "/_ilm/explain", ``, http.StatusMethodNotAllowed)

	// 4. tableKeyModelForTableR68 populating s.tableKeyModels from s.indices (L766-775).
	srv.mu.Lock()
	srv.indices["km_idx"] = &schema.IndexSchema{IndexName: "km_idx", DorisTable: "km_tbl", TableKeyModel: "duplicate"}
	srv.mu.Unlock()
	if km := srv.tableKeyModelForTableR68("km_tbl"); km != "duplicate" {
		t.Fatalf("expected tableKeyModel 'duplicate', got %q", km)
	}

	// 5. invalidateQueryCacheForTableR72 with nil receiver and empty table (L1062-1070).
	var nilSrv *Server
	nilSrv.invalidateQueryCacheForTableR72("")
	srv.invalidateQueryCacheForTableR72("")

	// 6. setDocRouting eviction when totalRouting >= maxGlobalDocMetaEntriesR67 (L1173-1178).
	srv.mu.Lock()
	bigMap := make(map[string]string, maxGlobalDocMetaEntriesR67)
	for i := 0; i < maxGlobalDocMetaEntriesR67; i++ {
		bigMap[strconv.Itoa(i)] = "r"
	}
	srv.docRouting["evict_me"] = bigMap
	srv.docRoutingOrder["evict_me"] = []string{"0"}
	srv.mu.Unlock()
	srv.setDocRouting("keep_me", "d1", "r1")
	srv.mu.RLock()
	_, stillHasEvicted := srv.docRouting["evict_me"]
	srv.mu.RUnlock()
	if stillHasEvicted {
		t.Fatalf("expected evict_me to be evicted when exceeding maxGlobalDocMetaEntriesR67")
	}

	// 7. _cat/indices unauthorized RBAC check (L4069-4073).
	pDenied := &securityPrincipalR67{
		username:           "limited_user",
		roles:              []string{"only_other"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"only_other": map[string]any{
				"indices": []any{
					map[string]any{"names": []any{"other_idx"}, "privileges": []any{"read"}},
				},
			},
		},
	}
	mustStatusR78A(t, srv, http.MethodPut, "/sec_cat_idx", `{}`, http.StatusOK)
	recCatDenied := doReqWithHeaderR78A(t, srv, http.MethodGet, "/_cat/indices/sec_cat_idx", "", nil, pDenied)
	if recCatDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized _cat/indices, got %d (%s)", recCatDenied.Code, recCatDenied.Body.String())
	}

	// 8. Index settings update on time_series index (L3571-3588, L3610-3615).
	mustStatusR78A(t, srv, http.MethodPut, "/ts_settings_idx", `{
		"settings": {
			"index.mode": "time_series",
			"index.routing_path": ["host"]
		},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true}
			}
		}
	}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/ts_settings_idx/_settings", `{"index":{"routing_path":["other"]}}`, http.StatusBadRequest)
	mustStatusR78A(t, srv, http.MethodPut, "/sec_cat_idx/_settings", `{"index":{"time_series":{"start_time":"2025-01-01T00:00:00Z"}}}`, http.StatusBadRequest)

	// 9. Create index with synthetic source validation failure (L5329-5333) & TSDB runtime shadowing (L5450-5454).
	mustStatusR78A(t, srv, http.MethodPut, "/bad_synth_idx", `{
		"mappings": {
			"_source": {"mode": "synthetic"},
			"properties": {
				"kw": {"type": "keyword", "doc_values": false}
			}
		}
	}`, http.StatusBadRequest)
	mustStatusR78A(t, srv, http.MethodPut, "/bad_rt_shadow_ts", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {
			"runtime": {"metric_v": {"type": "long"}},
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"metric_v": {"type": "long", "time_series_metric": "gauge"}
			}
		}
	}`, http.StatusBadRequest)

	// 10. extractHitSortValues with NestedEvalRoot and unsigned_long strings (L6742-6748, L6797-6805).
	sortSc := &schema.IndexSchema{
		IndexName:      "sort_sc",
		NestedEvalRoot: "items",
		Fields: map[string]schema.FieldBinding{
			"ul":          {ESFieldPath: "ul", ESType: "unsigned_long", DorisType: schema.DorisLargeInt, SourceJSONPath: []string{"ul"}},
			"ul_null_bad": {ESFieldPath: "ul_null_bad", ESType: "unsigned_long", DorisType: schema.DorisLargeInt, NullValue: "not_a_uint", SourceJSONPath: []string{"ul_null_bad"}},
			"ul_null_nil": {ESFieldPath: "ul_null_nil", ESType: "unsigned_long", DorisType: schema.DorisLargeInt, SourceJSONPath: []string{"ul_null_nil"}},
			"items.price": {ESFieldPath: "items.price", ESType: "double", DorisType: schema.DorisDouble, NestedPath: "items", RelativeJSONPath: []string{"price"}, SourceJSONPath: []string{"price"}},
		},
	}
	hitSort := HitRow{
		ID:     "h1",
		Source: json.RawMessage(`{"ul":"18446744073709551615","ul_null_bad":"","ul_null_nil":"","items":[{"price":12.5}]}`),
	}
	vals := extractHitSortValues(hitSort, []esast.SortSpec{
		{Entry: esast.SortEntry{Field: "ul"}},
		{Entry: esast.SortEntry{Field: "ul_null_bad"}},
		{Entry: esast.SortEntry{Field: "ul_null_nil"}},
		{Entry: esast.SortEntry{Field: "items.price", Nested: &esast.NestedSortSpec{Path: "items"}}},
	}, sortSc)
	if len(vals) != 4 || vals[0] != uint64(math.MaxUint64) {
		t.Fatalf("unexpected sort values: %#v", vals)
	}

	// 11. setRuntimeScriptDocPath with empty slice (L6484-6488).
	rtDoc := map[string]any{"arr": []any{}}
	setRuntimeScriptDocPath(rtDoc, []string{"arr", "sub"}, 99)
	if m, ok := rtDoc["arr"].(map[string]any); !ok || m["sub"] != 99 {
		t.Fatalf("expected arr.sub=99, got %#v", rtDoc["arr"])
	}

	// 12. sortHistogramBuckets tie-breaker and missing metric comparison (L7225-7243).
	sortedAggBuckets := sortHistogramBuckets([]map[string]any{
		{"key": float64(2), "doc_count": int64(1)},
		{"key": float64(1), "doc_count": int64(1)},
		{"key": float64(3), "doc_count": int64(1), "m": map[string]any{"value": float64(5)}},
	}, map[string]any{"m": "asc"})
	if sortedAggBuckets[0]["key"] != float64(3) {
		t.Fatalf("expected bucket with metric first, got %#v", sortedAggBuckets)
	}

	// 13. writeESError with parsing_exception wrapping illegal_argument/x_content_parse & errorTrace (L7517-7523, L7555-7559).
	recErr1 := httptest.NewRecorder()
	writeESError(recErr1, http.StatusBadRequest, "parsing_exception", "illegal_argument_exception: bad arg")
	if !strings.Contains(recErr1.Body.String(), `"illegal_argument_exception"`) {
		t.Fatalf("expected unwrapped illegal_argument_exception, got %s", recErr1.Body.String())
	}
	recErr2 := httptest.NewRecorder()
	writeESError(recErr2, http.StatusBadRequest, "parsing_exception", "x_content_parse_exception: bad xcontent")
	if !strings.Contains(recErr2.Body.String(), `"x_content_parse_exception"`) {
		t.Fatalf("expected unwrapped x_content_parse_exception, got %s", recErr2.Body.String())
	}
	recErr3 := httptest.NewRecorder()
	wrappedW := &esFormatResponseWriter{
		ResponseWriter: recErr3,
		opts:           esResponseFormatOptions{errorTrace: true},
	}
	writeESError(wrappedW, http.StatusBadRequest, "search_phase_execution_exception", "all_shards_failed|illegal_argument_exception|boom")
	if !strings.Contains(recErr3.Body.String(), `"stack_trace"`) {
		t.Fatalf("expected stack_trace in all_shards_failed error, got %s", recErr3.Body.String())
	}

	// 14. resolveValidatedReadTargets with missing concrete index + HEAD vs GET (L5184-5192) and resolveSortEntryField (L7285-7290).
	mustStatusR78A(t, srv, http.MethodHead, "/nonexistent_idx_r78/_search", ``, http.StatusNotFound)
	mustStatusR78A(t, srv, http.MethodHead, "/nonexistent_idx_r78/_ilm/explain?ignore_unavailable=true&allow_no_indices=false", ``, http.StatusNotFound)
	// _cat/aliases dot/closed/hidden filtering (L4296-4298, L4336-4343).
	mustStatusR78A(t, srv, http.MethodPut, "/.hidden_closed_idx", `{}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPost, "/.hidden_closed_idx/_close", ``, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":".hidden_closed_idx","alias":".dot_alias"}},{"add":{"index":"sec_cat_idx","alias":"open_alias"}}]}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodGet, "/_cat/aliases/.dot_alias?format=json", ``, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodGet, "/_cat/aliases/open_alias?expand_wildcards=closed&format=json", ``, http.StatusOK)
	_ = resolveSortEntryField(esast.SortSpec{Entry: esast.SortEntry{Field: "f", Nested: &esast.NestedSortSpec{Path: "p"}}}, sortSc)
	_ = resolveSortEntryField(esast.SortSpec{Entry: esast.SortEntry{Field: "f", Nested: &esast.NestedSortSpec{Path: "p"}}}, nil)

	// 15. Server.Close with already-cancelled drainCtx and pending dirty seqs (L969-973, L995-999).
	srvClose := NewServer("es_close", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	srvClose.seqStateMu.Lock()
	if srvClose.dirtyIndexSeqs == nil {
		srvClose.dirtyIndexSeqs = make(map[string]int64)
	}
	srvClose.dirtyIndexSeqs["idx1"] = 5
	srvClose.seqStateMu.Unlock()
	cancelledCtx, cancelClose := context.WithCancel(context.Background())
	cancelClose()
	if err := srvClose.Close(cancelledCtx); err != nil {
		t.Fatalf("Close with cancelled ctx returned error: %v", err)
	}
}

func TestRound78TopupA_SearchExec(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_db", mb, transpiler.TranspilerOptions{})
	srv.SetQueryCacheTTL(time.Minute, 128)

	// Create index and seed docs with completion input object/array + IPv4 + geo_point.
	mustStatusR78A(t, srv, http.MethodPut, "/se_idx", `{
		"mappings": {
			"properties": {
				"title": {"type": "text"},
				"suggest_comp": {"type": "completion"},
				"ip": {"type": "ip"},
				"loc": {"type": "geo_point"},
				"val": {"type": "double"}
			}
		}
	}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/se_idx/_doc/1?refresh=true", `{
		"title": "hello world",
		"suggest_comp": {"input": ["alpha", "beta"]},
		"ip": "10.0.0.1",
		"loc": "40.7,-74.0",
		"val": 10
	}`, http.StatusCreated)
	mustStatusR78A(t, srv, http.MethodPut, "/se_idx/_doc/2?refresh=true", `{
		"title": "hello there",
		"suggest_comp": {"input": "gamma"},
		"ip": "10.0.0.2",
		"loc": "41.7,-73.0",
		"val": 20
	}`, http.StatusCreated)

	// 1. /_doris/explain x_content_parse_exception wrapping illegal_argument_exception (L647-662) + RRF validation error (L693-697) + parse_exception (L644-646).
	mustStatusR78A(t, srv, http.MethodPost, "/se_idx/_doris/explain", `{"retriever":{"rrf":{"retrievers":[{"standard":{"query":{"match_all":{}}}}],"rank_window_size":2}}}`, http.StatusBadRequest)
	recXContent := doReqR78A(t, srv, http.MethodPost, "/se_idx/_doris/explain", `{"knn":{"field":"v","query_vector":[1.0],"k":0,"num_candidates":10}}`)
	if recXContent.Code != http.StatusBadRequest || !strings.Contains(recXContent.Body.String(), `"caused_by"`) {
		t.Fatalf("expected 400 with caused_by on _doris/explain for knn k=0, got %d (%s)", recXContent.Code, recXContent.Body.String())
	}
	mustStatusR78A(t, srv, http.MethodPost, "/se_idx/_doris/explain", `{"aggs":{"r":{"rate":{"field":"val","unit":"bogus"}}}}`, http.StatusBadRequest)

	// 2. Completion suggest extracting string and []any from {"input": ...} (L5133-5142).
	sugResp := mustStatusR78A(t, srv, http.MethodPost, "/se_idx/_search", `{
		"suggest": {
			"comp_sug": {
				"prefix": "al",
				"completion": {"field": "suggest_comp"}
			},
			"comp_sug2": {
				"prefix": "gam",
				"completion": {"field": "suggest_comp"}
			}
		}
	}`, http.StatusOK)
	if _, ok := sugResp["suggest"]; !ok {
		t.Fatalf("expected suggest block, got %#v", sugResp)
	}

	// 3. _msearch with search_pipeline and hybrid query stripping normalization/score-ranker processors (L1271-1280).
	mustStatusR78A(t, srv, http.MethodPut, "/_search/pipeline/p_hyb", `{
		"response_processors": [
			{"normalization-processor": {"normalization": {"technique": "min_max"}}},
			{"score-ranker-processor": {"combination": {"technique": "rrf"}}},
			{"rename_field": {"field": "title", "target_field": "headline"}}
		]
	}`, http.StatusOK)
	msearchBody := "{\"index\":\"se_idx\"}\n{\"query\":{\"hybrid\":{\"queries\":[{\"match_all\":{}}]}}}\n"
	msResp := mustStatusR78A(t, srv, http.MethodPost, "/_msearch?search_pipeline=p_hyb", msearchBody, http.StatusOK)
	if resps, _ := msResp["responses"].([]any); len(resps) != 1 {
		t.Fatalf("expected 1 msearch response, got %#v", msResp)
	}

	// 4. Cached raw/parsed search response with unindexed variant fields triggering slowTracker (L453-458, L1715-1725, L1732-1742).
	reqSearch := &esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}}
	authScope := srv.buildQueryCacheAuthScopeR66(httptest.NewRequest(http.MethodGet, "/se_idx/_search", nil))
	srv.queryCache.PutWithMetaForAuth([]string{"se_idx"}, reqSearch, authScope, map[string]any{
		"took": float64(2), "timed_out": false,
		"hits": map[string]any{"total": map[string]any{"value": float64(0), "relation": "eq"}, "hits": []any{}},
	}, []string{"unindexed_f"})
	// Trigger allowRawCacheJSON=false via pretty=true (hits L1732-1742).
	mustStatusR78A(t, srv, http.MethodPost, "/se_idx/_search?pretty=true", `{"query":{"match_all":{}}}`, http.StatusOK)

	// Exercise ES8 raw JSON cache path with unindexed variant fields (L1715-1725).
	srvES8 := NewServer("es8_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	srvES8.SetQueryCacheTTL(time.Minute, 128)
	mustStatusR78A(t, srvES8, http.MethodPut, "/es8_cache_idx", `{"mappings":{"properties":{"title":{"type":"text"}}}}`, http.StatusOK)
	authScopeES8 := srvES8.buildQueryCacheAuthScopeR66(httptest.NewRequest(http.MethodPost, "/es8_cache_idx/_search", nil))
	srvES8.queryCache.PutWithMetaForAuth([]string{"es8_cache_idx"}, reqSearch, authScopeES8, map[string]any{
		"took": float64(2), "timed_out": false,
		"hits": map[string]any{"total": map[string]any{"value": float64(0), "relation": "eq"}, "hits": []any{}},
	}, []string{"unindexed_es8_f"})
	mustStatusR78A(t, srvES8, http.MethodPost, "/es8_cache_idx/_search", `{"query":{"match_all":{}}}`, http.StatusOK)

	// 5. buildESResponseWithSchemasAndBudgetR67 percolator multi-doc matched queries (L5694-5705).
	percSc := &schema.IndexSchema{
		IndexName: "perc_idx",
		Fields: map[string]schema.FieldBinding{
			"query": {ESFieldPath: "query", ESType: "percolator"},
			"flag":  {ESFieldPath: "flag", ESType: "boolean", DorisType: schema.DorisBoolean},
		},
	}
	percReq := &esast.SearchRequest{
		Query: &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:     "query",
				Documents: []map[string]any{{"flag": true}},
			},
		},
	}
	percHits := []HitRow{
		{
			Index:  "perc_idx",
			ID:     "pq1",
			Source: json.RawMessage(`{"query":{"term":{"flag":{"value":true,"_name":"m1"}}}}`),
			Schema: percSc,
		},
	}
	percResp, pErr := buildESResponseWithSchemasAndBudgetR67("perc_idx", percSc, map[string]*schema.IndexSchema{"perc_idx": percSc}, percReq, percHits, nil, 1, nil, 1000)
	if pErr != nil {
		t.Fatalf("unexpected percolate response error: %v", pErr)
	}
	if _, ok := percResp["hits"]; !ok {
		t.Fatalf("expected hits in percolate response, got %#v", percResp)
	}

	// 6. comparePreparedSortKeysR75 IPv4 sort (L4552-4557).
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.1"}, []any{"10.0.0.2"}, []esast.SortSpec{{Entry: esast.SortEntry{Field: "ip"}}}); cmp >= 0 {
		t.Fatalf("expected 10.0.0.1 < 10.0.0.2, got %d", cmp)
	}
	if cmp := comparePreparedSortKeysR75([]any{"10.0.0.2"}, []any{"10.0.0.1"}, []esast.SortSpec{{Entry: esast.SortEntry{Field: "ip"}}}); cmp <= 0 {
		t.Fatalf("expected 10.0.0.2 > 10.0.0.1, got %d", cmp)
	}

	// 7. Pipeline agg runtime error inside executeSearchRequest (L3429-3441) + helper edge cases (L4120-4124, L4203-4213, L4320-4323, L4937-4943, L5371-5374).
	mustStatusR78A(t, srv, http.MethodPost, "/se_idx/_search", `{
		"size": 0,
		"aggs": {
			"dh": {
				"date_histogram": {"field": "val", "calendar_interval": "day"},
				"aggs": {
					"s": {"sum": {"field": "val"}},
					"bs": {"bucket_script": {"buckets_path": {"v": "s"}, "script": "params.v / 0"}}
				}
			}
		}
	}`, http.StatusOK)

	// resolveTermsLookupsInQuery with float and huge int json.Number (L4120-4124).
	mustStatusR78A(t, srv, http.MethodPut, "/se_idx/_doc/lookup1?refresh=true", `{"title":"lk","val":3.5,"big":99999999999999999999999999}`, http.StatusCreated)
	qLookup := &esast.Query{
		Terms: &esast.TermsQuery{
			Lookups: map[string]esast.TermsLookupSpec{
				"val": {Index: "se_idx", ID: "lookup1", Path: "val"},
				"big": {Index: "se_idx", ID: "lookup1", Path: "big"},
			},
		},
	}
	srv.resolveTermsLookupsInQuery(context.Background(), qLookup)

	// extractDocFieldFromScriptAny edge cases (L4203-4213).
	_ = extractDocFieldFromScriptAny(map[string]any{"source": "1 + 1"})
	_ = extractDocFieldFromScriptAny(map[string]any{"source": "doc[x"})
	_ = extractDocFieldFromScriptAny(map[string]any{"source": "doc[x]"})

	// indexSchemaHasField clean & missing (L4320-4323).
	seSc := srv.getOrCompileReadOnlySchema(context.Background(), "se_idx")
	if !indexSchemaHasField(seSc, "title.keyword") || indexSchemaHasField(seSc, "nonexistent_field") {
		t.Fatalf("unexpected indexSchemaHasField result")
	}

	// _count error path (L4937-4943).
	mustStatusR78A(t, srv, http.MethodPost, "/missing_cnt_idx/_count", `{"query":{"match_all":{}}}`, http.StatusNotFound)

	// buildESResponseWithSchemasAndBudgetR67 with non-nil origLookup and maxBuckets > 0 (L5371-5374).
	_, _ = buildESResponseWithSchemasAndBudgetR67("perc_idx", percSc, map[string]*schema.IndexSchema{"perc_idx": percSc}, &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"tm": {TopMetrics: &esast.TopMetricsAggSpec{Metrics: []esast.TopMetricsValSpec{{Field: "flag"}}}},
		},
	}, nil, []AggRow{{AggName: "tm", BucketKey: "pq1", DocCount: 1}}, 1, func(id string) *HitRow {
		if id == "pq1" {
			return &HitRow{ID: "pq1", Source: json.RawMessage(`{"flag":true}`)}
		}
		return nil
	}, 100)

	// Spatial query validation failure (L1988-1994): geo_distance + invalid query_string syntax.
	mustStatusR78A(t, srv, http.MethodPost, "/se_idx/_search", `{
		"query": {
			"bool": {
				"filter": [
					{"geo_distance": {"distance": "10km", "loc": {"lat": 40.7, "lon": -74.0}}},
					{"query_string": {"query": "title:("}}
				]
			}
		}
	}`, http.StatusBadRequest)
}

func TestRound78TopupA_DocCrudBulk(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	slErrBE := &nonPhysErrBackendR78A{mem: mb}
	srv := NewServer("es_db", slErrBE, transpiler.TranspilerOptions{})

	// 1. handleGetSource on time_series index with disallowed routing param (GET + HEAD, L732-738).
	mustStatusR78A(t, srv, http.MethodPut, "/ts_crud_idx", `{
		"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"metric": {"type": "double"}
			}
		}
	}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodHead, "/ts_crud_idx/_source/d1?routing=r1", ``, http.StatusBadRequest)
	mustStatusR78A(t, srv, http.MethodGet, "/ts_crud_idx/_source/d1?routing=r1", ``, http.StatusBadRequest)

	// 2. handlePutDoc on auto-created TSDB data stream failing mapping with failure_store (L327-335, L437-445).
	mustStatusR78A(t, srv, http.MethodPut, "/_index_template/ts_ds_tpl", `{
		"index_patterns": ["ts-ds-*"],
		"data_stream": {"failure_store": {"enabled": true}},
		"template": {
			"settings": {"index.mode": "time_series", "index.routing_path": ["host"]},
			"mappings": {
				"properties": {
					"@timestamp": {"type": "date"},
					"host": {"type": "keyword", "time_series_dimension": true},
					"val": {"type": "long"}
				}
			}
		}
	}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/_data_stream/ts-ds-logs", ``, http.StatusOK)
	// Invalid @timestamp triggers failure_store recording on TSDB data stream (L327-335).
	mustStatusR78A(t, srv, http.MethodPost, "/ts-ds-logs/_doc", `{"@timestamp":"not-a-date","host":"h1","val":1}`, http.StatusCreated)

	// 3. handleBulk on time_series index where GetDocsByIDs fails so GetDocByID fallback runs (L4575-4588).
	mustStatusR78A(t, srv, http.MethodPost, "/ts_crud_idx/_doc?refresh=true", `{"@timestamp":"2025-01-01T00:00:00Z","host":"h1","metric":1.5}`, http.StatusCreated)
	slErrBE.getDocsByIDsErr = errors.New("transient batch lookup error")
	bulkTSResp := mustStatusR78A(t, srv, http.MethodPost, "/ts_crud_idx/_bulk?refresh=true",
		"{\"index\":{}}\n{\"@timestamp\":\"2025-01-01T00:00:00Z\",\"host\":\"h1\",\"metric\":2.5}\n"+
			"{\"create\":{}}\n{\"@timestamp\":\"2025-01-01T00:00:00Z\",\"host\":\"h1\",\"metric\":3.5}\n",
		http.StatusOK)
	slErrBE.getDocsByIDsErr = nil
	if items, _ := bulkTSResp["items"].([]any); len(items) != 2 {
		t.Fatalf("expected 2 bulk items, got %#v", bulkTSResp)
	}

	// 4. handleMGet with force_synthetic_source=true on unsupported index (doc_values=false keyword, L1383-1398).
	mustStatusR78A(t, srv, http.MethodPut, "/plain_mget_idx", `{
		"mappings": {"properties": {"kw": {"type": "keyword", "doc_values": false}}}
	}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/plain_mget_idx/_doc/1?refresh=true", `{"kw":"hello"}`, http.StatusCreated)
	mgetResp := mustStatusR78A(t, srv, http.MethodPost, "/plain_mget_idx/_mget?force_synthetic_source=true", `{"ids":["1"]}`, http.StatusOK)
	if docs, _ := mgetResp["docs"].([]any); len(docs) != 1 {
		t.Fatalf("expected 1 mget doc, got %#v", mgetResp)
	}

	// 4b. handlePutDoc and handleDeleteDoc external version against soft-deleted tombstone (L406-410, L1567-1571).
	mustStatusR78A(t, srv, http.MethodPut, "/plain_mget_idx/_doc/tomb1?version=3&version_type=external&refresh=true", `{"kw":"v3"}`, http.StatusCreated)
	mustStatusR78A(t, srv, http.MethodDelete, "/plain_mget_idx/_doc/tomb1?refresh=true", ``, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/plain_mget_idx/_doc/tomb1?version=5&version_type=external&refresh=true", `{"kw":"v5"}`, http.StatusCreated)
	mustStatusR78A(t, srv, http.MethodDelete, "/plain_mget_idx/_doc/tomb1?refresh=true", ``, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodDelete, "/plain_mget_idx/_doc/tomb1?version=7&version_type=external", ``, http.StatusNotFound)

	// 5. handleUpdateByQuery with cancelled context (L2636-2640) and pipeline reroute conflict (L2735-2744).
	mustStatusR78A(t, srv, http.MethodPut, "/ubq_idx", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/ubq_idx/_doc/d1?refresh=true", `{"tag":"a","n":1}`, http.StatusCreated)
	mustStatusR78A(t, srv, http.MethodPut, "/ubq_idx/_doc/d2?refresh=true", `{"tag":"a","n":2}`, http.StatusCreated)

	// Pipeline reroutes _index to ubq_target and sets invalid long value -> ensureWritableIndexSchemaWithDocsErrR61CRUD error (L2911-2915).
	mustStatusR78A(t, srv, http.MethodPut, "/ubq_target", `{"mappings":{"properties":{"n":{"type":"long"}}}}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/_ingest/pipeline/reroute_bad_target", `{
		"processors": [
			{"set": {"field": "_index", "value": "ubq_target"}},
			{"set": {"field": "n", "value": "bad_long"}}
		]
	}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPost, "/ubq_idx/_update_by_query?pipeline=reroute_bad_target", `{"query":{"term":{"_id":"d1"}}}`, http.StatusBadRequest)

	mustStatusR78A(t, srv, http.MethodPut, "/_ingest/pipeline/reroute_id", `{
		"processors": [{"set": {"field": "_id", "value": "d2"}}]
	}`, http.StatusOK)

	// Context cancelled during handleUpdateByQuery throttle check.
	reqUBQ := httptest.NewRequest(http.MethodPost, "/ubq_idx/_update_by_query", strings.NewReader(`{"query":{"match_all":{}}}`))
	reqUBQ.Header.Set("Content-Type", "application/json")
	cCtx, cancelUBQ := context.WithCancel(reqUBQ.Context())
	cancelUBQ()
	reqUBQ = reqUBQ.WithContext(cCtx)
	recUBQ := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recUBQ, reqUBQ)
	if recUBQ.Code == http.StatusOK {
		t.Fatalf("expected error status on cancelled update_by_query")
	}

	// 6. handleUpdateDoc: mapping error (L2068-2070), routing missing (L2072-2074), and reroute tombstone StreamLoad failure (L2125-2129).
	mustStatusR78A(t, srv, http.MethodPut, "/upd_route_idx", `{
		"mappings": {
			"_routing": {"required": true},
			"properties": {"n": {"type": "long"}}
		}
	}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/upd_route_idx/_doc/1?routing=r1&refresh=true", `{"n":1}`, http.StatusCreated)
	// Missing routing when pipeline drops or doc_as_upsert without routing:
	mustStatusR78A(t, srv, http.MethodPost, "/upd_route_idx/_update/2", `{"doc":{"n":2},"doc_as_upsert":true}`, http.StatusBadRequest)
	// Invalid field type mapping error:
	mustStatusR78A(t, srv, http.MethodPost, "/upd_route_idx/_update/1?routing=r1", `{"doc":{"n":"not_a_number"}}`, http.StatusBadRequest)

	// Rerouted update tombstone StreamLoad error:
	mustStatusR78A(t, srv, http.MethodPost, "/ubq_idx/_update/d1?pipeline=reroute_id", `{"doc":{"n":99}}`, http.StatusOK)
	// Give d1 a valid reroute target doc id not existing yet, with StreamLoad error:
	mustStatusR78A(t, srv, http.MethodPut, "/_ingest/pipeline/reroute_d3", `{
		"processors": [{"set": {"field": "_id", "value": "d3"}}]
	}`, http.StatusOK)
	mustStatusR78A(t, srv, http.MethodPut, "/ubq_idx/_doc/d_del?refresh=true", `{"tag":"a","n":3}`, http.StatusCreated)
	slErrBE.streamLoadErr = errors.New("injected stream load failure")
	mustStatusR78A(t, srv, http.MethodPost, "/ubq_idx/_update/d2?pipeline=reroute_d3", `{"doc":{"n":99}}`, http.StatusInternalServerError)
	// handleDeleteDoc StreamLoad failure (L1626-1629).
	mustStatusR78A(t, srv, http.MethodDelete, "/ubq_idx/_doc/d_del", ``, http.StatusInternalServerError)
	slErrBE.streamLoadErr = nil

	// 7. handleBulk: malformed NDJSON (L5705-5712), missing update doc (L4828-4830), DLS denied update (L4825-4826).
	mustStatusR78A(t, srv, http.MethodPost, "/_bulk", "{}\n{\"n\":1}\n", http.StatusBadRequest)
	bulkMix := mustStatusR78A(t, srv, http.MethodPost, "/ubq_idx/_bulk",
		"{\"update\":{\"_id\":\"missing_id\"}}\n{\"doc\":{\"n\":1}}\n",
		http.StatusOK)
	if hasErr, _ := bulkMix["errors"].(bool); !hasErr {
		t.Fatalf("expected bulk errors=true for missing update doc, got %#v", bulkMix)
	}
	pDLSBulk := &securityPrincipalR67{
		username:           "dls_user",
		authType:           "api_key",
		roles:              []string{"superuser"},
		hasRoleDescriptors: true,
		roleDescriptors: map[string]any{
			"dls_role": map[string]any{
				"indices": []any{
					map[string]any{
						"names":      []any{"ubq_idx"},
						"privileges": []any{"all"},
						"query":      map[string]any{"term": map[string]any{"tag": "other"}},
					},
				},
			},
		},
	}
	recBulkDLS := doReqWithHeaderR78A(t, srv, http.MethodPost, "/ubq_idx/_bulk", "{\"update\":{\"_id\":\"d_del\"}}\n{\"doc\":{\"n\":5}}\n", nil, pDLSBulk)
	if recBulkDLS.Code != http.StatusOK || !strings.Contains(recBulkDLS.Body.String(), "document_missing_exception") {
		t.Fatalf("expected document_missing_exception on DLS-filtered bulk update, got %d (%s)", recBulkDLS.Code, recBulkDLS.Body.String())
	}
}

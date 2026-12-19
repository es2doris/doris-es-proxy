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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r83teBackend struct {
	*MemoryBackend
	execDDLFn     func(ctx context.Context, ddl string) error
	queryHitsFn   func(ctx context.Context, sql string) ([]HitRow, error)
	getDocsByIDFn func(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error)
	pingFn        func(ctx context.Context) error
}

func (b *r83teBackend) ExecDDL(ctx context.Context, ddl string) error {
	if b.execDDLFn != nil {
		return b.execDDLFn(ctx, ddl)
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func (b *r83teBackend) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	if b.queryHitsFn != nil {
		return b.queryHitsFn(ctx, sql)
	}
	return b.MemoryBackend.QueryHits(ctx, sql)
}

func (b *r83teBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	if b.getDocsByIDFn != nil {
		return b.getDocsByIDFn(ctx, db, table, ids)
	}
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

func (b *r83teBackend) Ping(ctx context.Context) error {
	if b.pingFn != nil {
		return b.pingFn(ctx)
	}
	return b.MemoryBackend.Ping(ctx)
}

func r83teNewServer(t *testing.T, es8 bool) (*Server, *r83teBackend) {
	t.Helper()
	wb := &r83teBackend{MemoryBackend: NewMemoryBackend(false)}
	s := NewServer("testdb", wb, transpiler.TranspilerOptions{ES8Compat: es8})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	return s, wb
}

func r83teReq(method, target, body string, hdrs map[string]string, sp *securityPrincipalR67) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if sp != nil {
		req = req.WithContext(context.WithValue(req.Context(), securityPrincipalCtxKeyR67{}, sp))
	}
	return req
}

func r83teDo(s *Server, method, target, body string, hdrs map[string]string, sp *securityPrincipalR67) (int, map[string]any, string) {
	req := r83teReq(method, target, body, hdrs, sp)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	raw := rec.Body.String()
	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&doc)
	return rec.Code, doc, raw
}

// ============================================================================
// 1. querycache.go
// ============================================================================

func TestRound83TopupE_QueryCacheEdgeBranches(t *testing.T) {
	t.Parallel()

	var nilSrv *Server
	if nilSrv.getOrCreateShardRequestCacheR63() != nil {
		t.Fatal("expected nil cache for nil server")
	}
	nilSrv.invalidateShardRequestCacheR63()
	nilSrv.cleanupShardRequestCacheR63()
	if nilSrv.computeAuthPrincipalDigestHexR80(nil) != "" {
		t.Fatal("expected empty digest for nil server")
	}
	if nilSrv.buildQueryCacheAuthScopeR66(nil) != "" {
		t.Fatal("expected empty auth scope for nil server")
	}
	nilSrv.purgeShardRequestCacheIndicesR63([]string{"idx"})
	if h, m, ev, mb := nilSrv.getShardRequestCacheStatsR63("idx"); h != 0 || m != 0 || ev != 0 || mb != 0 {
		t.Fatalf("expected zero stats for nil server, got %d %d %d %d", h, m, ev, mb)
	}

	bare := &Server{}
	bare.invalidateShardRequestCacheR63()
	bare.cleanupShardRequestCacheR63()
	if bare.getOrCreateShardRequestCacheR63() == nil {
		t.Fatal("expected initialized cache on bare server")
	}

	s, _ := r83teNewServer(t, true)
	zero := 0
	s.mu.Lock()
	s.indexCustomSettings["rc_off"] = map[string]any{"index.requests.cache.enable": false}
	s.indices["rc_idx"] = &schema.IndexSchema{
		IndexName:  "rc_idx",
		RawMapping: &esast.MappingSpec{Properties: map[string]esast.FieldProperty{"title": {Type: "keyword"}}},
	}
	s.mu.Unlock()

	reqNoRC := r83teReq(http.MethodPost, "/rc_off/_search", `{}`, nil, nil)
	if s.isShardRequestCacheEnabledForSearchR63(reqNoRC, []string{"rc_off"}, &esast.SearchRequest{Size: &zero}, nil, false, false) {
		t.Fatal("expected shard request cache disabled via index.requests.cache.enable=false")
	}

	fsQuery := &esast.SearchRequest{
		Query: &esast.Query{
			FunctionScore: &esast.FunctionScoreQuery{
				Functions: []esast.ScoreFunctionSpec{
					{RandomScore: &esast.RandomScoreSpec{Field: "_seq_no"}},
				},
			},
		},
	}
	if !searchBodyIsNonDeterministicForCacheR63(fsQuery, nil) {
		t.Fatal("expected function_score.functions.random_score to be non-deterministic")
	}
	if !searchBodyIsNonDeterministicForCacheR63(nil, []byte(`{"query":{"random_score":{}}}`)) {
		t.Fatal("expected raw random_score body to be non-deterministic")
	}

	saReq := r83teReq(http.MethodPost, "/_application/search_application/myapp/_search?_source=title", `{}`, nil, nil)
	saReq = saReq.WithContext(withSearchAppAuthorizedCtxR68(saReq.Context()))
	keyWithDigest := s.buildShardRequestCacheKeyWithAuthR71(saReq, "precomputed", []string{"rc_idx"}, []string{"rc_idx"}, &esast.SearchRequest{Size: &zero}, []byte(`{}`))
	keyNoDigest := s.buildShardRequestCacheKeyWithAuthR71(saReq, "", []string{"rc_idx"}, []string{"rc_idx"}, &esast.SearchRequest{Size: &zero}, []byte(`{}`))
	if keyWithDigest == "" || keyNoDigest == "" || keyWithDigest == keyNoDigest {
		t.Fatalf("unexpected cache keys: %q vs %q", keyWithDigest, keyNoDigest)
	}
	if scope := s.buildQueryCacheAuthScopeR66(saReq); scope == "" {
		t.Fatal("expected non-empty search app auth scope")
	}

	h := sha256.New()
	s.mu.RLock()
	s.appendUserAndRolesToCacheKeyLockedR65(h, "user", "   ")
	s.mu.RUnlock()

	rawSt := &shardRequestCacheStoreR63{
		entries:        make(map[string]shardRequestCacheEntryR63),
		hitsByIdx:      make(map[string]*atomic.Int64),
		missesByIdx:    make(map[string]int64),
		evictionsByIdx: make(map[string]int64),
		bytesByIdx:     make(map[string]int64),
	}
	rawSt.ensureLRULocked()
	if rawSt.lruList == nil || rawSt.lruIndex == nil {
		t.Fatal("expected ensureLRULocked to initialize LRU structures")
	}

	st := s.getOrCreateShardRequestCacheR63()
	if _, _, ok := s.lookupAndRecordShardRequestCacheRawR77("", nil); ok {
		t.Fatal("expected miss for empty key")
	}

	// Expired entry with zero byte counters exercises negative-clamp branches.
	st.mu.Lock()
	st.maxSize = 1
	st.totalBytes = 0
	st.bytesByIdx["exp_idx"] = 0
	st.entries["exp_k"] = shardRequestCacheEntryR63{
		payload:     []byte(`{"ok":true}`),
		targets:     []string{"exp_idx"},
		expiresAtNs: time.Now().Add(-time.Second).UnixNano(),
	}
	st.touchOrderLocked("exp_k")
	st.mu.Unlock()
	if _, _, ok := s.lookupAndRecordShardRequestCacheRawR77("exp_k", []string{"", "exp_idx"}); ok {
		t.Fatal("expected expired entry miss")
	}

	// Valid entry with empty target string and invalid JSON payload.
	st.mu.Lock()
	st.entries["bad_json"] = shardRequestCacheEntryR63{
		payload:     []byte("not-json"),
		targets:     []string{"j_idx"},
		expiresAtNs: time.Now().Add(time.Minute).UnixNano(),
	}
	st.touchOrderLocked("bad_json")
	st.mu.Unlock()
	if _, _, ok := s.lookupAndRecordShardRequestCacheRawR77("bad_json", []string{"", "j_idx"}); !ok {
		t.Fatal("expected raw hit for bad_json")
	}
	if _, _, ok := s.lookupShardRequestCacheR63("bad_json"); ok {
		t.Fatal("expected decode failure for bad_json")
	}

	// Store guard, overwrite negative-clamp, and eviction negative-clamp branches.
	s.storeRawAndRecordShardRequestCacheMissR71("", nil, nil, nil)
	st.mu.Lock()
	st.totalBytes = 0
	st.bytesByIdx["j_idx"] = 0
	st.mu.Unlock()
	s.storeRawAndRecordShardRequestCacheMissR71("bad_json", []string{"j_idx"}, []byte(`{"v":1}`), nil)

	st.mu.Lock()
	st.totalBytes = 0
	st.bytesByIdx["j_idx"] = 0
	st.mu.Unlock()
	s.storeRawAndRecordShardRequestCacheMissR71("new_key", []string{"j_idx"}, []byte(`{"v":2}`), nil)

	s.storeAndRecordShardRequestCacheMissR63("", nil, nil, nil)
	s.storeAndRecordShardRequestCacheMissR63("k_err", []string{"j_idx"}, map[string]any{"bad": make(chan int)}, nil)

	// clearShardRequestCacheEntriesR63 with stale LRU key and negative-clamp counters.
	st.mu.Lock()
	st.lruIndex["stale"] = st.lruList.PushFront("stale")
	st.totalBytes = 0
	st.bytesByIdx["j_idx"] = 0
	st.mu.Unlock()
	s.clearShardRequestCacheEntriesR63([]string{"j_idx"})
	s.purgeShardRequestCacheIndicesR63([]string{"j_idx"})
}

// ============================================================================
// 2. observability.go
// ============================================================================

func TestRound83TopupE_ObservabilityEdgeBranches(t *testing.T) {
	t.Parallel()

	var nilSF *sfGroupR67
	v, err, shared := nilSF.Do("k", func() (any, error) { return "ok", nil })
	if err != nil || shared || v != "ok" {
		t.Fatalf("unexpected nil sfGroup result: %v %v %v", v, err, shared)
	}
	sf := &sfGroupR67{}
	_, err, _ = sf.Do("boom", func() (any, error) { panic("r83te-panic") })
	if err == nil || !strings.Contains(err.Error(), "r83te-panic") {
		t.Fatalf("expected recovered singleflight panic error, got %v", err)
	}

	var nilHist *promHistogramR67
	nilHist.writePrometheus(nil, "x", "y")
	if got := statusClassLabelR67(302); got != "3xx" {
		t.Fatalf("expected 3xx, got %s", got)
	}
	if got := statusClassLabelR67(100); got != "other" {
		t.Fatalf("expected other, got %s", got)
	}

	var nilMetrics *ProxyMetricsR67
	nilMetrics.RecordHTTPRequest("GET", "/", 200, time.Millisecond)
	nilMetrics.RecordSQL(time.Millisecond, nil)
	nilMetrics.RecordStreamLoad(time.Millisecond, 1, 0, nil)
	nilMetrics.RecordBM25Scan("")
	nilMetrics.RecordCatalogSync("")
	nilMetrics.WritePrometheusMetrics(nil, nil)

	m := newProxyMetricsR67()
	m.RecordBM25Scan("")
	m.RecordCatalogSync("")
	m.httpRouteMu.Lock()
	for i := 0; i < maxHTTPMetricRouteKeysR67; i++ {
		m.httpByRoute[httpRouteMetricKeyR67{method: "GET", route: "/r/" + string(rune('a'+i%26)) + strings.Repeat("x", i/26), statusClass: "2xx"}] = &atomic.Uint64{}
	}
	m.httpRouteMu.Unlock()
	m.RecordHTTPRequest("GET", "/overflow", 200, time.Millisecond)
	m.RecordHTTPRequest("GET", "/overflow2", 200, time.Millisecond)

	var nilRC *readyzCacheR67
	nilRC.markDraining()
	var nilSrv *Server
	nilSrv.MarkReadyzDraining()
	nilSrv.SetReadyzCacheTTL(time.Second)
	nilSrv.SetLogger(nil)
	if nilSrv.getLogger() != nil {
		t.Fatal("expected nil logger for nil server")
	}
	if !nilSrv.acquireAsyncTaskSlot() {
		t.Fatal("expected acquireAsyncTaskSlot true for nil server")
	}
	nilSrv.releaseAsyncTaskSlot()
	if len(cloneReadyzPayloadR67(nil)) != 0 {
		t.Fatal("expected empty map from cloneReadyzPayloadR67(nil)")
	}
	if r, id := ensureRequestIDWireR67(nil, nil); r != nil || id != "" {
		t.Fatalf("expected nil, empty for nil request, got %v %q", r, id)
	}

	noURLReq := &http.Request{Method: http.MethodGet}
	_, vals := withCachedQueryValuesR67(noURLReq)
	if len(vals) != 0 {
		t.Fatalf("expected empty query values, got %v", vals)
	}
	if len(requestQueryValuesR67(noURLReq)) != 0 {
		t.Fatal("expected empty query values from requestQueryValuesR67")
	}

	rec := httptest.NewRecorder()
	rec.Header().Set("X-Elastic-Product", "Elasticsearch")
	rec.Header().Set("Access-Control-Expose-Headers", "X-Elastic-Product")
	scw := &statusCaptureWriterR67{ResponseWriter: rec, suppressElasticProduct: true}
	scw.WriteHeader(http.StatusOK)
	if rec.Header().Get("Access-Control-Expose-Headers") != "" {
		t.Fatalf("expected Access-Control-Expose-Headers removed, got %q", rec.Header().Get("Access-Control-Expose-Headers"))
	}

	// Mark draining mid-probe inside readyzCacheR67.check.
	s, wb := r83teNewServer(t, true)
	wb.pingFn = func(context.Context) error {
		s.MarkReadyzDraining()
		return nil
	}
	st, payload := s.readyzCache.check(context.Background(), s)
	if st != http.StatusServiceUnavailable || payload["status"] != "draining" {
		t.Fatalf("expected draining 503, got %d %v", st, payload)
	}
}

// ============================================================================
// 3. streamload.go
// ============================================================================

func TestRound83TopupE_StreamLoadHelpersAndValidation(t *testing.T) {
	t.Parallel()

	var nilClient *StreamLoadClient
	nilClient.AllowBEHosts([]string{"10.0.0.2"})
	nilClient.SetDiscoveredBEs([]string{"http://10.0.0.2:8040"})
	if nilClient.AllowedBEHosts() != nil {
		t.Fatal("expected nil AllowedBEHosts for nil client")
	}
	if nilClient.hasAllowedBEHost("10.0.0.2") {
		t.Fatal("expected false hasAllowedBEHost for nil client")
	}
	if nilClient.isKnownBackendHostForAuthR69(&url.URL{Host: "10.0.0.2"}) {
		t.Fatal("expected false for nil client")
	}
	if _, err := nilClient.parseConfiguredFEURLs(); err == nil {
		t.Fatal("expected error for nil client")
	}

	bare := &StreamLoadClient{}
	bare.AllowBEHosts([]string{"10.0.0.2"})
	bare.SetDiscoveredBEs([]string{"http://10.0.0.2:8040"})
	if bare.ProbeFEHealth(context.Background()) {
		t.Fatal("expected false ProbeFEHealth for empty FEHTTPEndpoint")
	}
	if _, err := bare.validateStreamLoadTargetHostAndScheme(&url.URL{Scheme: "http", Host: "10.0.0.2"}); err == nil {
		t.Fatal("expected error with empty FEHTTPEndpoint")
	}

	cli := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://10.0.0.1:8030",
		BEScheme:       "https",
		User:           "root",
	})
	cli.evictedBEs = map[string]time.Time{"http://10.0.0.99:8040": time.Now().Add(-time.Minute)}
	cli.SetDiscoveredBEs([]string{"", "ftp://10.0.0.2:8040", "http://127.0.0.1:8040", "http://10.0.0.2:8040"})
	cli.SetDiscoveredBEs(nil)

	if cli.isKnownBackendHostForAuthR69(nil) {
		t.Fatal("expected false for nil URL")
	}
	if cli.isKnownBackendHostForAuthR69(&url.URL{}) {
		t.Fatal("expected false for empty host")
	}
	cli.beMu.Lock()
	cli.redirectBEs = []string{"https://be-redir.internal:8040"}
	cli.beMu.Unlock()
	if !cli.isKnownBackendHostForAuthR69(&url.URL{Host: "be-redir.internal:8040"}) {
		t.Fatal("expected redirect BE host to be recognized")
	}

	if _, err := cli.validateStreamLoadTargetHostAndScheme(&url.URL{Scheme: "http", Host: "10.0.0.1:8040"}); err == nil {
		t.Fatal("expected scheme mismatch error")
	}
	if cli.validateCachedBEBaseURL("") {
		t.Fatal("expected false for empty cached BE base")
	}
	if !cli.matchesConfiguredRedirectUserinfo(nil) {
		t.Fatal("expected true for nil userinfo")
	}
	if !cli.matchesConfiguredRedirectUserinfo(url.User("")) {
		t.Fatal("expected true for empty userinfo")
	}

	if got := extractStreamLoadHost("[::1]"); got != "::1" {
		t.Fatalf("expected ::1, got %q", got)
	}
	if _, ok := parseNormalizedStreamLoadIP("fe80::1%eth0"); !ok {
		t.Fatal("expected valid IPv6 with zone")
	}
	if _, ok := parseNormalizedStreamLoadIP(""); ok {
		t.Fatal("expected false for empty IP")
	}
	if normalizeStreamLoadHost("") != "" {
		t.Fatal("expected empty normalized host")
	}
	if !isBlockedStreamLoadAddr(netip.Addr{}) {
		t.Fatal("expected invalid addr to be blocked")
	}
	if isLoopbackStreamLoadHost("") {
		t.Fatal("expected false for empty loopback check")
	}
	if streamLoadNormalizedBase(nil) != "" {
		t.Fatal("expected empty base for nil URL")
	}
	if !cli.isTrustedTargetHostAnyFE([]*url.URL{nil, {Scheme: "http", Host: "10.0.0.1:8030"}}, "10.0.0.5") {
		t.Fatal("expected private VPC target trusted with nil FE entry skipped")
	}

	// Redirect header forwarding check.
	viaHdr := http.Header{}
	viaHdr.Set("Authorization", "Basic x")
	viaHdr.Set("X-Request-ID", "rid-1")
	viaReq := &http.Request{
		URL:    &url.URL{Scheme: "https", Host: "10.0.0.1:8030", Path: "/api/db/tbl/_stream_load"},
		Header: viaHdr,
	}
	nextReq := &http.Request{
		URL:    &url.URL{Scheme: "https", Host: "10.0.0.1:8040", Path: "/api/db/tbl/_stream_load"},
		Header: http.Header{},
	}
	if err := cli.checkStreamLoadRedirect(nextReq, []*http.Request{viaReq}); err != nil {
		t.Fatalf("unexpected redirect error: %v", err)
	}
	if nextReq.Header.Get("X-Request-ID") != "rid-1" {
		t.Fatalf("expected X-Request-ID forwarded, got %q", nextReq.Header.Get("X-Request-ID"))
	}

	// DialContext blocked metadata host, blocked IP, empty DNS result, and closed loopback port.
	tr := cli.httpClient.Transport.(*http.Transport)
	if _, err := tr.DialContext(context.Background(), "tcp", "metadata.google.internal:80"); err == nil {
		t.Fatal("expected metadata host dial blocked")
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "169.254.169.254:80"); err == nil {
		t.Fatal("expected metadata IP dial blocked")
	}
	cli.lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) { return nil, nil }
	if _, err := tr.DialContext(context.Background(), "tcp", "empty.invalid:8040"); err == nil {
		t.Fatal("expected empty DNS dial failure")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()
	_, closedPort, _ := net.SplitHostPort(closedAddr)
	loopCli := NewStreamLoadClient(StreamLoadConfig{FEHTTPEndpoint: "http://127.0.0.1:8030"})
	loopCli.lookupNetIP = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	loopTr := loopCli.httpClient.Transport.(*http.Transport)
	if _, err := loopTr.DialContext(context.Background(), "tcp", "closed.local:"+closedPort); err == nil {
		t.Fatal("expected dial error on closed loopback port")
	}

	// ProbeFEHealth with nil errHTTPClient against httptest server.
	feTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(feTS.Close)
	bareProbe := &StreamLoadClient{cfg: StreamLoadConfig{FEHTTPEndpoint: feTS.URL}}
	if !bareProbe.ProbeFEHealth(context.Background()) {
		t.Fatal("expected ProbeFEHealth true against healthy httptest server")
	}

	// jitteredStreamLoadDelay clamping branch (delay > maxDelay/2).
	if d := jitteredStreamLoadDelay(5, 600*time.Millisecond, time.Second); d <= 0 {
		t.Fatalf("expected positive jittered delay, got %v", d)
	}
}

// ============================================================================
// 4. coalescer.go
// ============================================================================

func TestRound83TopupE_CoalescerEdgeBranches(t *testing.T) {
	t.Parallel()

	wantErr := errors.New("r83te-load-err")
	c := newStreamLoadCoalescer(func(context.Context, string, []byte, bool) error {
		return nil
	})
	c.windowNs.Store(int64(time.Minute))
	c.maxBytesAtom.Store(0)

	// Pre-populate shard batch with nil pendingDocIDs and nil done to cover lazy init branches.
	sh := c.getOrCreateShard("tbl1")
	sh.mu.Lock()
	sh.batch = &coalesceBatch{submissions: []*coalesceSubmission{{data: []byte(`{"_id":"0"}` + "\n")}}}
	sh.mu.Unlock()
	if err := c.SubmitWithDocIDs(context.Background(), "tbl1", []byte(`{"_id":"1"}`), []string{"1"}, true); err != nil {
		t.Fatalf("unexpected SubmitWithDocIDs error: %v", err)
	}

	// batchContainsDocID and batchContainsAnyDocID guards.
	if !batchContainsDocID(&coalesceBatch{pendingDocIDs: map[string]int{"d1": 1}}, "d1") {
		t.Fatal("expected batchContainsDocID true")
	}
	if batchContainsAnyDocID(nil, nil, nil) {
		t.Fatal("expected batchContainsAnyDocID false for nil batch")
	}

	// FlushTable with nil-done inflight batch and legacy batch returning error.
	cErr := newStreamLoadCoalescer(func(context.Context, string, []byte, bool) error {
		return wantErr
	})
	cErr.windowNs.Store(int64(time.Minute))
	shErr := cErr.getOrCreateShard("tbl_err")
	shErr.mu.Lock()
	shErr.inflight[&coalesceBatch{}] = struct{}{}
	shErr.mu.Unlock()
	cErr.mu.Lock()
	cErr.batches["tbl_err"] = &coalesceBatch{submissions: []*coalesceSubmission{{data: []byte(`{"_id":"9"}` + "\n")}}}
	cErr.mu.Unlock()
	dlCtx, dlCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dlCancel()
	if err := cErr.FlushTable(dlCtx, "tbl_err"); !errors.Is(err, wantErr) {
		t.Fatalf("expected wantErr from FlushTable, got %v", err)
	}

	// FlushAll with shard batch and legacy batch having nil done.
	shA := c.getOrCreateShard("tbl_all")
	shA.mu.Lock()
	shA.batch = &coalesceBatch{submissions: []*coalesceSubmission{{data: []byte(`{"_id":"a"}` + "\n")}}}
	shA.mu.Unlock()
	c.mu.Lock()
	c.batches["tbl_legacy"] = &coalesceBatch{submissions: []*coalesceSubmission{{data: []byte(`{"_id":"b"}` + "\n")}}}
	c.mu.Unlock()
	if err := c.FlushAll(context.Background()); err != nil {
		t.Fatalf("unexpected FlushAll error: %v", err)
	}

	// onTimerFlush mismatched target and nil-done target with closed prior inflight.
	shT := c.getOrCreateShard("tbl_timer")
	other := &coalesceBatch{}
	c.onTimerFlush(shT, "tbl_timer", other)
	closedDone := make(chan struct{})
	close(closedDone)
	target := &coalesceBatch{}
	target.activeWaiters = 1
	shT.mu.Lock()
	shT.batch = target
	shT.inflight[&coalesceBatch{done: closedDone}] = struct{}{}
	shT.mu.Unlock()
	c.onTimerFlush(shT, "tbl_timer", target)

	// QueryResultCache PutWithMetaByDigest guard branches.
	qc := newQueryResultCache()
	qc.Configure(time.Minute, 16)
	qc.securityEpochFn = func() uint64 { return 5 }
	qc.PutWithMetaByDigest(QueryCacheDigestKeyR80{Valid: true, Epoch: 5}, []string{"i"}, nil, nil)
	qc.PutWithMetaByDigest(QueryCacheDigestKeyR80{Valid: true, Epoch: 4}, []string{"i"}, map[string]any{"a": 1}, nil)
	if _, _, ok := qc.GetRawByDigestWithMeta(QueryCacheDigestKeyR80{Valid: false}); ok {
		t.Fatal("expected miss for invalid digest")
	}
	if _, _, ok := qc.GetByDigestWithMeta(QueryCacheDigestKeyR80{Valid: false}); ok {
		t.Fatal("expected miss for invalid digest")
	}

	// Close with pre-canceled ctx while a background task holds bgWg, then immediately release.
	cClose := newStreamLoadCoalescer(func(context.Context, string, []byte, bool) error { return nil })
	gate := make(chan struct{})
	if !cClose.startBgTask(func() { <-gate }) {
		t.Fatal("expected startBgTask true")
	}
	cancCtx, canc := context.WithCancel(context.Background())
	canc()
	closeErr := cClose.Close(cancCtx)
	close(gate)
	cClose.bgWg.Wait()
	if !errors.Is(closeErr, context.Canceled) {
		t.Fatalf("expected context.Canceled from Close, got %v", closeErr)
	}
}

// ============================================================================
// 5. reindex.go
// ============================================================================

func TestRound83TopupE_ReindexValidationAndErrors(t *testing.T) {
	t.Parallel()

	s, _ := r83teNewServer(t, true)
	if code, _, raw := r83teDo(s, http.MethodPut, "/r83te_rsrc", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create rsrc: %d %s", code, raw)
	}

	cases := []struct {
		name string
		url  string
		body string
		want int
	}{
		{"invalid_conflicts", "/_reindex", `{"conflicts":"bogus","source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_rdst"}}`, http.StatusBadRequest},
		{"invalid_op_type", "/_reindex", `{"source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_rdst","op_type":"update"}}`, http.StatusBadRequest},
		{"invalid_version_type", "/_reindex", `{"source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_rdst","version_type":"bogus"}}`, http.StatusBadRequest},
		{"empty_source_index", "/_reindex", `{"source":{"index":""},"dest":{"index":"r83te_rdst"}}`, http.StatusBadRequest},
		{"max_docs_lt_slices", "/_reindex?slices=2&max_docs=1", `{"source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_rdst"}}`, http.StatusBadRequest},
		{"size_lt_slices", "/_reindex?slices=2&size=1", `{"source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_rdst"}}`, http.StatusBadRequest},
		{"body_max_docs_lt_slices", "/_reindex?slices=2", `{"max_docs":1,"source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_rdst"}}`, http.StatusBadRequest},
		{"body_size_lt_slices", "/_reindex?slices=2", `{"size":1,"source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_rdst"}}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		code, _, raw := r83teDo(s, http.MethodPost, tc.url, tc.body, nil, nil)
		if code != tc.want {
			t.Fatalf("%s: want %d, got %d %s", tc.name, tc.want, code, raw)
		}
	}

	// Destination is an existing data stream without op_type=create.
	s.mu.Lock()
	s.dataStreams["r83te_ds"] = map[string]any{"name": "r83te_ds", "generation": 1, "indices": []any{}}
	s.mu.Unlock()
	if code, _, raw := r83teDo(s, http.MethodPost, "/_reindex", `{"source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_ds"}}`, nil, nil); code != http.StatusBadRequest {
		t.Fatalf("ds dest without create: want 400, got %d %s", code, raw)
	}

	// Non-existing destination blocked by action.auto_create_index=false.
	s.mu.Lock()
	s.clusterTransientSettings = map[string]any{"action.auto_create_index": "false"}
	s.mu.Unlock()
	if code, _, raw := r83teDo(s, http.MethodPost, "/_reindex", `{"source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_no_auto"}}`, nil, nil); code != http.StatusNotFound {
		t.Fatalf("auto_create_index=false dest: want 404, got %d %s", code, raw)
	}

	// Non-existing destination rejected by RBAC.
	s.mu.Lock()
	delete(s.clusterTransientSettings, "action.auto_create_index")
	s.securityUsers["reader"] = map[string]any{"roles": []string{"reader_only"}}
	s.securityRoles["reader_only"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"r83te_rsrc"}, "privileges": []any{"read"}}},
	}
	s.mu.Unlock()
	sp := &securityPrincipalR67{username: "reader", roles: []string{"reader_only"}}
	if code, _, raw := r83teDo(s, http.MethodPost, "/_reindex", `{"source":{"index":"r83te_rsrc"},"dest":{"index":"r83te_denied_dst"}}`, nil, sp); code != http.StatusForbidden {
		t.Fatalf("rbac denied dest: want 403, got %d %s", code, raw)
	}
}

// ============================================================================
// 6. round71_ml_rest_parity.go
// ============================================================================

func TestRound83TopupE_MLRestParityHelpers(t *testing.T) {
	t.Parallel()

	if _, err := applyMLDateMathOps(0, " /d"); err != nil {
		t.Fatalf("unexpected date math error: %v", err)
	}
	if got := sliceMLPage([]int{1, 2, 3}, -1, -1); len(got) != 3 {
		t.Fatalf("expected 3 items, got %v", got)
	}
	if _, ok := lookupMLSettingNestedLocked(nil, "a.b"); ok {
		t.Fatal("expected false for nil store")
	}
	if _, ok, _ := getMLMaxModelMemoryLimitLocked(nil); ok {
		t.Fatal("expected false for nil server")
	}
	if isMLPersistentTasksDisabledLocked(nil) {
		t.Fatal("expected false for nil server")
	}

	bare := &Server{}
	bare.clusterTransientSettings = map[string]any{"xpack.ml.max_model_memory_limit": "-5mb"}
	if _, ok, _ := getMLMaxModelMemoryLimitLocked(bare); ok {
		t.Fatal("expected false for negative byte size")
	}
	bare.clusterTransientSettings = map[string]any{"xpack.ml.max_model_memory_limit": "64mb"}
	if b, ok, _ := getMLMaxModelMemoryLimitLocked(bare); !ok || b <= 0 {
		t.Fatalf("expected valid transient memory limit, got %d %v", b, ok)
	}

	ensureMLAnomaliesIndexAndAlias(nil, "", "")
	deleteMLJobAliasLocked(nil, "j")
	deleteMLJobAliasLocked(bare, "j")
	if isMLResultsIndexClosedLocked(nil, "x") {
		t.Fatal("expected false for nil server")
	}
	bare.aliases = map[string][]string{"ml_alias": {"ml_closed"}}
	bare.closedIndices = map[string]bool{"ml_closed": true}
	if !isMLResultsIndexClosedLocked(bare, "ml_alias") {
		t.Fatal("expected true for alias pointing to closed index")
	}
	if err := indexMLDocument(nil, "x", "1", map[string]any{}); err != nil {
		t.Fatalf("expected nil error for nil server, got %v", err)
	}
	if err := indexMLDocument(bare, "x", "1", map[string]any{"bad": make(chan int)}); err == nil {
		t.Fatal("expected marshal error")
	}
	syncMLJobTaskLocked(nil, "j", true)
	syncMLJobTaskLocked(bare, "j", true)
	syncMLDatafeedTaskLocked(nil, "d", true)
	syncMLDatafeedTaskLocked(bare, "d", true)

	s, _ := r83teNewServer(t, true)
	ensureMLAnomaliesIndexAndAlias(s, "job1", ".ml-anomalies-job1")
	s.mu.Lock()
	s.securityUsers["mlu"] = map[string]any{"roles": []string{"ml_no_read"}}
	s.securityRoles["ml_no_read"] = map[string]any{"cluster": []any{"monitor"}}
	s.mu.Unlock()
	sp := &securityPrincipalR67{username: "mlu", roles: []string{"ml_no_read"}}
	req := r83teReq(http.MethodGet, "/_ml", "", nil, sp)
	if _, st, _, _ := queryMLResultsDocsWithReq(s, req, "missing_ml_idx", nil, 10); st != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized ML query, got %d", st)
	}
}

// ============================================================================
// 7. round69_semantic_text.go
// ============================================================================

func TestRound83TopupE_SemanticTextHelpers(t *testing.T) {
	t.Parallel()

	ep := map[string]any{
		"service":          "custom_svc",
		"service_settings": map[string]any{"dimensions": 99999, "element_type": "byte"},
	}
	vec := computeEndpointTextEmbeddingR69(ep, "hello semantic world")
	if len(vec) != maxInferenceEmbeddingDimensionsR70 {
		t.Fatalf("expected clamped dimensions %d, got %d", maxInferenceEmbeddingDimensionsR70, len(vec))
	}
	if _, ok := extractDocValueAtPathR69(nil, nil); ok {
		t.Fatal("expected false for nil doc")
	}
	if _, ok := extractDocValueAtPathR69(map[string]any{"a": "scalar"}, []string{"a", "b"}); ok {
		t.Fatal("expected false for non-map intermediate")
	}
	setDocValueAtPathR69(nil, []string{"a"}, 1)
	if expandDottedKeysInMapR69(nil) != nil {
		t.Fatal("expected nil for nil map")
	}

	s, _ := r83teNewServer(t, true)
	if code, _, raw := r83teDo(s, http.MethodPut, "/r83te_sem", `{}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create sem idx: %d %s", code, raw)
	}
	s.mu.Lock()
	s.securityUsers["semu"] = map[string]any{"roles": []string{"sem_deny"}}
	s.securityRoles["sem_deny"] = map[string]any{"cluster": []any{"monitor"}}
	s.mu.Unlock()
	sp := &securityPrincipalR67{username: "semu", roles: []string{"sem_deny"}}
	req := r83teReq(http.MethodPost, "/r83te_sem/_search", `{"query":{"semantic":{"field":"f","query":"hi"}}}`, nil, sp)
	rec := httptest.NewRecorder()
	_, ok := s.preprocessSemanticQueriesR69(rec, req, "r83te_sem", []byte(`{"query":{"semantic":{"field":"f","query":"hi"}}}`))
	if ok || rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from preprocessSemanticQueriesR69, got ok=%v code=%d", ok, rec.Code)
	}
}

// ============================================================================
// 8. round49_features_transforms_rules.go & round62_search_aggs_datastreams.go
// ============================================================================

func TestRound83TopupE_TransformsRollupAndDataStreamRollover(t *testing.T) {
	t.Parallel()

	s, wb := r83teNewServer(t, true)
	s.mu.Lock()
	s.transforms["r83te_tx1"] = map[string]any{"id": "r83te_tx1", "source": map[string]any{"index": []any{"src"}}, "dest": map[string]any{"index": "dst"}}
	s.transforms["r83te_tx2"] = map[string]any{"id": "r83te_tx2", "source": map[string]any{"index": []any{"src"}}, "dest": map[string]any{"index": "dst"}}
	s.mu.Unlock()

	if code, _, raw := r83teDo(s, http.MethodGet, "/_transform/missing_tx", "", nil, nil); code != http.StatusNotFound {
		t.Fatalf("missing transform GET: want 404, got %d %s", code, raw)
	}
	if code, _, _ := r83teDo(s, http.MethodHead, "/_transform/missing_tx*", "", nil, nil); code != http.StatusOK && code != http.StatusNotFound {
		t.Fatalf("missing transform wildcard HEAD: want 200/404, got %d", code)
	}
	if code, _, raw := r83teDo(s, http.MethodGet, "/_transform/_all?size=1", "", nil, nil); code != http.StatusOK {
		t.Fatalf("paged transform GET: want 200, got %d %s", code, raw)
	}
	if code, _, raw := r83teDo(s, http.MethodPost, "/r83te_no_idx/_rollup_search", `{}`, nil, nil); code != http.StatusNotFound {
		t.Fatalf("missing index rollup_search: want 404, got %d %s", code, raw)
	}

	// Data stream rollover error branches.
	s.mu.Lock()
	s.dataStreams["r83te_ds_ro"] = map[string]any{
		"name":       "r83te_ds_ro",
		"generation": 1,
		"indices":    []any{},
	}
	s.mu.Unlock()
	if code, _, raw := r83teDo(s, http.MethodPost, "/r83te_ds_ro/_rollover", `{"conditions":"bad"}`, nil, nil); code != http.StatusBadRequest {
		t.Fatalf("bad rollover conditions: want 400, got %d %s", code, raw)
	}
	if code, _, raw := r83teDo(s, http.MethodPost, "/r83te_ds_ro/_rollover?target_failure_store=true&lazy=true", `{"conditions":{"max_docs":1}}`, nil, nil); code != http.StatusBadRequest {
		t.Fatalf("lazy failure store with conditions: want 400, got %d %s", code, raw)
	}
	if code, _, raw := r83teDo(s, http.MethodPost, "/r83te_ds_ro/_rollover?target_failure_store=true&lazy=true", `{}`, nil, nil); code != http.StatusOK {
		t.Fatalf("lazy failure store rollover: want 200, got %d %s", code, raw)
	}
	wb.execDDLFn = func(context.Context, string) error {
		return errors.New("r83te-ddl-fail")
	}
	if code, _, raw := r83teDo(s, http.MethodPost, "/r83te_ds_ro/_rollover?target_failure_store=true", `{}`, nil, nil); code != http.StatusInternalServerError {
		t.Fatalf("failure store ddl fail: want 500, got %d %s", code, raw)
	}
}

// ============================================================================
// 9. round49_features_security_inference.go, round62_admin_features.go,
//    ingest_pipeline_processors.go
// ============================================================================

func TestRound83TopupE_SecurityAnalyzeAndIngestEdges(t *testing.T) {
	t.Parallel()

	if _, msg := normalizeAndValidateRoleDescriptorR68(map[string]any{
		"remote_indices": []any{map[string]any{"query": map[string]any{"terms": map[string]any{"f": map[string]any{"index": "i", "id": "1", "path": "p"}}}}},
	}); msg == "" {
		t.Fatal("expected terms lookup error for remote_indices")
	}
	if _, msg := normalizeAndValidateRoleDescriptorR68(map[string]any{
		"remote_cluster": []any{map[string]any{"query": map[string]any{"terms": map[string]any{"f": map[string]any{"index": "i", "id": "1", "path": "p"}}}}},
	}); msg == "" {
		t.Fatal("expected terms lookup error for remote_cluster")
	}

	s, _ := r83teNewServer(t, true)
	if code, _, raw := r83teDo(s, http.MethodPut, "/r83te_bad_an", `{}`, nil, nil); code != http.StatusOK {
		t.Fatalf("create bad_an idx: %d %s", code, raw)
	}
	s.mu.Lock()
	s.securityUsers["r83te_u"] = map[string]any{"roles": []string{"superuser"}}
	s.securityRoles["r83te_super"] = map[string]any{
		"cluster": []any{"all"},
		"indices": []any{map[string]any{"names": []any{"*"}, "privileges": []any{"all"}}},
	}
	s.mu.Unlock()
	if ok, st, _ := s.callerHasSecurityManagePrivR75(r83teReq(http.MethodGet, "/_security/user", "", nil, nil)); ok || st != http.StatusUnauthorized {
		t.Fatalf("expected 401 when auth configured and principal nil, got %v %d", ok, st)
	}
	spSuper := &securityPrincipalR67{username: "u", roles: []string{"r83te_super"}}
	if ok, st, _ := s.callerHasSecurityManagePrivR75(r83teReq(http.MethodGet, "/_security/user", "", nil, spSuper)); !ok || st != 0 {
		t.Fatalf("expected allowed for superuser role, got %v %d", ok, st)
	}

	// round62_admin_features.go small helpers + invalid analysis config.
	recordIndexRecoverySourceR62Admin(nil, "a", "b")
	recordIndexRecoverySourceR62Admin(s, "r83te_rec", "peer")
	if _, ok := popPendingUniqueScrollTokenR62Admin(nil, "tok"); ok {
		t.Fatal("expected false for nil server")
	}
	purgeDeletedIndicesAdminStateR62Admin(nil, []string{"a"})
	s.mu.Lock()
	s.indexCustomSettings["r83te_bad_an"] = map[string]any{
		"analysis": map[string]any{
			"analyzer": map[string]any{
				"my_a": map[string]any{"type": "custom", "tokenizer": "nonexistent_tok_r83te"},
			},
		},
	}
	s.mu.Unlock()
	if code, _, raw := r83teDo(s, http.MethodPost, "/r83te_bad_an/_analyze", `{"analyzer":"my_a","text":"hi"}`, nil, spSuper); code != http.StatusBadRequest {
		t.Fatalf("bad analysis config: want 400, got %d %s", code, raw)
	}

	// ingest_pipeline_processors.go buildVerboseTraceEntryDocRound60 helper branch.
	entry := buildVerboseTraceEntryDocRound60(map[string]any{
		"_index": "i",
		"_id":    "1",
		"_ingest": map[string]any{
			"timestamp": "2026-01-01T00:00:00Z",
		},
		"__internal_ingest_orig": map[string]any{
			"_active_pipeline": "pipe_a",
		},
	})
	ing, _ := entry["_ingest"].(map[string]any)
	if ing["pipeline"] != "pipe_a" {
		t.Fatalf("expected active pipeline propagated, got %v", ing)
	}
}

func TestRound83TopupE_ExtraQuickHelpers(t *testing.T) {
	t.Parallel()

	var nilSrv *Server
	if _, err := nilSrv.analysisOptionsR62Admin().ResolveSynonymSet("missing"); err == nil {
		t.Fatal("expected error for nil server synonym set lookup")
	}
	if got := defaultMLModelPruneWindowSeconds(0); got <= 0 {
		t.Fatalf("expected positive default prune window, got %d", got)
	}
	if got := defaultMLModelPruneWindowSeconds(7); got%7 != 0 {
		t.Fatalf("expected multiple of 7, got %d", got)
	}
	if _, st, _, _ := validateAndNormalizeMLJobConfig(nil, nil, nil, "j", nil, false); st == 0 {
		t.Fatal("expected validation status for empty ML job config")
	}
	ensureMLPrepackagedModelsSafe(nil)
	ensureMLPrepackagedModelsLocked(nil)
	ensureMLPrepackagedModelsLocked(&Server{})

	s, _ := r83teNewServer(t, true)
	s.mu.Lock()
	s.indexCustomSettings["r83te_bad_an2"] = map[string]any{
		"analysis": map[string]any{
			"analyzer": map[string]any{
				"my_a": map[string]any{"type": "custom", "tokenizer": "missing_tok"},
			},
		},
	}
	s.aliases["r83te_bad_alias"] = []string{"r83te_bad_an2"}
	s.mu.Unlock()
	if cfg, _ := s.buildIndexAnalysisConfigR62Admin("r83te_bad_an2"); cfg == nil {
		t.Fatal("expected fallback default analysis config")
	}
	_, _, _ = s.parseStrictIndexAnalysisConfigR62Admin("r83te_bad_an2,other")
	_, _, _ = s.parseStrictIndexAnalysisConfigR62Admin("r83te_bad_alias")
}

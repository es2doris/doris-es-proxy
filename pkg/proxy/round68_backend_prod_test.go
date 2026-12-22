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
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
	"github.com/go-sql-driver/mysql"
)

type round68SQLSpec struct {
	cols         []string
	rows         [][]driver.Value
	rowsAffected int64
	err          error
}

type round68MockDriver struct {
	mu       sync.RWMutex
	handlers map[string]func(isExec bool, query string, args []driver.NamedValue) round68SQLSpec
}

var (
	round68DriverOnce sync.Once
	round68DriverInst = &round68MockDriver{
		handlers: make(map[string]func(isExec bool, query string, args []driver.NamedValue) round68SQLSpec),
	}
)

func (d *round68MockDriver) Open(name string) (driver.Conn, error) {
	return &round68MockConn{driver: d, dsn: name}, nil
}

type round68MockConn struct {
	driver *round68MockDriver
	dsn    string
}

func (c *round68MockConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *round68MockConn) Close() error                        { return nil }
func (c *round68MockConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }

func (c *round68MockConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.driver.mu.RLock()
	fn := c.driver.handlers[c.dsn]
	c.driver.mu.RUnlock()
	if fn == nil {
		return driver.RowsAffected(1), nil
	}
	spec := fn(true, query, args)
	if spec.err != nil {
		return nil, spec.err
	}
	return driver.RowsAffected(spec.rowsAffected), nil
}

func (c *round68MockConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.driver.mu.RLock()
	fn := c.driver.handlers[c.dsn]
	c.driver.mu.RUnlock()
	if fn == nil {
		return &round68MockRows{}, nil
	}
	spec := fn(false, query, args)
	if spec.err != nil {
		return nil, spec.err
	}
	return &round68MockRows{cols: spec.cols, rows: spec.rows}, nil
}

func (c *round68MockConn) Ping(ctx context.Context) error {
	_, err := c.QueryContext(ctx, "PING", nil)
	return err
}

type round68MockRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *round68MockRows) Columns() []string { return r.cols }
func (r *round68MockRows) Close() error      { return nil }
func (r *round68MockRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	row := r.rows[r.idx]
	r.idx++
	for i := range dest {
		if i < len(row) {
			dest[i] = row[i]
		} else {
			dest[i] = nil
		}
	}
	return nil
}

func openRound68MockDB(tb testing.TB, fn func(isExec bool, query string, args []driver.NamedValue) round68SQLSpec) *sql.DB {
	tb.Helper()
	round68DriverOnce.Do(func() {
		sql.Register("round68_sqlbackend_mock", round68DriverInst)
	})
	dsn := fmt.Sprintf("%s_%d", tb.Name(), time.Now().UnixNano())
	round68DriverInst.mu.Lock()
	round68DriverInst.handlers[dsn] = fn
	round68DriverInst.mu.Unlock()
	tb.Cleanup(func() {
		round68DriverInst.mu.Lock()
		delete(round68DriverInst.handlers, dsn)
		round68DriverInst.mu.Unlock()
	})
	db, err := sql.Open("round68_sqlbackend_mock", dsn)
	if err != nil {
		tb.Fatalf("sql.Open: %v", err)
	}
	tb.Cleanup(func() { _ = db.Close() })
	return db
}

type round68RoundTripFunc func(*http.Request) (*http.Response, error)

func (f round68RoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func newRound68JSONResp(req *http.Request, status int, body string) *http.Response {
	hdr := make(http.Header)
	hdr.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     hdr,
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func TestRound68_Observability_HistogramMethodsRoutesEscapeAndPoolMetrics(t *testing.T) {
	t.Parallel()

	// 1. promHistogramR67 nil/NaN/Inf/negative/+Inf safety.
	var nilHist *promHistogramR67
	nilHist.observe(-5)
	nilHist.observe(math.NaN())
	nilHist.observe(math.Inf(1))

	emptyHist := &promHistogramR67{buckets: []float64{0.1}}
	emptyHist.observe(0.5) // len(counts)==0 must not panic

	h := newPromHistogramR67(defaultLatencyBucketsR67)
	h.observe(math.NaN())
	h.observe(math.Inf(1))
	h.observe(math.Inf(-1))
	h.observe(-0.5) // clamped to 0 -> first bucket
	h.observe(25.0) // > 10.0 -> +Inf bucket
	if h.count.Load() != 2 {
		t.Fatalf("expected 2 observed samples (NaN/Inf skipped), got %d", h.count.Load())
	}
	var histOut strings.Builder
	h.writePrometheus(&histOut, "test_hist", "help")
	if !strings.Contains(histOut.String(), `test_hist_bucket{le="+Inf"} 2`) || !strings.Contains(histOut.String(), "test_hist_sum 25.000000") {
		t.Fatalf("unexpected histogram output:\n%s", histOut.String())
	}

	// 2. Method canonicalization, route allowlisting, and label escaping (SEC-P1-1).
	if got := escapePromLabelValueR67("a\\b\"c\nd\re\tf\x00\x7fg"); got != `a\\b\"cdefg` {
		t.Fatalf("escapePromLabelValueR67 = %q", got)
	}
	m := newProxyMetricsR67()
	m.RecordHTTPRequest("PROPFIND", "/_wp-admin/evil", 404, 10*time.Millisecond)
	m.RecordHTTPRequest("get", "/_cluster/scanner_probe_1", 404, 10*time.Millisecond)
	m.RecordHTTPRequest("POST", "/_security/probe_2", 401, 10*time.Millisecond)
	m.RecordHTTPRequest("PATCH", "/my_index/_bogus_action", 400, 10*time.Millisecond)
	m.RecordHTTPRequest("DELETE", "/my_index/mytype/_evil_type_op", 400, 10*time.Millisecond)
	m.RecordHTTPRequest("GET", "/my_index/_doc/_123", 200, 10*time.Millisecond)
	m.RecordHTTPRequest("POST", "/my_index/_search", 200, 10*time.Millisecond)

	var sb strings.Builder
	m.WritePrometheusMetrics(&sb, &sql.DBStats{
		MaxOpenConnections: 64,
		OpenConnections:    8,
		InUse:              3,
		Idle:               5,
		WaitCount:          12,
		WaitDuration:       250 * time.Millisecond,
	})
	out := sb.String()
	for _, want := range []string{
		`doris_es_proxy_http_requests_by_route_total{method="OTHER",route="/_other",status_class="4xx"} 1`,
		`doris_es_proxy_http_requests_by_route_total{method="GET",route="/_cluster/_other",status_class="4xx"} 1`,
		`doris_es_proxy_http_requests_by_route_total{method="POST",route="/_security/_other",status_class="4xx"} 1`,
		`doris_es_proxy_http_requests_by_route_total{method="PATCH",route="/{index}/_other",status_class="4xx"} 1`,
		`doris_es_proxy_http_requests_by_route_total{method="DELETE",route="/{index}/_type/_other",status_class="4xx"} 1`,
		`doris_es_proxy_http_requests_by_route_total{method="GET",route="/{index}/_doc",status_class="2xx"} 1`,
		`doris_es_proxy_http_requests_by_route_total{method="POST",route="/{index}/_search",status_class="2xx"} 1`,
		`doris_es_proxy_db_pool_connections{state="open"} 8`,
		`doris_es_proxy_db_pool_max_open_connections 64`,
		`doris_es_proxy_db_pool_wait_count_total 12`,
		`doris_es_proxy_db_pool_wait_duration_seconds_total 0.250000`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in metrics output:\n%s", want, out)
		}
	}
	for _, forbid := range []string{"PROPFIND", "_wp-admin", "scanner_probe_1", "probe_2", "_bogus_action", "_evil_type_op"} {
		if strings.Contains(out, forbid) {
			t.Fatalf("high-cardinality scanner token %q leaked into metrics:\n%s", forbid, out)
		}
	}
}

type round68SlowPingBackend struct {
	*MemoryBackend
	started chan struct{}
	release chan struct{}
}

func (b *round68SlowPingBackend) Ping(ctx context.Context) error {
	select {
	case <-b.started:
	default:
		close(b.started)
	}
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestRound68_Observability_ReadyzDrainingContextDecouplingAndQuietAccessLog(t *testing.T) {
	t.Parallel()

	// 1. Cancelling caller 1 context must not cancel singleflight probe for caller 2.
	slowBE := &round68SlowPingBackend{
		MemoryBackend: NewMemoryBackend(false),
		started:       make(chan struct{}),
		release:       make(chan struct{}),
	}
	srv := NewServer("es_db", slowBE, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.SetReadyzCacheTTL(5 * time.Second)

	c1Ctx, c1Cancel := context.WithCancel(context.Background())
	var st1, st2 int
	var p2 map[string]any
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		st1, _ = srv.readyzCache.check(c1Ctx, srv)
	}()
	<-slowBE.started
	c1Cancel()
	go func() {
		defer wg.Done()
		st2, p2 = srv.readyzCache.check(context.Background(), srv)
	}()
	waitUntilR69(t, 2*time.Second, "readyz caller 2 joins singleflight", func() bool {
		return srv.readyzCache.sf.sharedWaiters.Load() > 0
	})
	close(slowBE.release)
	wg.Wait()
	if st1 != http.StatusOK || st2 != http.StatusOK || p2["status"] != "ready" {
		t.Fatalf("expected detached readyz probe to succeed for both callers, got st1=%d st2=%d p2=%+v", st1, st2, p2)
	}

	// 2. MarkReadyzDraining immediately invalidates cached 200 and returns 503 {"status":"draining"}.
	srv.MarkReadyzDraining()
	if !srv.IsReadyzDraining() {
		t.Fatalf("expected IsReadyzDraining() == true")
	}
	stDrain, pDrain := srv.readyzCache.check(context.Background(), srv)
	if stDrain != http.StatusServiceUnavailable || pDrain["status"] != "draining" {
		t.Fatalf("expected 503 draining, got %d %+v", stDrain, pDrain)
	}

	// 3. PROD-P1-16: /healthz, /readyz, /metrics log at Debug, normal routes at Info.
	var infoBuf bytes.Buffer
	srv.SetLogger(slog.New(slog.NewJSONHandler(&infoBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	srv.logAccess(httptest.NewRequest(http.MethodGet, "/healthz", nil), 200, time.Millisecond, "r1")
	srv.logAccess(httptest.NewRequest(http.MethodGet, "/readyz", nil), 200, time.Millisecond, "r2")
	srv.logAccess(httptest.NewRequest(http.MethodGet, "/metrics", nil), 200, time.Millisecond, "r3")
	if infoBuf.Len() != 0 {
		t.Fatalf("expected quiet probes suppressed at Info level, got:\n%s", infoBuf.String())
	}
	srv.logAccess(httptest.NewRequest(http.MethodGet, "/_cluster/health", nil), 200, time.Millisecond, "r4")
	if !strings.Contains(infoBuf.String(), `"request_id":"r4"`) {
		t.Fatalf("expected normal route logged at Info level, got:\n%s", infoBuf.String())
	}

	var debugBuf bytes.Buffer
	srv.SetLogger(slog.New(slog.NewJSONHandler(&debugBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	srv.logAccess(httptest.NewRequest(http.MethodGet, "/readyz", nil), 200, time.Millisecond, "r5")
	if !strings.Contains(debugBuf.String(), `"request_id":"r5"`) {
		t.Fatalf("expected /readyz logged at Debug level, got:\n%s", debugBuf.String())
	}
}

func TestRound68_SQLBackend_MetricsConditionalRawDocDuplicateKeyAndTombstonePurge(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var mu sync.Mutex
	var queries []string
	var purgeCutoffArg int64

	db := openRound68MockDB(t, func(isExec bool, query string, args []driver.NamedValue) round68SQLSpec {
		mu.Lock()
		queries = append(queries, query)
		mu.Unlock()

		if isExec {
			if strings.Contains(query, "DELETE FROM") && strings.Contains(query, "`_es_catalog`") && strings.Contains(query, "__DELETED__") {
				if len(args) == 1 {
					purgeCutoffArg, _ = args[0].Value.(int64)
				}
				return round68SQLSpec{rowsAffected: 7}
			}
			return round68SQLSpec{rowsAffected: 1}
		}

		// Simulate DUPLICATE KEY table without __DORIS_DELETE_SIGN__, with _doc & _routing.
		if strings.Contains(query, "`__DORIS_DELETE_SIGN__`") {
			return round68SQLSpec{err: &mysql.MySQLError{Number: 1054, Message: "Unknown column '__DORIS_DELETE_SIGN__' in 'field list'"}}
		}
		if strings.Contains(query, "WHERE `_id` = ?") {
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_source", "_raw_doc", "_routing"},
				rows: [][]driver.Value{{"dup-1", int64(2), `{"k":"v"}`, `{"k":"v","dyn":1}`, "r-dup"}},
			}
		}
		if strings.Contains(query, "WHERE `_id` IN") {
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_source", "_raw_doc", "_routing"},
				rows: [][]driver.Value{{"dup-1", int64(2), `{"k":"v"}`, `{"k":"v","dyn":1}`, "r-dup"}},
			}
		}
		if strings.Contains(query, "FROM `es_db`.`_es_catalog`") {
			return round68SQLSpec{
				cols: []string{"entity_type", "entity_key", "payload_json", "updated_epoch_ms"},
				rows: [][]driver.Value{{"index", "idx1", `{}`, int64(100)}},
			}
		}
		if strings.Contains(query, "`_agg_name`") {
			return round68SQLSpec{
				cols: []string{"_agg_name", "_bucket_key", "_doc_count"},
				rows: [][]driver.Value{{"agg1", "b1", float64(3)}},
			}
		}
		if strings.Contains(query, "COUNT(*) AS `c`") {
			return round68SQLSpec{
				cols: []string{"c"},
				rows: [][]driver.Value{{int64(42)}},
			}
		}
		return round68SQLSpec{
			cols: []string{"_id", "_version", "_source", "_routing", "_score", "_total_hits"},
			rows: [][]driver.Value{{"h1", int64(1), `{"title":"ok"}`, "route-1", float64(1.0), int64(1)}},
		}
	})

	b := NewDorisSQLBackend(db, nil)
	var recMu sync.Mutex
	recordedOps := make(map[string]int)
	b.SetSQLMetricsRecorder(func(op string, _ time.Duration, err error) {
		if err != nil {
			t.Errorf("unexpected error recorded for op %s: %v", op, err)
		}
		recMu.Lock()
		recordedOps[op]++
		recMu.Unlock()
	})

	// 1. WithSkipRawDocProjection omits CAST(_doc AS STRING) while preserving _routing.
	baseHitsSQL := "SELECT `_id`, `_version`, `_source`, CAST(1.0 AS DOUBLE) AS `_score`, COUNT(*) OVER() AS `_total_hits` FROM `es_db`.`t` LIMIT 10"
	hits, err := b.QueryHits(WithSkipRawDocProjection(ctx, true), baseHitsSQL)
	if err != nil || len(hits) != 1 || hits[0].Routing != "route-1" {
		t.Fatalf("QueryHits(skip raw doc) = (%+v, %v)", hits, err)
	}
	mu.Lock()
	skipQuery := queries[len(queries)-1]
	mu.Unlock()
	if strings.Contains(skipQuery, "CAST(`_doc` AS STRING)") || !strings.Contains(skipQuery, "`_routing`") {
		t.Fatalf("expected _routing without CAST(_doc AS STRING), got: %s", skipQuery)
	}

	// SetConditionalRawDocProjection skips _raw_doc unless _doc is referenced or WithRawDocProjection(ctx, true).
	b.SetConditionalRawDocProjection(true)
	if _, err := b.QueryHits(ctx, baseHitsSQL); err != nil {
		t.Fatalf("QueryHits(conditional) failed: %v", err)
	}
	mu.Lock()
	condQuery := queries[len(queries)-1]
	mu.Unlock()
	if strings.Contains(condQuery, "CAST(`_doc` AS STRING)") {
		t.Fatalf("conditional raw doc should omit CAST(_doc AS STRING) on plain _source SQL: %s", condQuery)
	}
	if _, err := b.QueryHits(WithRawDocProjection(ctx, true), baseHitsSQL); err != nil {
		t.Fatalf("QueryHits(WithRawDocProjection=true) failed: %v", err)
	}
	mu.Lock()
	explicitQuery := queries[len(queries)-1]
	mu.Unlock()
	if !strings.Contains(explicitQuery, "CAST(`_doc` AS STRING)") {
		t.Fatalf("expected WithRawDocProjection(true) to inject CAST(_doc AS STRING): %s", explicitQuery)
	}

	// 2. DUPLICATE KEY point lookups fall back cleanly without __DORIS_DELETE_SIGN__ while keeping _raw_doc & _routing.
	mu.Lock()
	qBeforeGet := len(queries)
	mu.Unlock()
	doc, found, err := b.GetDocByID(ctx, "es_db", "dup_tbl", "dup-1")
	if err != nil || !found || doc.Routing != "r-dup" || !strings.Contains(string(doc.EffectiveSource()), `"dyn":1`) {
		t.Fatalf("GetDocByID duplicate key fallback = (%+v, %v, %v)", doc, found, err)
	}
	mu.Lock()
	qGetCalls := len(queries) - qBeforeGet
	mu.Unlock()
	if qGetCalls != 1 {
		t.Fatalf("expected non-hidden-column DUPLICATE KEY candidate to succeed in 1 SQL call without probing __DORIS_DELETE_SIGN__, got %d", qGetCalls)
	}
	docsMap, err := b.GetDocsByIDs(ctx, "es_db", "dup_tbl", []string{"dup-1"})
	if err != nil || len(docsMap) != 1 || docsMap["dup-1"].Routing != "r-dup" {
		t.Fatalf("GetDocsByIDs duplicate key fallback = (%+v, %v)", docsMap, err)
	}

	// 3. Remaining SQL operations + PurgeCatalogTombstones + metrics recorder coverage.
	if _, err := b.QueryAggs(ctx, "SELECT 'agg1' AS `_agg_name`, 'b1' AS `_bucket_key`, 3.0 AS `_doc_count`"); err != nil {
		t.Fatalf("QueryAggs: %v", err)
	}
	if _, err := b.QueryRows(ctx, "SELECT COUNT(*) AS `c` FROM `es_db`.`t`"); err != nil {
		t.Fatalf("QueryRows: %v", err)
	}
	if err := b.ExecDDL(ctx, "CREATE TABLE `es_db`.`t` (`_id` VARCHAR(64))"); err != nil {
		t.Fatalf("ExecDDL: %v", err)
	}
	if err := b.DeleteDocsByIDs(ctx, "es_db", "t", []string{"id1", "id2"}); err != nil {
		t.Fatalf("DeleteDocsByIDs: %v", err)
	}
	if err := b.InitCatalog(ctx, "es_db"); err != nil {
		t.Fatalf("InitCatalog: %v", err)
	}
	if err := b.UpsertCatalogEntry(ctx, "es_db", CatalogEntry{EntityType: "index", EntityKey: "idx1", PayloadJSON: "{}", UpdatedEpochMs: 100}); err != nil {
		t.Fatalf("UpsertCatalogEntry: %v", err)
	}
	if err := b.DeleteCatalogEntry(ctx, "es_db", "index", "idx1"); err != nil {
		t.Fatalf("DeleteCatalogEntry: %v", err)
	}
	if _, err := b.LoadCatalogEntries(ctx, "es_db"); err != nil {
		t.Fatalf("LoadCatalogEntries: %v", err)
	}
	if _, err := b.LoadCatalogEntriesSince(ctx, "es_db", 50); err != nil {
		t.Fatalf("LoadCatalogEntriesSince: %v", err)
	}
	purged, err := b.PurgeCatalogTombstones(ctx, "es_db", 9999)
	if err != nil || purged != 7 || purgeCutoffArg != 9999 {
		t.Fatalf("PurgeCatalogTombstones = (%d, %v) cutoff=%d", purged, err, purgeCutoffArg)
	}

	for _, op := range []string{
		"query_hits", "query_aggs", "query_rows", "get_doc_by_id", "get_docs_by_ids",
		"exec_ddl", "delete_docs_by_ids", "init_catalog", "upsert_catalog_entry",
		"delete_catalog_entry", "load_catalog_entries", "load_catalog_entries_since",
		"purge_catalog_tombstones",
	} {
		recMu.Lock()
		cnt := recordedOps[op]
		recMu.Unlock()
		if cnt == 0 {
			t.Fatalf("expected SQL metrics recorder invoked for op %q", op)
		}
	}
}

func TestRound68_BM25Cache_RowCapPrecountOverCapPreservationAndDetachedCtx(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var sqlQueries []string
	var totalRows atomic.Int64
	totalRows.Store(500)
	scanStarted := make(chan struct{})
	releaseScan := make(chan struct{})
	var holdScan atomic.Bool

	db := openRound68MockDB(t, func(_ bool, query string, _ []driver.NamedValue) round68SQLSpec {
		mu.Lock()
		sqlQueries = append(sqlQueries, query)
		mu.Unlock()
		if strings.Contains(query, "REGEXP_REPLACE") && holdScan.Load() {
			select {
			case <-scanStarted:
			default:
				close(scanStarted)
			}
			<-releaseScan
		}
		if strings.Contains(query, "REGEXP_REPLACE") {
			return round68SQLSpec{
				cols: []string{"__bm25_total_rows", "__bm25_n_0", "__bm25_avgdl_0", "__bm25_df_0_0"},
				rows: [][]driver.Value{{totalRows.Load(), totalRows.Load(), float64(4.0), int64(2)}},
			}
		}
		return round68SQLSpec{
			cols: []string{"__bm25_total_rows"},
			rows: [][]driver.Value{{totalRows.Load()}},
		}
	})

	sqlBE := NewDorisSQLBackend(db, nil)
	srv := NewServer("es_db", sqlBE, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	srv.SetBM25Mode(BM25ModeAuto)
	srv.SetBM25MaxRows(100)

	idxSchema := schema.CompileIndexSchema("es_db", "articles", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "text"}},
	})
	idxSchema.DorisTable = "articles"
	sReq := &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "hello"}}},
	}

	// 1. PROD-P0-2: over maxRows runs ONLY SELECT COUNT(*) and skips REGEXP_REPLACE/LOCATE!
	opts1 := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), idxSchema, sReq, &opts1)
	mu.Lock()
	qSnap := append([]string(nil), sqlQueries...)
	mu.Unlock()
	if len(qSnap) != 1 || strings.Contains(qSnap[0], "REGEXP_REPLACE") || !strings.Contains(qSnap[0], "COUNT(*)") {
		t.Fatalf("expected cheap COUNT(*) precheck only without REGEXP_REPLACE, got %v", qSnap)
	}
	if len(opts1.CorpusBM25Stats) == 0 {
		t.Fatalf("expected approx BM25 stats populated when over row cap")
	}

	// 2. Normal write invalidation preserves overCap, while invalidateBM25ForIndexFullR68 clears it.
	srv.invalidateBM25ForTableR67("es_db", "articles")
	opts2 := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), idxSchema, sReq, &opts2)
	mu.Lock()
	qAfterWriteInv := len(sqlQueries)
	mu.Unlock()
	if qAfterWriteInv != 1 {
		t.Fatalf("expected normal write invalidation to preserve overCap (still 1 SQL), got %d", qAfterWriteInv)
	}

	srv.mu.Lock()
	srv.indices["articles"] = idxSchema
	srv.mu.Unlock()
	srv.invalidateBM25ForIndexFullR68("articles")

	// 3. Detached singleflight context: cancelling caller 1 does not poison caller 2.
	totalRows.Store(10)
	holdScan.Store(true)
	c1Ctx, c1Cancel := context.WithCancel(context.Background())
	var o1, o2 transpiler.TranspilerOptions
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		srv.populateCorpusBM25StatsWithCacheR67(c1Ctx, idxSchema, sReq, &o1)
	}()
	<-scanStarted
	c1Cancel()
	go func() {
		defer wg.Done()
		srv.populateCorpusBM25StatsWithCacheR67(context.Background(), idxSchema, sReq, &o2)
	}()
	waitUntilR69(t, 2*time.Second, "bm25 caller 2 joins singleflight", func() bool {
		return srv.bm25Cache.sf.sharedWaiters.Load() > 0
	})
	close(releaseScan)
	wg.Wait()
	if len(o2.CorpusBM25Stats) == 0 {
		t.Fatalf("expected caller 2 to receive BM25 stats even after caller 1 cancelled")
	}
}

func TestRound68_CatalogSyncer_MicrosPurgeStopCancelAndDeleteLock(t *testing.T) {
	t.Parallel()

	// 1. Microsecond tombstone purge via PurgeCatalogTombstones even when LoadCatalogEntriesSince returns 0 rows.
	var mu sync.Mutex
	var purgedEpochs []int64
	var loadSinceCount atomic.Int64
	db := openRound68MockDB(t, func(isExec bool, query string, args []driver.NamedValue) round68SQLSpec {
		if isExec && strings.HasPrefix(strings.TrimSpace(query), "DELETE ") && strings.Contains(query, "FROM") && strings.Contains(query, "__DELETED__") {
			if len(args) == 1 {
				if v, ok := args[0].Value.(int64); ok {
					mu.Lock()
					purgedEpochs = append(purgedEpochs, v)
					mu.Unlock()
				}
			}
			return round68SQLSpec{rowsAffected: 1}
		}
		if strings.Contains(query, "WHERE `updated_epoch_ms` >=") {
			loadSinceCount.Add(1)
			return round68SQLSpec{cols: []string{"entity_type", "entity_key", "payload_json", "updated_epoch_ms"}}
		}
		if strings.Contains(query, "FROM `es_db`.`_es_catalog`") {
			oldMicro := time.Now().Add(-10 * time.Minute).UnixMicro()
			newMicro := time.Now().UnixMicro()
			return round68SQLSpec{
				cols: []string{"entity_type", "entity_key", "payload_json", "updated_epoch_ms"},
				rows: [][]driver.Value{
					{"index", "dead_micro_idx", "__DELETED__", oldMicro},
					{"index", "live_idx", `{"properties":{"a":{"type":"keyword"}}}`, newMicro},
				},
			}
		}
		return round68SQLSpec{}
	})

	sqlBE := NewDorisSQLBackend(db, nil)
	srv := NewServer("es_db", sqlBE, transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	// Cold sync sees microsecond tombstone -> invokes PurgeCatalogTombstones with microsecond cutoff (> 1e14).
	if err := srv.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("cold sync failed: %v", err)
	}
	mu.Lock()
	firstPurges := append([]int64(nil), purgedEpochs...)
	mu.Unlock()
	if len(firstPurges) != 1 || firstPurges[0] <= 1e14 {
		t.Fatalf("expected microsecond PurgeCatalogTombstones cutoff (>1e14), got %v", firstPurges)
	}

	// Empty incremental poll with 0 known expired tombstones skips redundant DELETE.
	srv.catalogSyncer.stateMu.Lock()
	srv.catalogSyncer.lastPurgeAt = time.Time{}
	srv.catalogSyncer.stateMu.Unlock()
	if err := srv.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("incremental empty sync (0 tombstones) failed: %v", err)
	}
	if loadSinceCount.Load() == 0 {
		t.Fatalf("expected LoadCatalogEntriesSince called on second sync")
	}
	mu.Lock()
	afterZeroPurgeCount := len(purgedEpochs)
	mu.Unlock()
	if afterZeroPurgeCount != 1 {
		t.Fatalf("expected empty incremental poll with 0 tombstones to skip DELETE, got %d purges", afterZeroPurgeCount)
	}

	// Re-seed an expired microsecond tombstone in seenDigests and verify incremental empty poll purges it.
	srv.catalogSyncer.stateMu.Lock()
	srv.catalogSyncer.lastPurgeAt = time.Time{}
	srv.catalogSyncer.seenDigests["index\x00aged_micro_idx"] = catalogEntryDigestR67{
		epochMs:     time.Now().Add(-10 * time.Minute).UnixMicro(),
		payloadHash: deletedCatalogPayloadHashR68,
	}
	srv.catalogSyncer.stateMu.Unlock()
	if err := srv.syncCatalogFromBackend(context.Background()); err != nil {
		t.Fatalf("incremental empty sync failed: %v", err)
	}
	mu.Lock()
	secondPurgeCount := len(purgedEpochs)
	mu.Unlock()
	if secondPurgeCount != 2 {
		t.Fatalf("expected PurgeCatalogTombstones on empty incremental poll with expired tombstone, got %d purges", secondPurgeCount)
	}

	// 2. DeleteIndexDDLLock removes per-index mutex entry.
	unlock := srv.LockIndexDDL("temp_idx")
	unlock()
	srv.DeleteIndexDDLLock("temp_idx")
	srv.catalogSyncer.ddlMu.Lock()
	_, stillExists := srv.catalogSyncer.indexDDLMu["temp_idx"]
	srv.catalogSyncer.ddlMu.Unlock()
	if stillExists {
		t.Fatalf("expected DeleteIndexDDLLock to delete indexDDLMu entry")
	}

	// 3. Stop cancels in-flight sync promptly instead of waiting for full interval.
	slowBE := &round68SlowCatalogBackend{
		MemoryBackend: NewMemoryBackend(false),
		syncStarted:   make(chan struct{}),
	}
	slowSrv := NewServer("es_db", slowBE, transpiler.TranspilerOptions{})
	slowSrv.SetCatalogSyncInterval(30 * time.Millisecond)
	<-slowBE.syncStarted
	stopStart := time.Now()
	slowSrv.catalogSyncer.Stop()
	if elapsed := time.Since(stopStart); elapsed > 2*time.Second {
		t.Fatalf("CatalogSyncer.Stop blocked too long (%v)", elapsed)
	}
}

type round68SlowCatalogBackend struct {
	*MemoryBackend
	syncStarted chan struct{}
}

func (b *round68SlowCatalogBackend) LoadCatalogEntries(ctx context.Context, _ string) ([]CatalogEntry, error) {
	select {
	case <-b.syncStarted:
	default:
		close(b.syncStarted)
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestRound68_StreamLoad_DuplicateModelLabelSanitizeAbortedCommittedAndRetries(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Label sanitization enforces [A-Za-z0-9_-] and len <= 128.
	longTbl := strings.Repeat("tbl.with spaces/", 20)
	lbl := buildStreamLoadBatchLabelR68(longTbl)
	if len(lbl) == 0 || len(lbl) > 128 {
		t.Fatalf("expected sanitized label len in [1,128], got %d (%q)", len(lbl), lbl)
	}
	for i := 0; i < len(lbl); i++ {
		ch := lbl[i]
		ok := (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-'
		if !ok {
			t.Fatalf("invalid label byte %q in %q", ch, lbl)
		}
	}

	// 2. Duplicate model omits hidden_columns & function_column.sequence_col;
	// ABORTED generates fresh label & retries; COMMITTED waits until VISIBLE on syncRefresh=true;
	// OnLoadComplete reports exact retry count.
	var mu sync.Mutex
	var labels []string
	var lastHeaders http.Header
	var callNum atomic.Int32
	var cbRetries atomic.Int64
	var cbBytes atomic.Int64

	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://127.0.0.1:8030",
		User:           "root",
		Database:       "es_compat",
		MaxRetries:     4,
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     2 * time.Millisecond,
		OnLoadComplete: func(_ time.Duration, bytes int64, retries int, err error) {
			if err != nil {
				t.Errorf("unexpected OnLoadComplete error: %v", err)
			}
			cbBytes.Store(bytes)
			cbRetries.Store(int64(retries))
		},
	})
	sl.httpClient = &http.Client{
		CheckRedirect: sl.checkStreamLoadRedirect,
		Transport: round68RoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/get_load_state") {
				return newRound68JSONResp(req, http.StatusNotFound, `{}`), nil
			}
			mu.Lock()
			labels = append(labels, req.Header.Get("label"))
			lastHeaders = req.Header.Clone()
			mu.Unlock()
			switch callNum.Add(1) {
			case 1:
				return newRound68JSONResp(req, http.StatusOK, `{"Status":"Label Already Exists","ExistingJobStatus":"ABORTED","Message":"aborted"}`), nil
			case 2:
				return newRound68JSONResp(req, http.StatusOK, `{"Status":"Label Already Exists","ExistingJobStatus":"COMMITTED","Message":"publishing"}`), nil
			default:
				return newRound68JSONResp(req, http.StatusOK, `{"Status":"Label Already Exists","ExistingJobStatus":"VISIBLE","Message":"done"}`), nil
			}
		}),
	}

	payload := []byte(`{"_id":"1","msg":"hello"}` + "\n")
	if err := sl.LoadNDJSONWithOptions(ctx, "dup_tbl", payload, true, StreamLoadOptions{TableKeyModel: "duplicate"}); err != nil {
		t.Fatalf("LoadNDJSONWithOptions failed: %v", err)
	}
	if callNum.Load() != 3 || cbRetries.Load() != 2 || cbBytes.Load() != int64(len(payload)) {
		t.Fatalf("expected 3 attempts / 2 retries / %d bytes, got calls=%d retries=%d bytes=%d", len(payload), callNum.Load(), cbRetries.Load(), cbBytes.Load())
	}
	mu.Lock()
	lblCopy := append([]string(nil), labels...)
	hdrCopy := lastHeaders
	mu.Unlock()
	if lblCopy[0] == lblCopy[1] {
		t.Fatalf("expected ABORTED to generate a fresh batch label, got %v", lblCopy)
	}
	if lblCopy[1] != lblCopy[2] {
		t.Fatalf("expected COMMITTED wait to reuse label %q, got %q", lblCopy[1], lblCopy[2])
	}
	if hdrCopy.Get("hidden_columns") != "" || hdrCopy.Get("function_column.sequence_col") != "" {
		t.Fatalf("duplicate key model must omit hidden_columns and sequence_col, got hidden=%q seq=%q",
			hdrCopy.Get("hidden_columns"), hdrCopy.Get("function_column.sequence_col"))
	}

	// syncRefresh=false treats COMMITTED on retry (attempt > 1) as immediate success.
	callNum.Store(0)
	sl.httpClient = &http.Client{
		CheckRedirect: sl.checkStreamLoadRedirect,
		Transport: round68RoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/get_load_state") {
				return newRound68JSONResp(req, http.StatusNotFound, `{}`), nil
			}
			if callNum.Add(1) == 1 {
				return newRound68JSONResp(req, http.StatusServiceUnavailable, `busy`), nil
			}
			return newRound68JSONResp(req, http.StatusOK, `{"Status":"Label Already Exists","ExistingJobStatus":"COMMITTED"}`), nil
		}),
	}
	if err := sl.LoadNDJSONWithOptions(ctx, "dup_tbl", payload, false, StreamLoadOptions{}); err != nil {
		t.Fatalf("expected COMMITTED with syncRefresh=false on retry to succeed immediately, got %v", err)
	}
	if callNum.Load() != 2 {
		t.Fatalf("expected 2 attempts on syncRefresh=false retry COMMITTED, got %d", callNum.Load())
	}
}

func TestRound68_Coalescer_SerializedFlushOrderingAndIdleShardPruning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. FlushTable waits for prior in-flight batch on the same shard so commits stay strictly ordered.
	var mu sync.Mutex
	var events []string
	batch1Started := make(chan struct{})
	releaseBatch1 := make(chan struct{})

	c := newStreamLoadCoalescer(func(_ context.Context, table string, ndjson []byte, _ bool) error {
		s := string(bytes.TrimSpace(ndjson))
		if strings.Contains(s, "b1") {
			mu.Lock()
			events = append(events, "start:b1")
			mu.Unlock()
			close(batch1Started)
			<-releaseBatch1
			mu.Lock()
			events = append(events, "end:b1")
			mu.Unlock()
			return nil
		}
		mu.Lock()
		events = append(events, "start:b2", "end:b2")
		mu.Unlock()
		return nil
	})
	c.Configure(10*time.Second, 64*1024)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := c.Submit(ctx, "ord_tbl", []byte(`{"_id":"b1"}`+"\n"), true); err != nil {
			t.Errorf("b1 submit failed: %v", err)
		}
	}()
	<-batch1Started

	// Queue b2 into sh.batch while b1 is inflight, then call FlushTable.
	var wg2 sync.WaitGroup
	wg2.Add(1)
	go func() {
		defer wg2.Done()
		if err := c.Submit(ctx, "ord_tbl", []byte(`{"_id":"b2"}`+"\n"), false); err != nil {
			t.Errorf("b2 submit failed: %v", err)
		}
	}()
	waitUntilR69(t, 2*time.Second, "b2 queued in shard batch", func() bool {
		sh := c.getShard("ord_tbl")
		sh.mu.Lock()
		hasB2 := sh.batch != nil
		sh.mu.Unlock()
		return hasB2
	})

	flushDone := make(chan error, 1)
	go func() {
		flushDone <- c.FlushTable(ctx, "ord_tbl")
	}()
	waitUntilR69(t, 2*time.Second, "FlushTable waits on in-flight b1", func() bool {
		return c.inflightWaiters.Load() > 0
	})
	mu.Lock()
	beforeRelease := append([]string(nil), events...)
	mu.Unlock()
	if len(beforeRelease) != 1 || beforeRelease[0] != "start:b1" {
		t.Fatalf("expected b2 not to start while b1 is in flight, got %v", beforeRelease)
	}

	close(releaseBatch1)
	if err := <-flushDone; err != nil {
		t.Fatalf("FlushTable failed: %v", err)
	}
	wg.Wait()
	wg2.Wait()

	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()
	wantEvents := []string{"start:b1", "end:b1", "start:b2", "end:b2"}
	if strings.Join(gotEvents, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("out-of-order flush events: got %v, want %v", gotEvents, wantEvents)
	}

	// 2. PruneIdleShards removes empty idle shards without disturbing active shards.
	if pruned := c.PruneIdleShards(0); pruned != 1 {
		t.Fatalf("expected 1 idle shard pruned, got %d", pruned)
	}
	if c.getShard("ord_tbl") != nil {
		t.Fatalf("expected ord_tbl shard removed after pruning")
	}
}

func TestRound68_QueryCache_O1LRUEvictionAndTouch(t *testing.T) {
	t.Parallel()

	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	st := srv.getOrCreateShardRequestCacheR63()
	st.mu.Lock()
	st.maxSize = 2
	st.mu.Unlock()

	storeShardRequestCacheMapForTest(srv, "k1", []string{"idx_a"}, map[string]any{"v": 1}, nil)
	storeShardRequestCacheMapForTest(srv, "k2", []string{"idx_a"}, map[string]any{"v": 2}, nil)

	// Touch k1 so k2 becomes LRU, then insert k3 -> k2 must be evicted, k1 & k3 retained!
	if _, _, ok := srv.lookupAndRecordShardRequestCacheRawR77("k1", nil); !ok {
		t.Fatalf("expected k1 cache hit")
	}
	storeShardRequestCacheMapForTest(srv, "k3", []string{"idx_b"}, map[string]any{"v": 3}, nil)

	if _, _, ok := srv.lookupAndRecordShardRequestCacheRawR77("k2", nil); ok {
		t.Fatalf("expected k2 to be evicted as LRU")
	}
	if _, _, ok := srv.lookupAndRecordShardRequestCacheRawR77("k1", nil); !ok {
		t.Fatalf("expected touched k1 to remain in cache")
	}
	if _, _, ok := srv.lookupAndRecordShardRequestCacheRawR77("k3", nil); !ok {
		t.Fatalf("expected k3 to remain in cache")
	}

	srv.clearShardRequestCacheEntriesR63([]string{"idx_a"})
	if _, _, ok := srv.lookupAndRecordShardRequestCacheRawR77("k1", nil); ok {
		t.Fatalf("expected idx_a entry k1 cleared")
	}
	if _, _, ok := srv.lookupAndRecordShardRequestCacheRawR77("k3", nil); !ok {
		t.Fatalf("expected idx_b entry k3 preserved")
	}
}

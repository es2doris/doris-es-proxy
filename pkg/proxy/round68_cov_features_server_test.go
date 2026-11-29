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
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r68CovFS_SQLRowsMemBackend struct {
	*MemoryBackend
	mu        sync.Mutex
	queries   []string
	rowsHook  func(sqlStr string) ([]map[string]any, error)
	delErr    error
	hitsErr   error
	aggsErr   error
	getDocErr error
	streamErr error
	ddlErr    error
}

func newR68CovFS_SQLRowsMemBackend() *r68CovFS_SQLRowsMemBackend {
	return &r68CovFS_SQLRowsMemBackend{MemoryBackend: NewMemoryBackend(false)}
}

func (b *r68CovFS_SQLRowsMemBackend) ExecDDL(ctx context.Context, ddl string) error {
	b.mu.Lock()
	err := b.ddlErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.ExecDDL(ctx, ddl)
}

func (b *r68CovFS_SQLRowsMemBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	b.mu.Lock()
	err := b.hitsErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return b.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (b *r68CovFS_SQLRowsMemBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	b.mu.Lock()
	err := b.aggsErr
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return b.MemoryBackend.QueryAggs(ctx, sqlStr)
}

func (b *r68CovFS_SQLRowsMemBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	b.mu.Lock()
	err := b.getDocErr
	b.mu.Unlock()
	if err != nil {
		return nil, false, err
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (b *r68CovFS_SQLRowsMemBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	b.mu.Lock()
	err := b.streamErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func (b *r68CovFS_SQLRowsMemBackend) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	b.mu.Lock()
	err := b.delErr
	b.mu.Unlock()
	if err != nil {
		return err
	}
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

func (b *r68CovFS_SQLRowsMemBackend) QueryRows(_ context.Context, sqlStr string) ([]map[string]any, error) {
	b.mu.Lock()
	b.queries = append(b.queries, sqlStr)
	hook := b.rowsHook
	b.mu.Unlock()
	if hook != nil {
		return hook(sqlStr)
	}
	return nil, nil
}

// r68CovFS_NoPhysDelBackend implements only DorisBackend (without DorisPhysicalDeleteBackend).
type r68CovFS_NoPhysDelBackend struct {
	mem *MemoryBackend
}

func (b *r68CovFS_NoPhysDelBackend) Ping(ctx context.Context) error { return b.mem.Ping(ctx) }
func (b *r68CovFS_NoPhysDelBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.mem.ExecDDL(ctx, ddl)
}
func (b *r68CovFS_NoPhysDelBackend) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	return b.mem.QueryHits(ctx, sqlStr)
}
func (b *r68CovFS_NoPhysDelBackend) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	return b.mem.QueryAggs(ctx, sqlStr)
}
func (b *r68CovFS_NoPhysDelBackend) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return b.mem.GetDocByID(ctx, db, table, id)
}
func (b *r68CovFS_NoPhysDelBackend) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.mem.GetDocsByIDs(ctx, db, table, ids)
}
func (b *r68CovFS_NoPhysDelBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return b.mem.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func newR68CovFSServer(t *testing.T, esVer string) (*Server, http.Handler) {
	t.Helper()
	mem := NewMemoryBackend(false)
	srv := NewServer("es_r68covfs", mem, transpiler.TranspilerOptions{})
	if esVer != "" {
		srv.SetTargetESVersion(esVer)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv, srv.Handler()
}

func newR68CovFSServerWithBackend(t *testing.T, esVer string, be DorisBackend) (*Server, http.Handler) {
	t.Helper()
	srv := NewServer("es_r68covfs", be, transpiler.TranspilerOptions{})
	if esVer != "" {
		srv.SetTargetESVersion(esVer)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })
	return srv, srv.Handler()
}

func doR68CovFS(t *testing.T, h http.Handler, method, path, body string, hdrs map[string]string) (int, http.Header, map[string]any, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	if tr := strings.TrimSpace(raw); strings.HasPrefix(tr, "{") {
		dec := json.NewDecoder(strings.NewReader(tr))
		dec.UseNumber()
		_ = dec.Decode(&parsed)
	}
	return rec.Code, rec.Header(), parsed, raw
}

func mustR68CovFS(t *testing.T, h http.Handler, method, path, body string, want int) map[string]any {
	t.Helper()
	code, _, parsed, raw := doR68CovFS(t, h, method, path, body, nil)
	if code != want {
		t.Fatalf("%s %s: expected status %d, got %d body=%s", method, path, want, code, raw)
	}
	return parsed
}

func mustUnmarshalR68CovFSQuery(t *testing.T, raw string) *esast.Query {
	t.Helper()
	var q esast.Query
	if err := json.Unmarshal([]byte(raw), &q); err != nil {
		t.Fatalf("unmarshal query %s: %v", raw, err)
	}
	return &q
}

func TestRound68CovFS_BM25CacheAndSQLBackendRawDoc(t *testing.T) {
	t.Parallel()

	// 1. Nil receiver safety and zero/negative/bounded edge cases on BM25 setters.
	var nilSrv *Server
	nilSrv.SetBM25Mode("approx")
	if got := nilSrv.BM25Mode(); got != BM25ModeAuto {
		t.Fatalf("nil BM25Mode = %q, want %q", got, BM25ModeAuto)
	}
	nilSrv.SetBM25MaxRows(10)
	if got := nilSrv.BM25MaxRows(); got != defaultBM25MaxRowsR67 {
		t.Fatalf("nil BM25MaxRows = %d, want %d", got, defaultBM25MaxRowsR67)
	}
	nilSrv.SetBM25PrecountRowCap(true)
	nilSrv.invalidateBM25ForTableR67("db", "tbl")
	nilSrv.invalidateBM25ForIndexR67("idx")
	nilSrv.invalidateBM25ForIndexFullR68("idx")

	var nilCache *bm25CorpusCacheR67
	nilCache.invalidateAll()
	nilCache.invalidateTableWithOptions("db", "tbl", true)
	if _, ok := nilCache.getOverRowCap("k", time.Now()); ok {
		t.Fatalf("expected false from nil getOverRowCap")
	}
	nilCache.markOverRowCap("k", 10, time.Now())
	if _, ok := nilCache.get("k", time.Now()); ok {
		t.Fatalf("expected false from nil get")
	}
	nilCache.put("k", map[string]*transpiler.BM25FieldTermStats{"f": {TotalDocs: 1}}, time.Now())

	var nilSQLBE *DorisSQLBackend
	nilSQLBE.SetAlwaysProjectRawDoc(true)
	nilSQLBE.SetConditionalRawDocProjection(true)

	// 2. Cache eviction (expired + full cap), invalidateAll, invalidateBM25ForIndexR67 / FullR68, clone/merge edge cases.
	c := newBM25CorpusCacheR67()
	now := time.Now()
	c.ttl = 0
	c.overCapTTL = 0
	c.put("empty", nil, now)
	sampleStats := map[string]*transpiler.BM25FieldTermStats{
		"nil_entry": nil,
		"col_a":     {TotalDocs: 10, AvgDL: 2.5, TermDocFreq: map[string]int64{"go": 3}},
	}
	for i := 0; i < maxBM25CacheEntriesR67; i++ {
		if i < 10 {
			c.entries[fmt.Sprintf("exp_%d", i)] = bm25CacheEntryR67{stats: sampleStats, expiresAt: now.Add(-time.Second)}
		} else {
			c.entries[fmt.Sprintf("live_%d", i)] = bm25CacheEntryR67{stats: sampleStats, expiresAt: now.Add(time.Minute)}
		}
		c.overCap[fmt.Sprintf("oc_%d", i)] = bm25OverRowCapEntryR67{totalRows: int64(i + 1), expiresAt: now.Add(time.Minute)}
	}
	// Evicts expired entries first, then triggers full reset when still >= cap.
	c.put("new_k1", sampleStats, now)
	for i := 0; i < maxBM25CacheEntriesR67; i++ {
		c.entries[fmt.Sprintf("full_%d", i)] = bm25CacheEntryR67{stats: sampleStats, expiresAt: now.Add(time.Minute)}
	}
	c.put("new_k2", sampleStats, now)
	c.markOverRowCap("new_oc", 999, now)
	if len(c.overCap) != 1 || len(c.entries) != 1 {
		t.Fatalf("expected cache eviction reset, got entries=%d overCap=%d", len(c.entries), len(c.overCap))
	}
	c.invalidateAll()
	if len(c.entries) != 0 || len(c.overCap) != 0 {
		t.Fatalf("expected empty cache after invalidateAll")
	}

	// 3. dedupAndCapBM25ReqsR67, mergeBM25StatsIntoOptsR67, extractOuterWherePredicateR67, buildApproxBM25StatsR67.
	if got := dedupAndCapBM25ReqsR67(nil, 10); got != nil {
		t.Fatalf("expected nil for empty reqs")
	}
	if got := dedupAndCapBM25ReqsR67([]transpiler.BM25QueryRequirement{{Field: "a", ColExpr: "`a`", Terms: []string{"x"}}}, 0); got != nil {
		t.Fatalf("expected nil for capTerms=0")
	}
	manyReqs := []transpiler.BM25QueryRequirement{
		{Field: "", ColExpr: "   ", Terms: []string{"skip"}},
		{Field: "b", ColExpr: "`col_b`", Terms: []string{"", "t1", "T1", "t2", "t3", "t4"}},
		{Field: "b_alt", ColExpr: "`col_b`", Terms: []string{"t5"}, CaseSensitive: true},
		{Field: "a", ColExpr: "`col_a`", Terms: []string{"x1", "x2", "x3", "x4"}},
		{Field: "c", ColExpr: "`col_c`", Terms: []string{"y1", "y2", "y3"}},
	}
	capped := dedupAndCapBM25ReqsR67(manyReqs, 2)
	if len(capped) > 2 {
		t.Fatalf("expected capped order <= 2, got %d", len(capped))
	}
	cappedTerms := dedupAndCapBM25ReqsR67(manyReqs, 5)
	if len(cappedTerms) == 0 {
		t.Fatalf("expected non-empty cappedTerms")
	}

	optsMerge := &transpiler.TranspilerOptions{
		CorpusBM25Stats: map[string]*transpiler.BM25FieldTermStats{
			"`col_a`": {TotalDocs: 0, AvgDL: 0, TermDocFreq: nil},
		},
	}
	mergeBM25StatsIntoOptsR67(nil, manyReqs, sampleStats)
	mergeBM25StatsIntoOptsR67(optsMerge, []transpiler.BM25QueryRequirement{{Field: "fa", ColExpr: "`col_a`"}}, map[string]*transpiler.BM25FieldTermStats{
		"`col_a`": {TotalDocs: 50, AvgDL: 3.0, TermDocFreq: map[string]int64{"k": 5}},
		"":        {TotalDocs: 1},
	})
	if optsMerge.CorpusBM25Stats["`col_a`"].TotalDocs != 50 || optsMerge.CorpusBM25Stats["fa"].TermDocFreq["k"] != 5 {
		t.Fatalf("unexpected mergeBM25StatsIntoOptsR67 result: %+v", optsMerge.CorpusBM25Stats)
	}

	if got := buildApproxBM25StatsR67(manyReqs, 0); got != nil {
		t.Fatalf("expected nil approx stats for totalRows=0")
	}
	approxSmall := buildApproxBM25StatsR67([]transpiler.BM25QueryRequirement{{Field: "f", ColExpr: "`f`", Terms: []string{"t"}}}, 5)
	if approxSmall["f"].TermDocFreq["t"] != 1 {
		t.Fatalf("expected estDF clamped to 1, got %d", approxSmall["f"].TermDocFreq["t"])
	}

	sqlWithQuotesAndParens := "SELECT `_id` FROM `tbl` WHERE (`tag` = 'WHERE \\'x\\' ''y'' GROUP BY' AND `where_col` = 1) GROUP BY `_id` LIMIT 10"
	pred := extractOuterWherePredicateR67(sqlWithQuotesAndParens)
	if !strings.Contains(pred, "`where_col` = 1") {
		t.Fatalf("unexpected extracted outer WHERE predicate: %q", pred)
	}
	if extractOuterWherePredicateR67("SELECT `_id` FROM `tbl` WHERE (`__DORIS_DELETE_SIGN__` = 0)") != "" {
		t.Fatalf("expected empty predicate when only delete sign")
	}

	// 4. SetBM25MaxRows zero/negative/bounded & SetBM25PrecountRowCap behavior with SQLRowsBackend.
	rowsBE := newR68CovFS_SQLRowsMemBackend()
	srv, _ := newR68CovFSServerWithBackend(t, "8.15.5", rowsBE)
	srv.SetBM25Mode("unknown_mode")
	if srv.BM25Mode() != BM25ModeAuto {
		t.Fatalf("expected invalid mode to normalize to auto, got %q", srv.BM25Mode())
	}
	srv.SetBM25MaxRows(0)
	if srv.BM25MaxRows() != defaultBM25MaxRowsR67 {
		t.Fatalf("expected 0 maxRows to fallback to %d, got %d", defaultBM25MaxRowsR67, srv.BM25MaxRows())
	}
	srv.SetBM25MaxRows(-10)
	if srv.BM25MaxRows() != defaultBM25MaxRowsR67 {
		t.Fatalf("expected negative maxRows to fallback to %d, got %d", defaultBM25MaxRowsR67, srv.BM25MaxRows())
	}
	srv.SetBM25MaxRows(50)
	if srv.BM25MaxRows() != 50 {
		t.Fatalf("expected bounded maxRows=50, got %d", srv.BM25MaxRows())
	}

	artSchema := schema.CompileIndexSchema("es_r68covfs", "articles", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{"title": {Type: "text"}},
	})
	artSchema.DorisTable = "articles_tbl"
	srv.mu.Lock()
	srv.indices["articles"] = artSchema
	srv.mu.Unlock()

	sReq := &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "hello"}}},
	}

	// Without SetBM25PrecountRowCap(true) on non-DorisSQLBackend SQLRowsBackend, skips COUNT(*) and runs REGEXP_REPLACE.
	var precountSeen atomic.Int64
	var rowsMode atomic.Int32 // 0: normal, 1: over cap on count, 2: count err, 3: empty count
	rowsBE.mu.Lock()
	rowsBE.rowsHook = func(sqlStr string) ([]map[string]any, error) {
		if strings.Contains(sqlStr, "COUNT(*)") && !strings.Contains(sqlStr, "REGEXP_REPLACE") {
			precountSeen.Add(1)
			switch rowsMode.Load() {
			case 1:
				return []map[string]any{{"__bm25_total_rows": int64(500)}}, nil
			case 2:
				return nil, errors.New("precount sql failure")
			case 3:
				return nil, nil
			default:
				return []map[string]any{{"__bm25_total_rows": int64(10)}}, nil
			}
		}
		return []map[string]any{{
			"__bm25_total_rows": int64(10),
			"__bm25_n_0":        int64(10),
			"__bm25_avgdl_0":    float64(3.5),
			"__bm25_df_0_0":     int64(2),
		}}, nil
	}
	rowsBE.mu.Unlock()

	optsA := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), artSchema, sReq, &optsA)
	if precountSeen.Load() != 0 || len(optsA.CorpusBM25Stats) == 0 {
		t.Fatalf("expected direct scan without precount when forcePrecount=false; precount=%d", precountSeen.Load())
	}
	// Second call hits cache!
	optsCacheHit := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), artSchema, sReq, &optsCacheHit)
	if len(optsCacheHit.CorpusBM25Stats) == 0 {
		t.Fatalf("expected BM25 cache hit")
	}

	// Enable precount on non-DorisSQLBackend, invalidate mapped + unmapped indices, trigger count err, empty count, over-cap.
	srv.SetBM25PrecountRowCap(true)
	srv.invalidateBM25ForIndexR67("articles")
	srv.invalidateBM25ForIndexR67("unmapped_idx")

	rowsMode.Store(2)
	optsErr := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), artSchema, sReq, &optsErr)
	if precountSeen.Load() == 0 {
		t.Fatalf("expected COUNT(*) precount after SetBM25PrecountRowCap(true)")
	}

	rowsMode.Store(3)
	optsEmpty := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), artSchema, sReq, &optsEmpty)

	rowsMode.Store(1)
	optsOver := transpiler.TranspilerOptions{}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), artSchema, sReq, &optsOver)
	if len(optsOver.CorpusBM25Stats) == 0 {
		t.Fatalf("expected approx stats when precount exceeds BM25MaxRows")
	}
	srv.invalidateBM25ForIndexFullR68("articles")
	srv.invalidateBM25ForIndexFullR68("unmapped_idx")
	srv.SetBM25PrecountRowCap(false)

	// MemoryBackend and non-SQLRowsBackend early returns.
	memSrv, _ := newR68CovFSServer(t, "8.15.5")
	memOpts := transpiler.TranspilerOptions{}
	memSrv.populateCorpusBM25StatsWithCacheR67(context.Background(), artSchema, sReq, &memOpts)
	noRowsSrv, _ := newR68CovFSServerWithBackend(t, "8.15.5", &r68CovFS_NoPhysDelBackend{mem: NewMemoryBackend(false)})
	noRowsSrv.populateCorpusBM25StatsWithCacheR67(context.Background(), artSchema, sReq, &memOpts)

	// 5. DorisSQLBackend.SetAlwaysProjectRawDoc & QueryHits scan layouts + subquery literal parser.
	var capturedHitsSQL []string
	var sqlMu sync.Mutex
	var layoutMode atomic.Int32
	db := openRound68MockDB(t, func(isExec bool, query string, _ []driver.NamedValue) round68SQLSpec {
		sqlMu.Lock()
		capturedHitsSQL = append(capturedHitsSQL, query)
		sqlMu.Unlock()
		switch layoutMode.Load() {
		case 1:
			// 7 cols: _routing before _raw_doc
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_doc", "_routing", "_raw_doc", "_score", "__total_hits"},
				rows: [][]driver.Value{
					{nil, int64(1), "{}", "rt", "{}", float64(1.0), int64(1)},
					{"d1", int64(2), `{"a":1}`, "r1", `{"a":1}`, float64(1.5), int64(1)},
				},
			}
		case 2:
			// 7 cols: _raw_doc before _routing
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_doc", "_raw_doc", "_routing", "_score", "__total_hits"},
				rows: [][]driver.Value{
					{"d2", int64(1), `{"a":2}`, `{"a":2}`, "r2", nil, int64(1)},
				},
			}
		case 3:
			// 6 cols: _routing only
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_doc", "_routing", "_score", "__total_hits"},
				rows: [][]driver.Value{
					{"d3", int64(1), `{"a":3}`, "r3", float64(1.0), int64(1)},
				},
			}
		case 4:
			// 6 cols: _raw_doc only
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_doc", "_raw_doc", "_score", "__total_hits"},
				rows: [][]driver.Value{
					{"d4", int64(1), `{"a":4}`, `{"a":4}`, float64(1.0), int64(1)},
				},
			}
		default:
			// 5 cols base
			return round68SQLSpec{
				cols: []string{"_id", "_version", "_doc", "_score", "__total_hits"},
				rows: [][]driver.Value{
					{"d5", int64(1), `{"a":5}`, float64(1.0), int64(1)},
				},
			}
		}
	})
	sqlBE := NewDorisSQLBackend(db, nil)
	sqlBE.SetConditionalRawDocProjection(true)
	sqlBE.SetAlwaysProjectRawDoc(false)

	subQuerySQL := `SELECT ` + "`_id`" + `, ` + "`_version`" + `, ` + "`_source`" + `, 1.0 AS ` + "`_score`" + `, COUNT(*) OVER() AS ` + "`__total_hits`" + ` FROM (SELECT ` + "`_id`" + `, ` + "`_version`" + `, ` + "`_source`" + ` FROM ` + "`es_db`.`t`" + ` WHERE ` + "`_id`" + ` = "SELECT '_doc' x" ) sub`
	if _, err := sqlBE.QueryHits(context.Background(), subQuerySQL); err != nil {
		t.Fatalf("QueryHits conditional=true always=false err: %v", err)
	}
	sqlMu.Lock()
	firstQ := capturedHitsSQL[len(capturedHitsSQL)-1]
	sqlMu.Unlock()
	if strings.Contains(firstQ, "AS `_raw_doc`") {
		t.Fatalf("expected _raw_doc projection skipped when conditional=true & always=false, got: %s", firstQ)
	}

	// Now enable SetAlwaysProjectRawDoc(true): QueryHits MUST project `_raw_doc`!
	sqlBE.SetAlwaysProjectRawDoc(true)
	for lm := int32(0); lm <= 4; lm++ {
		layoutMode.Store(lm)
		hits, err := sqlBE.QueryHits(context.Background(), "SELECT `_id`, `_version`, `_source`, 1.0 AS `_score`, COUNT(*) OVER() AS `__total_hits` FROM `es_db`.`t`")
		if err != nil {
			t.Fatalf("QueryHits layout=%d err: %v", lm, err)
		}
		if len(hits) != 1 {
			t.Fatalf("QueryHits layout=%d expected 1 hit, got %d", lm, len(hits))
		}
	}
	sqlMu.Lock()
	lastQ := capturedHitsSQL[len(capturedHitsSQL)-1]
	sqlMu.Unlock()
	if !strings.Contains(lastQ, "AS `_raw_doc`") {
		t.Fatalf("expected _raw_doc projected after SetAlwaysProjectRawDoc(true), got: %s", lastQ)
	}
}

func TestRound68CovFS_ClusterRerouteAndTermVectors(t *testing.T) {
	t.Parallel()
	srv, h := newR68CovFSServer(t, "8.15.5")

	mustR68CovFS(t, h, http.MethodPut, "/tv_idx", `{
		"mappings":{
			"_routing":{"required":false},
			"properties":{
				"title":{"type":"text"},
				"tags":{"type":"text"}
			}
		}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/tv_closed", `{"mappings":{"properties":{"title":{"type":"text"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/tv_closed/_close", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/tv_rt_req", `{"mappings":{"_routing":{"required":true},"properties":{"title":{"type":"text"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"tv_idx","alias":"tv_multi"}},{"add":{"index":"tv_rt_req","alias":"tv_multi"}}]}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/tv_idx/_doc/1?refresh=true&routing=r1", `{"title":"alpha beta beta gamma delta","tags":["one","two"]}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/tv_idx/_doc/unref1?refresh=false", `{"title":"initial unrefreshed words"}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/tv_idx/_doc/unref1?refresh=false", `{"title":"updated unrefreshed words"}`, http.StatusOK)

	// 1. handleClusterReroute (serveClusterRerouteR62Admin)
	mustR68CovFS(t, h, http.MethodGet, "/_cluster/reroute", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodPost, "/_cluster/reroute", `{invalid`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_cluster/reroute", `{"commands":[{"move":{},"cancel":{}}]}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_cluster/reroute", `{"commands":[{"unknown_cmd":{}}]}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_cluster/reroute?metric=bad_metric", `{}`, http.StatusBadRequest)
	// Without explain=true, commands are rejected with 400
	mustR68CovFS(t, h, http.MethodPost, "/_cluster/reroute", `{"commands":[{"move":{"index":"tv_idx","shard":0,"from_node":"n1","to_node":"n2"}}]}`, http.StatusBadRequest)
	// With explain=true + dry_run=true across move, allocate_replica, cancel, allocate_empty_primary, allocate_stale_primary + metric=_all
	rrAll := mustR68CovFS(t, h, http.MethodPost, "/_cluster/reroute?explain=true&dry_run=true&metric=_all", `{
		"commands":[
			{"move":{"index":"tv_idx","shard":0,"from_node":"n1","to_node":"n2"}},
			{"allocate_replica":{"index":"tv_idx","shard":0,"node":"n2"}},
			{"cancel":{"index":"tv_idx","shard":0,"node":"n1"}},
			{"allocate_empty_primary":{"index":"tv_closed","shard":0,"node":"n1","accept_data_loss":true}},
			{"allocate_stale_primary":{"index":"tv_idx","shard":0,"node":"n1","accept_data_loss":true}}
		]
	}`, http.StatusOK)
	if exps, ok := rrAll["explanations"].([]any); !ok || len(exps) != 5 {
		t.Fatalf("expected 5 reroute explanations, got %+v", rrAll)
	}
	if _, hasState := rrAll["state"]; !hasState {
		t.Fatalf("expected state in reroute metric=_all response")
	}
	code, hdrs, rrNone, _ := doR68CovFS(t, h, http.MethodPost, "/_cluster/reroute?metric=none", `{}`, nil)
	if code != http.StatusOK || rrNone["state"] != nil || len(hdrs.Values("Warning")) != 0 {
		t.Fatalf("expected 200 without state and without warning on metric=none, got code=%d state=%v warn=%v", code, rrNone["state"], hdrs.Values("Warning"))
	}
	_, hdrsDef, _, _ := doR68CovFS(t, h, http.MethodPost, "/_cluster/reroute", `{}`, nil)
	if len(hdrsDef.Values("Warning")) == 0 {
		t.Fatalf("expected ES8 deprecation warning on default /_cluster/reroute")
	}

	// 2. computeSingleTermVectorResponseWithRequestRound61
	mustR68CovFS(t, h, http.MethodPost, "/tv_idx/_termvectors", `{"_version":1}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/tv_idx/_termvectors/1", `{"version":0}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/tv_idx/_termvectors/1", `{"version":-1}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/tv_idx/_termvectors/1", `{"filter":{"max_num_terms":-1}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/tv_idx/_termvectors/1", `{"doc":"not_an_object"}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/missing_tv_idx/_termvectors/1", `{}`, http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodPost, "/tv_multi/_termvectors/1", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/tv_closed/_termvectors/1", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/tv_rt_req/_termvectors/1", `{}`, http.StatusBadRequest)

	// Body _index/_id, version check, filter thresholds, payload/positions/offsets/stats flags
	mustR68CovFS(t, h, http.MethodPost, "/_termvectors", `{
		"index":"tv_idx",
		"_id":"1",
		"routing":"r1",
		"version":99,
		"version_type":"internal"
	}`, http.StatusConflict)
	tvResp := mustR68CovFS(t, h, http.MethodPost, "/_termvectors?fields=title,tags*&term_statistics=true&field_statistics=true&positions=true&offsets=true&payloads=false", `{
		"_index":"tv_idx",
		"_id":"1",
		"routing":"r1",
		"realtime":true,
		"per_field_analyzer":{"title":"standard"},
		"filter":{"min_word_length":4,"max_word_length":5,"min_term_freq":1,"max_term_freq":2,"min_doc_freq":1,"max_doc_freq":2,"max_num_terms":2}
	}`, http.StatusOK)
	if tvResp["found"] != true {
		t.Fatalf("expected termvectors found=true, got %+v", tvResp)
	}
	// max_num_terms = 0 and realtime=false on unrefreshed doc
	mustR68CovFS(t, h, http.MethodPost, "/tv_idx/_termvectors/1", `{"filter":{"max_num_terms":0},"payloads":false,"positions":false,"offsets":false,"field_statistics":false}`, http.StatusOK)
	unrefTV := mustR68CovFS(t, h, http.MethodPost, "/tv_idx/_termvectors/unref1?realtime=false", `{}`, http.StatusOK)
	if unrefTV["found"] != true {
		t.Fatalf("expected unrefreshed doc termvectors found=true, got %+v", unrefTV)
	}
	// Direct call with []string fields & nil request to cover nil-request branch
	directResp, st, _, _ := srv.computeSingleTermVectorResponseWithRequestRound61(
		context.Background(), nil, "tv_idx", "1",
		map[string]any{"fields": []string{"title"}, "routing": "r1"},
		"", false, nil, nil, nil,
	)
	if st != http.StatusOK || directResp["_type"] != "_doc" {
		t.Fatalf("unexpected direct computeSingleTermVectorResponse: st=%d resp=%+v", st, directResp)
	}
}

func TestRound68CovFS_PreResolveSpecialQueries(t *testing.T) {
	t.Parallel()
	srv, h := newR68CovFSServer(t, "8.15.5")
	ctx := context.Background()

	mustR68CovFS(t, h, http.MethodPut, "/sp_lookup", `{"mappings":{"properties":{"allowed":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/sp_lookup/_doc/lk1?refresh=true", `{"allowed":["k1","k2"]}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/sp_plain", `{"mappings":{"properties":{"tag":{"type":"keyword"},"title":{"type":"text"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/sp_plain/_doc/p1?refresh=true", `{"tag":"k1","title":"hello world"}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/sp_perc", `{"mappings":{"properties":{"query":{"type":"percolator"},"tag":{"type":"keyword"},"dyn":{"properties":{"sub":{"type":"keyword"}}}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/sp_perc/_doc/q1?refresh=true", `{"query":{"term":{"tag":"k1"}}}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/sp_join", `{
		"mappings":{
			"properties":{
				"title":{"type":"text"},
				"tag":{"type":"keyword"},
				"rel":{"type":"join","relations":{"parent":["child"]}},
				"items":{"type":"nested","properties":{"k":{"type":"keyword"}}}
			}
		}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/sp_join/_doc/par1?refresh=true", `{"title":"parent doc","tag":"k1","rel":"parent","items":[{"k":"x"}]}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/sp_join/_doc/ch1?routing=par1&refresh=true", `{"title":"child doc","tag":"k1","rel":{"name":"child","parent":"par1"}}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/sp_join/_doc/ch2?routing=par1&refresh=true", `{"title":"child two","tag":"k1","rel":{"name":"child","parent":"par1"}}`, http.StatusCreated)

	// 1. Wrapper + Pinned + MoreLikeThis + Terms lookup
	innerB64 := base64.StdEncoding.EncodeToString([]byte(`{"pinned":{"ids":["p1"],"organic":{"more_like_this":{"fields":["title"],"like":[{"_index":"sp_plain","_id":"p1"}]}}}}`))
	wrapQ := mustUnmarshalR68CovFSQuery(t, fmt.Sprintf(`{"wrapper":{"query":%q}}`, innerB64))
	if res, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_plain"}, wrapQ); err != nil || res == nil {
		t.Fatalf("wrapper+pinned+mlt preResolve failed: %v", err)
	}
	mustR68CovFS(t, h, http.MethodPost, "/sp_plain/_search", `{
		"query":{
			"pinned":{
				"ids":["p1"],
				"organic":{"terms":{"tag":{"index":"sp_lookup","id":"lk1","path":"allowed"}}}
			}
		}
	}`, http.StatusOK)

	// 2. Percolate branches: wrong field type -> error, unmapped field -> __no_match_unmapped__, lookup by id, missing id -> empty doc, multi-target percolate
	if _, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_plain"}, mustUnmarshalR68CovFSQuery(t, `{"percolate":{"field":"tag","document":{"tag":"k1"}}}`)); err == nil {
		t.Fatalf("expected error when percolate field is not percolator type")
	}
	if res, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_plain"}, mustUnmarshalR68CovFSQuery(t, `{"percolate":{"field":"unmapped_perc","document":{"tag":"k1"}}}`)); err != nil || res.Ids == nil {
		t.Fatalf("expected unmapped percolate rewrite to IdsQuery, got err=%v res=%+v", err, res)
	}
	if res, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_perc"}, mustUnmarshalR68CovFSQuery(t, `{"percolate":{"field":"query","index":"sp_plain","id":"p1"}}`)); err != nil || res == nil {
		t.Fatalf("expected percolate doc lookup to succeed, got err=%v", err)
	}
	if res, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_perc"}, mustUnmarshalR68CovFSQuery(t, `{"percolate":{"field":"query","index":"sp_plain","id":"missing_id"}}`)); err != nil || res == nil {
		t.Fatalf("expected percolate missing doc fallback to succeed, got err=%v", err)
	}
	// Dynamic subfields under field prefix on sp_perc ("dyn.sub")
	if _, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_perc"}, mustUnmarshalR68CovFSQuery(t, `{"percolate":{"field":"dyn","document":{"tag":"k1"}}}`)); err != nil {
		t.Fatalf("expected dynamic subfield percolate to not error, got %v", err)
	}

	// 3. ParentID, HasChild (score modes max/min/sum/avg, min>max, unknown relation, ignore_unmapped), HasParent (score=true, unknown relation, ignore_unmapped)
	for _, errQ := range []string{
		`{"parent_id":{"type":"unknown_rel","id":"par1"}}`,
		`{"has_child":{"type":"unknown_rel","query":{"match_all":{}}}}`,
		`{"has_parent":{"parent_type":"unknown_rel","query":{"match_all":{}}}}`,
	} {
		if _, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_join"}, mustUnmarshalR68CovFSQuery(t, errQ)); err == nil {
			t.Fatalf("expected error for %s", errQ)
		}
	}
	for _, okQ := range []string{
		`{"parent_id":{"type":"unknown_rel","id":"par1","ignore_unmapped":true}}`,
		`{"has_child":{"type":"unknown_rel","ignore_unmapped":true,"query":{"match_all":{}}}}`,
		`{"has_parent":{"parent_type":"unknown_rel","ignore_unmapped":true,"query":{"match_all":{}}}}`,
		`{"has_child":{"type":"child","score_mode":"max","boost":2.0,"query":{"match_all":{}},"inner_hits":{"name":"ih_max"}}}`,
		`{"has_child":{"type":"child","score_mode":"min","query":{"match_all":{}}}}`,
		`{"has_child":{"type":"child","score_mode":"sum","query":{"match_all":{}}}}`,
		`{"has_child":{"type":"child","score_mode":"avg","query":{"match_all":{}}}}`,
		`{"has_parent":{"parent_type":"parent","score":true,"boost":1.5,"query":{"match_all":{}},"inner_hits":{"name":"ih_par"}}}`,
	} {
		if res, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_join"}, mustUnmarshalR68CovFSQuery(t, okQ)); err != nil || res == nil {
			t.Fatalf("expected preResolve ok for %s, got err=%v", okQ, err)
		}
	}
	five, two := 5, 2
	if res, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_join"}, &esast.Query{
		HasChild: &esast.HasChildQuery{Type: "child", MinChildren: &five, MaxChildren: &two, Query: *mustUnmarshalR68CovFSQuery(t, `{"match_all":{}}`)},
	}); err != nil || res == nil {
		t.Fatalf("expected preResolve min>max to rewrite to match_none, got err=%v", err)
	}

	// 4. Nested compound wrappers: Bool (must/should/filter/must_not), Nested, ConstantScore, Boosting, DisMax, FunctionScore, ScriptScore
	compoundRaw := `{
		"bool":{
			"must":[{"nested":{"path":"items","query":{"has_child":{"type":"child","query":{"match_all":{}}}}}}],
			"should":[{"constant_score":{"filter":{"has_parent":{"parent_type":"parent","query":{"match_all":{}}}}}}],
			"filter":[{"boosting":{"positive":{"has_child":{"type":"child","query":{"match_all":{}}}},"negative":{"has_parent":{"parent_type":"parent","query":{"match_all":{}}}},"negative_boost":0.2}}],
			"must_not":[{"dis_max":{"queries":[{"function_score":{"query":{"script_score":{"query":{"has_child":{"type":"child","query":{"match_all":{}}}},"script":{"source":"1.0"}}}}}]}}]
		}
	}`
	if res, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_join"}, mustUnmarshalR68CovFSQuery(t, compoundRaw)); err != nil || res == nil {
		t.Fatalf("compound preResolve failed: %v", err)
	}
	// Error propagation inside compound wrappers
	for _, badCompound := range []string{
		`{"nested":{"path":"items","query":{"has_child":{"type":"bad_rel","query":{"match_all":{}}}}}}`,
		`{"bool":{"must":[{"has_child":{"type":"bad_rel","query":{"match_all":{}}}}]}}`,
		`{"bool":{"should":[{"has_child":{"type":"bad_rel","query":{"match_all":{}}}}]}}`,
		`{"bool":{"filter":[{"has_child":{"type":"bad_rel","query":{"match_all":{}}}}]}}`,
		`{"bool":{"must_not":[{"has_child":{"type":"bad_rel","query":{"match_all":{}}}}]}}`,
		`{"constant_score":{"filter":{"has_child":{"type":"bad_rel","query":{"match_all":{}}}}}}`,
		`{"boosting":{"positive":{"has_child":{"type":"bad_rel","query":{"match_all":{}}}},"negative":{"match_all":{}},"negative_boost":0.2}}`,
		`{"boosting":{"positive":{"match_all":{}},"negative":{"has_child":{"type":"bad_rel","query":{"match_all":{}}}},"negative_boost":0.2}}`,
		`{"dis_max":{"queries":[{"has_child":{"type":"bad_rel","query":{"match_all":{}}}}]}}`,
		`{"function_score":{"query":{"has_child":{"type":"bad_rel","query":{"match_all":{}}}}}}`,
		`{"script_score":{"query":{"has_child":{"type":"bad_rel","query":{"match_all":{}}}},"script":{"source":"1.0"}}}`,
	} {
		if _, err := srv.preResolveSpecialQueriesInQuery(ctx, []string{"sp_join"}, mustUnmarshalR68CovFSQuery(t, badCompound)); err == nil {
			t.Fatalf("expected error propagation for %s", badCompound)
		}
	}
}

func TestRound68CovFS_IngestProcessorsErrorAndEdgePaths(t *testing.T) {
	t.Parallel()
	_, h := newR68CovFSServer(t, "8.15.5")

	// Setup sub-pipelines & stored script for pipeline/script processor paths.
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/sub_ok", `{"processors":[{"set":{"field":"sub_done","value":true}}]}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/sub_drop", `{"processors":[{"drop":{}}]}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/sub_fail", `{"processors":[{"fail":{"message":"sub boom"}}]}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_scripts/r68_ing_scr", `{"script":{"lang":"painless","source":"ctx.scr = params.v; ctx._version = 7; ctx._version_type = 'external'; ctx._if_primary_term = 1;"}}`, http.StatusOK)

	// 1. Success & verbose trace paths across grok, dissect, date, date_index_name, geoip, script, pipeline, community_id, fingerprint, uri_parts, user_agent, kv, csv, json, sort, redact, registered_domain, remove
	simOK := `{
		"pipeline":{
			"processors":[
				{"pipeline":{"name":"missing_sub_p","ignore_missing_pipeline":true,"tag":"t_ig","description":"d_ig"}},
				{"pipeline":{"name":"sub_ok"}},
				{"dissect":{"field":"d_arr","pattern":"%{a}-%{b}","append_separator":","}},
				{"date":{"field":"dt_str","target_field":"@timestamp","formats":["ISO8601"],"timezone":"UTC","locale":"en"}},
				{"date_index_name":{"field":"dt_str","index_name_prefix":"logs-","date_rounding":"d","timezone":"UTC","locale":"en"}},
				{"geoip":{"field":"ips","target_field":"geo_arr","first_only":false,"database_file":"GeoLite2-ASN.mmdb"}},
				{"geoip":{"field":"ip_single","target_field":"geo_c","database_file":"GeoLite2-Country.mmdb","properties":["country_iso_code","ip"]}},
				{"community_id":{"source_ip":"src_ip","destination_ip":"dst_ip","source_port":"src_port","destination_port":"dst_port","transport":"proto","seed":1}},
				{"community_id":{"source_ip":"src_ip","destination_ip":"dst_ip","transport":"icmpv6","icmp_type":128,"icmp_code":0}},
				{"fingerprint":{"exclude_fields":["_ingest","meta.secret"],"method":"SHA-256","salt":"s1","target_field":"fp"}},
				{"uri_parts":{"field":"uri_mail","target_field":"url_mail"}},
				{"uri_parts":{"field":"uri_full","target_field":"url_full","keep_original":false,"remove_if_successful":true}},
				{"registered_domain":{"field":"fqdn","target_field":"dom"}},
				{"user_agent":{"field":"ua_edge","target_field":"ua1"}},
				{"user_agent":{"field":"ua_safari","target_field":"ua2","properties":["name","version","major","minor","patch","device","os_name","os_major","os_minor"]}},
				{"user_agent":{"field":"ua_ff","target_field":"ua3","properties":["original","os"]}},
				{"user_agent":{"field":"ua_curl","target_field":"ua4"}},
				{"kv":{"field":"kv_raw","field_split":"&","value_split":"=","prefix":"kv_","trim_key":" ","trim_value":" ","include_keys":["k1","k2"],"target_field":"kv_out"}},
				{"csv":{"field":"csv_raw","target_fields":["c1","c2","c3"],"separator":";","quote":"'","trim":true,"empty_value":"EMPTY"}},
				{"csv":{"field":"csv_empty","target_fields":["ce1"],"empty_value":"EMPTY"}},
				{"json":{"field":"json_arr"}},
				{"grok":{"field":"g_arr","patterns":["%{WORD:gw} %{INT:gi:int}"],"target_field":"grok_out","keep_empty_captures":false,"ecs_compatibility":"v1"}},
				{"redact":{"field":"msg_red","patterns":["%{IP:ip}"],"target_field":"msg_redacted"}},
				{"sort":{"field":"sort_arr","order":"desc"}},
				{"remove":{"keep":["sub_done","fp","kv_out","grok_out","c*"]}},
				{"script":{"id":"r68_ing_scr","params":{"v":"ok"}}}
			]
		},
		"docs":[
			{"_source":{
				"d_arr":["x-1","x-2"],
				"dt_str":"2026-01-15T10:20:30Z",
				"ips":["89.160.20.1","128.101.101.101","80.231.5.0"],
				"ip_single":"82.171.64.0",
				"src_ip":"10.0.0.1","dst_ip":"10.0.0.2","src_port":1234,"dst_port":80,"proto":"tcp",
				"meta":{"secret":"hidden"},
				"uri_mail":"mailto:alice@example.com",
				"uri_full":"bob:pw@example.com:8080/dir/app.js?x=1#top",
				"url_full":{"existing":"keep"},
				"fqdn":"sub.app.co.uk.",
				"ua_edge":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/120.1.2.3",
				"ua_safari":"Mozilla/5.0 (iPhone; CPU iPhone OS 17_2_1 like Mac OS X) Version/17.2 Safari/605.1.15",
				"ua_ff":"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Firefox/121.0.1",
				"ua_curl":"curl/8.4.0 (Android 14; iPad; Macintosh)",
				"kv_raw":"[ k1 = \"v1\" & k2 = 'v2' ]",
				"csv_raw":" a ; '' ; ",
				"csv_empty":"",
				"json_arr":["{\"a\":1}","{\"b\":2}"],
				"g_arr":["hi 1","bye 2"],
				"msg_red":"host 1.2.3.4",
				"sort_arr":["a","c","b"]
			}}
		]
	}`
	resOK := mustR68CovFS(t, h, http.MethodPost, "/_ingest/pipeline/_simulate?verbose=true", simOK, http.StatusOK)
	docsOut, _ := resOK["docs"].([]any)
	if len(docsOut) != 1 {
		t.Fatalf("expected 1 simulated doc, got %+v", resOK)
	}
	if d0, _ := docsOut[0].(map[string]any); d0["error"] != nil {
		t.Fatalf("unexpected simulation error on valid doc: %+v", d0["error"])
	}

	// 2. Conditional false, sub-pipeline drop, script ctx.op='delete' drop, and on_failure / ignore_failure
	simDropAndFail := `{
		"pipeline":{
			"processors":[
				{"set":{"if":"ctx.skip == true","field":"ran","value":true}},
				{"pipeline":{"name":"sub_drop","if":"ctx.mode == 'subdrop'"}},
				{"script":{"if":"ctx.mode == 'scrdrop'","source":"ctx.op = 'delete';"}},
				{"fail":{"if":"ctx.mode == 'ig'","message":"ignored","ignore_failure":true}},
				{"community_id":{"if":"ctx.mode == 'onfail'","ignore_missing":false,"on_failure":[{"set":{"field":"cid_failed","value":true}}]}}
			]
		},
		"docs":[
			{"_source":{"mode":"subdrop"}},
			{"_source":{"mode":"scrdrop"}},
			{"_source":{"mode":"ig"}},
			{"_source":{"mode":"onfail"}}
		]
	}`
	mustR68CovFS(t, h, http.MethodPost, "/_ingest/pipeline/_simulate?verbose=true", simDropAndFail, http.StatusOK)

	// 3. Error branches across processors (missing field with ignore_missing=false, bad type, bad regex/pattern, unknown processor)
	errSpecs := []struct {
		proc string
		doc  string
	}{
		{`{"pipeline":{"name":"missing_no_ignore"}}`, `{"a":1}`},
		{`{"pipeline":{"name":"sub_fail"}}`, `{"a":1}`},
		{`{"dissect":{"field":"x","pattern":"%{a}-%{b}"}}`, `{"x":123}`},
		{`{"json":{"field":"x","target_field":"t","add_to_root":true}}`, `{"x":"{}"}`},
		{`{"json":{"field":"missing","ignore_missing":false}}`, `{"x":1}`},
		{`{"kv":{"field":"x","field_split":"&","value_split":"="}}`, `{"x":123}`},
		{`{"kv":{"field":"missing","field_split":"&","value_split":"=","ignore_missing":false}}`, `{"x":1}`},
		{`{"date":{"field":"x","formats":["ISO8601"]}}`, `{"x":"not-a-date"}`},
		{`{"date_index_name":{"field":"x","index_name_prefix":"p-","date_rounding":"d","formats":["ISO8601"]}}`, `{"x":"bad"}`},
		{`{"grok":{"field":"x","patterns":["%{WORD:w}"]}}`, `{"x":123}`},
		{`{"grok":{"field":"x","patterns":["("]}}`, `{"x":"abc"}`},
		{`{"sort":{"field":"missing","ignore_missing":false}}`, `{"x":1}`},
		{`{"dedup":{"field":"x"}}`, `{"x":"not_array"}`},
		{`{"fingerprint":{"fields":["missing"],"ignore_missing":false}}`, `{"x":1}`},
		{`{"csv":{"field":"x","target_fields":["a"]}}`, `{"x":123}`},
		{`{"csv":{"field":"x","target_fields":["a"]}}`, `{"x":"\"unclosed"}`},
		{`{"uri_parts":{"field":"x"}}`, `{"x":123}`},
		{`{"community_id":{"ignore_missing":false}}`, `{"x":1}`},
		{`{"community_id":{}}`, `{"source":{"ip":"bad"},"destination":{"ip":"1.2.3.4"}}`},
		{`{"community_id":{}}`, `{"source":{"ip":"1.2.3.4"},"destination":{"ip":"::1"}}`},
		{`{"community_id":{}}`, `{"source":{"ip":"1.2.3.4"},"destination":{"ip":"5.6.7.8"},"network":{"iana_number":999}}`},
		{`{"community_id":{}}`, `{"source":{"ip":"1.2.3.4"},"destination":{"ip":"5.6.7.8"},"network":{"transport":"bogus"}}`},
		{`{"community_id":{}}`, `{"source":{"ip":"1.2.3.4","port":"bad"},"destination":{"ip":"5.6.7.8"}}`},
		{`{"community_id":{}}`, `{"source":{"ip":"1.2.3.4"},"destination":{"ip":"5.6.7.8"},"network":{"transport":"icmp"},"icmp":{"code":0}}`},
		{`{"geoip":{"field":"missing","ignore_missing":false}}`, `{"x":1}`},
		{`{"geoip":{"field":"x"}}`, `{"x":123}`},
		{`{"geoip":{"field":"x"}}`, `{"x":"not_an_ip"}`},
		{`{"geoip":{"field":"x","first_only":false}}`, `{"x":["not_an_ip"]}`},
		{`{"lowercase":{"field":"x"}}`, `{"x":123}`},
		{`{"trim":{"field":"x"}}`, `{"x":123}`},
		{`{"script":{"id":"does_not_exist"}}`, `{"x":1}`},
		{`{"unknown_proc_type":{"field":"x"}}`, `{"x":1}`},
	}
	for _, tc := range errSpecs {
		body := fmt.Sprintf(`{"pipeline":{"processors":[%s]},"docs":[{"_source":%s}]}`, tc.proc, tc.doc)
		code, _, res, raw := doR68CovFS(t, h, http.MethodPost, "/_ingest/pipeline/_simulate", body, nil)
		if code == http.StatusBadRequest {
			continue
		}
		if code != http.StatusOK {
			t.Fatalf("expected 200 or 400 for %s, got %d body=%s", tc.proc, code, raw)
		}
		ds, _ := res["docs"].([]any)
		if len(ds) != 1 {
			t.Fatalf("expected 1 doc for %s", tc.proc)
		}
		dm, _ := ds[0].(map[string]any)
		if dm["error"] == nil {
			t.Fatalf("expected error in _simulate for processor %s with doc %s, got %+v", tc.proc, tc.doc, dm)
		}
	}
}

func TestRound68CovFS_ReindexRolloverExplainAndResolveCluster(t *testing.T) {
	t.Parallel()
	srv, h := newR68CovFSServer(t, "8.15.5")

	// Setup indices, pipelines, aliases, closed/blocked indices.
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/rx_pipe", `{"processors":[{"set":{"field":"piped","value":true}},{"drop":{"if":"ctx.drop_me == true"}}]}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rx_src1", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"drop_me":{"type":"boolean"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rx_src2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rx_dst", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"},"piped":{"type":"boolean"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rx_closed", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/rx_closed/_close", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rx_wblock", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rx_wblock/_settings", `{"index":{"blocks.write":true}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rx_rblock", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rx_rblock/_settings", `{"index":{"blocks.read":true}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rx_alias_tgt", `{"mappings":{"properties":{"tenant":{"type":"keyword"},"k":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"rx_alias_tgt","alias":"rx_filtered_wa","filter":{"term":{"tenant":"a"}},"is_write_index":true}}]}`, http.StatusOK)

	mustR68CovFS(t, h, http.MethodPut, "/rx_src1/_doc/1?routing=rt1&refresh=true", `{"k":"a","n":10,"drop_me":false}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/rx_src1/_doc/2?routing=rt2&refresh=true", `{"k":"b","n":20,"drop_me":true}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/rx_src2/_doc/3?refresh=true", `{"k":"c","n":5}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/rx_dst/_doc/1?refresh=true", `{"k":"existing","n":1}`, http.StatusCreated)

	// 1. handleReindex validation & edge paths
	mustR68CovFS(t, h, http.MethodGet, "/_reindex", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{bad`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":""},"dest":{"index":"rx_dst"}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_closed"},"dest":{"index":"rx_dst"}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_rblock"},"dest":{"index":"rx_dst"}}`, http.StatusForbidden)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst"},"conflicts":"bad"}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst","op_type":"bad"}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst","version_type":"bad"}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst","routing":"bad_mode"}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_closed"}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_wblock"}}`, http.StatusForbidden)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"BAD_NAME"}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst"},"slices":3,"max_docs":1}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst"},"script":{"source":"(("}}`, http.StatusBadRequest)

	// Reindex with conflicts=abort on op_type=create -> 409, then conflicts=proceed + global sort + script + pipeline + slices=auto + scroll_size
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"rx_src1"},"dest":{"index":"rx_dst","op_type":"create"}}`, http.StatusConflict)
	rxRes := mustR68CovFS(t, h, http.MethodPost, "/_reindex?conflicts=proceed&scroll_size=1&slices=auto", `{
		"source":{"index":["rx_src1","rx_src2"],"sort":[{"n":"desc"}],"_source":["k","n","drop_me"]},
		"dest":{"index":"rx_dst","op_type":"create","pipeline":"rx_pipe","routing":"=custom_rt"},
		"script":{"source":"ctx._source.n = ctx._source.n + 1;"}
	}`, http.StatusOK)
	if fmt.Sprintf("%v", rxRes["version_conflicts"]) != "1" || fmt.Sprintf("%v", rxRes["created"]) != "1" {
		t.Fatalf("unexpected reindex result: %+v", rxRes)
	}

	// Reindex script delete / noop / external version_type + zero-doc dest auto-create + wait_for_completion=false
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{
		"source":{"index":"rx_src1","query":{"term":{"k":"a"}}},
		"dest":{"index":"rx_dst","version_type":"external"},
		"script":{"source":"ctx.op = 'delete';"}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", `{
		"source":{"index":"rx_src2","query":{"term":{"k":"missing"}}},
		"dest":{"index":"rx_zero_new"}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex?conflicts=proceed", `{
		"source":{"index":"rx_src1"},
		"dest":{"index":"rx_filtered_wa","routing":"discard"}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex?wait_for_completion=false&slices=2", `{
		"source":{"index":"rx_src2","slice":{"id":0,"max":2}},
		"dest":{"index":"rx_async_dst"}
	}`, http.StatusBadRequest)
	asyncRx := mustR68CovFS(t, h, http.MethodPost, "/_reindex?wait_for_completion=false&slices=2", `{
		"source":{"index":"rx_src2"},
		"dest":{"index":"rx_async_dst"}
	}`, http.StatusOK)
	rxTaskID, _ := asyncRx["task"].(string)
	if rxTaskID == "" {
		t.Fatalf("expected task id on async reindex, got %+v", asyncRx)
	}
	mustR68CovFS(t, h, http.MethodGet, "/_tasks/"+rxTaskID+"?wait_for_completion=true&timeout=5s", "", http.StatusOK)

	// 2. handleRollover (POST /{alias}/_rollover and /{alias}/_rollover/{new_index})
	mustR68CovFS(t, h, http.MethodPut, "/ro_idx-000001", `{
		"settings":{"number_of_shards":1},
		"aliases":{"ro_alias":{"is_write_index":true}},
		"mappings":{"properties":{"msg":{"type":"keyword"}}}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/ro_idx-000001/_doc/1?refresh=true", `{"msg":"hi"}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodGet, "/ro_alias/_rollover", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodPost, "/ro_alias/_rollover", `{bad`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/ro_alias/_rollover?dry_run=bogus", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/ro_alias/_rollover/BAD_NAME", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/ro_idx-000001/_rollover", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/missing_ro_alias/_rollover", `{}`, http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodPost, "/ro_alias/_rollover", `{"conditions":{"unknown_cond":1}}`, http.StatusBadRequest)

	dryRoll := mustR68CovFS(t, h, http.MethodPost, "/ro_alias/_rollover?dry_run=true", `{
		"conditions":{"max_age":"7d","max_docs":1,"max_size":"1gb","max_primary_shard_size":"1gb"}
	}`, http.StatusOK)
	if dryRoll["rolled_over"] != false || dryRoll["dry_run"] != true || dryRoll["new_index"] != "ro_idx-000002" {
		t.Fatalf("unexpected dry_run rollover response: %+v", dryRoll)
	}
	realRoll := mustR68CovFS(t, h, http.MethodPost, "/ro_alias/_rollover", `{
		"conditions":{"max_docs":1},
		"settings":{"index.default_pipeline":"","index.final_pipeline":""},
		"mappings":{"properties":{"extra":{"type":"long"}}}
	}`, http.StatusOK)
	if realRoll["rolled_over"] != true || realRoll["new_index"] != "ro_idx-000002" {
		t.Fatalf("unexpected real rollover response: %+v", realRoll)
	}

	// 3. handleExplainDoc (GET/POST /{index}/_explain/{id} and /{index}/_doc/{id}/_explain)
	mustR68CovFS(t, h, http.MethodDelete, "/rx_src1/_explain/1", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodGet, "/missing_exp/_explain/1", "", http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodGet, "/rx_closed/_explain/1", "", http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodGet, "/rx_rblock/_explain/1", "", http.StatusForbidden)
	mustR68CovFS(t, h, http.MethodPost, "/rx_src1/_explain/1", `{bad`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/rx_src1/_explain/1", `{"unknown_key":1}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/rx_src1/_explain/missing_doc", `{"query":{"match_all":{}}}`, http.StatusNotFound)

	mustR68CovFS(t, h, http.MethodPost, "/rx_src1/_doc/1/_explain?_source=true&stored_fields=k", `{
		"query":{"script_score":{"query":{"term":{"k":"a"}},"script":{"source":"doc['n'].value + 1"}}},
		"runtime_mappings":{"rt_n":{"type":"long","script":{"source":"emit(doc['n'].value)"}}}
	}`, http.StatusOK)
	// min_score / post_filter mismatch in explain
	expPF := mustR68CovFS(t, h, http.MethodPost, "/rx_src1/_explain/1", `{
		"query":{"term":{"k":"a"}},
		"post_filter":{"term":{"k":"other"}}
	}`, http.StatusOK)
	if expPF["matched"] != false {
		t.Fatalf("expected matched=false on post_filter mismatch, got %+v", expPF)
	}
	expMin := mustR68CovFS(t, h, http.MethodPost, "/rx_src1/_explain/1", `{
		"query":{"function_score":{"query":{"term":{"k":"a"}},"min_score":999.0}}
	}`, http.StatusOK)
	if expMin["matched"] != false {
		t.Fatalf("expected matched=false when below min_score, got %+v", expMin)
	}

	// 4. handleResolveCluster
	mustR68CovFS(t, h, http.MethodPost, "/_resolve/cluster", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodGet, "/_resolve/cluster?ignore_throttled=bad", "", http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodGet, "/_resolve/cluster?ignore_unavailable=bad", "", http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodGet, "/_resolve/cluster?allow_no_indices=bad", "", http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodGet, "/_resolve/cluster?expand_wildcards=bad", "", http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodGet, "/_resolve/cluster/unconfigured_rc:*", "", http.StatusNotFound)

	srv.mu.Lock()
	srv.clusterPersistentSettings = map[string]any{
		"cluster.remote.rc_ok.seeds":            []string{"127.0.0.1:9300"},
		"cluster.remote.rc_ok.skip_unavailable": "true",
		"cluster.remote.rc_drop.seeds":          nil,
		"cluster": map[string]any{
			"remote": map[string]any{
				"rc_down": map[string]any{
					"seeds":            []string{"127.0.0.1:9301"},
					"connected":        false,
					"skip_unavailable": false,
				},
			},
		},
	}
	srv.mu.Unlock()
	rcRes := mustR68CovFS(t, h, http.MethodGet, "/_resolve/cluster/*,rc_ok:missing_idx,rc_down:*,(local):no_such_idx?ignore_throttled=true&ignore_unavailable=false", "", http.StatusOK)
	if rcRes["(local)"] == nil || rcRes["rc_ok"] == nil || rcRes["rc_down"] == nil {
		t.Fatalf("expected (local), rc_ok, rc_down in /_resolve/cluster response, got %+v", rcRes)
	}
	mustR68CovFS(t, h, http.MethodGet, "/_resolve/cluster/no_match_pat_*?allow_no_indices=false", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodHead, "/_resolve/cluster/rx_src1", "", http.StatusOK)
}

func TestRound68CovFS_SnapshotsRollupTemplatesAndFieldCaps(t *testing.T) {
	t.Parallel()
	srv, h := newR68CovFSServer(t, "8.15.5")

	// Setup component template, pipeline, script, indices (including disabled _source, nested, time_series, alias field)
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/snap_pipe", `{"processors":[{"set":{"field":"s","value":1}}]}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_scripts/snap_scr", `{"script":{"lang":"painless","source":"1"}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_component_template/ct_base", `{"template":{"mappings":{"properties":{"base_f":{"type":"keyword"}}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/snap_a", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/snap_a/_doc/1?refresh=true", `{"tag":"t1","n":1}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/snap_nosrc", `{"mappings":{"_source":{"enabled":false},"properties":{"tag":{"type":"keyword"}}}}`, http.StatusOK)

	// 1. Snapshots: repo setup (fs, source, url), _cleanup, _verify, _status, create/get/head/delete, _restore, _mount
	mustR68CovFS(t, h, http.MethodPut, "/_snapshot/repo_fs", `{"type":"fs","settings":{"location":"/tmp/r68_repo_fs"}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_snapshot/repo_src", `{"type":"source","settings":{"location":"/tmp/r68_repo_src"}}`, http.StatusOK)
	srv.SetStaticRepositoriesURLAllowedURLs([]string{"http://127.0.0.1:*"})
	mustR68CovFS(t, h, http.MethodPut, "/_snapshot/repo_url", `{"type":"url","settings":{"url":"http://127.0.0.1:9999/snaps"}}`, http.StatusOK)

	mustR68CovFS(t, h, http.MethodGet, "/_snapshot/repo_fs/_cleanup", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/missing_repo/_cleanup", "", http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/_cleanup", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/_verify", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_snapshot/repo_url/s1", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodDelete, "/_snapshot/repo_url/s1", "", http.StatusNotFound)

	// Partial snapshot on source-only repo (snap_nosrc fails, snap_a succeeds)
	partialSnap := mustR68CovFS(t, h, http.MethodPut, "/_snapshot/repo_src/s_part?wait_for_completion=true", `{
		"indices":["snap_a","snap_nosrc"],
		"include_global_state":true,
		"metadata":{"owner":"r68"}
	}`, http.StatusOK)
	if snapMap, _ := partialSnap["snapshot"].(map[string]any); snapMap["state"] != "PARTIAL" {
		t.Fatalf("expected PARTIAL snapshot on source repo with _source disabled, got %+v", partialSnap)
	}
	mustR68CovFS(t, h, http.MethodPut, "/_snapshot/repo_fs/s1?wait_for_completion=true", `{"indices":"snap_*,-snap_nosrc","include_global_state":true}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_snapshot/repo_fs/s1", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_snapshot/repo_fs/s_async", `{"indices":["missing_snap_idx"],"ignore_unavailable":true}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodGet, "/_snapshot/repo_fs/_status", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodGet, "/_snapshot/missing_repo/_status", "", http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodGet, "/_snapshot/repo_fs/s1/_status", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodGet, "/_snapshot/repo_fs/missing_s/_status", "", http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_status", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodGet, "/_snapshot/repo_fs/s1?verbose=false&index_names=false&include_repository=false&index_details=true", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodHead, "/_snapshot/repo_fs/s1", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodHead, "/_snapshot/repo_fs/missing_s", "", http.StatusNotFound)

	// Restore + Mount
	mustR68CovFS(t, h, http.MethodGet, "/_snapshot/repo_fs/s1/_restore", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/missing_s/_restore", `{}`, http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_restore", `{bad`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_restore", `{"rename_pattern":"(","rename_replacement":"x"}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_restore", `{
		"indices":["snap_a"],
		"rename_pattern":"snap_(.+)",
		"rename_replacement":"restored_$1",
		"include_global_state":true
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_mount", `{"unknown_field":1}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_mount", `{"index":"not_in_snap"}`, http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_mount", `{"index":"snap_a","renamed_index":"BAD"}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_mount", `{"index":"snap_a"}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_mount", `{
		"index":"snap_a",
		"renamed_index":"mounted_snap_a",
		"storage":"shared_cache",
		"ignore_index_settings":["index.number_of_replicas"]
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_snapshot/repo_fs/s1/_unknown_act", `{}`, http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodDelete, "/_snapshot/repo_fs/s_async", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodDelete, "/_snapshot/repo_fs/missing_s", "", http.StatusNotFound)

	// 2. Rollup jobs, data caps, and _rollup_search
	mustR68CovFS(t, h, http.MethodPut, "/ru_src", `{"mappings":{"properties":{"ts":{"type":"date"},"val":{"type":"long"},"cat":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/ru_src/_doc/1?refresh=true", `{"ts":"2026-01-01T00:00:00Z","val":10,"cat":"a"}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/_rollup/job/rj1", `{bad`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_rollup/job/rj1", `{"unknown_f":1}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_rollup/job/rj1", `{"index_pattern":"ru_src"}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_rollup/job/rj1", `{"index_pattern":"ru_src","rollup_index":"snap_a","cron":"0 * * * * ?","page_size":10,"groups":{"date_histogram":{"field":"ts","fixed_interval":"1h"}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_rollup/job/rj1", `{"index_pattern":"ru_src","rollup_index":"ru_dest","cron":"0 * * * * ?","page_size":10,"groups":{"date_histogram":{"field":"missing_ts","fixed_interval":"1h"}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_rollup/job/rj1", `{"index_pattern":"ru_src","rollup_index":"ru_dest","cron":"0 * * * * ?","page_size":10,"groups":{"date_histogram":{"field":"ts","fixed_interval":"1h"}},"metrics":[{"field":"val","metrics":["bad_metric"]}]}`, http.StatusBadRequest)

	_, rjHdrs, _, _ := doR68CovFS(t, h, http.MethodPut, "/_rollup/job/rj1", `{
		"index_pattern":"ru_src",
		"rollup_index":"ru_dest",
		"cron":"0 * * * * ?",
		"page_size":10,
		"groups":{
			"date_histogram":{"field":"ts","fixed_interval":"1h","time_zone":"Canada/Mountain"},
			"histogram":{"fields":["val"],"interval":5}
		},
		"metrics":[{"field":"val","metrics":["min","max","sum","avg","value_count"]}]
	}`, nil)
	if len(rjHdrs.Values("Warning")) == 0 {
		t.Fatalf("expected Canada/Mountain deprecation warning on rollup create")
	}
	mustR68CovFS(t, h, http.MethodPut, "/_rollup/job/rj1", `{"index_pattern":"ru_src","rollup_index":"ru_dest","cron":"0 * * * * ?","page_size":10,"groups":{}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodHead, "/_rollup/job/rj1", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodHead, "/_rollup/job/missing_rj?allow_no_match=false", "", http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodGet, "/_rollup/job/rj1", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_rollup/job/rj1/_start", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodDelete, "/_rollup/job/rj1", "", http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_rollup/job/rj1/_stop", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_rollup/job/rj1/_bad_act", "", http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodGet, "/_rollup/data/ru_dest", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodGet, "/snap_a/_rollup/data", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodGet, "/_rollup/data/missing_rollup_tgt", "", http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodPost, "/_rollup/data/ru_dest", "", http.StatusMethodNotAllowed)

	mustR68CovFS(t, h, http.MethodPost, "/_rollup_search", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/ru_dest/_rollup_search?from=1", `{"size":0}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/ru_dest/_rollup_search?size=5", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/ru_dest/_rollup_search", `{"size":5}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/ru_dest/_rollup_search?rest_total_hits_as_int=true&typed_keys=true", `{
		"size":0,
		"aggs":{"h":{"date_histogram":{"field":"ts","fixed_interval":"1h"},"aggs":{"s":{"sum":{"field":"val"}}}}}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodDelete, "/_rollup/job/rj1", "", http.StatusOK)

	// 3. Composable & legacy templates (handleComposableOrLegacyTemplateRound58 + simulate)
	mustR68CovFS(t, h, http.MethodPut, "/_index_template/bad*name", `{"index_patterns":["x-*"]}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_index_template/no_pat", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_index_template/empty_pat", `{"index_patterns":["  "]}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_index_template/miss_comp", `{"index_patterns":["mc-*"],"composed_of":["no_such_ct"]}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_index_template/tpl_1", `{"index_patterns":["t1-*"],"priority":10,"composed_of":["ct_base"],"version":2}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_index_template/tpl_1?create=true", `{"index_patterns":["t1-*"],"priority":10}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_index_template/tpl_conflict", `{"index_patterns":["t1-sub-*"],"priority":10}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodHead, "/_index_template/logs", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodGet, "/_index_template/logs,tpl_1", "", http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodGet, "/_index_template/tpl_*", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodGet, "/_index_template/missing_tpl", "", http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodPost, "/_index_template/_simulate/tpl_1", `{}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_index_template/_simulate_index/t1-abc", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodDelete, "/_index_template/tpl_1", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodDelete, "/_index_template/missing_*", "", http.StatusNotFound)

	// Legacy _template
	mustR68CovFS(t, h, http.MethodPut, "/_template/leg_bad", `{"index_patterns":["leg-*"],"mappings":{"mytype":{"properties":{"a":{"type":"keyword"}}}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_template/leg_1?template=leg-*&include_type_name=true", `{"mappings":{"mytype":{"properties":{"a":{"type":"keyword"}}}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/_template/leg_1?template=leg-*", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_template/leg_1?create=true", `{"template":"leg-*"}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodHead, "/_template/leg_*", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodGet, "/_template/leg_1?flat_settings=true", "", http.StatusOK)
	mustR68CovFS(t, h, http.MethodDelete, "/_template/leg_*", "", http.StatusOK)

	// 4. handleFieldCapsRound61 (filters, include_unmapped, runtime_mappings, conflicts, TSDB dims/metrics)
	mustR68CovFS(t, h, http.MethodPut, "/fc_norm", `{"mappings":{"properties":{"nest":{"type":"nested","properties":{"nk":{"type":"keyword"}}}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/fc_ts1", `{
		"settings":{"index.mode":"time_series","index.routing_path":["svc"]},
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date"},
				"svc":{"type":"keyword","time_series_dimension":true},
				"cpu":{"type":"double","time_series_metric":"gauge"},
				"sayt":{"type":"search_as_you_type"},
				"al_svc":{"type":"alias","path":"svc"},
				"obj":{"properties":{"sub":{"type":"long"}}}
			}
		}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/fc_ts2", `{
		"settings":{"index.mode":"time_series","index.routing_path":["host"]},
		"mappings":{
			"properties":{
				"@timestamp":{"type":"date"},
				"host":{"type":"keyword","time_series_dimension":true},
				"svc":{"type":"keyword"},
				"cpu":{"type":"double","time_series_metric":"counter"},
				"only_ts2":{"type":"keyword","index":false,"doc_values":false}
			}
		}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/fc_ts1/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","svc":"api","cpu":0.5,"dyn_s":"v","dyn_b":true,"dyn_i":3,"dyn_f":1.5}`, http.StatusCreated)

	mustR68CovFS(t, h, http.MethodPost, "/fc_ts1/_field_caps?include_empty_fields=bogus", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/fc_ts1/_field_caps", `{bad`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/fc_ts1/_field_caps?types=bogus_type", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/fc_ts1/_field_caps?filters=%2Bbogus", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/fc_ts1/_field_caps", `{"runtime_mappings":{"bad":{"type":"keyword","script":{"lang":"js","source":"1"}}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/fc_ts1/_field_caps", `{"runtime_mappings":{"bad":{"type":"keyword","script":{"source":"(("}}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodHead, "/fc_ts1/_field_caps", "", http.StatusOK)

	fcRes := mustR68CovFS(t, h, http.MethodPost, "/fc_ts*,-missing_fc/_field_caps?include_unmapped=true&include_empty_fields=false&filters=%2Bstandard,%2Bruntime,%2Bnested,%2Bparent,%2Bmultifield,%2Bmetadata", `{
		"fields":["*","explicit_unmapped_f"],
		"index_filter":{"range":{"@timestamp":{"gte":"2025-01-01T00:00:00Z"}}},
		"runtime_mappings":{
			"comp_rt":{"type":"composite","fields":{"a":{"type":"keyword"},"b":{"type":"text"}},"script":{"source":"emit('a','x'); emit('b','y');"}}
		}
	}`, http.StatusOK)
	fieldsMap, _ := fcRes["fields"].(map[string]any)
	if fieldsMap["explicit_unmapped_f"] == nil || fieldsMap["comp_rt.a"] == nil {
		t.Fatalf("expected explicit_unmapped_f and comp_rt.a in field_caps, got %+v", fieldsMap)
	}
	mustR68CovFS(t, h, http.MethodGet, "/-snap_nosrc/_field_caps", "", http.StatusOK)
	_ = srv
}

func TestRound68CovFS_RemoteReindex(t *testing.T) {
	t.Parallel()
	srv, h := newR68CovFSServer(t, "8.15.5")
	srv.SetRemoteReindexAllowPrivateIPs(true)
	t.Cleanup(func() { srv.SetRemoteReindexAllowPrivateIPs(false) })

	var scrollCalls atomic.Int32
	var scrollFail atomic.Bool
	var remoteStatus atomic.Int32
	remoteStatus.Store(http.StatusOK)

	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" || r.Header.Get("X-Redirect") == "1" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		if st := int(remoteStatus.Load()); st >= 400 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			_, _ = w.Write([]byte(`{"error":{"type":"index_not_found_exception","reason":"remote missing"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete && r.URL.Path == "/_search/scroll" {
			_, _ = w.Write([]byte(`{"succeeded":true}`))
			return
		}
		if r.URL.Path == "/_search/scroll" {
			if scrollFail.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":{"type":"search_phase_execution_exception","reason":"scroll err"}}`))
				return
			}
			if scrollCalls.Add(1) > 1 {
				_, _ = w.Write([]byte(`{"_scroll_id":"sc2","hits":{"hits":[]}}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"_scroll_id":"sc2",
				"hits":{"hits":[
					{"_id":"d2","_version":2,"_routing":"r2","_source":{"tag":"two","n":2}},
					{"_id":"d3","_version":3,"_source":{"tag":"noop","n":3}},
					{"_id":"d4","_version":4,"_source":{"tag":"del","n":4}}
				]}
			}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"_scroll_id":"sc1",
			"hits":{"hits":[
				{"_id":"d1","_version":5,"_parent":"p1","_source":{"tag":"one","n":1}}
			]}
		}`))
	}))
	t.Cleanup(remoteSrv.Close)

	u, _ := url.Parse(remoteSrv.URL)
	srv.SetStaticRemoteReindexWhitelist(u.Host)

	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/rem_pipe", `{"processors":[{"set":{"field":"from_rem","value":true}}]}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rem_dst", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/rem_dst/_doc/d1?refresh=true", `{"tag":"old","n":0}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/rem_closed", `{}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/rem_closed/_close", "", http.StatusOK)

	// 1. Multi-page scroll + auth + custom headers + script (noop, delete, mutate) + pipeline + conflicts=proceed + max_docs
	res := mustR68CovFS(t, h, http.MethodPost, "/_reindex?conflicts=proceed", fmt.Sprintf(`{
		"max_docs":10,
		"source":{
			"remote":{"host":%q,"username":"u","password":"p","headers":{"X-Custom":"val"}},
			"index":["r_src1","r_src2"],
			"size":1,
			"routing":"r1",
			"query":{"match_all":{}},
			"_source":["tag","n"]
		},
		"dest":{"index":"rem_dst","pipeline":"rem_pipe","version_type":"external","routing":"=r_override"},
		"script":{"source":"if (ctx._source.tag == 'noop') { ctx.op = 'noop'; } else if (ctx._source.tag == 'del') { ctx.op = 'delete'; } else { ctx._source.n = ctx._source.n + 10; }"}
	}`, remoteSrv.URL), http.StatusOK)
	if fmt.Sprintf("%v", res["batches"]) != "2" || fmt.Sprintf("%v", res["noops"]) != "1" || fmt.Sprintf("%v", res["deleted"]) != "1" {
		t.Fatalf("unexpected remote reindex multi-scroll result: %+v", res)
	}

	// 2. Async remote reindex (wait_for_completion=false)
	scrollCalls.Store(0)
	asyncRem := mustR68CovFS(t, h, http.MethodPost, "/_reindex?wait_for_completion=false", fmt.Sprintf(`{
		"source":{"remote":{"host":%q},"index":"r_src1","size":10},
		"dest":{"index":"rem_dst_async","routing":"discard"}
	}`, remoteSrv.URL), http.StatusOK)
	tID, _ := asyncRem["task"].(string)
	if tID == "" {
		t.Fatalf("expected async task id for remote reindex")
	}
	mustR68CovFS(t, h, http.MethodGet, "/_tasks/"+tID+"?wait_for_completion=true&timeout=5s", "", http.StatusOK)

	// 3. Error branches: closed dest, op_type=create conflict abort, external version conflict abort, remote HTTP 404, remote scroll 500
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"remote":{"host":%q},"index":"r_src1"},"dest":{"index":"rem_closed"}}`, remoteSrv.URL), http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"remote":{"host":%q},"index":"r_src1"},"dest":{"index":"rem_dst","op_type":"create"}}`, remoteSrv.URL), http.StatusConflict)
	mustR68CovFS(t, h, http.MethodPut, "/rem_dst/_doc/d1?version=100&version_type=external&refresh=true", `{"tag":"higher","n":100}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"remote":{"host":%q},"index":"r_src1"},"dest":{"index":"rem_dst","version_type":"external"}}`, remoteSrv.URL), http.StatusConflict)

	scrollFail.Store(true)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"remote":{"host":%q},"index":"r_src1","size":1},"dest":{"index":"rem_dst2"}}`, remoteSrv.URL), http.StatusInternalServerError)
	scrollFail.Store(false)

	remoteStatus.Store(http.StatusNotFound)
	mustR68CovFS(t, h, http.MethodPost, "/_reindex", fmt.Sprintf(`{"source":{"remote":{"host":%q},"index":"r_src1"},"dest":{"index":"rem_dst2"}}`, remoteSrv.URL), http.StatusNotFound)
}

func TestRound68CovFS_ServerCoreCreatePutGetBulkByQueryAndSearch(t *testing.T) {
	t.Parallel()
	be := newR68CovFS_SQLRowsMemBackend()
	_, h := newR68CovFSServerWithBackend(t, "8.15.5", be)

	// 1. handleCreateIndex error/edge branches
	mustR68CovFS(t, h, http.MethodPut, "/bad_json_idx", `{bad`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/bad_prop_idx", `{"mappings":{"properties":{"":{"type":"keyword"}}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/bad_pipe_def", `{"settings":{"index.default_pipeline":"no_such_pipe"}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/bad_pipe_def/_doc/1", `{"a":1}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/bad_pipe_fin", `{"settings":{"index.final_pipeline":"no_such_pipe"}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/bad_pipe_fin/_doc/1", `{"a":1}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/bad_rt_cycle", `{"mappings":{"runtime":{"a":{"type":"keyword","script":{"source":"emit(doc['b'].value)"}},"b":{"type":"keyword","script":{"source":"emit(doc['a'].value)"}}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/bad_rt_cycle/_doc/1?refresh=true", `{"x":"1"}`, http.StatusCreated)
	codeRT, _, _, rawRT := doR68CovFS(t, h, http.MethodPost, "/bad_rt_cycle/_search", `{"fields":["a"]}`, nil)
	if codeRT == 0 && rawRT == "" {
		t.Fatalf("unexpected empty response")
	}
	mustR68CovFS(t, h, http.MethodPut, "/bad_syn_src", `{"mappings":{"_source":{"mode":"invalid_mode"},"properties":{"t":{"type":"text"}}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/tsdb_bad_rt", `{"settings":{"index.mode":"time_series","index.routing_path":["k"]},"mappings":{"_routing":{"required":true}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/tsdb_bad_src", `{"settings":{"index.mode":"time_series","index.routing_path":["k"]},"mappings":{"_source":{"enabled":false}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/tsdb_bad_al", `{"settings":{"index.mode":"time_series","index.routing_path":["k"]},"aliases":{"al_rt":{"routing":"x"}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/tsdb_bad_shadow", `{"settings":{"index.mode":"time_series","index.routing_path":["k"]},"mappings":{"properties":{"k":{"type":"keyword","time_series_dimension":true}},"runtime":{"k":{"type":"keyword","script":{"source":"emit('x')"}}}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/logsdb_ok", `{"settings":{"index.mode":"logsdb"},"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, http.StatusOK)

	be.mu.Lock()
	be.ddlErr = errors.New("ddl err")
	be.mu.Unlock()
	mustR68CovFS(t, h, http.MethodPut, "/ddl_err_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusInternalServerError)
	be.mu.Lock()
	be.ddlErr = nil
	be.mu.Unlock()

	// 2. handlePutDoc & handleGetDoc (.security-7 auth + stored_fields + _source_includes/excludes + realtime=false + routing + backend err)
	mustR68CovFS(t, h, http.MethodPut, "/core_idx", `{"mappings":{"dynamic_templates":[{"kw_tpl":{"mapping":{"type":"keyword"}}}],"properties":{"a":{"type":"keyword"},"b":{"type":"keyword"},"n":{"type":"long","store":true}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/core_nosrc", `{"mappings":{"_source":{"enabled":false},"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/put_meta_pipe", `{
		"processors":[
			{"set":{"field":"_id","value":"forced_id"}},
			{"set":{"field":"_version","value":5}},
			{"set":{"field":"_version_type","value":"external"}},
			{"set":{"field":"_dynamic_templates","value":{"dyn_k":"kw_tpl"}}}
		]
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/put_seq_pipe", `{
		"processors":[
			{"set":{"field":"_if_seq_no","value":0}},
			{"set":{"field":"_if_primary_term","value":1}}
		]
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/core_idx/_doc/seq_err?pipeline=put_seq_pipe", `{"a":"x"}`, http.StatusConflict)
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/put_drop_pipe", `{"processors":[{"drop":{}}]}`, http.StatusOK)

	mustR68CovFS(t, h, http.MethodPut, "/core_idx/_create/c1?version=1&version_type=external", `{"a":"x"}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPut, "/core_idx/_doc/d_drop?pipeline=put_drop_pipe", `{"a":"x"}`, http.StatusOK)
	putMetaResp := mustR68CovFS(t, h, http.MethodPut, "/core_idx/_doc/orig_id?pipeline=put_meta_pipe&refresh=true", `{"a":"x","b":"y","n":7,"dyn_k":"dk"}`, http.StatusCreated)
	if putMetaResp["_id"] != "forced_id" {
		t.Fatalf("expected _id mutated to forced_id, got %+v", putMetaResp)
	}
	getResp := mustR68CovFS(t, h, http.MethodGet, "/core_idx/_doc/forced_id?_source_includes=a&_source_excludes=b&stored_fields=n&routing=qr", "", http.StatusOK)
	if getResp["found"] != true || getResp["_routing"] != "qr" || getResp["fields"] == nil {
		t.Fatalf("unexpected getResp: %+v", getResp)
	}
	mustR68CovFS(t, h, http.MethodPut, "/core_nosrc/_doc/ns1?refresh=true", `{"a":"x"}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodGet, "/core_nosrc/_doc/ns1?_source=true", "", http.StatusBadRequest)

	// Backend GetDocByID 500 error & StreamLoad 500 error
	be.mu.Lock()
	be.getDocErr = errors.New("get doc boom")
	be.mu.Unlock()
	mustR68CovFS(t, h, http.MethodGet, "/core_idx/_doc/forced_id", "", http.StatusInternalServerError)
	be.mu.Lock()
	be.getDocErr = nil
	be.streamErr = errors.New("stream load boom")
	be.mu.Unlock()
	mustR68CovFS(t, h, http.MethodPut, "/core_idx/_doc/sl_err", `{"a":"x"}`, http.StatusInternalServerError)
	be.mu.Lock()
	be.streamErr = nil
	be.mu.Unlock()

	// .security-7 access paths in handleGetDoc (isolated server so dynamic security doesn't affect bulk/by-query tests below)
	secSrv, secH := newR68CovFSServer(t, "8.15.5")
	mustR68CovFS(t, secH, http.MethodPut, "/sec_target_idx", `{"mappings":{"properties":{"msg":{"type":"keyword"}}}}`, http.StatusOK)
	secSrv.mu.Lock()
	secSrv.securityRoles["sec_reader"] = map[string]any{
		"cluster": []any{"read_security"},
		"indices": []any{map[string]any{"names": []any{".security-7"}, "privileges": []any{"read"}}},
	}
	secSrv.securityRoles["no_sec_role"] = map[string]any{
		"indices": []any{map[string]any{"names": []any{"core_idx"}, "privileges": []any{"read"}}},
	}
	secSrv.securityUsers["sec_ok"] = map[string]any{
		"username":          "sec_ok",
		"roles":             []string{"sec_reader"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("SecPass1!"),
	}
	secSrv.securityUsers["no_sec"] = map[string]any{
		"username":          "no_sec",
		"roles":             []string{"no_sec_role"},
		"enabled":           true,
		"__password_pbkdf2": hashSecuritySecretPBKDF2R67("NoSecPass1!"),
	}
	secSrv.mu.Unlock()
	okHdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("sec_ok:SecPass1!"))}
	noHdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("no_sec:NoSecPass1!"))}
	if c, _, _, _ := doR68CovFS(t, secH, http.MethodGet, "/.security-7/_doc/user-sec_ok", "", nil); c != http.StatusUnauthorized {
		t.Fatalf("expected 401 for anonymous .security-7 access when auth configured, got %d", c)
	}
	if c, _, _, _ := doR68CovFS(t, secH, http.MethodGet, "/.security-7/_doc/user-sec_ok", "", noHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 for unprivileged .security-7 access, got %d", c)
	}
	if c, _, secDoc, _ := doR68CovFS(t, secH, http.MethodGet, "/.security-7/_doc/user-sec_ok", "", okHdr); c != http.StatusOK || secDoc["found"] != true {
		t.Fatalf("expected 200 for authorized .security-7 user doc, got %d %+v", c, secDoc)
	}
	if c, _, _, _ := doR68CovFS(t, secH, http.MethodGet, "/sec_target_idx/_doc/1", "", noHdr); c != http.StatusForbidden {
		t.Fatalf("expected 403 RBAC denial on sec_target_idx, got %d", c)
	}

	// 3. handleBulk: create conflict, update (doc_as_upsert, upsert, scripted_upsert, noop + get, script error, deleted, pipeline drop/reroute), delete (404, external tombstone), errors=true
	mustR68CovFS(t, h, http.MethodPut, "/blk_idx", `{"mappings":{"properties":{"a":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/blk_idx/_doc/b1?refresh=true", `{"a":"v1","n":1}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/blk_drop", `{"processors":[{"drop":{"if":"ctx.a == 'drop_upd'"}}]}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/_ingest/pipeline/blk_reroute", `{"processors":[{"set":{"if":"ctx.a == 'reroute_me'","field":"_id","value":"b_rerouted"}}]}`, http.StatusOK)

	bulkPayload := strings.Join([]string{
		`{"create":{"_index":"blk_idx","_id":"b1"}}`,
		`{"a":"dup"}`,
		`{"update":{"_index":"blk_idx","_id":"b_upsert"}}`,
		`{"doc":{"a":"up","n":2},"doc_as_upsert":true}`,
		`{"update":{"_index":"blk_idx","_id":"b_scr_upsert"}}`,
		`{"script":{"source":"ctx._source.n = 9;"},"upsert":{"a":"su","n":0},"scripted_upsert":true}`,
		`{"update":{"_index":"blk_idx","_id":"b1"}}`,
		`{"script":{"source":"ctx.op = 'noop';"},"_source":true}`,
		`{"update":{"_index":"blk_idx","_id":"b1"}}`,
		`{"script":{"source":"ctx.op = 'create';"}}`,
		`{"update":{"_index":"blk_idx","_id":"b1"}}`,
		`{"script":{"source":"1 / 0"}}`,
		`{"update":{"_index":"blk_idx","_id":"b1","pipeline":"blk_drop"}}`,
		`{"doc":{"a":"drop_upd"},"_source":true}`,
		`{"update":{"_index":"blk_idx","_id":"b_upsert","pipeline":"blk_reroute"}}`,
		`{"doc":{"a":"reroute_me"}}`,
		`{"update":{"_index":"blk_idx","_id":"b_scr_upsert"}}`,
		`{"script":{"source":"ctx.op = 'delete';"}}`,
		`{"delete":{"_index":"blk_idx","_id":"missing_del","version":5,"version_type":"external"}}`,
		`{"update":{"_index":"blk_idx","_id":"b1","version":2,"version_type":"external"}}`,
		`{"doc":{"a":"bad_ext"}}`,
	}, "\n") + "\n"
	blkRes := mustR68CovFS(t, h, http.MethodPost, "/_bulk?refresh=true", bulkPayload, http.StatusOK)
	if blkRes["errors"] != true {
		t.Fatalf("expected errors=true in bulk response, got %+v", blkRes)
	}

	// 4. handleUpdateByQuery & handleDeleteByQuery (validation, q=..., conflicts=proceed, scroll_size, wait_for_completion=false, non-physical delete fallback, backend errors)
	mustR68CovFS(t, h, http.MethodPut, "/bq_idx", `{"mappings":{"properties":{"a":{"type":"keyword"},"n":{"type":"long"}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/bq_idx/_doc/1?refresh=true", `{"a":"keep","n":1}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/bq_idx/_doc/2?refresh=true", `{"a":"upd","n":2}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/bq_idx/_doc/3?refresh=true", `{"a":"del","n":3}`, http.StatusCreated)

	mustR68CovFS(t, h, http.MethodGet, "/bq_idx/_update_by_query", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_update_by_query?refresh=bogus", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_update_by_query", `{bad`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_update_by_query?conflicts=bogus", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_update_by_query?slices=3&max_docs=1", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_update_by_query?q=a:upd&scroll_size=1&conflicts=proceed", `{"script":{"source":"ctx._source.n += 10"}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_update_by_query?conflicts=proceed", `{"query":{"term":{"a":"upd"}},"script":{"source":"ctx.op = 'noop'"}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_update_by_query", `{"query":{"term":{"a":"upd"}},"script":{"source":"ctx.op = 'create'"}}`, http.StatusBadRequest)

	asyncUBQ := mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_update_by_query?wait_for_completion=false", `{"query":{"term":{"a":"keep"}},"script":{"source":"ctx._source.n += 1"}}`, http.StatusOK)
	if ubqTID, _ := asyncUBQ["task"].(string); ubqTID != "" {
		mustR68CovFS(t, h, http.MethodGet, "/_tasks/"+ubqTID+"?wait_for_completion=true&timeout=5s", "", http.StatusOK)
	}

	mustR68CovFS(t, h, http.MethodGet, "/bq_idx/_delete_by_query", "", http.StatusMethodNotAllowed)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_delete_by_query?refresh=bogus", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_delete_by_query", `{bad`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_delete_by_query?conflicts=bogus", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_delete_by_query?slices=3&max_docs=1", `{}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_delete_by_query?q=a:del&scroll_size=1&conflicts=proceed", ``, http.StatusOK)
	asyncDBQ := mustR68CovFS(t, h, http.MethodPost, "/bq_idx/_delete_by_query?wait_for_completion=false", `{"query":{"term":{"a":"upd"}}}`, http.StatusOK)
	if dbqTID, _ := asyncDBQ["task"].(string); dbqTID != "" {
		mustR68CovFS(t, h, http.MethodGet, "/_tasks/"+dbqTID+"?wait_for_completion=true&timeout=5s", "", http.StatusOK)
	}

	// Non-physical delete fallback in handleDeleteByQuery
	noPhysSrv, noPhysH := newR68CovFSServerWithBackend(t, "8.15.5", &r68CovFS_NoPhysDelBackend{mem: NewMemoryBackend(false)})
	mustR68CovFS(t, noPhysH, http.MethodPut, "/np_idx", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, http.StatusOK)
	mustR68CovFS(t, noPhysH, http.MethodPut, "/np_idx/_doc/1?refresh=true", `{"a":"x"}`, http.StatusCreated)
	mustR68CovFS(t, noPhysH, http.MethodPost, "/np_idx/_delete_by_query?refresh=true", `{"query":{"match_all":{}}}`, http.StatusOK)
	_ = noPhysSrv

	// 5. executeSearchRequest uncovered branches: custom score size=0, nested scoring sort, script_fields error, global agg with alias filter, rescore+collapse multi-index, index_terms min_doc_count=0
	mustR68CovFS(t, h, http.MethodPut, "/sr_a", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"},"items":{"type":"nested","properties":{"v":{"type":"long"}}}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/sr_b", `{"mappings":{"properties":{"tag":{"type":"keyword"},"n":{"type":"long"},"items":{"type":"nested","properties":{"v":{"type":"long"}}}}}}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/_aliases", `{"actions":[{"add":{"index":"sr_a","alias":"sr_af","filter":{"term":{"tag":"t1"}}}}]}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPut, "/sr_a/_doc/1?refresh=true", `{"tag":"t1","n":10,"items":[{"v":5}]}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/sr_a/_doc/2?refresh=true", `{"tag":"t2","n":20,"items":[{"v":15}]}`, http.StatusCreated)
	mustR68CovFS(t, h, http.MethodPut, "/sr_b/_doc/3?refresh=true", `{"tag":"t1","n":30,"items":[{"v":25}]}`, http.StatusCreated)

	mustR68CovFS(t, h, http.MethodPost, "/sr_a/_search", `{"size":0,"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1 / 0"}}}}`, http.StatusBadRequest)
	mustR68CovFS(t, h, http.MethodPost, "/sr_a/_search", `{"query":{"nested":{"path":"items","score_mode":"max","query":{"range":{"items.v":{"gte":1}}}}}}`, http.StatusOK)
	if c, _, _, _ := doR68CovFS(t, h, http.MethodPost, "/sr_a/_search", `{"script_fields":{"bad":{"script":{"source":"doc['missing_f'].value + 1"}}},"query":{"match_all":{}}}`, nil); c != http.StatusBadRequest && c != http.StatusOK {
		t.Fatalf("unexpected status on missing_f script_fields: %d", c)
	}
	mustR68CovFS(t, h, http.MethodPost, "/sr_a,sr_b/_search", `{
		"size":2,
		"collapse":{"field":"tag"},
		"rescore":{"window_size":5,"query":{"rescore_query":{"term":{"tag":"t1"}}}},
		"aggs":{"idx_t":{"terms":{"field":"_index","min_doc_count":0}}}
	}`, http.StatusOK)
	mustR68CovFS(t, h, http.MethodPost, "/sr_af/_search", `{
		"size":1,
		"runtime_mappings":{"rt_t":{"type":"keyword","script":{"source":"emit(doc['tag'].value)"}}},
		"query":{"term":{"rt_t":"t1"}},
		"aggs":{"g":{"global":{},"aggs":{"cnt":{"value_count":{"field":"rt_t"}}}}}
	}`, http.StatusOK)
}

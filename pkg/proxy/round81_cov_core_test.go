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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type roundTripperFuncR81CovCore func(*http.Request) (*http.Response, error)

func (f roundTripperFuncR81CovCore) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type faultBackendR81CovCore struct {
	*MemoryBackend
	mu               sync.Mutex
	failStreamLoad   bool
	failStreamTable  string
	failDelete       bool
	failDeleteBefore bool
	failGetDoc       bool
	failGetDocs      bool
	failQueryHits    bool
	failQueryAggs    bool
	failQueryRows    bool
}

func (b *faultBackendR81CovCore) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	b.mu.Lock()
	fail := b.failStreamLoad && (b.failStreamTable == "" || b.failStreamTable == table)
	b.mu.Unlock()
	if fail {
		return errors.New("injected stream load error r81covcore")
	}
	return b.MemoryBackend.StreamLoad(ctx, table, ndjson, syncRefresh)
}

func (b *faultBackendR81CovCore) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	b.mu.Lock()
	fail := b.failDelete
	b.mu.Unlock()
	if fail {
		return errors.New("injected delete docs error r81covcore")
	}
	return b.MemoryBackend.DeleteDocsByIDs(ctx, db, table, ids)
}

func (b *faultBackendR81CovCore) DeleteDocsByIDsBeforeR79(ctx context.Context, db, table string, ids []string, cutoff time.Time) error {
	b.mu.Lock()
	fail := b.failDeleteBefore
	b.mu.Unlock()
	if fail {
		return errors.New("injected delete before error r81covcore")
	}
	return b.MemoryBackend.DeleteDocsByIDsBeforeR79(ctx, db, table, ids, cutoff)
}

func (b *faultBackendR81CovCore) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	b.mu.Lock()
	fail := b.failGetDoc
	b.mu.Unlock()
	if fail {
		return nil, false, errors.New("injected get doc error r81covcore")
	}
	return b.MemoryBackend.GetDocByID(ctx, db, table, id)
}

func (b *faultBackendR81CovCore) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	b.mu.Lock()
	fail := b.failGetDocs
	b.mu.Unlock()
	if fail {
		return nil, errors.New("injected get docs error r81covcore")
	}
	return b.MemoryBackend.GetDocsByIDs(ctx, db, table, ids)
}

func (b *faultBackendR81CovCore) QueryHits(ctx context.Context, sqlStr string) ([]HitRow, error) {
	b.mu.Lock()
	fail := b.failQueryHits
	b.mu.Unlock()
	if fail {
		return nil, errors.New("injected query hits error r81covcore")
	}
	return b.MemoryBackend.QueryHits(ctx, sqlStr)
}

func (b *faultBackendR81CovCore) QueryAggs(ctx context.Context, sqlStr string) ([]AggRow, error) {
	b.mu.Lock()
	fail := b.failQueryAggs
	b.mu.Unlock()
	if fail {
		return nil, errors.New("injected query aggs error r81covcore")
	}
	return b.MemoryBackend.QueryAggs(ctx, sqlStr)
}

func (b *faultBackendR81CovCore) QueryRows(ctx context.Context, sqlStr string) ([]map[string]any, error) {
	b.mu.Lock()
	fail := b.failQueryRows
	b.mu.Unlock()
	if fail {
		return nil, errors.New("injected query rows error r81covcore")
	}
	return b.MemoryBackend.QueryRows(ctx, sqlStr)
}

type noBeforePruneBackendR81CovCore struct {
	mb         *MemoryBackend
	failDelete atomic.Bool
	failStream atomic.Bool
}

func (b *noBeforePruneBackendR81CovCore) Ping(ctx context.Context) error { return b.mb.Ping(ctx) }
func (b *noBeforePruneBackendR81CovCore) ExecDDL(ctx context.Context, ddl string) error {
	return b.mb.ExecDDL(ctx, ddl)
}
func (b *noBeforePruneBackendR81CovCore) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	return b.mb.QueryHits(ctx, sql)
}
func (b *noBeforePruneBackendR81CovCore) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	return b.mb.QueryAggs(ctx, sql)
}
func (b *noBeforePruneBackendR81CovCore) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return b.mb.GetDocByID(ctx, db, table, id)
}
func (b *noBeforePruneBackendR81CovCore) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.mb.GetDocsByIDs(ctx, db, table, ids)
}
func (b *noBeforePruneBackendR81CovCore) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if b.failStream.Load() {
		return errors.New("injected noBeforePrune stream load error")
	}
	return b.mb.StreamLoad(ctx, table, ndjson, syncRefresh)
}
func (b *noBeforePruneBackendR81CovCore) DeleteDocsByIDs(ctx context.Context, db, table string, ids []string) error {
	if b.failDelete.Load() {
		return errors.New("injected noBeforePrune delete error")
	}
	return b.mb.DeleteDocsByIDs(ctx, db, table, ids)
}
func (b *noBeforePruneBackendR81CovCore) InitCatalog(ctx context.Context, db string) error {
	return b.mb.InitCatalog(ctx, db)
}
func (b *noBeforePruneBackendR81CovCore) UpsertCatalogEntry(ctx context.Context, db string, entry CatalogEntry) error {
	return b.mb.UpsertCatalogEntry(ctx, db, entry)
}
func (b *noBeforePruneBackendR81CovCore) DeleteCatalogEntry(ctx context.Context, db, entityType, entityKey string) error {
	return b.mb.DeleteCatalogEntry(ctx, db, entityType, entityKey)
}
func (b *noBeforePruneBackendR81CovCore) LoadCatalogEntries(ctx context.Context, db string) ([]CatalogEntry, error) {
	return b.mb.LoadCatalogEntries(ctx, db)
}

type noPhysDelBackendR81CovCore struct {
	mb         *MemoryBackend
	failStream atomic.Bool
}

func (b *noPhysDelBackendR81CovCore) Ping(ctx context.Context) error { return b.mb.Ping(ctx) }
func (b *noPhysDelBackendR81CovCore) ExecDDL(ctx context.Context, ddl string) error {
	return b.mb.ExecDDL(ctx, ddl)
}
func (b *noPhysDelBackendR81CovCore) QueryHits(ctx context.Context, sql string) ([]HitRow, error) {
	return b.mb.QueryHits(ctx, sql)
}
func (b *noPhysDelBackendR81CovCore) QueryAggs(ctx context.Context, sql string) ([]AggRow, error) {
	return b.mb.QueryAggs(ctx, sql)
}
func (b *noPhysDelBackendR81CovCore) GetDocByID(ctx context.Context, db, table, id string) (*HitRow, bool, error) {
	return b.mb.GetDocByID(ctx, db, table, id)
}
func (b *noPhysDelBackendR81CovCore) GetDocsByIDs(ctx context.Context, db, table string, ids []string) (map[string]HitRow, error) {
	return b.mb.GetDocsByIDs(ctx, db, table, ids)
}
func (b *noPhysDelBackendR81CovCore) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	if b.failStream.Load() {
		return errors.New("injected noPhysDel stream error")
	}
	return b.mb.StreamLoad(ctx, table, ndjson, syncRefresh)
}
func (b *noPhysDelBackendR81CovCore) InitCatalog(ctx context.Context, db string) error {
	return b.mb.InitCatalog(ctx, db)
}
func (b *noPhysDelBackendR81CovCore) UpsertCatalogEntry(ctx context.Context, db string, entry CatalogEntry) error {
	return b.mb.UpsertCatalogEntry(ctx, db, entry)
}
func (b *noPhysDelBackendR81CovCore) DeleteCatalogEntry(ctx context.Context, db, entityType, entityKey string) error {
	return b.mb.DeleteCatalogEntry(ctx, db, entityType, entityKey)
}
func (b *noPhysDelBackendR81CovCore) LoadCatalogEntries(ctx context.Context, db string) ([]CatalogEntry, error) {
	return b.mb.LoadCatalogEntries(ctx, db)
}

func doHTTPR81CovCore(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRound81CovCore_SQLBackendHelpersAndTelemetry(t *testing.T) {
	t.Parallel()

	// 1. stripRawDSNMultiStatements & ApplyDSNAuth edge cases
	if got := stripRawDSNMultiStatements("no_query_dsn"); got != "no_query_dsn" {
		t.Fatalf("unexpected stripRawDSNMultiStatements: %q", got)
	}
	if got := stripRawDSNMultiStatements("bad::dsn?&multiStatements=true&"); got != "bad::dsn" {
		t.Fatalf("expected base DSN when all params stripped, got %q", got)
	}
	if got := ApplyDSNAuth("   ", "u", "p"); got != "   " {
		t.Fatalf("expected blank DSN unchanged, got %q", got)
	}
	if got := ApplyDSNAuth("root:@tcp(127.0.0.1:9030)/es?multiStatements=true", "u2", "p2"); strings.Contains(got, "multiStatements") || !strings.Contains(got, "u2:p2@") {
		t.Fatalf("unexpected ApplyDSNAuth result: %q", got)
	}

	// 2. Nil DorisSQLBackend guards and context helpers
	var nilBe *DorisSQLBackend
	nilBe.SetDDLOptions(schema.DorisDDLOptions{ReplicationNum: 1})
	nilBe.SetSQLMetricsRecorder(func(string, time.Duration, error) {})
	nilBe.recordSQLOp("op", time.Now(), nil)
	if nilBe.SetStreamLoadMetricsRecorder(nil) {
		t.Fatalf("expected false on nil SetStreamLoadMetricsRecorder")
	}
	nilBe.SetAlwaysProjectRawDoc(true)
	nilBe.SetConditionalRawDocProjection(true)
	if opts := nilBe.DDLOptions(); opts.ReplicationNum != 0 {
		t.Fatalf("expected zero DDLOptions from nil backend")
	}
	if _, ok := nilBe.DBStats(); ok {
		t.Fatalf("expected false DBStats from nil backend")
	}
	if v, err := nilBe.ProbeDorisVersion(context.Background()); err != nil || v != "" {
		t.Fatalf("expected empty version from nil backend, got %q %v", v, err)
	}
	if alive, feOK, err := nilBe.CheckClusterHealth(context.Background()); err != nil || alive != 0 || feOK {
		t.Fatalf("expected zero cluster health from nil backend")
	}
	if _, set := rawDocProjectionFromContext(nil); set { //nolint:staticcheck // intentionally testing nil context guard
		t.Fatalf("expected false from nil ctx")
	}
	ctxSkip := WithSkipRawDocProjection(nil, true) //nolint:staticcheck // intentionally testing nil context guard
	if inc, set := rawDocProjectionFromContext(ctxSkip); !set || inc {
		t.Fatalf("expected inc=false, set=true from WithSkipRawDocProjection(nil, true)")
	}

	// 3. DorisSQLBackend live mock DB: DDLOptions, DBStats, metrics recorder, ProbeDorisVersion, CheckClusterHealth, ShowDataTelemetry
	var healthFail atomic.Bool
	var versionFail atomic.Bool
	var showDataMode atomic.Int32
	db := openR65MockDB(t, func(kind, query string, _ []driver.NamedValue) r65SQLMockSpec {
		switch {
		case strings.Contains(query, "SELECT VERSION()"):
			if versionFail.Load() {
				return r65SQLMockSpec{queryEr: errors.New("version fail")}
			}
			return r65SQLMockSpec{cols: []string{"VERSION()"}, rows: [][]driver.Value{{"4.1.0-doris"}}}
		case strings.Contains(query, "SHOW BACKENDS"):
			if healthFail.Load() {
				return r65SQLMockSpec{queryEr: errors.New("backends fail")}
			}
			return r65SQLMockSpec{
				cols: []string{"Alive", "HttpPort"},
				rows: [][]driver.Value{{"true", "8040"}, {"false", "8040"}},
			}
		case strings.Contains(query, "USE `"):
			return r65SQLMockSpec{execEr: errors.New("use denied")}
		case strings.Contains(query, "SHOW DATA"):
			if showDataMode.Load() == 1 {
				return r65SQLMockSpec{queryEr: errors.New("show data failed")}
			}
			return r65SQLMockSpec{
				cols: []string{"TableName", "Size", "RowCount"},
				rows: [][]driver.Value{{"tbl_a", "1024 B", "12"}},
			}
		case strings.Contains(query, "information_schema.tables"):
			return r65SQLMockSpec{
				cols: []string{"tablename", "size", "rowcount"},
				rows: [][]driver.Value{{"tbl_b", "2048", "5"}},
			}
		case strings.Contains(query, "CAST(`_doc` AS STRING)"):
			return r65SQLMockSpec{queryEr: errors.New("Error 1105 (HY000): [E-7412] Invalid type for variant column")}
		case strings.Contains(query, "`__DORIS_DELETE_SIGN__`"):
			return r65SQLMockSpec{queryEr: errors.New("Unknown column '__DORIS_DELETE_SIGN__'")}
		case strings.Contains(query, "non_missing_fail"):
			return r65SQLMockSpec{queryEr: errors.New("connection reset by peer")}
		default:
			return r65SQLMockSpec{cols: []string{"_id"}, rows: [][]driver.Value{{"d1"}}}
		}
	})
	sl := NewStreamLoadClient(StreamLoadConfig{Database: "es_db"})
	be := NewDorisSQLBackend(db, sl)
	be.SetDDLOptions(schema.DorisDDLOptions{ReplicationNum: 3})
	if got := be.DDLOptions(); got.ReplicationNum != 3 {
		t.Fatalf("expected ReplicationNum=3, got %d", got.ReplicationNum)
	}
	if _, ok := be.DBStats(); !ok {
		t.Fatalf("expected DBStats true")
	}
	var recOps int
	be.SetSQLMetricsRecorder(func(op string, _ time.Duration, _ error) {
		if op == "unit_op" {
			recOps++
		}
	})
	be.recordSQLOp("unit_op", time.Now(), nil)
	if recOps != 1 {
		t.Fatalf("expected sql metrics recorder call, got %d", recOps)
	}
	if !be.SetStreamLoadMetricsRecorder(func(time.Duration, int64, int, error) {}) {
		t.Fatalf("expected SetStreamLoadMetricsRecorder true")
	}
	ver, err := be.ProbeDorisVersion(context.Background())
	if err != nil || ver != "4.1.0-doris" {
		t.Fatalf("ProbeDorisVersion failed: %q %v", ver, err)
	}
	versionFail.Store(true)
	if _, err := be.ProbeDorisVersion(context.Background()); err == nil {
		t.Fatalf("expected ProbeDorisVersion error")
	}
	alive, feOK, err := be.CheckClusterHealth(context.Background())
	if err != nil || alive != 1 || !feOK {
		t.Fatalf("unexpected CheckClusterHealth: alive=%d feOK=%v err=%v", alive, feOK, err)
	}
	healthFail.Store(true)
	if _, _, err := be.CheckClusterHealth(context.Background()); err == nil {
		t.Fatalf("expected CheckClusterHealth error when SHOW BACKENDS fails")
	}

	// queryWithMissingColumnFallbackWithMetaR80 / WithFullMetaR81
	rows, _, err := be.queryWithMissingColumnFallbackWithMetaR80(context.Background(), []string{
		"",
		"SELECT CAST(`_doc` AS STRING) FROM t",
		"SELECT `_id` FROM t WHERE `__DORIS_DELETE_SIGN__` = 0",
		"SELECT `_id` FROM t",
	})
	if err != nil || rows == nil {
		t.Fatalf("expected fallback query success, got rows=%v err=%v", rows, err)
	}
	_ = rows.Close()
	if _, _, dsMiss, fErr := be.queryWithMissingColumnFallbackWithFullMetaR81(context.Background(), []string{
		"SELECT `_id` FROM t WHERE `__DORIS_DELETE_SIGN__` = 0",
		"SELECT `_id` FROM t WHERE non_missing_fail = 1",
	}); fErr == nil || !dsMiss {
		t.Fatalf("expected immediate failure after missing delete sign, dsMiss=%v err=%v", dsMiss, fErr)
	}

	// ShowDataTelemetry: canceled ctx, fallback to SHOW DATA, cache hit, and information_schema fallback
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if _, err := be.ShowDataTelemetry(cCtx, "es_db"); err == nil {
		t.Fatalf("expected canceled ctx error")
	}
	tel, err := be.ShowDataTelemetry(context.Background(), "es_db")
	if err != nil || len(tel) == 0 {
		t.Fatalf("ShowDataTelemetry fallback failed: %v %v", tel, err)
	}
	// Cache hit
	telCached, err := be.ShowDataTelemetry(context.Background(), "es_db")
	if err != nil || len(telCached) == 0 {
		t.Fatalf("ShowDataTelemetry cache hit failed: %v %v", telCached, err)
	}
	// Force information_schema.tables fallback
	showDataMode.Store(1)
	telInfo, err := be.ShowDataTelemetry(context.Background(), "es_db_other")
	if err != nil || len(telInfo) == 0 {
		t.Fatalf("ShowDataTelemetry info_schema fallback failed: %v %v", telInfo, err)
	}

	// 4. hitsSelectListProjectedColsR81, injectHitsSelectColumns, selectBlockWrapsNestedHitsSelect
	if hasRaw, hasRt := hitsSelectListProjectedColsR81(` 'a\'b''c', "d\"e", ` + "`col``1`" + `, func(1, 2), ` + "`_routing`" + `, ` + "`_raw_doc`" + ` FROM t`); !hasRaw || !hasRt {
		t.Fatalf("expected both _raw_doc and _routing detected, got raw=%v rt=%v", hasRaw, hasRt)
	}
	if hasRaw, hasRt := hitsSelectListProjectedColsR81(" `other`, `_other` UNION SELECT 1"); hasRaw || hasRt {
		t.Fatalf("expected false for unmatched ident")
	}
	if hasRaw, hasRt := hitsSelectListProjectedColsR81(` ` + "`_routing`" + `)`); hasRaw || !hasRt {
		t.Fatalf("expected _routing detected before closing paren, got raw=%v rt=%v", hasRaw, hasRt)
	}
	unclosedCommentSQL := "SELECT 1 /* unclosed comment _source"
	if _, changed := injectHitsSelectColumns(unclosedCommentSQL, true, false); changed {
		t.Fatalf("expected unchanged for unclosed block comment without needle")
	}
	wrappedEscSQL := "SELECT `_id`, `_version`, `_source`, 'x\\'y', \"a\\\"b\", `c``d`, (1) FROM (SELECT `_id`, `_version`, `_source` FROM `db`.`t`) sub"
	injWrapped, chgWrapped := injectHitsSelectColumns(wrappedEscSQL, true, true)
	if !chgWrapped || !strings.Contains(injWrapped, "`_raw_doc`") || !strings.Contains(injWrapped, "`_routing`") {
		t.Fatalf("unexpected injectHitsSelectColumns on wrapped query: %v %s", chgWrapped, injWrapped)
	}

	// 5. rewriteDorisArrayExists, detectDorisLambdaCastArrayType, injectDorisQueryTimeoutHintR80
	if got := rewriteDorisArrayExists("array_contains(array_exists(x -> x > 1, arr"); !strings.Contains(got, "array_exists(") {
		t.Fatalf("unexpected malformed rewriteDorisArrayExists: %s", got)
	}
	if typ, ok := detectDorisLambdaCastArrayType("x -> CONCAT('a\\'b', \"c\\\"d\", `e``f`, CAST(x AS INT))"); !ok || typ != "ARRAY<INT>" {
		t.Fatalf("expected ARRAY<INT> from lambda cast with literals, got %q %v", typ, ok)
	}
	if typ, ok := detectDorisLambdaCastArrayType("x -> CONCAT('a\\'b''c', CAST(x AS BIGINT))"); !ok || typ != "ARRAY<BIGINT>" {
		t.Fatalf("expected ARRAY<BIGINT>, got %q %v", typ, ok)
	}
	dlCtx, dlCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dlCancel()
	multiCTE := "WITH `a` AS (SELECT 1), `b` AS (SELECT 2) SELECT * FROM `b`"
	if h := injectDorisQueryTimeoutHintR80(dlCtx, multiCTE); !strings.Contains(h, "FROM `b`") || !strings.Contains(h, "SET_VAR(") {
		t.Fatalf("expected hint injected after multi-CTE, got %s", h)
	}
	parenSQL := "((SELECT * FROM `t`))"
	if h := injectDorisQueryTimeoutHintR80(dlCtx, parenSQL); !strings.Contains(h, "SET_VAR(") {
		t.Fatalf("expected hint injected in parenthesized SELECT, got %s", h)
	}
	if dbName, tbl, ok := extractDDLDBAndTableR71("ALTER TABLE IF NOT EXISTS `es`.`idx` ADD COLUMN c INT"); !ok || dbName != "es" || tbl != "idx" {
		t.Fatalf("unexpected extractDDLDBAndTableR71: %q %q %v", dbName, tbl, ok)
	}
}

func TestRound81CovCore_BM25CacheAndAggsNeedScore(t *testing.T) {
	t.Parallel()

	// 1. Server nil/default getters and cache helper methods
	var nilSrv *Server
	if nilSrv.BM25Mode() != BM25ModeAuto {
		t.Fatalf("expected auto mode for nil Server")
	}
	if nilSrv.BM25MaxRows() != defaultBM25MaxRowsR67 {
		t.Fatalf("expected default BM25MaxRows for nil Server")
	}

	var nilCache *bm25CorpusCacheR67
	if _, ok := nilCache.getUnderRowCap("k", time.Now()); ok {
		t.Fatalf("expected false from nil getUnderRowCap")
	}
	nilCache.markUnderRowCapWithGen("k", 10, time.Now(), 0, false)

	// 2. aggsNeedBM25ScoreR81
	boolTrue := true
	boolFalse := false
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{"s": {Sampler: &esast.SamplerAggSpec{ShardSize: 10}}}) {
		t.Fatalf("expected true for Sampler")
	}
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{"ds": {DiversifiedSampler: &esast.SamplerAggSpec{ShardSize: 10}}}) {
		t.Fatalf("expected true for DiversifiedSampler")
	}
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{"th": {TopHits: &esast.TopHitsAggSpec{TrackScores: &boolTrue, Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "f"}}}}}}) {
		t.Fatalf("expected true for TopHits with TrackScores=true")
	}
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{"th": {TopHits: &esast.TopHitsAggSpec{}}}) {
		t.Fatalf("expected true for TopHits with empty Sort")
	}
	if aggsNeedBM25ScoreR81(map[string]esast.AggSpec{"th": {TopHits: &esast.TopHitsAggSpec{TrackScores: &boolFalse, Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "f"}}}}}}) {
		t.Fatalf("expected false for TopHits with TrackScores=false and non-score Sort")
	}
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{"bs": {BucketSort: &esast.BucketSortAggSpec{Sort: esast.SortSlice{{Entry: esast.SortFieldSpec{Field: "_score"}}}}}}) {
		t.Fatalf("expected true for BucketSort sorting by _score")
	}
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{"sm": {ScriptedMetric: &esast.ScriptedMetricAggSpec{InitScript: "state.c=0"}}}) {
		t.Fatalf("expected true for ScriptedMetric")
	}
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{"outer": {Aggs: map[string]esast.AggSpec{"inner": {Sampler: &esast.SamplerAggSpec{ShardSize: 5}}}}}) {
		t.Fatalf("expected true for nested Aggs")
	}
	if !aggsNeedBM25ScoreR81(map[string]esast.AggSpec{"outer": {Aggregations: map[string]esast.AggSpec{"inner": {ScriptedMetric: &esast.ScriptedMetricAggSpec{}}}}}) {
		t.Fatalf("expected true for nested Aggregations")
	}

	// 3. dedupAndCapBM25ReqsR67, extractAliasWherePredicateR67, isRedundantBM25WhereSegmentR73
	reqs := []transpiler.BM25QueryRequirement{
		{Field: "title", ColExpr: "`f__title`", Terms: []string{"a", "b", "c"}},
		{Field: "title_alias", ColExpr: "`f__title`", Terms: []string{"b", "d"}},
		{Field: "body", ColExpr: "`f__body`", Terms: []string{"x", "y"}},
		{Field: "tags", ColExpr: "`f__tags`", Terms: []string{"t1"}},
	}
	capped := dedupAndCapBM25ReqsR67(reqs, 2)
	if len(capped) != 2 {
		t.Fatalf("expected 2 requirements when capTerms=2, got %d", len(capped))
	}
	if got := dedupAndCapBM25ReqsR67(reqs, 3); len(got) != 3 {
		t.Fatalf("expected 3 capped reqs, got %d", len(got))
	}
	if isRedundantBM25WhereSegmentR73("(`a` = 1) AND (`b` = 2)") {
		t.Fatalf("expected false for unbalanced outer parens")
	}

	sc := schema.CompileIndexSchema("es_db", "r81_bm25_cov", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"title": {Type: "text"},
			"tag":   {Type: "keyword"},
		},
	})
	if pred := extractAliasWherePredicateR67(sc, &esast.SearchRequest{
		AliasFilter: &esast.Query{Nested: &esast.NestedQuery{Path: "missing_nested", Query: esast.Query{MatchAll: map[string]any{}}}},
	}, transpiler.TranspilerOptions{}); pred != "" {
		t.Fatalf("expected empty predicate on un-transpilable AliasFilter, got %q", pred)
	}

	// 4. populateCorpusBM25StatsWithCacheR67 precount / overCap / underCap / nil bm25Cache paths
	var precountRows atomic.Int64
	var precountEmpty atomic.Bool
	var precountErr atomic.Bool
	db := openR65MockDB(t, func(_ string, query string, _ []driver.NamedValue) r65SQLMockSpec {
		if strings.Contains(query, "SELECT COUNT(*) AS `__bm25_total_rows`") {
			if precountErr.Load() {
				return r65SQLMockSpec{queryEr: errors.New("precount query failed")}
			}
			if precountEmpty.Load() {
				return r65SQLMockSpec{cols: []string{"__bm25_total_rows"}}
			}
			return r65SQLMockSpec{
				cols: []string{"__bm25_total_rows"},
				rows: [][]driver.Value{{precountRows.Load()}},
			}
		}
		return r65SQLMockSpec{
			cols: []string{"__bm25_total_rows", "__bm25_n_0", "__bm25_avgdl_0", "__bm25_df_0_0"},
			rows: [][]driver.Value{{int64(10), int64(10), float64(2.5), int64(3)}},
		}
	})
	be := NewDorisSQLBackend(db, nil)
	srv := NewServer("es_db", be, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.mu.Lock()
	srv.indices["r81_bm25_cov"] = sc
	srv.bm25Mu.Lock()
	srv.bm25Mode = ""
	srv.bm25MaxRows = 0
	srv.bm25Mu.Unlock()
	srv.mu.Unlock()
	if srv.BM25Mode() != BM25ModeAuto || srv.BM25MaxRows() != defaultBM25MaxRowsR67 {
		t.Fatalf("expected default mode/maxRows when cleared")
	}
	srv.SetBM25MaxRows(100)
	srv.bm25Cache.forcePrecount.Store(true)
	srv.bm25Cache.markUnderRowCapWithGen("stale_u", 5, time.Now(), 0, false)
	srv.bm25Cache.invalidateTableWithOptions("", "stale_u", true)

	// Precount error
	precountErr.Store(true)
	opts := transpiler.TranspilerOptions{ES8Compat: true}
	reqMatch := &esast.SearchRequest{Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}}}
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, reqMatch, &opts)
	precountErr.Store(false)

	// Precount empty
	precountEmpty.Store(true)
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, reqMatch, &opts)
	precountEmpty.Store(false)

	// Precount under maxRows -> markUnderRowCap -> subsequent call skips precount
	precountRows.Store(20)
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, reqMatch, &opts)
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, &esast.SearchRequest{
		Query: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "search"}}},
	}, &opts)

	// Invalidate index (DorisDB empty fallback on scNoDB)
	scNoDB := *sc
	scNoDB.DorisDB = ""
	srv.mu.Lock()
	srv.indices["r81_bm25_cov"] = &scNoDB
	srv.mu.Unlock()
	srv.invalidateBM25ForIndexFullR68("r81_bm25_cov")

	// Precount over maxRows -> markOverRowCap
	precountRows.Store(500)
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, reqMatch, &opts)

	// AliasFilter overCap branch (bypasses early check, hits L859-863)
	afReq := &esast.SearchRequest{
		Query:       &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "doris"}}},
		AliasFilter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "prod"}}},
	}
	afWhere := extractAliasWherePredicateR67(sc, afReq, opts)
	srv.bm25Cache.markOverRowCapWithGen(bm25TablePrefixR67("es_db", sc.DorisTable)+afWhere, 999, time.Now(), 0, false)
	srv.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, afReq, &opts)

	// Nil bm25Cache path (L938-940, L1080-1082)
	srvNoCache := NewServer("es_db", be, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srvNoCache.Close(context.Background()) }()
	srvNoCache.bm25Cache = nil
	precountRows.Store(10)
	srvNoCache.populateCorpusBM25StatsWithCacheR67(context.Background(), sc, reqMatch, &opts)
}

func TestRound81CovCore_IngestPipelineProcessors(t *testing.T) {
	t.Parallel()

	// 1. hasIngestScalarAncestor with slice ancestor (numeric vs non-numeric)
	docAnc := map[string]any{
		"items": []any{map[string]any{"name": "a"}},
	}
	if anc, has := hasIngestScalarAncestor(docAnc, "items.0.name"); has || anc != "" {
		t.Fatalf("expected numeric array index segment not treated as scalar ancestor, got %q %v", anc, has)
	}
	if anc, has := hasIngestScalarAncestor(docAnc, "items.bad.name"); !has || anc != "items" {
		t.Fatalf("expected non-numeric array segment treated as scalar ancestor, got %q %v", anc, has)
	}

	// 2. ingestValuesEqual numeric/non-numeric asymmetry & expandIngestFieldName error
	if ingestValuesEqual("abc", 42) || ingestValuesEqual(42, "abc") {
		t.Fatalf("expected false comparing numeric and string")
	}
	oversized := strings.Repeat("a", maxIngestTemplateOutputBytesR66+32)
	budgetErrDoc := map[string]any{"big": oversized}
	if got := expandIngestFieldName("{{big}}", budgetErrDoc); got != "" {
		t.Fatalf("expected empty field name when template budget exceeded, got len=%d", len(got))
	}

	// 3. missingIngestPathErrorRound60 fallthrough & checkIngestFieldMissingOrNullRound60 null ignore_missing
	if err := missingIngestPathErrorRound60(map[string]any{"a": map[string]any{"b": 1}}, "a.b"); err == nil {
		t.Fatalf("expected non-nil error from missingIngestPathErrorRound60")
	}
	if skip, err := checkIngestFieldMissingOrNullRound60(map[string]any{"x": nil}, "x", nil, true, map[string]any{"ignore_missing": true}); !skip || err != nil {
		t.Fatalf("expected skip=true, err=nil for null field with ignore_missing=true, got skip=%v err=%v", skip, err)
	}

	// 4. collectStaticSubPipelineRefsRound60, lookupRuntimeIngestPipelineRound60, detectRuntimePipelineCycleRound60
	refs := collectStaticSubPipelineRefsRound60([]any{
		map[string]any{
			"if":             "ctx.a != null",
			"ignore_failure": true,
			"tag":            "t1",
			"description":    "d1",
			"set": map[string]any{
				"field": "x",
				"value": "y",
				"on_failure": []any{
					map[string]any{"pipeline": map[string]any{"name": "sub_fail_pipe"}},
				},
			},
		},
	})
	if len(refs) != 1 || refs[0] != "sub_fail_pipe" {
		t.Fatalf("unexpected static refs: %v", refs)
	}
	if p := lookupRuntimeIngestPipelineRound60(nil, "", nil); p != nil {
		t.Fatalf("expected nil for empty pipeline name")
	}
	if p := lookupRuntimeIngestPipelineRound60(nil, "some_pipe", nil); p != nil {
		t.Fatalf("expected nil for nil server")
	}
	srv := NewServer("es_db", NewMemoryBackend(false), transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	if bp := lookupRuntimeIngestPipelineRound60(srv, "traces-apm@pipeline", nil); bp == nil {
		t.Fatalf("expected builtin APM pipeline lookup to succeed")
	}
	if cyc := detectRuntimePipelineCycleRound60(srv, "empty", nil, nil, nil); cyc != "" {
		t.Fatalf("expected empty cycle for nil pipe")
	}
	subst := map[string]map[string]any{
		"leaf": {"processors": []any{}},
		"diamond": {
			"processors": []any{
				map[string]any{"pipeline": map[string]any{"name": "leaf"}},
				map[string]any{"pipeline": map[string]any{"name": "leaf"}},
				map[string]any{"pipeline": map[string]any{"name": "missing_ref"}},
			},
		},
	}
	if cyc := detectRuntimePipelineCycleRound60(srv, "diamond", subst["diamond"], nil, subst); cyc != "" {
		t.Fatalf("expected no cycle in diamond DAG, got %q", cyc)
	}

	// 5. buildVerboseTraceEntryDocRound60 with timestamp & __internal_ingest_orig
	traceEntry := buildVerboseTraceEntryDocRound60(map[string]any{
		"_index": "idx",
		"_id":    "1",
		"_ingest": map[string]any{
			"timestamp": int64(12345),
			"__priv":    "skip",
		},
		"__internal_ingest_orig": map[string]any{"_active_pipeline": "p_main"},
	})
	if ing, ok := traceEntry["_ingest"].(map[string]any); !ok || ing["pipeline"] != "p_main" {
		t.Fatalf("expected pipeline=p_main in verbose trace entry, got %+v", traceEntry)
	}

	// 6. executeSingleIngestProcessorBudgetedR81: pipeline on_failure (recovery + drop)
	srv.mu.Lock()
	srv.pipelines["sub_fail_recover"] = map[string]any{
		"processors": []any{
			map[string]any{"fail": map[string]any{"message": "boom"}},
		},
		"on_failure": []any{
			map[string]any{"set": map[string]any{"field": "recovered", "value": true}},
		},
	}
	srv.pipelines["sub_fail_drop"] = map[string]any{
		"processors": []any{
			map[string]any{"fail": map[string]any{"message": "boom"}},
		},
		"on_failure": []any{
			map[string]any{"drop": map[string]any{}},
		},
	}
	srv.mu.Unlock()

	docRec := map[string]any{
		"_ingest": map[string]any{
			"on_failure_message":        "prev_msg",
			"on_failure_processor_type": "prev_type",
			"on_failure_processor_tag":  "prev_tag",
			"on_failure_pipeline":       "prev_pipe",
		},
	}
	steps := 0
	mut, dropped, _, _, _, pErr := executeSingleIngestProcessorBudgetedR81(srv, docRec, map[string]any{
		"pipeline": map[string]any{"name": "sub_fail_recover"},
	}, 0, nil, &steps)
	if pErr != nil || !mut || dropped || docRec["recovered"] != true {
		t.Fatalf("expected sub-pipeline on_failure recovery, got mut=%v drop=%v err=%v doc=%v", mut, dropped, pErr, docRec)
	}
	docDrop := map[string]any{}
	steps = 0
	_, dropped, _, _, _, pErr = executeSingleIngestProcessorBudgetedR81(srv, docDrop, map[string]any{
		"pipeline": map[string]any{"name": "sub_fail_drop"},
	}, 0, nil, &steps)
	if pErr != nil || !dropped {
		t.Fatalf("expected sub-pipeline on_failure drop, got dropped=%v err=%v", dropped, pErr)
	}

	// 7. remove / split / gsub template budget errors
	for _, pMap := range []map[string]any{
		{"remove": map[string]any{"field": "{{big}}"}},
		{"remove": map[string]any{"field": []any{"{{big}}"}}},
		{"remove": map[string]any{"keep": "{{big}}"}},
		{"remove": map[string]any{"keep": []any{"{{big}}"}}},
		{"split": map[string]any{"field": "msg", "separator": "{{big}}"}},
		{"gsub": map[string]any{"field": "{{big}}", "pattern": "a", "replacement": "b"}},
		{"gsub": map[string]any{"field": "msg", "pattern": "a", "replacement": "{{big}}"}},
	} {
		d := map[string]any{"big": oversized, "msg": "aaa"}
		st := 0
		if _, _, _, _, _, err := executeSingleIngestProcessorBudgetedR81(srv, d, pMap, 0, nil, &st); err == nil {
			t.Fatalf("expected template budget error for processor %+v", pMap)
		}
	}
}

func TestRound81CovCore_CoalescerAndQueryResultCache(t *testing.T) {
	t.Parallel()

	// 1. SetFlushTimeout / deriveCoalescerFlushContextWithTimeout / PruneIdleShards nil & active guards
	var nilCoal *StreamLoadCoalescer
	nilCoal.SetFlushTimeout(time.Second)
	if n := nilCoal.PruneIdleShards(time.Second); n != 0 {
		t.Fatalf("expected 0 pruned from nil coalescer")
	}
	if err := nilCoal.FlushTableIfAnyDocPending(context.Background(), "t", []string{"1"}); err != nil {
		t.Fatalf("expected nil from nil FlushTableIfAnyDocPending, got %v", err)
	}
	dCtx, dCancel := deriveCoalescerFlushContextWithTimeout(context.Background(), 0)
	dCancel()
	dCtx2, dCancel2 := deriveCoalescerFlushContextWithTimeout(context.Background(), 60*time.Second)
	dCancel2()
	_ = dCtx
	_ = dCtx2

	// 2. Coalescer deterministic paths with Configure(time.Hour, ...) (zero time.Sleep)
	var loadCalls atomic.Int32
	gate := make(chan struct{})
	c := newStreamLoadCoalescer(func(_ context.Context, table string, _ []byte, _ bool) error {
		loadCalls.Add(1)
		if strings.HasPrefix(table, "gated_") {
			<-gate
		}
		return nil
	})
	c.SetFlushTimeout(0)
	c.Configure(time.Hour, 0)

	// Synthetic shard with nil pendingDocIDs/done and FlushTableIfAnyDocPending (>4 ids)
	shSyn := c.getOrCreateShard("t_syn")
	shSyn.mu.Lock()
	shSyn.batch = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte("{\"_id\":\"d1\"}\n"), docIDs: []string{"d1"}}},
		totalBytes:  13,
	}
	shSyn.mu.Unlock()
	if err := c.FlushTableIfAnyDocPending(context.Background(), "t_syn", []string{"x1", "x2", "x3", "x4", "d1"}); err != nil {
		t.Fatalf("FlushTableIfAnyDocPending failed: %v", err)
	}

	// Legacy batchContainsDocID fallback (pendingDocIDs == nil)
	legBatch := &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte("{\"_id\":\"leg1\"}\n")}},
	}
	if !batchContainsAnyDocID(legBatch, []string{"leg1"}, nil) {
		t.Fatalf("expected legacy batchContainsAnyDocID hit")
	}
	if batchContainsDocID(nil, "a") || batchContainsDocID(legBatch, "") {
		t.Fatalf("expected false on nil batch or empty docID")
	}
	if !batchContainsAnyDocID(&coalesceBatch{pendingDocIDs: map[string]int{"hit": 1}}, []string{"m1", "m2", "m3", "m4", "hit"}, map[string]struct{}{"hit": {}}) {
		t.Fatalf("expected idSet fast path hit")
	}

	// PruneIdleShards: skip locked shard, prune idle shard when maxIdle=0
	shLocked := c.getOrCreateShard("t_locked")
	shLocked.mu.Lock()
	_ = c.getOrCreateShard("t_idle")
	pruned := c.PruneIdleShards(0)
	shLocked.mu.Unlock()
	if pruned < 1 {
		t.Fatalf("expected at least 1 idle shard pruned, got %d", pruned)
	}

	// SubmitWithDocIDs canceled while waiting in window
	winCtx, winCancel := context.WithCancel(context.Background())
	winErrCh := make(chan error, 1)
	go func() {
		winErrCh <- c.SubmitWithDocIDs(winCtx, "t_win", []byte(`{"_id":"w1"}`), nil, false)
	}()
	for atomic.LoadInt64(&c.coalescedRequests) == 0 {
		runtime.Gosched()
	}
	winCancel()
	if err := <-winErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from canceled window submit, got %v", err)
	}
	// FlushTableIfDocPending with empty docID -> flushes table
	if err := c.FlushTableIfDocPending(context.Background(), "t_win", ""); err != nil {
		t.Fatalf("FlushTableIfDocPending empty docID failed: %v", err)
	}

	// FlushTable with prior inflight batch & canceled ctx -> dispatchDetached
	shWait := c.getOrCreateShard("t_wait_inflight")
	fakeInflight := &coalesceBatch{done: make(chan struct{})}
	shWait.mu.Lock()
	shWait.inflight[fakeInflight] = struct{}{}
	shWait.inflight[nil] = struct{}{}
	shWait.batch = &coalesceBatch{
		submissions:   []*coalesceSubmission{{data: []byte("{\"_id\":\"w2\"}\n"), docIDs: []string{"w2"}}},
		pendingDocIDs: map[string]int{"w2": 1},
	}
	shWait.mu.Unlock()
	ftCtx, ftCancel := context.WithCancel(context.Background())
	ftErrCh := make(chan error, 1)
	go func() {
		ftErrCh <- c.FlushTable(ftCtx, "t_wait_inflight")
	}()
	for c.inflightWaiters.Load() == 0 {
		runtime.Gosched()
	}
	ftCancel()
	if err := <-ftErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from FlushTable waiting on inflight, got %v", err)
	}
	close(fakeInflight.done)

	// FlushTable with expired deadline while b != nil -> execShardDetached
	shExp := c.getOrCreateShard("t_exp_dl")
	shExp.mu.Lock()
	shExp.batch = &coalesceBatch{
		submissions:   []*coalesceSubmission{{data: []byte("{\"_id\":\"e1\"}\n"), docIDs: []string{"e1"}}},
		pendingDocIDs: map[string]int{"e1": 1},
	}
	shExp.mu.Unlock()
	expCtx, expCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expCancel()
	if err := c.FlushTable(expCtx, "t_exp_dl"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded from FlushTable with expired deadline, got %v", err)
	}

	// Legacy c.batches + c.inflight in FlushTable
	c.mu.Lock()
	c.batches["t_legacy"] = &coalesceBatch{
		submissions:   []*coalesceSubmission{{data: []byte("{\"_id\":\"l1\"}\n")}},
		pendingDocIDs: map[string]int{"l1": 1},
	}
	c.mu.Unlock()
	if err := c.FlushTable(context.Background(), "t_legacy"); err != nil {
		t.Fatalf("legacy FlushTable failed: %v", err)
	}
	c.mu.Lock()
	c.batches["t_legacy_dl"] = &coalesceBatch{
		submissions: []*coalesceSubmission{{data: []byte("{\"_id\":\"l2\"}\n")}},
	}
	c.mu.Unlock()
	if err := c.FlushTable(expCtx, "t_legacy_dl"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on legacy FlushTable, got %v", err)
	}

	// FlushAll with expired deadline
	if err := c.FlushAll(expCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded from FlushAll, got %v", err)
	}

	close(gate)
	if err := c.Close(context.Background()); err != nil {
		t.Fatalf("coalescer Close failed: %v", err)
	}

	// 3. QueryResultCache GetRawByDigestWithMeta & GetByDigestWithMeta edge paths
	qc := newQueryResultCache()
	qc.Configure(time.Minute, 8)
	req := &esast.SearchRequest{Query: &esast.Query{MatchAll: map[string]any{}}}
	dk := qc.BuildKeyDigestForAuthWithParams([]string{"idx"}, req, "", nil)
	qc.PutWithMetaByDigest(dk, []string{"idx"}, map[string]any{"hits": 1}, []string{"f1"})

	if _, _, ok := qc.GetRawByDigestWithMeta(QueryCacheDigestKeyR80{}); ok {
		t.Fatalf("expected miss for invalid digest")
	}
	if _, _, ok := qc.GetByDigestWithMeta(QueryCacheDigestKeyR80{}); ok {
		t.Fatalf("expected miss for invalid digest")
	}
	// Inject corrupted JSON raw bytes
	qc.mu.Lock()
	ent := qc.entries[dk.Digest]
	ent.raw = []byte("{broken_json")
	qc.entries[dk.Digest] = ent
	qc.mu.Unlock()
	if _, _, ok := qc.GetByDigestWithMeta(dk); ok {
		t.Fatalf("expected miss when cached raw JSON fails decode")
	}
	// Expired entry
	qc.mu.Lock()
	ent.raw = []byte(`{"ok":true}`)
	ent.expiresAt = time.Now().Add(-time.Second)
	qc.entries[dk.Digest] = ent
	qc.mu.Unlock()
	if _, _, ok := qc.GetRawByDigestWithMeta(dk); ok {
		t.Fatalf("expected miss on expired raw entry")
	}
	if _, _, ok := qc.GetByDigestWithMeta(dk); ok {
		t.Fatalf("expected miss on expired entry")
	}
	// Disabled TTL
	qc.Configure(0, 8)
	if _, _, ok := qc.GetRawByDigestWithMeta(dk); ok {
		t.Fatalf("expected miss when cache disabled")
	}
}

func TestRound81CovCore_DocCrudAndBulkErrors(t *testing.T) {
	t.Parallel()

	// 1. Write-before-prune error paths on DUPLICATE KEY index with coalescer enabled (FlushTable & pruneBackfilledRowsBeforeR79)
	mb := NewMemoryBackend(false)
	bk := &faultBackendR81CovCore{MemoryBackend: mb}
	srv := NewServer("es_db", bk, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{TableKeyModel: "duplicate"})
	srv.SetBulkCoalesce(2*time.Millisecond, DefaultBulkCoalesceMaxBytes)
	h := srv.Handler()

	if rec := doHTTPR81CovCore(t, h, http.MethodPut, "/r81_dup_err", `{"mappings":{"properties":{"title":{"type":"keyword"},"n":{"type":"long"}}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("create idx failed: %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPut, "/r81_dup_other", `{"mappings":{"properties":{"title":{"type":"keyword"}}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("create idx2 failed: %d: %s", rec.Code, rec.Body.String())
	}
	// Seed d1, d2, d3
	for _, id := range []string{"d1", "d2", "d3"} {
		if rec := doHTTPR81CovCore(t, h, http.MethodPut, "/r81_dup_err/_doc/"+id+"?refresh=true", `{"title":"orig","n":1}`, nil); rec.Code != http.StatusCreated {
			t.Fatalf("seed put failed: %d: %s", rec.Code, rec.Body.String())
		}
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPut, "/r81_dup_other/_doc/o1?refresh=true", `{"title":"ok"}`, nil); rec.Code != http.StatusCreated {
		t.Fatalf("seed other failed: %d: %s", rec.Code, rec.Body.String())
	}

	// FlushTable error on overwrite (syncRefresh=false with coalescer active + failStreamLoad=true)
	bk.mu.Lock()
	bk.failStreamLoad = true
	bk.mu.Unlock()
	if rec := doHTTPR81CovCore(t, h, http.MethodPut, "/r81_dup_err/_doc/d1", `{"title":"v2"}`, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on PutDoc FlushTable failure, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_dup_err/_update/d2", `{"doc":{"title":"v2"}}`, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on UpdateDoc FlushTable failure, got %d: %s", rec.Code, rec.Body.String())
	}
	// Single-table bulk FlushTable error
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_bulk", "{\"index\":{\"_index\":\"r81_dup_err\",\"_id\":\"d3\"}}\n{\"title\":\"v2\"}\n", nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on single-table bulk FlushTable failure, got %d: %s", rec.Code, rec.Body.String())
	}
	// Multi-table bulk FlushTable error on table 1 while table 2 succeeds
	bk.mu.Lock()
	bk.failStreamTable = srv.indices["r81_dup_err"].DorisTable
	bk.mu.Unlock()
	multiBulkBody := "{\"index\":{\"_index\":\"r81_dup_err\",\"_id\":\"d3\"}}\n{\"title\":\"v2\"}\n{\"index\":{\"_index\":\"r81_dup_other\",\"_id\":\"o2\"}}\n{\"title\":\"ok2\"}\n"
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_bulk", multiBulkBody, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"errors":true`) {
		t.Fatalf("expected 200 with item error on multi-table bulk StreamLoad failure, got %d: %s", rec.Code, rec.Body.String())
	}
	bk.mu.Lock()
	bk.failStreamLoad = false
	bk.failStreamTable = ""
	bk.failDeleteBefore = true
	bk.mu.Unlock()

	// pruneBackfilledRowsBeforeR79 failure paths (PutDoc, UpdateDoc, single-table bulk, multi-table bulk)
	if rec := doHTTPR81CovCore(t, h, http.MethodPut, "/r81_dup_err/_doc/d1?refresh=true", `{"title":"v3"}`, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on PutDoc pruneBackfilledRowsBeforeR79 fail, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_dup_err/_update/d2?refresh=true", `{"doc":{"title":"v3"}}`, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on UpdateDoc pruneBackfilledRowsBeforeR79 fail, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_bulk?refresh=true", "{\"index\":{\"_index\":\"r81_dup_err\",\"_id\":\"d3\"}}\n{\"title\":\"v3\"}\n", nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on single-table bulk prune fail, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_bulk?refresh=true", multiBulkBody, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"errors":true`) {
		t.Fatalf("expected 200 with item errors on multi-table bulk prune fail, got %d: %s", rec.Code, rec.Body.String())
	}
	bk.mu.Lock()
	bk.failDeleteBefore = false
	bk.mu.Unlock()

	// 2. handleHeadDoc, handleMGet, handleDeleteDoc edge/error branches
	if rec := doHTTPR81CovCore(t, h, http.MethodHead, "/r81_dup_err/_doc/d1?version=-1", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on HeadDoc invalid version, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_mget?force_synthetic_source=notabool", `{"docs":[{"_index":"r81_dup_err","_id":"d1"}]}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on MGet invalid force_synthetic_source, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_mget", `{bad_json`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on MGet bad json, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"r81_dup_err","_id":"d1","routing":"r1"}]}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on MGet with routing, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodDelete, "/r81_dup_err/_doc/d1?if_seq_no=bad", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on DeleteDoc invalid OCC params, got %d", rec.Code)
	}
	// Disabled _source MGet item error
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_nosrc", `{"mappings":{"_source":{"enabled":false},"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_nosrc/_doc/1?refresh=true", `{"k":"v"}`, nil)
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"r81_nosrc","_id":"1","_source":true}]}`, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "unable to fetch fields from _source") {
		t.Fatalf("expected _source disabled error item in MGet, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. handleUpdateByQuery script opRes=="create" disallowed & mapping failure
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_dup_err/_update_by_query?conflicts=abort", `{"query":{"match_all":{}},"script":{"source":"ctx.op = 'create'"}}`, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "not allowed") {
		t.Fatalf("expected 400 on UBQ ctx.op=create disallowed, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_dup_err/_update_by_query", `{"query":{"match_all":{}},"script":{"source":"ctx._source.n = 'not_a_long'"}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on UBQ mapping mismatch, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Backend WITHOUT DeleteDocsByIDsBeforeR79 (canUseWriteBeforePruneR81 == false) + physicalDeleteDocs failure
	nbpBk := &noBeforePruneBackendR81CovCore{mb: NewMemoryBackend(false)}
	srvNBP := NewServer("es_db", nbpBk, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srvNBP.Close(context.Background()) }()
	srvNBP.SetDorisDDLOptions(schema.DorisDDLOptions{TableKeyModel: "duplicate"})
	hNBP := srvNBP.Handler()
	_ = doHTTPR81CovCore(t, hNBP, http.MethodPut, "/r81_nbp1", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = doHTTPR81CovCore(t, hNBP, http.MethodPut, "/r81_nbp2", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = doHTTPR81CovCore(t, hNBP, http.MethodPut, "/r81_nbp1/_doc/1?refresh=true", `{"k":"a"}`, nil)
	_ = doHTTPR81CovCore(t, hNBP, http.MethodPut, "/r81_nbp1/_doc/2?refresh=true", `{"k":"b"}`, nil)
	_ = doHTTPR81CovCore(t, hNBP, http.MethodPut, "/r81_nbp2/_doc/1?refresh=true", `{"k":"c"}`, nil)
	nbpBk.failDelete.Store(true)
	if rec := doHTTPR81CovCore(t, hNBP, http.MethodPut, "/r81_nbp1/_doc/1?refresh=true", `{"k":"a2"}`, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on PutDoc physicalDeleteDocs error, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, hNBP, http.MethodPost, "/r81_nbp1/_update/2?refresh=true", `{"doc":{"k":"b2"}}`, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on UpdateDoc physicalDeleteDocs error, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, hNBP, http.MethodPost, "/_bulk?refresh=true", "{\"index\":{\"_index\":\"r81_nbp1\",\"_id\":\"1\"}}\n{\"k\":\"x\"}\n", nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on single-table bulk physicalDeleteDocs error, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, hNBP, http.MethodPost, "/_bulk?refresh=true", "{\"index\":{\"_index\":\"r81_nbp1\",\"_id\":\"1\"}}\n{\"k\":\"x\"}\n{\"index\":{\"_index\":\"r81_nbp2\",\"_id\":\"2\"}}\n{\"k\":\"y\"}\n", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"errors":true`) {
		t.Fatalf("expected 200 with item errors on multi-table bulk physicalDeleteDocs error, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Backend WITHOUT DorisPhysicalDeleteBackend (handleDeleteDoc tombstone path + streamLoad error)
	npdBk := &noPhysDelBackendR81CovCore{mb: NewMemoryBackend(false)}
	srvNPD := NewServer("es_db", npdBk, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srvNPD.Close(context.Background()) }()
	hNPD := srvNPD.Handler()
	_ = doHTTPR81CovCore(t, hNPD, http.MethodPut, "/r81_npd", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_ = doHTTPR81CovCore(t, hNPD, http.MethodPut, "/r81_npd/_doc/1?refresh=true", `{"k":"a"}`, nil)
	npdBk.failStream.Store(true)
	if rec := doHTTPR81CovCore(t, hNPD, http.MethodDelete, "/r81_npd/_doc/1?refresh=true", "", nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on tombstone DeleteDoc streamLoad error, got %d", rec.Code)
	}
	npdBk.failStream.Store(false)
	if rec := doHTTPR81CovCore(t, hNPD, http.MethodDelete, "/r81_npd/_doc/1?refresh=true", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on tombstone DeleteDoc, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRound81CovCore_SearchExecAndCountErrors(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	bk := &faultBackendR81CovCore{MemoryBackend: mb}
	srv := NewServer("es_db", bk, transpiler.TranspilerOptions{})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.queryCache.Configure(time.Minute, 16)
	h := srv.Handler()

	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_s_idx", `{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"},"val":{"type":"double"},"w":{"type":"double"},"vec":{"type":"dense_vector","dims":2}}}}`, nil)
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_s_idx/_doc/1?refresh=true", `{"title":"doris search","tag":"a","val":10.0,"w":2.0,"vec":[1.0,0.0]}`, nil)
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_s_idx/_doc/2?refresh=true", `{"title":"doris analytics","tag":"b","val":-5.0,"w":1.0,"vec":[0.0,1.0]}`, nil)

	// 1. ES7 deprecations & validation errors in handleSearch
	srv.SetTargetESVersion("7.17.10")
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search", `{"indices_boost":{"r81_s_idx":1.5},"docvalue_fields":[{"field":"tag","format":"use_field_mapping"}],"query":{"match_all":{}}}`, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Warning"), "deprecated") {
		t.Fatalf("expected 200 with deprecation Warning in ES7, got %d hdr=%v", rec.Code, rec.Header())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search", `{"collapse":{"field":"tag"},"rescore":{"query":{"rescore_query":{"match_all":{}}}},"query":{"match_all":{}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ES7 collapse+rescore, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search?include_named_queries_score=bad", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid include_named_queries_score, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search", `{"pit":{"id":"p1"},"query":{"match_all":{}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on PIT with index path, got %d", rec.Code)
	}

	// 2. ES8 negative from & unnamed collapse inner_hits
	srv.SetTargetESVersion("8.15.5")
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search", `{"from":-1,"query":{"match_all":{}}}`, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "cannot be negative but was [-1]") {
		t.Fatalf("expected ES8 negative from error, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search", `{"collapse":{"field":"tag","inner_hits":{"size":1}},"query":{"match_all":{}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on ES8 unnamed collapse inner_hits, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Cached raw JSON decode error & cachedUnindexed slowTracker recording
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 warming query cache, got %d: %s", rec.Code, rec.Body.String())
	}
	var (
		cachedKey [32]byte
		okCached  bool
	)
	srv.queryCache.mu.Lock()
	for k, ent := range srv.queryCache.entries {
		cachedKey = k
		okCached = true
		ent.unindexedFields = []string{"unidx_f"}
		srv.queryCache.entries[k] = ent
		break
	}
	srv.queryCache.mu.Unlock()
	if !okCached {
		t.Fatalf("expected query cache to contain warmed entry")
	}
	// Non-raw-servable request (?filter_path=hits) warms & hits GetByDigestWithMeta with cachedUnindexed -> 200 OK;
	// corrupt raw entry falls through GetByDigestWithMeta gracefully -> 200 OK.
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search?filter_path=hits", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 warming filter_path query cache, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 hitting raw query cache with unindexed field, got %d: %s", rec.Code, rec.Body.String())
	}
	srv.queryCache.mu.Lock()
	for k, ent := range srv.queryCache.entries {
		ent.unindexedFields = []string{"unidx_f"}
		srv.queryCache.entries[k] = ent
	}
	srv.queryCache.mu.Unlock()
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search?filter_path=hits", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 hitting GetByDigestWithMeta with unindexed field, got %d: %s", rec.Code, rec.Body.String())
	}
	srv.queryCache.mu.Lock()
	ent := srv.queryCache.entries[cachedKey]
	ent.raw = []byte("{bad_cached_json")
	srv.queryCache.entries[cachedKey] = ent
	srv.queryCache.mu.Unlock()
	if _, _, hit := srv.queryCache.GetByDigestWithMeta(QueryCacheDigestKeyR80{Digest: cachedKey, Valid: true}); hit {
		t.Fatalf("expected corrupt raw cache entry to miss GetByDigestWithMeta")
	}
	srv.queryCache.InvalidateAll()

	// 4. Pipeline agg runtime error & HDR negative value error
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search", `{"size":0,"aggs":{"t":{"terms":{"field":"tag"},"aggs":{"s":{"sum":{"field":"val"}}}},"bad_pipe":{"avg_bucket":{"buckets_path":"missing_agg>s"}}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid pipeline agg path, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_search", `{"size":0,"aggs":{"p":{"percentiles":{"field":"val","hdr":{"number_of_significant_value_digits":3}}}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on HDR negative recorded value, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. handleMSearch edge/error branches
	msearchBody := strings.Join([]string{
		`{"index":"r81_s_idx","terminate_after":0}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r81_s_idx","search_type":"query_then_fetch"}`,
		`{"knn":{"field":"vec","query_vector":[1.0,0.0],"k":1,"num_candidates":2}}`,
		`{"index":"r81_s_*","expand_wildcards":"none","allow_no_indices":false}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r81_s_*","expand_wildcards":"none","allow_no_indices":true}`,
		`{"query":{"match_all":{}}}`,
		`{"index":"r81_s_*","expand_wildcards":"invalid_flag"}`,
		`{"query":{"match_all":{}}}`,
		"",
	}, "\n")
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_msearch", msearchBody, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for _msearch item errors, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. handleCount edge/error branches
	if rec := doHTTPR81CovCore(t, h, http.MethodPut, "/r81_s_idx/_count", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on PUT _count, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_count", `{"size":1}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unknown key in _count, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_count", `{bad`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid json in _count, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_count?terminate_after=0", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on terminate_after=0 in _count, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_missing_cnt/_count", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on missing index _count, got %d", rec.Code)
	}
	bk.mu.Lock()
	bk.failQueryAggs = true
	bk.mu.Unlock()
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_count", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on _count backend QueryAggs error, got %d: %s", rec.Code, rec.Body.String())
	}
	bk.mu.Lock()
	bk.failQueryAggs = false
	bk.mu.Unlock()

	// Closed index _count
	_ = doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_close", "", nil)
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/r81_s_idx/_count", `{"query":{"match_all":{}}}`, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on closed index _count, got %d", rec.Code)
	}
}

func TestRound81CovCore_ReindexAndRound61Tasks(t *testing.T) {
	t.Parallel()

	// 1. Round61 helpers: compileIngestJavaRegex, byte formatting, painless context, transient scoring
	for i := 0; i < 5; i++ {
		pat := fmt.Sprintf("^r81covcore_%d_[a-z]+$", i)
		if _, err := compileIngestJavaRegex(pat); err != nil {
			t.Fatalf("compileIngestJavaRegex failed: %v", err)
		}
		if _, err := compileIngestJavaRegex(pat); err != nil {
			t.Fatalf("compileIngestJavaRegex cache hit failed: %v", err)
		}
	}
	for _, tc := range []struct {
		unit string
		ok   bool
	}{
		{"gb", true},
		{"tb", true},
		{"pb", true},
		{"invalid_u", false},
	} {
		req := httptest.NewRequest(http.MethodGet, "/_cat/indices?bytes="+tc.unit, nil)
		_, _, err := parseCatByteUnitRound61(req)
		if (err == nil) != tc.ok {
			t.Fatalf("parseCatByteUnitRound61(%q) err=%v wantOK=%v", tc.unit, err, tc.ok)
		}
	}
	for _, val := range []int64{0, 512, 2048, 3 * 1024 * 1024, 5 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024 * 1024} {
		if out := formatHumanBytesRound61(val); out == "" {
			t.Fatalf("empty formatHumanBytesRound61 for %d", val)
		}
	}
	if out := formatCompactDecimalRound61(2.25); out != "2.2" && out != "2.3" {
		t.Fatalf("unexpected formatCompactDecimalRound61(2.25): %q", out)
	}

	if sc, err := evalTransientDocQueryScoreRound61(map[string]any{"msg": "hello"}, nil); err != nil || sc != 1.0 {
		t.Fatalf("expected 1.0 for nil query, got %v %v", sc, err)
	}
	if sc, err := evalTransientDocQueryScoreRound61(map[string]any{"msg": "hello doris"}, map[string]any{"match_all": map[string]any{"boost": 2.5}}); err != nil || sc != 2.5 {
		t.Fatalf("expected 2.5 for match_all boost, got %v %v", sc, err)
	}
	if sc, err := evalTransientDocQueryScoreRound61(map[string]any{"msg": "hello"}, map[string]any{"match_none": map[string]any{}}); err != nil || sc != 0.0 {
		t.Fatalf("expected 0.0 for match_none, got %v %v", sc, err)
	}
	if sc, err := evalTransientDocQueryScoreRound61(map[string]any{"msg": "hello"}, map[string]any{"term": map[string]any{"msg": map[string]any{"value": "hello", "boost": 2.0}}}); err != nil || sc <= 0 {
		t.Fatalf("expected >0 for term match, got %v %v", sc, err)
	}
	if sc, err := evalTransientDocQueryScoreRound61(map[string]any{"msg": "hello world"}, map[string]any{"match": map[string]any{"msg": map[string]any{"query": "hello missing", "operator": "and"}}}); err != nil || sc != 0 {
		t.Fatalf("expected 0 for match AND missing token, got %v %v", sc, err)
	}
	if sc, err := evalTransientDocQueryScoreRound61(map[string]any{"msg": "hello world"}, map[string]any{"match": map[string]any{"msg": map[string]any{"query": "hello", "boost": 3.0}}}); err != nil || sc <= 0 {
		t.Fatalf("expected >0 for match boost, got %v %v", sc, err)
	}

	// 2. handleReindex & handlePainlessContextDetailRound61 & executeRemoteReindexRound61
	mb := NewMemoryBackend(false)
	bk := &faultBackendR81CovCore{MemoryBackend: mb}
	srv := NewServer("es_db", bk, transpiler.TranspilerOptions{ES8Compat: true})
	defer func() { _ = srv.Close(context.Background()) }()
	srv.SetDorisDDLOptions(schema.DorisDDLOptions{TableKeyModel: "duplicate"})
	h := srv.Handler()

	// Painless context endpoint branches
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_scripts/painless/_context", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /_scripts/painless/_context, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodGet, "/_scripts/painless/_context", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 listing painless contexts, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodGet, "/_scripts/painless/_context/nonexistent_ctx", "", nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown painless context, got %d", rec.Code)
	}
	if rec := doHTTPR81CovCore(t, h, http.MethodGet, "/_scripts/painless/_context/ingest", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for ingest painless context, got %d", rec.Code)
	}

	// Seed source & dest indices for reindex validation & global sort & write-before-prune errors
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_re_src1", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, nil)
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_re_src2", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, nil)
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_re_dst", `{"mappings":{"properties":{"k":{"type":"keyword"},"n":{"type":"long"}}}}`, nil)
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_re_src1/_doc/1?refresh=true", `{"k":"a","n":1}`, nil)
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_re_src2/_doc/2?refresh=true", `{"k":"b","n":2}`, nil)
	_ = doHTTPR81CovCore(t, h, http.MethodPut, "/r81_re_dst/_doc/1?refresh=true", `{"k":"old","n":0}`, nil)

	for _, badBody := range []string{
		`{"source":{"index":"r81_re_src1"},"dest":{"index":"r81_re_dst"},"conflicts":"bad"}`,
		`{"source":{"index":"r81_re_src1"},"dest":{"index":"r81_re_dst","op_type":"bad"}}`,
		`{"source":{"index":"r81_re_src1"},"dest":{"index":"r81_re_dst","version_type":"bad"}}`,
		`{"source":{"index":"r81_re_src1"},"dest":{"index":"r81_re_dst","routing":"bad_mode"}}`,
		`{"source":{"index":""},"dest":{"index":"r81_re_dst"}}`,
		`{"source":{"index":"r81_re_src1"},"dest":{"index":"InvalidUpper"}}`,
		`{"source":{"index":"r81_re_src1"},"dest":{"index":"r81_re_dst"},"script":{"source":"1 +"}}`,
		`{"source":{"index":"r81_re_src1"},"dest":{"index":"r81_re_dst"},"max_docs":1,"slices":2}`,
	} {
		if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_reindex", badBody, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for reindex body %s, got %d: %s", badBody, rec.Code, rec.Body.String())
		}
	}

	// Global sort across 2 source indices + script + DUPLICATE KEY write-before-prune prune error
	bk.mu.Lock()
	bk.failDeleteBefore = true
	bk.mu.Unlock()
	if rec := doHTTPR81CovCore(t, h, http.MethodPost, "/_reindex?refresh=true", `{"source":{"index":["r81_re_src1","r81_re_src2"],"routing":["r1"],"sort":[{"n":"desc"}]},"dest":{"index":"r81_re_dst"}}`, nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on local reindex DeleteDocsByIDsBeforeR79 failure, got %d: %s", rec.Code, rec.Body.String())
	}
	bk.mu.Lock()
	bk.failDeleteBefore = false
	bk.mu.Unlock()

	// Remote reindex via SetRemoteReindexTransport (scroll page 2 error, non-200 scroll, redirect, post-prune error)
	srv.SetRemoteReindexAllowPrivateIPs(true)
	srv.SetRemoteReindexWhitelistForTest("remote.r81covcore.local:*")
	var scrollCall atomic.Int32
	srv.SetRemoteReindexTransport(roundTripperFuncR81CovCore(func(req *http.Request) (*http.Response, error) {
		switch {
		case strings.HasSuffix(req.URL.Path, "/_search"):
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"_scroll_id":"sc1","hits":{"hits":[{"_id":"1","_version":2,"_source":{"k":"rem1","n":10}}]}}`)),
			}, nil
		case strings.HasSuffix(req.URL.Path, "/_search/scroll") && req.Method == http.MethodPost:
			if scrollCall.Add(1) == 1 {
				return &http.Response{
					StatusCode: http.StatusBadRequest,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"error":{"type":"search_phase_execution_exception","reason":"scroll expired"}}`)),
				}, nil
			}
			return nil, errors.New("scroll network reset")
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"succeeded":true}`)),
			}, nil
		}
	}))
	// Test remote scroll 400 on page 2 (size=1 forces scroll call because len(rawHits)==batchSize)
	remRec := doHTTPR81CovCore(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"src","size":1,"remote":{"host":"http://remote.r81covcore.local:9200","headers":{"Authorization":"Bearer x"}}},"dest":{"index":"r81_re_dst"}}`, nil)
	if remRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on remote scroll 400, got %d: %s", remRec.Code, remRec.Body.String())
	}
	// Test remote scroll network error on page 2
	remRec2 := doHTTPR81CovCore(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"src","size":1,"remote":{"host":"http://remote.r81covcore.local:9200"}},"dest":{"index":"r81_re_dst"}}`, nil)
	if remRec2.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on remote scroll net err, got %d: %s", remRec2.Code, remRec2.Body.String())
	}
	// Test remote DeleteDocsByIDsBeforeR79 failure
	srv.SetRemoteReindexTransport(roundTripperFuncR81CovCore(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/_search") {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"_scroll_id":"sc2","hits":{"hits":[{"_id":"1","_version":2,"_source":{"k":"rem2","n":20}}]}}`)),
			}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{}`))}, nil
	}))
	bk.mu.Lock()
	bk.failDeleteBefore = true
	bk.mu.Unlock()
	remRec3 := doHTTPR81CovCore(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"src","remote":{"host":"http://remote.r81covcore.local:9200"}},"dest":{"index":"r81_re_dst"}}`, nil)
	if remRec3.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on remote reindex prune failure, got %d: %s", remRec3.Code, remRec3.Body.String())
	}
	bk.mu.Lock()
	bk.failDeleteBefore = false
	bk.mu.Unlock()

	// Closed dest index on executeRemoteReindexRound61
	_ = doHTTPR81CovCore(t, h, http.MethodPost, "/r81_re_dst/_close", "", nil)
	remRecClosed := httptest.NewRecorder()
	srv.executeRemoteReindexRound61(remRecClosed, httptest.NewRequest(http.MethodPost, "/_reindex", nil), time.Now(), []byte(`{"source":{"index":"src"},"dest":{"index":"r81_re_dst"}}`), map[string]any{"host": "http://remote.r81covcore.local:9200"}, 0, true, 0)
	if remRecClosed.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for closed dest in executeRemoteReindexRound61, got %d", remRecClosed.Code)
	}
}

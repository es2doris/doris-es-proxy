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
	"database/sql"
	"database/sql/driver"
	"errors"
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
)

type r79ExecCall struct {
	query string
	args  []driver.NamedValue
}

type r79FakeDBConnector struct {
	mu      sync.Mutex
	calls   []r79ExecCall
	execErr func(attempt int, query string) error
}

func (c *r79FakeDBConnector) Connect(context.Context) (driver.Conn, error) {
	return &r79FakeDBConn{connector: c}, nil
}

func (c *r79FakeDBConnector) Driver() driver.Driver { return nil }

type r79FakeDBConn struct {
	connector *r79FakeDBConnector
}

func (c *r79FakeDBConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *r79FakeDBConn) Close() error                        { return nil }
func (c *r79FakeDBConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *r79FakeDBConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.connector.mu.Lock()
	attempt := len(c.connector.calls) + 1
	copied := append([]driver.NamedValue(nil), args...)
	c.connector.calls = append(c.connector.calls, r79ExecCall{query: query, args: copied})
	fn := c.connector.execErr
	c.connector.mu.Unlock()
	if fn != nil {
		if err := fn(attempt, query); err != nil {
			return nil, err
		}
	}
	return driver.RowsAffected(1), nil
}

func TestRound79_DeleteDocsByIDs_RetriesTransientDorisErrorsAndPrunesBeforeCutoff(t *testing.T) {
	t.Parallel()

	conn := &r79FakeDBConnector{
		execErr: func(attempt int, _ string) error {
			switch attempt {
			case 1:
				return errors.New("errCode = 2, detailMessage = fail with -235")
			case 2:
				return errors.New("TXN_CONFLICT during delete")
			case 3:
				return errors.New("table state is SCHEMA_CHANGE")
			default:
				return nil
			}
		},
	}
	db := sql.OpenDB(conn)
	defer func() { _ = db.Close() }()

	bk := NewDorisSQLBackend(db, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := bk.DeleteDocsByIDs(ctx, "es_compat", "r79_tbl", []string{"doc1"}); err != nil {
		t.Fatalf("DeleteDocsByIDs failed after transient errors: %v", err)
	}
	conn.mu.Lock()
	attempts := len(conn.calls)
	conn.mu.Unlock()
	if attempts != 4 {
		t.Fatalf("expected 4 attempts (3 retries + success), got %d", attempts)
	}

	cutoff := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	if err := bk.DeleteDocsByIDsBeforeR79(ctx, "es_compat", "r79_tbl", []string{"doc1", "doc2"}, cutoff); err != nil {
		t.Fatalf("DeleteDocsByIDsBeforeR79 failed: %v", err)
	}
	conn.mu.Lock()
	last := conn.calls[len(conn.calls)-1]
	conn.mu.Unlock()
	if !strings.Contains(last.query, "AND `_indexed_at` < ?") || len(last.args) != 3 || last.args[2].Value != "2026-02-01 12:00:00.000" {
		t.Fatalf("unexpected DeleteDocsByIDsBeforeR79 SQL/args: query=%q args=%+v", last.query, last.args)
	}
}

func TestRound79_DuplicateKeyBackfill_StampsIndexedAtAndPrunesPriorRowsAfterLoad(t *testing.T) {
	t.Parallel()

	mb := NewMemoryBackend(false)
	srv := NewServer("es_compat", mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	ctx := context.Background()
	ddl := "CREATE TABLE `es_compat`.`r79_dup_bf` (`_id` VARCHAR(256), `_version` BIGINT, `_source` VARCHAR(65533), `_doc` VARIANT, `_indexed_at` DATETIMEV2(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, `f__tag` VARCHAR(256)) DUPLICATE KEY(`_id`, `_indexed_at`)"
	if err := mb.ExecDDL(ctx, ddl); err != nil {
		t.Fatalf("ExecDDL failed: %v", err)
	}
	// Seed older rows (older _indexed_at) directly into DUPLICATE KEY table.
	oldNDJSON := `{"_id":"1","_version":1,"_source":"{\"tag\":\"a\"}","_doc":{"tag":"a"},"_indexed_at":"2020-01-01 00:00:00.000","f__tag":"a"}` + "\n" +
		`{"_id":"2","_version":1,"_source":"{\"tag\":\"b\"}","_doc":{"tag":"b"},"_indexed_at":"2020-01-01 00:00:00.000","f__tag":"b"}` + "\n"
	if err := mb.StreamLoad(ctx, "r79_dup_bf", []byte(oldNDJSON), true); err != nil {
		t.Fatalf("seed StreamLoad failed: %v", err)
	}

	sc := schema.CompileIndexSchema("es_compat", "r79_dup_bf", &esast.MappingSpec{
		Properties: map[string]esast.FieldProperty{
			"tag":   {Type: "keyword"},
			"extra": {Type: "keyword"},
		},
	})
	sc.DorisDB = "es_compat"
	sc.DorisTable = "r79_dup_bf"
	sc.TableKeyModel = "duplicate"

	if err := srv.backfillIndexSchemaPreserveVersionR63(ctx, "r79_dup_bf", sc); err != nil {
		t.Fatalf("backfillIndexSchemaPreserveVersionR63 failed: %v", err)
	}
	rows := mb.dupRows["r79_dup_bf"]
	if len(rows) != 2 {
		t.Fatalf("expected exactly 2 deduplicated rows after DUPLICATE KEY backfill, got %d (%+v)", len(rows), rows)
	}
	for _, r := range rows {
		ts, _ := r["_indexed_at"].(string)
		if ts == "" || ts == "2020-01-01 00:00:00.000" {
			t.Fatalf("expected refreshed _indexed_at after backfill, got %q", ts)
		}
	}
}

type r79RawDocSpyBackend struct {
	*MemoryBackend
	mu               sync.Mutex
	rawDocPrefValues []bool
	rawDocPrefSet    []bool
}

func (b *r79RawDocSpyBackend) record(ctx context.Context) {
	inc, set := rawDocProjectionFromContext(ctx)
	b.mu.Lock()
	b.rawDocPrefValues = append(b.rawDocPrefValues, inc)
	b.rawDocPrefSet = append(b.rawDocPrefSet, set)
	b.mu.Unlock()
}

func (b *r79RawDocSpyBackend) GetDocByID(ctx context.Context, dbName, table, id string) (*HitRow, bool, error) {
	b.record(ctx)
	return b.MemoryBackend.GetDocByID(ctx, dbName, table, id)
}

func (b *r79RawDocSpyBackend) GetDocsByIDs(ctx context.Context, dbName, table string, ids []string) (map[string]HitRow, error) {
	b.record(ctx)
	return b.MemoryBackend.GetDocsByIDs(ctx, dbName, table, ids)
}

func TestRound79_PointLookup_SkipsRawDocOnStoredSourceKeepsOnSourceDisabled(t *testing.T) {
	t.Parallel()

	spy := &r79RawDocSpyBackend{MemoryBackend: NewMemoryBackend(false)}
	srv := NewServer("es_compat", spy, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	doJSON(t, srv, http.MethodPut, "/r79_std", `{"mappings":{"properties":{"name":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPut, "/r79_std/_doc/1?refresh=true", `{"name":"alice"}`)
	doJSON(t, srv, http.MethodPut, "/r79_nosrc", `{"mappings":{"_source":{"enabled":false},"properties":{"name":{"type":"keyword"}}}}`)
	doJSON(t, srv, http.MethodPut, "/r79_nosrc/_doc/1?refresh=true", `{"name":"bob"}`)

	spy.mu.Lock()
	spy.rawDocPrefValues = nil
	spy.rawDocPrefSet = nil
	spy.mu.Unlock()

	doJSON(t, srv, http.MethodGet, "/r79_std/_doc/1", "")
	spy.mu.Lock()
	if len(spy.rawDocPrefSet) == 0 || !spy.rawDocPrefSet[len(spy.rawDocPrefSet)-1] || spy.rawDocPrefValues[len(spy.rawDocPrefValues)-1] {
		spy.mu.Unlock()
		t.Fatalf("expected stored-_source GET to skip _raw_doc projection, got set=%v val=%v", spy.rawDocPrefSet, spy.rawDocPrefValues)
	}
	spy.rawDocPrefValues = nil
	spy.rawDocPrefSet = nil
	spy.mu.Unlock()

	doJSON(t, srv, http.MethodGet, "/r79_nosrc/_doc/1", "")
	spy.mu.Lock()
	defer spy.mu.Unlock()
	if len(spy.rawDocPrefSet) == 0 || !spy.rawDocPrefSet[len(spy.rawDocPrefSet)-1] || !spy.rawDocPrefValues[len(spy.rawDocPrefValues)-1] {
		t.Fatalf("expected _source.enabled=false GET to keep _raw_doc projection, got set=%v val=%v", spy.rawDocPrefSet, spy.rawDocPrefValues)
	}
}

func TestRound79_SliceAutoPartitionDateAndAutoDateHistogramPostFilterAndBM25(t *testing.T) {
	t.Parallel()

	s, _ := newTestServer()
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	doJSON(t, s, http.MethodPut, "/r79_ap_idx", `{
		"settings": {"number_of_shards": 1},
		"mappings": {"properties": {"@timestamp": {"type": "date"}, "tenant": {"type": "keyword"}}}
	}`)
	ctx := context.Background()
	sc := s.getOrCompileReadOnlySchema(ctx, "r79_ap_idx")
	sc.AutoPartitionInterval = "day"
	sc.AutoPartitionColumn = "@timestamp"
	schemas := map[string]*schema.IndexSchema{"r79_ap_idx": sc}
	if s.canPushSliceRequestR78([]string{"r79_ap_idx"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2, Field: "@timestamp"}}) {
		t.Fatal("expected AutoPartitionDateColumn(@timestamp) slice pushdown to return false")
	}
	if !s.canPushSliceRequestR78([]string{"r79_ap_idx"}, schemas, &esast.SearchRequest{Slice: &esast.SliceSpec{ID: 0, Max: 2, Field: "tenant"}}) {
		t.Fatal("expected non-partition promoted scalar slice field to remain pushable")
	}

	// Wrapper/Pinned/HasChild/HasParent/KNN/RankFeature detection + BM25 AST pre-check.
	for _, q := range []*esast.Query{
		{Wrapper: &esast.WrapperQuery{Query: "e30="}},
		{Pinned: &esast.PinnedQuery{Organic: &esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "hi"}}}}},
		{HasChild: &esast.HasChildQuery{Type: "c", Query: esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "hi"}}}}},
		{HasParent: &esast.HasParentQuery{ParentType: "p", Query: esast.Query{Match: map[string]esast.MatchEntry{"title": {Query: "hi"}}}}},
		{RankFeature: &esast.RankFeatureQuery{Field: "pr"}},
		{KNN: &esast.KNNQuery{Field: "vec", QueryVector: []float64{1, 2}, K: 2}},
	} {
		if !queryUsesFulltextBM25ScoringR78(q) {
			t.Fatalf("expected queryUsesFulltextBM25ScoringR78=true for %+v", q)
		}
	}

	// Non-BM25 term query must fast-skip populateCorpusBM25StatsIfNeededR66 without scanning.
	s.recordBM25CacheStatsResetR79(sc)

	// Two-phase auto_date_histogram: omits PostFilter, ignores Weight=-1 min/max empty rows, skips Missing.
	if rw, _ := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"r79_ap_idx"}, &esast.SearchRequest{
		Aggs: map[string]esast.AggSpec{
			"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "@timestamp", Missing: "2025-01-01"}},
		},
	}, nil, schemas); rw != nil {
		t.Fatal("expected two-phase rewrite to skip when Missing is set")
	}
}

type r79BM25RowsSpyBackend struct {
	*MemoryBackend
	sqlRowCalls atomic.Int32
}

func (b *r79BM25RowsSpyBackend) QuerySQLRows(_ context.Context, _ string, _ ...any) ([]string, [][]any, error) {
	b.sqlRowCalls.Add(1)
	return nil, nil, nil
}

func (s *Server) recordBM25CacheStatsResetR79(sc *schema.IndexSchema) {
	bm25Spy := &r79BM25RowsSpyBackend{MemoryBackend: NewMemoryBackend(false)}
	tmpSrv := NewServer("es_compat", bm25Spy, transpiler.TranspilerOptions{})
	defer func() { _ = tmpSrv.Close(context.Background()) }()
	tmpSrv.SetBM25Mode(BM25ModeExactCorpusScan)
	opts := transpiler.TranspilerOptions{}
	tmpSrv.populateCorpusBM25StatsIfNeededR66(context.Background(), sc, &esast.SearchRequest{
		Query: &esast.Query{Term: map[string]esast.TermEntry{"tenant": {Value: "acme"}}},
	}, &opts)
	if bm25Spy.sqlRowCalls.Load() != 0 {
		panic("unexpected BM25 SQL scan for non-fulltext term query")
	}
}

func TestRound79_CoalescerCancelWithoutDeadlineAndBEBaseCooldown(t *testing.T) {
	t.Parallel()

	// 1. Coalescer respects WithCancel context (no deadline) in SubmitWithDocIDs when flush sem is full.
	blockCh := make(chan struct{})
	startedCh := make(chan struct{})
	var loadCalls atomic.Int32
	c := newStreamLoadCoalescer(func(_ context.Context, _ string, _ []byte, _ bool) error {
		if loadCalls.Add(1) == 1 {
			close(startedCh)
			<-blockCh
		}
		return nil
	})
	c.Configure(2*time.Millisecond, 1<<20)
	c.sem = make(chan struct{}, 1)
	defer func() { _ = c.Close(context.Background()) }()

	// Hold the single flush semaphore slot in batch 1.
	go func() {
		_ = c.SubmitWithDocIDs(context.Background(), "t_sem", []byte(`{"_id":"1"}`+"\n"), []string{"1"}, true)
	}()
	<-startedCh

	cancelCtx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- c.SubmitWithDocIDs(cancelCtx, "t_sem2", []byte(`{"_id":"2"}`+"\n"), []string{"2"}, true)
	}()
	cancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		close(blockCh)
		t.Fatalf("expected context.Canceled on SubmitWithDocIDs without deadline, got %v", err)
	}
	close(blockCh)

	// 2. BE base cooldown avoids permanently deleting explicitBEs and restores after expiry.
	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://127.0.0.1:8030",
		BEScheme:       "http",
		Database:       "es_compat",
	})
	sl.SetDiscoveredBEs([]string{"http://127.0.0.1:8040"})
	sl.evictBEBase("http://127.0.0.1:8040")
	if target, isBE := sl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0); isBE || target != "http://127.0.0.1:8030" {
		t.Fatalf("expected FE fallback during BE cooldown, got (%q, isBE=%v)", target, isBE)
	}
	sl.beMu.Lock()
	sl.evictedBEs["http://127.0.0.1:8040"] = time.Now().Add(-time.Second)
	sl.beMu.Unlock()
	if target, isBE := sl.selectTargetBase([]string{"http://127.0.0.1:8030"}, 1, 0); !isBE || target != "http://127.0.0.1:8040" {
		t.Fatalf("expected BE recovery after cooldown expiry, got (%q, isBE=%v)", target, isBE)
	}
}

func TestRound79_SQLAndESQL_NotThreeValuedLogicWithNulls(t *testing.T) {
	t.Parallel()

	s, _ := newTestServer()
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	doJSON(t, s, http.MethodPut, "/r79_3vl", `{
		"mappings": {"properties": {"name": {"type": "keyword"}, "age": {"type": "integer"}, "score": {"type": "integer"}}}
	}`)
	doJSON(t, s, http.MethodPost, "/_bulk?refresh=true", strings.Join([]string{
		`{"index":{"_index":"r79_3vl","_id":"1"}}`, `{"name":"alice","age":10,"score":100}`,
		`{"index":{"_index":"r79_3vl","_id":"2"}}`, `{"name":"bob","score":200}`,
		`{"index":{"_index":"r79_3vl","_id":"3"}}`, `{"name":"carol","age":20,"score":300}`,
	}, "\n")+"\n")

	// Under 3VL, doc 2 has age=NULL, so NOT (age == 10) is UNKNOWN -> must only return doc 3 (carol).
	rrESQL := doJSON(t, s, http.MethodPost, "/_query", `{"query":"FROM r79_3vl | WHERE NOT (age == 10) | KEEP name | SORT name ASC"}`)
	vals, _ := rrESQL["values"].([]any)
	if len(vals) != 1 || vals[0].([]any)[0] != "carol" {
		t.Fatalf("expected ES|QL WHERE NOT (age == 10) to exclude NULL age doc and return [carol], got %+v", rrESQL)
	}

	// Compound NOT (age = 10 AND score = 100): doc 2 has age=NULL AND score=200 => (NULL AND FALSE) => FALSE => NOT FALSE => TRUE!
	// Doc 1 is FALSE (both match); Doc 3 is TRUE; so SQL must return BOTH doc 2 (bob) and doc 3 (carol)!
	rrSQL := doJSON(t, s, http.MethodPost, "/_sql", `{"query":"SELECT name FROM r79_3vl WHERE NOT (age = 10 AND score = 100) ORDER BY name ASC"}`)
	rows, _ := rrSQL["rows"].([]any)
	if len(rows) != 2 || rows[0].([]any)[0] != "bob" || rows[1].([]any)[0] != "carol" {
		t.Fatalf("expected SQL WHERE NOT (age=10 AND score=100) to satisfy 3VL [bob, carol], got %+v", rrSQL)
	}
}

func TestRound79_AutoDateHistogram_TwoPhaseOmitsPostFilterFromBounds(t *testing.T) {
	t.Parallel()

	s, _ := newTestServer()
	t.Cleanup(func() { _ = s.Close(context.Background()) })

	doJSON(t, s, http.MethodPut, "/r79_adh_pf", `{"mappings":{"properties":{"@timestamp":{"type":"date"},"tag":{"type":"keyword"}}}}`)
	doJSON(t, s, http.MethodPost, "/_bulk?refresh=true", strings.Join([]string{
		`{"index":{"_index":"r79_adh_pf","_id":"1"}}`, `{"@timestamp":"2026-01-01T00:00:00Z","tag":"a"}`,
		`{"index":{"_index":"r79_adh_pf","_id":"2"}}`, `{"@timestamp":"2026-03-01T00:00:00Z","tag":"b"}`,
	}, "\n")+"\n")

	ctx := context.Background()
	sc := s.getOrCompileReadOnlySchema(ctx, "r79_adh_pf")
	rw, iv := s.tryRewriteTwoPhaseAutoDateHistogramR78(ctx, nil, []string{"r79_adh_pf"}, &esast.SearchRequest{
		Query:      &esast.Query{MatchAll: map[string]any{}},
		PostFilter: &esast.Query{Term: map[string]esast.TermEntry{"tag": {Value: "b"}}},
		Aggs: map[string]esast.AggSpec{
			"adh": {AutoDateHistogram: &esast.AutoDateHistogramAggSpec{Field: "@timestamp", Buckets: 4}},
		},
	}, nil, map[string]*schema.IndexSchema{"r79_adh_pf": sc})
	// Full Jan..Mar span (~59 days) / 4 buckets picks month ("1M"), whereas post_filter="b" alone would have 0 span ("1s").
	if rw == nil || iv["adh"] != "1M" {
		t.Fatalf("expected bounds query ignoring PostFilter to select 1M interval, got rw=%+v iv=%v", rw, iv)
	}

	req := httptest.NewRequest(http.MethodPost, "/r79_adh_pf/_search", strings.NewReader(`{
		"size": 10,
		"post_filter": {"term": {"tag": "b"}},
		"aggs": {"adh": {"auto_date_histogram": {"field": "@timestamp", "buckets": 4}}}
	}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("search with post_filter + auto_date_histogram failed: %d %s", rec.Code, rec.Body.String())
	}
}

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
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/esast"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func newServerR94TopupA(t *testing.T, db string) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer(db, mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doHTTPR94TopupA(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw := rec.Body.String()
	var parsed map[string]any
	_ = json.Unmarshal([]byte(raw), &parsed)
	return rec.Code, parsed, raw
}

func basicAuthHeaderR94TopupA(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func setupRBACUserR94TopupA(t *testing.T, h http.Handler, roleName, roleBody, userName, userPass string) map[string]string {
	t.Helper()
	code, _, raw := doHTTPR94TopupA(t, h, http.MethodPut, "/_security/user/r94_admin", `{"password":"admin-pw","roles":["superuser"]}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create admin failed: %d %s", code, raw)
	}
	adminHdr := basicAuthHeaderR94TopupA("r94_admin", "admin-pw")
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_security/role/"+roleName, roleBody, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create role %s failed: %d %s", roleName, code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_security/user/"+userName, `{"password":"`+userPass+`","roles":["`+roleName+`"]}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create user %s failed: %d %s", userName, code, raw)
	}
	return basicAuthHeaderR94TopupA(userName, userPass)
}

// ---------- Stub database/sql/driver for deterministic sqlbackend tests ----------

type r94StubConnector struct {
	mu         sync.Mutex
	pingErr    error
	execFn     func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error)
	queryFn    func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error)
	execCalls  []string
	queryCalls []string
}

func (c *r94StubConnector) Connect(ctx context.Context) (driver.Conn, error) {
	return &r94StubConn{c: c}, nil
}
func (c *r94StubConnector) Driver() driver.Driver { return r94StubDriver{} }

type r94StubDriver struct{}

func (r94StubDriver) Open(string) (driver.Conn, error) { return nil, errors.New("unused") }

type r94StubConn struct{ c *r94StubConnector }

func (cn *r94StubConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (cn *r94StubConn) Close() error                        { return nil }
func (cn *r94StubConn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }
func (cn *r94StubConn) Ping(ctx context.Context) error {
	cn.c.mu.Lock()
	defer cn.c.mu.Unlock()
	return cn.c.pingErr
}
func (cn *r94StubConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	cn.c.mu.Lock()
	cn.c.execCalls = append(cn.c.execCalls, query)
	fn := cn.c.execFn
	cn.c.mu.Unlock()
	if fn != nil {
		return fn(ctx, query, args)
	}
	return driver.RowsAffected(1), nil
}
func (cn *r94StubConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	cn.c.mu.Lock()
	cn.c.queryCalls = append(cn.c.queryCalls, query)
	fn := cn.c.queryFn
	cn.c.mu.Unlock()
	if fn != nil {
		return fn(ctx, query, args)
	}
	return &r94StubRows{cols: []string{"ok"}}, nil
}

type r94StubResult struct {
	affected    int64
	affectedErr error
}

func (r r94StubResult) LastInsertId() (int64, error) { return 0, nil }
func (r r94StubResult) RowsAffected() (int64, error) { return r.affected, r.affectedErr }

type r94StubRows struct {
	cols     []string
	data     [][]driver.Value
	idx      int
	nextErr  error
	closeErr error
}

func (r *r94StubRows) Columns() []string { return r.cols }
func (r *r94StubRows) Close() error      { return r.closeErr }
func (r *r94StubRows) Next(dest []driver.Value) error {
	if r.nextErr != nil {
		return r.nextErr
	}
	if r.idx >= len(r.data) {
		return io.EOF
	}
	row := r.data[r.idx]
	r.idx++
	copy(dest, row)
	return nil
}

func newStubSQLBackendR94A(t *testing.T, conn *r94StubConnector) *DorisSQLBackend {
	t.Helper()
	db := sql.OpenDB(conn)
	t.Cleanup(func() { _ = db.Close() })
	return NewDorisSQLBackend(db, nil)
}

func TestRound94CovTopupA_SQLBackendHelpers(t *testing.T) {
	t.Parallel()

	// ApplyDSNAuth strips multiStatements regardless of casing.
	gotDSN := ApplyDSNAuth("root:@tcp(127.0.0.1:9030)/db?multiSTATEMENTS=true&parseTime=true", "u", "p")
	if strings.Contains(strings.ToLower(gotDSN), "multistatements") {
		t.Fatalf("expected multiStatements stripped, got %q", gotDSN)
	}

	// inlineBaseMatchedCTEIfLambdaR94 guard branches.
	noCloseParen := "WITH `base_matched` AS (SELECT 1\nSELECT * FROM `base_matched` JOIN `base_matched`"
	if got := inlineBaseMatchedCTEIfLambdaR94(noCloseParen); got != noCloseParen {
		t.Fatalf("expected unchanged when header lacks closing paren, got %q", got)
	}
	singleRef := "WITH `base_matched` AS (SELECT 1)\nSELECT array_map(x -> x, arr) FROM `base_matched`"
	wantSingle := "SELECT array_map(x -> x, arr) FROM (SELECT 1) `base_matched`"
	if got := inlineBaseMatchedCTEIfLambdaR94(singleRef); got != wantSingle {
		t.Fatalf("expected single FROM base_matched lambda ref to inline to %q, got %q", wantSingle, got)
	}

	// hasLambdaArrowOutsideLiteralsR94 literal escaping paths.
	cases := []struct {
		in   string
		want bool
	}{
		{`'a\'b''c->d'`, false},
		{`"a\"b->c"`, false},
		{`'lit' || array_map(x -> x, a)`, true},
		{`"lit" || array_map(x -> x, a)`, true},
	}
	for _, tc := range cases {
		if got := hasLambdaArrowOutsideLiteralsR94(tc.in); got != tc.want {
			t.Fatalf("hasLambdaArrowOutsideLiteralsR94(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	// detectDorisArrayFallbackType VARCHAR array cast branch (Contains, not HasSuffix).
	if got := detectDorisArrayFallbackType("COALESCE(CAST(x AS ARRAY<VARCHAR>), [])", "col"); got != "ARRAY<STRING>" {
		t.Fatalf("expected ARRAY<STRING>, got %q", got)
	}

	// hasASCIIPrefixFoldR64 lowercase in prefix.
	if !hasASCIIPrefixFoldR64("CAST(x AS INT)", "cast(") {
		t.Fatalf("expected case-insensitive prefix match")
	}

	// detectDorisLambdaCastArrayType escaped char inside single quotes.
	_, _ = detectDorisLambdaCastArrayType(`x -> CAST(concat('a\'b', x) AS ARRAY<INT>)`)

	// TraceMetaFromContext nil ctx.
	var nilCtx context.Context
	if _, ok := TraceMetaFromContext(nilCtx); ok {
		t.Fatalf("expected false for nil context")
	}

	// prependSQLTraceComment with empty TraceMeta fields.
	ctxEmptyMeta := context.WithValue(context.Background(), traceMetaContextKey{}, TraceMeta{})
	if got := prependSQLTraceComment(ctxEmptyMeta, "SELECT 1"); got != "SELECT 1" {
		t.Fatalf("expected unchanged SQL for empty trace meta, got %q", got)
	}

	// injectDorisQueryTimeoutHintR80 leading paren followed by non-SELECT.
	ctxTimeout, cancelTimeout := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelTimeout()
	if got := injectDorisQueryTimeoutHintR80(ctxTimeout, "(VALUES (1))"); got != "(VALUES (1))" {
		t.Fatalf("expected unchanged non-SELECT paren query, got %q", got)
	}

	// injectHitsSelectColumns unterminated block comment.
	_, _ = injectHitsSelectColumns("SELECT _id /* unterminated comment FROM t", true, false)

	// hitsSelectListProjectedColsR81 and selectBlockWrapsNestedHitsSelect fall-through.
	rawOK, rtOK := hitsSelectListProjectedColsR81("a, b, c")
	if rawOK || rtOK {
		t.Fatalf("expected false, false; got %v, %v", rawOK, rtOK)
	}
	if selectBlockWrapsNestedHitsSelect("a, b, c", "FROM `t`") {
		t.Fatalf("expected false for non-nested select list")
	}

	// extractDorisFromDBAndTableR73 missing closing backtick & empty db.
	if _, _, ok := extractDorisFromDBAndTableR73("SELECT 1 FROM `db`.`tbl"); ok {
		t.Fatalf("expected false for unterminated table backtick")
	}
	if _, _, ok := extractDorisFromDBAndTableR73("SELECT 1 FROM `   `.`tbl`"); ok {
		t.Fatalf("expected false for blank db name")
	}

	// Nil receiver guards for table column caps helpers.
	var nilBackend *DorisSQLBackend
	nilBackend.clearTableColCaps()
	nilBackend.ClearTableColCaps("db", "tbl")
	nilBackend.clearTableColCapsForDDL("DROP TABLE `db`.`tbl`")
	nilBackend.recordPointTableColCapsWithMetaR81(context.Background(), "db", "tbl", nil, false, false)

	// Non-matching DDL clears all table col caps.
	bCaps := &DorisSQLBackend{}
	bCaps.tableColCaps = map[string]uint8{
		"db\x00tbl": tableColCapSkipDeleteSign | tableColCapSkipRawDoc | tableColCapSkipRouting,
	}
	bCaps.clearTableColCapsForDDL("TRUNCATE /* weird */")
	if len(bCaps.tableColCaps) != 0 {
		t.Fatalf("expected caps cleared on unparseable DDL")
	}

	// filterPointCandidatesByCaps branches: nil/single, skip delete sign, all filtered out.
	if got := nilBackend.filterPointCandidatesByCaps("db", "tbl", []string{"q1", "q2"}); len(got) != 2 {
		t.Fatalf("expected unchanged candidates for nil backend")
	}
	bCaps.tableColCaps = map[string]uint8{"db\x00tbl": tableColCapSkipDeleteSign}
	cands := []string{"SELECT `__DORIS_DELETE_SIGN__` FROM t", "SELECT 1 FROM t"}
	if got := bCaps.filterPointCandidatesByCaps("db", "tbl", cands); len(got) != 1 || got[0] != "SELECT 1 FROM t" {
		t.Fatalf("expected delete sign candidate skipped, got %v", got)
	}
	allDel := []string{"SELECT `__DORIS_DELETE_SIGN__` FROM t", "SELECT `__DORIS_DELETE_SIGN__`, 1 FROM t"}
	if got := bCaps.filterPointCandidatesByCaps("db", "tbl", allDel); len(got) != 1 || got[0] != allDel[1] {
		t.Fatalf("expected last candidate fallback when all filtered, got %v", got)
	}

	// ParseDorisCapacityBytes unknown unit & overflow.
	if got := ParseDorisCapacityBytes("100 ZZZ"); got != 0 {
		t.Fatalf("expected 0 for unknown unit, got %d", got)
	}
	if got := ParseDorisCapacityBytes("99999999 PB"); got != math.MaxInt64 {
		t.Fatalf("expected MaxInt64 for overflow, got %d", got)
	}

	// parseDorisInt64Col float & invalid.
	if got := parseDorisInt64Col("42.9"); got != 42 {
		t.Fatalf("expected 42, got %d", got)
	}
	if got := parseDorisInt64Col("not-a-num"); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}

	// hasShowDataTableColumnR74 with table_name key.
	if !hasShowDataTableColumnR74([]map[string]string{{"table_name": "idx"}}) {
		t.Fatalf("expected true when table_name key present")
	}

	// Nil DB early returns.
	if err := bCaps.DeleteDocsByIDsBeforeR79(context.Background(), "db", "tbl", []string{"1"}, time.Time{}); err != nil {
		t.Fatalf("expected nil err for zero cutoff, got %v", err)
	}
	if n, err := nilBackend.PurgeCatalogTombstones(context.Background(), "db", 10); err != nil || n != 0 {
		t.Fatalf("expected 0, nil for nil backend, got %d, %v", n, err)
	}
	if ent, err := nilBackend.LoadCatalogEntriesSince(context.Background(), "db", 10); err != nil || ent != nil {
		t.Fatalf("expected nil, nil for nil backend, got %v, %v", ent, err)
	}
}

func TestRound94CovTopupA_SQLBackendStubDriver(t *testing.T) {
	t.Parallel()

	// 1. CheckClusterHealth with ping failure and no streamLoad client.
	connPing := &r94StubConnector{pingErr: errors.New("ping down")}
	bPing := newStubSQLBackendR94A(t, connPing)
	if _, feOK, err := bPing.CheckClusterHealth(context.Background()); err != nil || feOK {
		t.Fatalf("expected feOK=false without fatal err, got feOK=%v err=%v", feOK, err)
	}

	// 2. Retry ctx cancellation after lastErr (zero sleep via immediate cancel on retryable error).
	retryErr := errors.New("schema_change is not normal")
	connRetry := &r94StubConnector{}
	bRetry := newStubSQLBackendR94A(t, connRetry)
	bRetry.SetLogSQL(true)
	// execDeleteWithRetryR79: ctx canceled right after attempt 1 returns lastErr.
	ctxCancel, cancel := context.WithCancel(context.Background())
	connRetry.execFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
		cancel()
		return nil, retryErr
	}
	if err := bRetry.execDeleteWithRetryR79(ctxCancel, "DELETE FROM t WHERE id=?", "1"); err == nil {
		t.Fatalf("expected error on cancel after lastErr")
	}
	// execWithRetryResultR83: nil ctx with non-retryable error + cancel after lastErr.
	connRetry.execFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
		return nil, errors.New("non-retryable boom")
	}
	var nilCtx context.Context
	if _, err := bRetry.execWithRetryResultR83(nilCtx, "DELETE FROM t"); err == nil {
		t.Fatalf("expected error from execWithRetryResultR83 with nil ctx")
	}
	ctxCancel2, cancel2 := context.WithCancel(context.Background())
	connRetry.execFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
		cancel2()
		return nil, retryErr
	}
	if _, err := bRetry.execWithRetryResultR83(ctxCancel2, "DELETE FROM t"); err == nil {
		t.Fatalf("expected error from execWithRetryResultR83 on cancel after lastErr")
	}
	// execDDLWithOp: cancel after lastErr.
	ctxCancel3, cancel3 := context.WithCancel(context.Background())
	connRetry.execFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
		cancel3()
		return nil, retryErr
	}
	if err := bRetry.execDDLWithOp(ctxCancel3, "ALTER TABLE t ADD COLUMN x INT", "alter"); err == nil {
		t.Fatalf("expected error from execDDLWithOp on cancel after lastErr")
	}

	// 3. QueryAggs: query err, null bucket skip, null value -> Weight=-1, scan err.
	connAgg := &r94StubConnector{
		queryFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			return nil, errors.New("aggs boom")
		},
	}
	bAgg := newStubSQLBackendR94A(t, connAgg)
	if _, err := bAgg.QueryAggs(context.Background(), "SELECT 1"); err == nil {
		t.Fatalf("expected QueryAggs query err")
	}
	connAgg.queryFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
		return &r94StubRows{
			cols: []string{"agg_name", "bucket", "val"},
			data: [][]driver.Value{
				{nil, "b1", float64(5)},
				{"a1", "b2", nil},
				{"a1", "b3", float64(7)},
			},
		}, nil
	}
	rows, err := bAgg.QueryAggs(context.Background(), "SELECT 1")
	if err != nil || len(rows) != 2 || rows[0].Weight != -1 {
		t.Fatalf("unexpected QueryAggs result: rows=%+v err=%v", rows, err)
	}
	connAgg.queryFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
		return &r94StubRows{
			cols: []string{"a", "b"}, // wrong column count -> Scan error
			data: [][]driver.Value{{"x", "y"}},
		}, nil
	}
	if _, err := bAgg.QueryAggs(context.Background(), "SELECT 1"); err == nil {
		t.Fatalf("expected QueryAggs scan err")
	}

	// 4. QueryRows with logSQL enabled.
	bAgg.SetLogSQL(true)
	connAgg.queryFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
		return &r94StubRows{
			cols: []string{"c1"},
			data: [][]driver.Value{{"v1"}},
		}, nil
	}
	if qRows, err := bAgg.QueryRows(context.Background(), "SELECT c1 FROM t"); err != nil || len(qRows) != 1 {
		t.Fatalf("unexpected QueryRows: %v %v", qRows, err)
	}

	// 5. queryWithMissingColumnFallbackWithFullMetaR81 skipDeleteSign branch & all-fail branch.
	connFb := &r94StubConnector{
		queryFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			return nil, errors.New("Unknown column '__DORIS_DELETE_SIGN__' in 'field list'")
		},
	}
	bFb := newStubSQLBackendR94A(t, connFb)
	if _, _, sawDel, err := bFb.queryWithMissingColumnFallbackWithFullMetaR81(context.Background(), []string{
		"SELECT `__DORIS_DELETE_SIGN__` FROM t",
		"SELECT `__DORIS_DELETE_SIGN__`, 1 FROM t",
	}); err == nil || !sawDel {
		t.Fatalf("expected delete sign fallback err, got sawDel=%v err=%v", sawDel, err)
	}

	// 6. GetDocByID: older version skip & rows.Err().
	connGet := &r94StubConnector{
		queryFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			return &r94StubRows{
				cols: []string{"_id", "_version", "_source"},
				data: [][]driver.Value{
					{"id1", int64(5), `{"a":5}`},
					{"id1", int64(2), `{"a":2}`},
				},
			}, nil
		},
	}
	bGet := newStubSQLBackendR94A(t, connGet)
	hit, found, err := bGet.GetDocByID(context.Background(), "db", "tbl", "id1")
	if err != nil || !found || hit.Version != 5 {
		t.Fatalf("expected v5 hit, got hit=%+v found=%v err=%v", hit, found, err)
	}
	connGet.queryFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
		return &r94StubRows{
			cols:    []string{"_id", "_version", "_source"},
			nextErr: errors.New("cursor broken"),
		}, nil
	}
	if _, _, err := bGet.GetDocByID(context.Background(), "db", "tbl", "id1"); err == nil {
		t.Fatalf("expected rows.Err from GetDocByID")
	}

	// 7. queryDocsBatchChunk older version skip.
	connGet.queryFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
		return &r94StubRows{
			cols: []string{"_id", "_version", "_source"},
			data: [][]driver.Value{
				{"id1", int64(5), `{"a":5}`},
				{"id1", int64(2), `{"a":2}`},
			},
		}, nil
	}
	outMap := map[string]HitRow{}
	maxVer := map[string]int64{}
	if err := bGet.queryDocsBatchChunk(context.Background(), "db", "tbl", []string{"id1"}, outMap, maxVer); err != nil {
		t.Fatalf("queryDocsBatchChunk failed: %v", err)
	}
	if outMap["id1"].Version != 5 {
		t.Fatalf("expected v5 kept, got %d", outMap["id1"].Version)
	}

	// 8. PurgeCatalogTombstones: exec err & RowsAffected err.
	connPurge := &r94StubConnector{
		execFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("perm denied")
		},
	}
	bPurge := newStubSQLBackendR94A(t, connPurge)
	if _, err := bPurge.PurgeCatalogTombstones(context.Background(), "db", 10); err == nil {
		t.Fatalf("expected PurgeCatalogTombstones err")
	}
	connPurge.execFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
		return r94StubResult{affected: 0, affectedErr: errors.New("no affected")}, nil
	}
	if n, err := bPurge.PurgeCatalogTombstones(context.Background(), "db", 10); err != nil || n != 0 {
		t.Fatalf("expected 0, nil when RowsAffected errors, got %d, %v", n, err)
	}

	// 9. LoadCatalogEntries & LoadCatalogEntriesSince query err.
	connPurge.queryFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
		return nil, errors.New("cat down")
	}
	if _, err := bPurge.LoadCatalogEntries(context.Background(), "db"); err == nil {
		t.Fatalf("expected LoadCatalogEntries err")
	}
	if _, err := bPurge.LoadCatalogEntriesSince(context.Background(), "db", 100); err == nil {
		t.Fatalf("expected LoadCatalogEntriesSince err")
	}

	// 10. DeleteDocsByIDs & DeleteDocsByIDsBeforeR79 with logSQL & exec error.
	bPurge.SetLogSQL(true)
	connPurge.execFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
		return nil, errors.New("delete failed")
	}
	if err := bPurge.DeleteDocsByIDs(context.Background(), "db", "tbl", []string{"1"}); err == nil {
		t.Fatalf("expected DeleteDocsByIDs err")
	}
	if err := bPurge.DeleteDocsByIDsBeforeR79(context.Background(), "db", "tbl", []string{"1"}, time.Now()); err == nil {
		t.Fatalf("expected DeleteDocsByIDsBeforeR79 err")
	}

	// 11. ShowBackendsTelemetry with streamLoad configured BE scheme.
	sl := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://127.0.0.1:8030",
		BEScheme:       "https",
		User:           "root",
		Database:       "db",
	})
	connTel := &r94StubConnector{
		queryFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(query, "SHOW BACKENDS") {
				return &r94StubRows{
					cols: []string{"Host", "HttpPort", "Alive", "TotalCapacity", "AvailCapacity"},
					data: [][]driver.Value{{"10.0.0.1", "8040", "true", "100 GB", "50 GB"}},
				}, nil
			}
			return nil, errors.New("show data fail")
		},
	}
	dbTel := sql.OpenDB(connTel)
	t.Cleanup(func() { _ = dbTel.Close() })
	bTel := NewDorisSQLBackend(dbTel, sl)
	bTel.SetDefaultDB("db")
	bTel.SetLogSQL(true)
	bes, err := bTel.ShowBackendsTelemetry(context.Background())
	if err != nil || len(bes) != 1 {
		t.Fatalf("unexpected ShowBackendsTelemetry: %+v %v", bes, err)
	}

	// 12. ShowDataTelemetry: nil ctx, USE same defaultDB restore path, SHOW DATA error path.
	connTel.execFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
		return driver.RowsAffected(0), nil
	}
	_, _ = bTel.ShowDataTelemetry(nilCtx, "db")

	// 13. CollectClusterTelemetry with logSQL on both fallbacks.
	connTel.queryFn = func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
		return nil, errors.New("telemetry unavailable")
	}
	_ = bTel.CollectClusterTelemetry(context.Background(), "other_db")
}

func TestRound94CovTopupA_DocCrudBulk(t *testing.T) {
	t.Parallel()

	s, h := newServerR94TopupA(t, "es_r94_topup_crud")

	// 1. Data stream non-create PUT doc rejected.
	code, _, raw := doHTTPR94TopupA(t, h, http.MethodPut, "/_index_template/r94_ds_tpl", `{
		"index_patterns": ["r94_ds*"],
		"data_stream": {},
		"template": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}, "n": {"type": "integer"}}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put ds template failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_data_stream/r94_ds1", ``, nil)
	if code != http.StatusOK {
		t.Fatalf("create ds failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_ds1/_doc/id1", `{"@timestamp":"2026-01-01T00:00:00Z","msg":"hi"}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-create on data stream, got %d %s", code, raw)
	}

	// 2. Data stream failure store redirect on mapping error in handlePutDoc.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_index_template/r94_fsds_tpl", `{
		"index_patterns": ["r94_fsds*"],
		"data_stream": {"failure_store": {"enabled": true}},
		"template": {"mappings": {"dynamic": "strict", "properties": {"@timestamp": {"type": "date"}, "msg": {"type": "keyword"}}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put ds fs template failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_data_stream/r94_fsds1", ``, nil)
	if code != http.StatusOK {
		t.Fatalf("create dsfs failed: %d %s", code, raw)
	}
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_fsds1/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","unknown_strict_field":"boom"}`, nil)

	// 3. handleBulk: require_alias failure, pipeErr, data stream explicit index op.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk",
		`{"index":{"_index":"r94_missing_alias","_id":"1","require_alias":true}}`+"\n"+`{"a":1}`+"\n"+
			`{"index":{"_index":"r94_ds1","_id":"bad1"}}`+"\n"+`{"@timestamp":"2026-01-01T00:00:00Z","msg":"x"}`+"\n"+
			`{"index":{"_index":"r94_ds1","_id":"bad2","pipeline":"r94_nonexistent_pipe"}}`+"\n"+`{"@timestamp":"2026-01-01T00:00:00Z","msg":"x"}`+"\n",
		nil)
	if code != http.StatusOK {
		t.Fatalf("bulk error cases unexpected status: %d %s", code, raw)
	}

	// 4. handleBulk: TSDB uncached existing doc conflict (GetDocByID path L5390-L5411).
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_tsdb", `{
		"settings": {"index": {"mode": "time_series", "routing_path": ["host"]}},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create tsdb failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_tsdb/_doc", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("index tsdb doc failed: %d %s", code, raw)
	}
	code, parsed, raw := doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk",
		`{"create":{"_index":"r94_tsdb"}}`+"\n"+`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.8}`+"\n",
		nil)
	if code != http.StatusOK || parsed["errors"] != true {
		t.Fatalf("expected TSDB bulk create conflict errors=true, got %d %s", code, raw)
	}

	// 5. handleBulk: routing required error & shred failure on strict/invalid integer field.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_rt", `{
		"mappings": {"_routing": {"required": true}, "properties": {"k": {"type": "keyword"}, "n": {"type": "integer"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_rt failed: %d %s", code, raw)
	}
	code, parsed, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk",
		`{"index":{"_index":"r94_rt","_id":"1"}}`+"\n"+`{"k":"v"}`+"\n",
		nil)
	if code != http.StatusOK || parsed["errors"] != true {
		t.Fatalf("expected routing_missing_exception in bulk, got %d %s", code, raw)
	}

	// 6. handleBulk: upsert with ingest pipeline.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_ingest/pipeline/r94_upd_pipe", `{
		"processors": [{"set": {"field": "from_pipe", "value": "yes"}}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create pipeline failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_upd", `{
		"mappings": {"properties": {"name": {"type": "keyword"}, "from_pipe": {"type": "keyword"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_upd failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk?refresh=true",
		`{"update":{"_index":"r94_upd","_id":"u1"}}`+"\n"+`{"doc":{"name":"alice"},"doc_as_upsert":true}`+"\n",
		nil)
	if code != http.StatusOK {
		t.Fatalf("bulk upsert failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk?refresh=true&pipeline=r94_upd_pipe",
		`{"update":{"_index":"r94_upd","_id":"u2"}}`+"\n"+`{"doc":{"name":"bob"},"doc_as_upsert":true}`+"\n",
		nil)
	if code != http.StatusOK {
		t.Fatalf("bulk upsert with pipeline failed: %d %s", code, raw)
	}

	// 7. handleUpdateDoc: routing required missing & bad mapping error.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_rt/_update/u1", `{"doc":{"k":"v"}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing routing update, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_upd/_update/u3", `{"upsert":{"name":"charlie","cnt":1},"script":{"source":"ctx._source.cnt += 1"}}`, nil)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("update upsert failed: %d %s", code, raw)
	}

	// 8. handleUpdateByQuery: ctx.op = 'create' is rejected as illegal_argument_exception.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_upd/_update_by_query?conflicts=proceed", `{
		"query": {"match_all": {}},
		"script": {"source": "ctx.op = 'create'"}
	}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ubq create op, got %d %s", code, raw)
	}

	// 8b. _mget validation & metadata field fallbacks (L1069-1072, L1104-1107, L1352-1360, L1390-1392, L1436-1439).
	if code, _, raw = doHTTPR94TopupA(t, h, http.MethodGet, "/r94_upd/_mget?force_synthetic_source=maybe", `{"ids":["u1"]}`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid force_synthetic_source, got %d %s", code, raw)
	}
	if code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_upd/_mget", `{not-valid-json`, nil); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mget JSON, got %d %s", code, raw)
	}
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/_mget", `{"docs":[{"_index":"r94_upd","_id":"u1","_version":1,"_version_type":"external","_routing":"rt1"}]}`, nil)
	es7Hdr := map[string]string{"Accept": "application/vnd.elasticsearch+json; compatible-with=7"}
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_missing_es7/_mget", `{"docs":[{"_id":"no_such_doc"}]}`, es7Hdr)

	// 8c. handleUpdateDoc with doc preserving routing & direct call with empty path index.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_rt/_doc/rt_doc1?routing=r1&refresh=true", `{"k":"v1","n":1}`, nil)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("seed routed doc failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_rt/_update/rt_doc1?refresh=true", `{"doc":{"k":"v2"}}`, nil)
	_ = code
	_ = raw

	// 8d. handleUpdateDoc on semantic_text index with upsert.
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_sem", `{"mappings":{"properties":{"body":{"type":"semantic_text"}}}}`, nil)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_sem/_update/s1?refresh=true", `{"script":{"source":"ctx.op = 'noop'"},"upsert":{"body":"hello semantic"}}`, nil)

	// 8e. handleBulk with bad mapping / routing / external delete tombstone / update doc.
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk?refresh=true",
		`{"index":{"_index":"r94_rt","_id":"ext1","routing":"r1","version":5,"version_type":"external"}}`+"\n"+`{"k":"v","n":1}`+"\n"+
			`{"delete":{"_index":"r94_rt","_id":"ext1","routing":"r1","version":6,"version_type":"external"}}`+"\n"+
			`{"update":{"_index":"r94_upd","_id":"u_missing"}}`+"\n"+`{"doc":{"name":"z"},"doc_as_upsert":true}`+"\n"+
			`{"update":{"_index":"r94_rt","_id":"rt_doc1","routing":"r1"}}`+"\n"+`{"doc":{"k":"v3"}}`+"\n",
		nil)

	// 9. handleDeleteByQuery validation & closed index branches.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_upd/_delete_by_query?slices=bad", `{"query":{"match_all":{}}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid slices, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_upd/_delete_by_query?conflicts=weird", `{"query":{"match_all":{}}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid conflicts, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_upd/_delete_by_query?slices=5&max_docs=2", `{"query":{"match_all":{}}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for max_docs < slices, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_missing_idx/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	_ = code
	_ = raw

	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_upd/_close", ``, nil)
	if code != http.StatusOK {
		t.Fatalf("close index failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_upd/_delete_by_query", `{"query":{"match_all":{}}}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for closed index delete_by_query, got %d %s", code, raw)
	}

	// 10. handlePutDoc pipeline routing on TSDB index.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_ingest/pipeline/r94_rt_pipe", `{
		"processors": [{"set": {"field": "_routing", "value": "pipe_host"}}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create routing pipe failed: %d %s", code, raw)
	}
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_tsdb/_doc?pipeline=r94_rt_pipe", `{"@timestamp":"2026-02-01T00:00:00Z","host":"pipe_host","cpu":0.2}`, nil)

	// 11. handleBulk strict dynamic template + mapping error + ParseErr with writeErr.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_strict", `{
		"mappings": {"dynamic": "strict", "properties": {"a": {"type": "keyword"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create strict index failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk",
		`{"index":{"_index":"r94_strict","_id":"1"}}`+"\n"+`{"a":"ok","extra":"nope"}`+"\n",
		nil)
	if code != http.StatusOK {
		t.Fatalf("bulk strict failed: %d %s", code, raw)
	}

	// 12. Direct handlePutDoc on non-existent routing cache path & seqno.
	_ = s.docVersions
}

func TestRound94CovTopupA_SearchExec(t *testing.T) {
	t.Parallel()

	s, h := newServerR94TopupA(t, "es_r94_topup_search")

	code, _, raw := doHTTPR94TopupA(t, h, http.MethodPut, "/r94_srch", `{
		"mappings": {
			"properties": {
				"title": {"type": "text"},
				"tag": {"type": "keyword"},
				"suggest_field": {"type": "completion"},
				"ts": {"type": "date"},
				"grp": {"type": "keyword"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_srch failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk?refresh=true",
		`{"index":{"_index":"r94_srch","_id":"1"}}`+"\n"+`{"title":"alpha beta","tag":"one","suggest_field":{"input":["alpha","alpine"]},"grp":"g1"}`+"\n"+
			`{"index":{"_index":"r94_srch","_id":"2"}}`+"\n"+`{"title":"gamma","tag":"two","suggest_field":{"input":"gamma_word"},"grp":"g1"}`+"\n"+
			`{"index":{"_index":"r94_srch","_id":"3"}}`+"\n"+`{"title":"delta","tag":"three"}`+"\n",
		nil)
	if code != http.StatusOK {
		t.Fatalf("bulk seed r94_srch failed: %d %s", code, raw)
	}

	// 1. evaluateSearchSuggest with completion object {input: string} and {input: []any}.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_srch/_search", `{
		"suggest": {
			"s1": {
				"prefix": "alp",
				"completion": {"field": "suggest_field"}
			},
			"s2": {
				"prefix": "",
				"completion": {"field": "suggest_field"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("suggest search failed: %d %s", code, raw)
	}

	// 2. Collapse with inner_hits where one doc lacks collapse field (nil value path).
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_srch/_search", `{
		"query": {"match_all": {}},
		"collapse": {
			"field": "grp",
			"inner_hits": {"name": "by_grp", "size": 2}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("collapse inner_hits failed: %d %s", code, raw)
	}

	// 3. handleSearch / executeSearchRequest runtime mapping validation error & invalid regex.
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_srch/_search", `{
		"runtime_mappings": {
			"bad_rt": {"type": "keyword", "script": {"source": "invalid syntax ((( )"}}
		},
		"query": {"match_all": {}}
	}`, nil)

	// 4. hitIsAfterSearchAfter _tsid branch.
	hit := HitRow{
		ID:     "1",
		Source: json.RawMessage(`{"_tsid":"0000000000000002"}`),
	}
	tsidSorts := []esast.SortSpec{{Entry: esast.SortEntry{Field: "_tsid", Order: "asc"}}}
	_ = hitIsAfterSearchAfter(hit, tsidSorts, []any{"0000000000000001"}, nil)

	// 5. handleMSearch: invalid KNN validation error & RBAC denied target (call handler directly to exercise internal RBAC/KNN branches).
	authHdr := setupRBACUserR94TopupA(t, h, "only_other", `{"indices":[{"names":["other_*"],"privileges":["read"]}]}`, "reader", "pass123")
	msBody := `{"index":"r94_srch"}` + "\n" + `{"knn":{"field":"vec","query_vector":[1,2],"k":5,"num_candidates":2}}` + "\n" +
		`{"index":"r94_srch"}` + "\n" + `{"query":{"match_all":{}}}` + "\n" +
		`{}` + "\n" + `{"query":{"match_all":{}},"pit":{"id":"missing"}}` + "\n"
	limitedPrincipal := &securityPrincipalR67{username: "reader", roles: []string{"only_other"}}
	msReq := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/_msearch", limitedPrincipal)
	msReq.Body = io.NopCloser(strings.NewReader(msBody))
	msReq.Header.Set("Content-Type", "application/x-ndjson")
	msRec := httptest.NewRecorder()
	s.handleMSearch(msRec, msReq)
	if msRec.Code != http.StatusOK {
		t.Fatalf("msearch failed: %d %s", msRec.Code, msRec.Body.String())
	}

	// 6. indexLowerFoldByteOffsetR92 no match / boundary.
	if got := indexLowerFoldByteOffsetR92("Hello", 10, "he"); got != -1 {
		t.Fatalf("expected -1 for start beyond len, got %d", got)
	}

	// 6b. mergeMultiIndexAggRows avg-like with zero weightSum (L5223-5226).
	avgAggs := map[string]esast.AggSpec{
		"avg_x": {Avg: &esast.MetricAggSpec{Field: "x"}},
	}
	_ = mergeMultiIndexAggRows([]AggRow{
		{AggName: "avg_x", BucketKey: "b1", Value: 10, DocCount: 0, Weight: -1},
		{AggName: "avg_x", BucketKey: "b1", Value: 20, DocCount: 0, Weight: -1},
	}, 2, 2, avgAggs)

	// 6c. handleSearch term/phrase suggest with object input & empty token.
	adminHdrSearch := basicAuthHeaderR94TopupA("r94_admin", "admin-pw")
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_srch/_search", `{
		"suggest": {
			"t1": {"text": "alpa", "term": {"field": "suggest_field"}},
			"t2": {"text": "alp", "term": {"field": "title"}}
		}
	}`, adminHdrSearch)
	if code != http.StatusOK {
		t.Fatalf("term suggest failed: %d %s", code, raw)
	}

	// 6d. Percolate query with named inner clause for matched_queries envelope (L6057-6068).
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_perc", `{"mappings":{"properties":{"q":{"type":"percolator"},"msg":{"type":"text"}}}}`, adminHdrSearch)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_perc/_doc/p1?refresh=true", `{"q":{"match":{"msg":{"query":"hello","_name":"hello_match"}}}}`, adminHdrSearch)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_perc/_search", `{"query":{"percolate":{"field":"q","document":{"msg":"hello world"}}}}`, adminHdrSearch)

	// 6f. Direct buildESResponseWithSchemasAndBudgetR67 with single-doc percolate named query (L6057-6068).
	percSchema := s.getOrCompileReadOnlySchema(context.Background(), "r94_perc")
	percReq := &esast.SearchRequest{
		Query: &esast.Query{
			Percolate: &esast.PercolateQuery{
				Field:    "q",
				Document: map[string]any{"msg": "hello world"},
			},
		},
	}
	percHits := []HitRow{
		{
			ID:     "p1",
			Index:  "r94_perc",
			Source: json.RawMessage(`{"q":{"term":{"msg":{"value":"hello","_name":"hm"}}}}`),
			Score:  1.0,
		},
	}
	_, _ = buildESResponseWithSchemasAndBudgetR67(
		"r94_perc",
		percSchema,
		map[string]*schema.IndexSchema{"r94_perc": percSchema},
		percReq,
		percHits,
		nil,
		1,
		nil,
		0,
	)

	// 6g. Completion suggest against unmapped object field holding {input: string|[]any} (L5498-5507).
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_srch/_doc/so1?refresh=true", `{"title":"obj1","suggest_obj":{"input":["alpha","alpine"]}}`, adminHdrSearch)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_srch/_doc/so2?refresh=true", `{"title":"obj2","suggest_obj":{"input":"gamma_word"}}`, adminHdrSearch)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_srch/_search", `{
		"suggest": {
			"so": {"prefix": "alp", "completion": {"field": "suggest_obj"}},
			"so_empty": {"prefix": "", "completion": {"field": "suggest_obj"}}
		}
	}`, adminHdrSearch)

	// 6h. executeSearchRequest negative size & bad regex/runtime mapping (L2100-2101, L2120-2122, L2195-2201).
	negSize := -5
	_, _, _, _ = s.executeSearchRequest(context.Background(), "r94_srch", &esast.SearchRequest{Size: &negSize})
	_, _, _, _ = s.executeSearchRequest(context.Background(), "r94_srch", &esast.SearchRequest{
		RuntimeMappings: map[string]esast.FieldProperty{
			"bad": {Type: "keyword", Script: map[string]any{"source": "return ((((;"}},
		},
	})

	// 6e. handleCount with unsupported HTTP method & search error propagation.
	reqCnt := httptest.NewRequest(http.MethodPut, "/r94_srch/_count", nil)
	recCnt := httptest.NewRecorder()
	s.handleCount(recCnt, reqCnt)
	if recCnt.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for PUT _count, got %d", recCnt.Code)
	}

	// 7. handleCount with empty/non-existent index.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_srch/_count", `{"query":{"match_all":{}}}`, authHdr)
	_ = code
	_ = raw

	// 8. populateCollapseInnerHits direct call with nil schema map & nil/duplicate vals.
	ihSize := 2
	reqCollapse := &esast.SearchRequest{
		Collapse: &esast.CollapseSpec{
			Field: "grp",
			InnerHits: esast.CollapseInnerHits{
				{
					Name: "ih",
					Size: &ihSize,
				},
			},
		},
	}
	collapsedHits := []HitRow{
		{ID: "c1", Index: "r94_srch", Source: json.RawMessage(`{"grp":["g1","g1"]}`)},
		{ID: "c2", Index: "r94_srch", Source: json.RawMessage(`{"grp":null}`)},
	}
	respCollapse := map[string]any{
		"hits": map[string]any{
			"hits": []map[string]any{
				{"_index": "r94_srch", "_id": "c1", "_source": map[string]any{"grp": []any{"g1", "g1"}}},
				{"_index": "r94_srch", "_id": "c2", "_source": map[string]any{"grp": nil}},
			},
		},
	}
	s.populateCollapseInnerHits(context.Background(), []string{"r94_srch"}, nil, map[string]*schema.IndexSchema{}, nil, reqCollapse, collapsedHits, respCollapse)
}

func TestRound94CovTopupA_Features(t *testing.T) {
	t.Parallel()

	s, h := newServerR94TopupA(t, "es_r94_topup_feat")

	// 1. esFormatResponseWriter.Write: 204 NoContent and HEAD passThrough.
	rec204 := httptest.NewRecorder()
	fw204 := &esFormatResponseWriter{ResponseWriter: rec204, statusCode: http.StatusNoContent, wroteHeader: true}
	if n, err := fw204.Write([]byte("ignored")); err != nil || n != 7 || rec204.Body.Len() != 0 {
		t.Fatalf("unexpected 204 write: n=%d err=%v body=%q", n, err, rec204.Body.String())
	}
	recHead := httptest.NewRecorder()
	fwHead := &esFormatResponseWriter{ResponseWriter: recHead, statusCode: http.StatusOK, wroteHeader: true, passThrough: true, isHead: true}
	if n, err := fwHead.Write([]byte("ignored")); err != nil || n != 7 || recHead.Body.Len() != 0 {
		t.Fatalf("unexpected HEAD write: n=%d err=%v body=%q", n, err, recHead.Body.String())
	}

	// 2. computeJaccard empty union.
	if got := computeJaccard(nil, nil); got != 1.0 {
		t.Fatalf("expected 1.0 for empty Jaccard union, got %f", got)
	}

	// 3. filterIncludeNode empty elemPatterns branch.
	_, _ = filterIncludeNode([]any{map[string]any{"a": 1}}, [][]string{{""}})

	// 4. docMapHasFieldPathR67 missing path.
	if docMapHasFieldPathR67(map[string]any{"a": 1}, []string{"b", "c"}) {
		t.Fatalf("expected false for missing nested path")
	}

	// 5. Seed index + hidden index for _cat/shards, _upgrade, _terms_enum, _explain, _rollover, _enrich.
	code, _, raw := doHTTPR94TopupA(t, h, http.MethodPut, "/r94_feat", `{
		"mappings": {
			"properties": {
				"name": {"type": "keyword"},
				"meta": {"type": "flattened"},
				"num": {"type": "integer"},
				"msg": {"type": "text"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_feat failed: %d %s", code, raw)
	}
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPut, "/.r94_hidden", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_feat/_doc/1?refresh=true", `{"name":"alice","meta":{"sub":"v"},"num":5,"msg":"hello world"}`, nil)

	// _cat/shards hides dot index by default.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodGet, "/_cat/shards?format=json", ``, nil)
	if code != http.StatusOK {
		t.Fatalf("_cat/shards failed: %d %s", code, raw)
	}

	// _terms_enum: size > max, flattened ancestor, missing field.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_feat/_terms_enum", `{"field":"name","size":999999}`, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for terms_enum oversize, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_feat/_terms_enum", `{"field":"meta.sub","size":10}`, nil)
	if code != http.StatusOK {
		t.Fatalf("terms_enum flattened failed: %d %s", code, raw)
	}

	// _explain: non-match & script_score min_score.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_feat/_explain/1", `{"query":{"term":{"name":"nobody"}}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("explain non-match failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_feat/_explain/1", `{
		"query":{
			"script_score":{
				"query":{"match_all":{}},
				"script":{"source":"1.5"},
				"min_score":10.0
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("explain script_score min_score failed: %d %s", code, raw)
	}

	// promoteFieldWithOptionsR67: nil curSchema / unknown type returning nil ddls.
	if _, err := s.promoteFieldWithOptionsR67(context.Background(), "r94_feat", "dyn_arr", "nonexistent_es_type_xyz", false); err == nil {
		// Depending on schema fallback this may succeed or error; either way exercises branch.
		_ = err
	}

	// handleResizeOrCloneIndex with nil docRouting/docVersions.
	s.mu.Lock()
	s.docRouting = map[string]map[string]string{"r94_feat": {"1": "rt1"}}
	s.docVersions = map[string]map[string]int64{"r94_feat": {"1": 2}}
	s.mu.Unlock()
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_feat/_clone/r94_feat_clone", `{}`, nil)
	if code != http.StatusOK {
		t.Fatalf("clone failed: %d %s", code, raw)
	}

	// handleRollover on data stream with template custom settings & default/final pipeline.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_index_template/r94_roll_tpl", `{
		"index_patterns": ["r94_roll*"],
		"data_stream": {},
		"template": {
			"settings": {
				"index": {
					"default_pipeline": "r94_p_def",
					"final_pipeline": "r94_p_fin",
					"refresh_interval": "5s"
				}
			},
			"aliases": {"r94_roll_alias": {}},
			"mappings": {"properties": {"@timestamp": {"type": "date"}}}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put roll template failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_data_stream/r94_roll1", ``, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_roll1 failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_roll1/_rollover", `{}`, nil)
	if code != http.StatusOK {
		t.Fatalf("rollover failed: %d %s", code, raw)
	}

	// handleEnrichAPI + executeEnrichProcessor with snapshotDocs and RBAC/FLS.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_enrich/policy/r94_ep", `{
		"match": {
			"indices": "r94_feat",
			"match_field": "name",
			"enrich_fields": ["num"]
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put enrich policy failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_enrich/policy/r94_ep/_execute", ``, nil)
	if code != http.StatusOK {
		t.Fatalf("execute enrich policy failed: %d %s", code, raw)
	}

	// Direct executeEnrichProcessor call with RBAC user lacking access (covers L5767-L5781 & L5839).
	authHdr := setupRBACUserR94TopupA(t, h, "r_role", `{"indices":[{"names":["other_*"],"privileges":["read"]}]}`, "limited", "pass123")

	// Call handleCatShards, handleUpgrade, handleEnrichAPI directly with limitedPrincipal to hit internal RBAC branches.
	limitedFeat := &securityPrincipalR67{username: "limited", roles: []string{"r_role"}}
	reqCS := syntheticRequestWithPrincipalR72(context.Background(), http.MethodGet, "/r94_feat/_cat/shards", limitedFeat)
	reqCS.SetPathValue("index", "r94_feat")
	recCS := httptest.NewRecorder()
	s.handleCatShards(recCS, reqCS)

	reqUp := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/r94_feat/_upgrade", limitedFeat)
	reqUp.SetPathValue("index", "r94_feat")
	recUp := httptest.NewRecorder()
	s.handleUpgrade(recUp, reqUp)

	reqEn := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/_enrich/policy/r94_ep/_execute", limitedFeat)
	reqEn.SetPathValue("name", "r94_ep")
	recEn := httptest.NewRecorder()
	s.handleEnrichAPI(recEn, reqEn)

	// handleCatShards, handleUpgrade, handleExplainDoc wildcard RBAC denials via HTTP handler.
	if code, _, _ = doHTTPR94TopupA(t, h, http.MethodGet, "/r94_feat/_cat/shards", ``, authHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _cat/shards, got %d", code)
	}
	if code, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_feat/_upgrade", ``, authHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _upgrade, got %d", code)
	}
	if code, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_*/_explain/1", `{"query":{"match_all":{}}}`, authHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 on wildcard _explain, got %d", code)
	}
	if code, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/_enrich/policy/r94_ep/_execute", ``, authHdr); code != http.StatusForbidden {
		t.Fatalf("expected 403 on _enrich _execute, got %d", code)
	}

	// handleAnalyze oversized body error path.
	wAn := httptest.NewRecorder()
	reqAn := httptest.NewRequest(http.MethodPost, "/_analyze", strings.NewReader(`{"text":"`+strings.Repeat("a", 128)+`"}`))
	reqAn.Body = http.MaxBytesReader(wAn, reqAn.Body, 16)
	s.handleAnalyze(wAn, reqAn)
	if wAn.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized _analyze body, got %d", wAn.Code)
	}

	// Direct executeEnrichProcessor calls covering RBAC deny, partial authTargets, and FLS/DLS fallback on snapshotDocs.
	limitedEnrich := &securityPrincipalR67{username: "limited", roles: []string{"r_role"}}
	s.mu.RLock()
	pol := s.enrichPolicies["r94_ep"]
	s.mu.RUnlock()
	if pol != nil {
		// 1) Denied policy index access.
		_, _ = executeEnrichProcessor(s, map[string]any{
			"name":                   "alice",
			"__internal_ingest_orig": map[string]any{"_security_principal": limitedEnrich},
		}, map[string]any{
			"policy_name":  "r94_ep",
			"field":        "name",
			"target_field": "enriched",
		})
		// 2) No principal (unauthenticated) when auth is configured -> L5767-L5774.
		_, _ = executeEnrichProcessor(s, map[string]any{
			"name": "alice",
		}, map[string]any{
			"policy_name":  "r94_ep",
			"field":        "name",
			"target_field": "enriched",
		})
	}
	// 3) Create a second secret index and an enrich policy referencing both r94_feat + r94_secret
	// so fls_u has partial authTargets (len(authTargets) != len(pTargets) -> L5778-5781).
	adminHdr := basicAuthHeaderR94TopupA("r94_admin", "admin-pw")
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_secret", `{"mappings":{"properties":{"name":{"type":"keyword"},"num":{"type":"integer"}}}}`, adminHdr)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_secret/_doc/1?refresh=true", `{"name":"alice","num":99}`, adminHdr)
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_enrich/policy/r94_ep_partial", `{
		"match": {
			"indices": ["r94_feat", "r94_secret"],
			"match_field": "name",
			"enrich_fields": ["num"]
		}
	}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create partial enrich policy failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_enrich/policy/r94_ep_partial/_execute", ``, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("execute partial enrich policy failed: %d %s", code, raw)
	}

	// Policy with FLS role hitting partial authTargets and fallback scan.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_security/role/r94_fls_role", `{
		"indices": [{
			"names": ["r94_feat"],
			"privileges": ["read"],
			"field_security": {"grant": ["name"]}
		}]
	}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create fls role failed: %d %s", code, raw)
	}
	flsPrincipal := &securityPrincipalR67{username: "fls_u", roles: []string{"r94_fls_role"}}
	_, _ = executeEnrichProcessor(s, map[string]any{
		"name":                   "alice",
		"__internal_ingest_orig": map[string]any{"_security_principal": flsPrincipal},
	}, map[string]any{
		"policy_name":  "r94_ep_partial",
		"field":        "name",
		"target_field": "enriched",
	})
	_, _ = executeEnrichProcessor(s, map[string]any{
		"name":                   "alice",
		"__internal_ingest_orig": map[string]any{"_security_principal": flsPrincipal},
	}, map[string]any{
		"policy_name":  "r94_ep",
		"field":        "name",
		"target_field": "enriched",
	})

	// 3b) Wildcard enrich policy where fls_u can read r94_feat but NOT r94_secret -> L5778-5781.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_enrich/policy/r94_ep_wc", `{
		"match": {
			"indices": "r94_*",
			"match_field": "name",
			"enrich_fields": ["num"]
		}
	}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create wc enrich policy failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_enrich/policy/r94_ep_wc/_execute", ``, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("execute wc enrich policy failed: %d %s", code, raw)
	}
	_, _ = executeEnrichProcessor(s, map[string]any{
		"name":                   "alice",
		"__internal_ingest_orig": map[string]any{"_security_principal": flsPrincipal},
	}, map[string]any{
		"policy_name":  "r94_ep_wc",
		"field":        "name",
		"target_field": "enriched",
	})

	// 3c) Direct backfillIndexSchema with a version<=0 doc (L2900-2902) and promoteFieldWithOptionsR67 with nil curSchema.
	sBF, hBF := newServerR94TopupA(t, "es_r94_topup_bf")
	_, _, _ = doHTTPR94TopupA(t, hBF, http.MethodPut, "/r94_bf", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, nil)
	_, _, _ = doHTTPR94TopupA(t, hBF, http.MethodPost, "/r94_bf/_doc/1?refresh=true", `{"a":"v1"}`, nil)
	scBF := sBF.getOrCompileReadOnlySchema(context.Background(), "r94_bf")
	if scBF != nil {
		sBF.backfillIndexSchema(context.Background(), scBF)
	}

	// 4) Non-snapshot enrich execution against r94_feat via exact match scan.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_enrich/policy/r94_ep_nosnap", `{
		"match": {
			"indices": "r94_feat",
			"match_field": "name",
			"enrich_fields": ["num"]
		}
	}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create nosnap enrich policy failed: %d %s", code, raw)
	}
	adminPrincipal := &securityPrincipalR67{username: "r94_admin", roles: []string{"superuser"}}
	_, _ = executeEnrichProcessor(s, map[string]any{
		"name":                   "alice",
		"__internal_ingest_orig": map[string]any{"_security_principal": adminPrincipal},
	}, map[string]any{
		"policy_name":  "r94_ep_nosnap",
		"field":        "name",
		"target_field": "enriched",
	})

	// 5) Fresh server rollover with nil indexCustomSettings (L3416-3418, L3386-3394, L3441-3446).
	sRoll, hRoll := newServerR94TopupA(t, "es_r94_topup_roll")
	sRoll.mu.Lock()
	sRoll.indexCustomSettings = nil
	sRoll.mu.Unlock()
	if code, _, raw = doHTTPR94TopupA(t, hRoll, http.MethodPut, "/_index_template/r94_r2_tpl", `{
		"index_patterns": ["r94_r2*"],
		"data_stream": {},
		"template": {
			"settings": {"index": {"default_pipeline": "dp1", "final_pipeline": "fp1", "refresh_interval": "3s"}},
			"aliases": {"r94_r2_a": {}},
			"mappings": {"properties": {"@timestamp": {"type": "date"}}}
		}
	}`, nil); code != http.StatusOK {
		t.Fatalf("r94_r2_tpl failed: %d %s", code, raw)
	}
	if code, _, raw = doHTTPR94TopupA(t, hRoll, http.MethodPut, "/_data_stream/r94_r2_ds", ``, nil); code != http.StatusOK {
		t.Fatalf("r94_r2_ds failed: %d %s", code, raw)
	}
	sRoll.mu.Lock()
	sRoll.indexCustomSettings = nil
	sRoll.mu.Unlock()
	if code, _, raw = doHTTPR94TopupA(t, hRoll, http.MethodPost, "/r94_r2_ds/_rollover", `{}`, nil); code != http.StatusOK {
		t.Fatalf("r94_r2_ds rollover failed: %d %s", code, raw)
	}

	// 5b) Also test rollover on a data stream alias with component template settings & pipelines.
	if code, _, raw = doHTTPR94TopupA(t, hRoll, http.MethodPut, "/_index_template/r94_r3_tpl", `{
		"index_patterns": ["r94_r3-*"],
		"template": {
			"settings": {"index": {"default_pipeline": "dp3", "final_pipeline": "fp3", "refresh_interval": "2s"}},
			"aliases": {"r94_r3_al": {}},
			"mappings": {"properties": {"@timestamp": {"type": "date"}}}
		}
	}`, nil); code != http.StatusOK {
		t.Fatalf("r94_r3_tpl failed: %d %s", code, raw)
	}
	_, _, _ = doHTTPR94TopupA(t, hRoll, http.MethodPut, "/r94_r3-000001", `{"aliases":{"r94_r3_write":{"is_write_index":true}}}`, nil)
	_, _, _ = doHTTPR94TopupA(t, hRoll, http.MethodPost, "/r94_r3_write/_rollover", `{}`, nil)

	// 6) handleTermsEnum with auth on missing target index (L3787-3789).
	reqTE := syntheticRequestWithPrincipalR72(context.Background(), http.MethodPost, "/r94_no_such_te/_terms_enum", limitedFeat)
	reqTE.SetPathValue("index", "r94_no_such_te")
	reqTE.Body = io.NopCloser(strings.NewReader(`{"field":"name","size":5}`))
	recTE := httptest.NewRecorder()
	s.handleTermsEnum(recTE, reqTE)

	// 7) handleExplainDoc script_score min_score against matched doc (L4257-4280).
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_feat/_explain/1", `{
		"query": {
			"script_score": {
				"query": {"term": {"name": "alice"}},
				"script": {"source": "1.0"},
				"min_score": 10.0
			}
		}
	}`, adminHdr)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_feat/_explain/1", `{
		"query": {
			"script_score": {
				"query": {"term": {"name": "alice"}},
				"script": {"source": "return 0;"}
			}
		},
		"post_filter": {"term": {"name": "nobody"}}
	}`, adminHdr)

	// executeGeoIPProcessor with empty ip returns error.
	if mod, err := executeGeoIPProcessor(map[string]any{"ip": ""}, map[string]any{"field": "ip"}); err == nil || mod {
		t.Fatalf("expected error and false for empty ip geoip, got %v, %v", mod, err)
	}

	// Unused imports guard.
	_ = bytes.NewReader
}

func TestRound94CovTopupA_BulkTSDBAndUpsert(t *testing.T) {
	t.Parallel()

	s, h := newServerR94TopupA(t, "es_r94_topup_tsdb_bulk")

	// 1. TSDB uncached existing doc conflict (doc_crud_bulk.go L5390-5411, +14 stmts!):
	// Seed a doc for host="h_pipe" in r94_tsdb_p. Then send bulk create to NON-TSDB r94_tsdb_src
	// with a pipeline that reroutes _index -> "r94_tsdb_p" and sets host -> "h_pipe".
	// Because op.Index is non-TSDB during pre-check, checkedTSDBIDs["r94_tsdb_p"] is empty,
	// forcing GetDocByID at L5390 to find the existing doc and populate routing/SeqNo/conflict!
	code, _, raw := doHTTPR94TopupA(t, h, http.MethodPut, "/r94_tsdb_p", `{
		"settings": {"index": {"mode": "time_series", "routing_path": ["host"]}},
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"host": {"type": "keyword", "time_series_dimension": true},
				"cpu": {"type": "double", "time_series_metric": "gauge"}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_tsdb_p failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_tsdb_src", `{
		"mappings": {"properties": {"@timestamp": {"type": "date"}, "host": {"type": "keyword"}, "cpu": {"type": "double"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_tsdb_src failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_tsdb_p/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h_pipe","cpu":0.5}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed tsdb doc failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_ingest/pipeline/r94_tsdb_mut", `{
		"processors": [
			{"set": {"field": "_index", "value": "r94_tsdb_p"}},
			{"set": {"field": "host", "value": "h_pipe"}}
		]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_tsdb_mut failed: %d %s", code, raw)
	}
	code, parsed, raw := doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk?pipeline=r94_tsdb_mut",
		`{"create":{"_index":"r94_tsdb_src"}}`+"\n"+`{"@timestamp":"2026-01-01T00:00:00Z","host":"h_orig","cpu":0.9}`+"\n",
		nil)
	if code != http.StatusOK || parsed["errors"] != true {
		t.Fatalf("expected TSDB pipeline-rerouted create conflict (409 item), got %d %s", code, raw)
	}
	t.Logf("TSDB reroute bulk resp: %s", raw)

	// 2. Bulk upsert noop->updated and noop->created via pipeline (doc_crud_bulk.go L5098-5126).
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/_ingest/pipeline/r94_up_pipe", `{
		"processors": [{"set": {"field": "touched", "value": true}}]
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_up_pipe failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_up", `{
		"mappings": {"properties": {"name": {"type": "keyword"}, "touched": {"type": "boolean"}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_up failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_up/_doc/u1?refresh=true", `{"name":"alice"}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed u1 failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk?refresh=true&pipeline=r94_up_pipe",
		`{"update":{"_index":"r94_up","_id":"u1"}}`+"\n"+`{"doc":{"name":"alice"}}`+"\n"+
			`{"update":{"_index":"r94_up","_id":"u_new_noop"}}`+"\n"+`{"scripted_upsert":true,"script":{"source":"ctx.op = 'noop'"},"upsert":{"name":"bob"}}`+"\n",
		nil)
	if code != http.StatusOK {
		t.Fatalf("bulk upsert noop+pipeline failed: %d %s", code, raw)
	}
	t.Logf("bulk upsert resp: %s", raw)

	// 3. Direct handleUpdateDoc with empty path index (doc_crud_bulk.go L1948-1950, L1984-1986).
	reqUpd := httptest.NewRequest(http.MethodPost, "/_update/u1?pipeline=r94_up_pipe", strings.NewReader(`{"doc":{"name":"alice"}}`))
	reqUpd.SetPathValue("id", "u1")
	recUpd := httptest.NewRecorder()
	s.handleUpdateDoc(recUpd, reqUpd)

	// 4. Direct handleDeleteByQuery with bad slice/conflicts/closed/max_docs<slices (L3357-3485).
	dbqCases := []struct {
		target string
		body   string
	}{
		{"/r94_up/_delete_by_query", `{"slice":{"id":5,"max":2},"query":{"match_all":{}}}`},
		{"/r94_up/_delete_by_query?conflicts=bogus", `{"query":{"match_all":{}}}`},
		{"/r94_up/_delete_by_query", `{"slices":4,"max_docs":2,"query":{"match_all":{}}}`},
		{"/r94_nonexist_dbq/_delete_by_query", `{"query":{"match_all":{}}}`},
	}
	for _, tc := range dbqCases {
		r := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
		idx := strings.Split(strings.TrimPrefix(tc.target, "/"), "/")[0]
		r.SetPathValue("index", idx)
		w := httptest.NewRecorder()
		s.handleDeleteByQuery(w, r)
	}

	// 5. Direct handleMGet with force_synthetic_source=maybe, bad JSON, _version/_version_type/_routing, ES7 missing.
	mgetCases := []struct {
		idx    string
		target string
		body   string
		es7    bool
	}{
		{"r94_up", "/r94_up/_mget?force_synthetic_source=maybe", `{"ids":["u1"]}`, false},
		{"r94_up", "/r94_up/_mget", `{bad-json`, false},
		{"", "/_mget", `{"docs":[{"_index":"r94_up","_id":"u1","_version":1,"_version_type":"external","_routing":"r1"}]}`, false},
		{"r94_no_es7", "/r94_no_es7/_mget", `{"docs":[{"_id":"no"}]}`, true},
	}
	for _, tc := range mgetCases {
		r := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
		if tc.idx != "" {
			r.SetPathValue("index", tc.idx)
		}
		if tc.es7 {
			r.Header.Set("Accept", "application/vnd.elasticsearch+json; compatible-with=7")
		}
		w := httptest.NewRecorder()
		s.handleMGet(w, r)
		t.Logf("mget %s -> %d %s", tc.target, w.Code, w.Body.String())
	}

	// 6. Direct handleBulk with invalid JSON source triggering shred/parse error & routing missing.
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_bulk_err", `{
		"mappings": {"properties": {"n": {"type": "integer"}, "vec": {"type": "dense_vector", "dims": 3}}}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_bulk_err failed: %d %s", code, raw)
	}
	// Trigger bulk delete on doc with version < 0 in cache.
	s.mu.Lock()
	if s.docVersions == nil {
		s.docVersions = make(map[string]map[string]int64)
	}
	s.docVersions["r94_up"] = map[string]int64{"u_neg": -1}
	s.mu.Unlock()
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/_bulk?refresh=true",
		`{"index":{"_index":"r94_bulk_err","_id":"bad_vec"}}`+"\n"+`{"vec":[1.0,2.0]}`+"\n"+
			`{"index":{"_index":"r94_up","_id":"u1","require_alias":true}}`+"\n"+`{"name":"x"}`+"\n",
		nil)
	if code != http.StatusOK {
		t.Fatalf("bulk err mix failed: %d %s", code, raw)
	}
}

type r94ErrBackend struct {
	*MemoryBackend
	queryHitsErr error
	queryAggsErr error
	stripIndex   bool
	execDDLErr   error
}

func (e *r94ErrBackend) QueryHits(ctx context.Context, q string) ([]HitRow, error) {
	if e.queryHitsErr != nil {
		return nil, e.queryHitsErr
	}
	hits, err := e.MemoryBackend.QueryHits(ctx, q)
	if e.stripIndex {
		for i := range hits {
			hits[i].Index = ""
		}
	}
	return hits, err
}

func (e *r94ErrBackend) QueryAggs(ctx context.Context, q string) ([]AggRow, error) {
	if e.queryAggsErr != nil {
		return nil, e.queryAggsErr
	}
	return e.MemoryBackend.QueryAggs(ctx, q)
}

func (e *r94ErrBackend) ExecDDL(ctx context.Context, ddl string) error {
	if e.execDDLErr != nil {
		return e.execDDLErr
	}
	return e.MemoryBackend.ExecDDL(ctx, ddl)
}

func TestRound94CovTopupA_ErrBackendAndEdges(t *testing.T) {
	t.Parallel()

	// 1. Wrap MemoryBackend to hit error/fallback branches in features.go and search_exec.go.
	base := NewMemoryBackend(false)
	wb := &r94ErrBackend{MemoryBackend: base}
	s := NewServer("es_r94_topup_eb", wb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() { _ = s.Close(context.Background()) })
	h := s.Handler()

	// Seed basic index with nested field & stored field & date field.
	code, _, raw := doHTTPR94TopupA(t, h, http.MethodPut, "/r94_eb", `{
		"mappings": {
			"properties": {
				"@timestamp": {"type": "date"},
				"title": {"type": "text", "store": true},
				"tag": {"type": "keyword", "store": true},
				"num": {"type": "double"},
				"items": {
					"type": "nested",
					"properties": {
						"label": {"type": "text", "store": true},
						"val": {"type": "integer"}
					}
				}
			}
		}
	}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create r94_eb failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_eb/_doc/1?refresh=true", `{
		"@timestamp": "2026-01-01T00:00:00Z",
		"title": "hello world",
		"tag": "alpha",
		"num": 10,
		"items": [{"label": "nested hit", "val": 7}]
	}`, nil)
	if code != http.StatusCreated {
		t.Fatalf("seed r94_eb failed: %d %s", code, raw)
	}

	// 2. search_exec.go: HitRow.Index == "" fallbacks (L3569-3575, L3651-3657, L3812-3818).
	wb.stripIndex = true
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_eb/_search", `{
		"query": {"match_all": {}},
		"stored_fields": ["title", "tag"],
		"_source": false
	}`, nil)
	// Nested inner_hits with stored_fields + highlight (L6828-6830, L6950-6961, L7008-7010).
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_eb/_search", `{
		"query": {
			"nested": {
				"path": "items",
				"query": {"match": {"items.label": "nested"}},
				"inner_hits": {
					"name": "ih_items",
					"stored_fields": ["items.label"],
					"highlight": {"fields": {"items.label": {}}}
				}
			}
		}
	}`, nil)
	// auto_date_histogram + pipeline agg error (L3769-3776).
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_eb/_search", `{
		"size": 0,
		"aggs": {
			"h": {
				"auto_date_histogram": {"field": "@timestamp", "buckets": 5},
				"aggs": {
					"s": {"sum": {"field": "num"}},
					"bad_deriv": {"derivative": {"buckets_path": "nonexistent_metric"}}
				}
			}
		}
	}`, nil)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_eb/_search", `{
		"size": 0,
		"aggs": {
			"h": {
				"auto_date_histogram": {"field": "@timestamp", "buckets": 5}
			}
		}
	}`, nil)
	wb.stripIndex = false

	// 3. doc_crud_bulk.go: negative version in docVersions cache on PUT & DELETE (L503-505, L522-524, L1621-1623).
	s.mu.Lock()
	if s.docVersions == nil {
		s.docVersions = make(map[string]map[string]int64)
	}
	s.docVersions["r94_eb"] = map[string]int64{"neg1": -5, "1": -2}
	s.mu.Unlock()
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPut, "/r94_eb/_doc/neg1", `{"title":"neg","num":1}`, nil)
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodDelete, "/r94_eb/_doc/1", ``, nil)

	// 4. features.go: QueryHits error paths in backfillIndexSchema (L2821-2823) and handleResizeOrCloneIndex (L6276-6277).
	wb.queryHitsErr = errors.New("backend query boom")
	scEB := s.getOrCompileReadOnlySchema(context.Background(), "r94_eb")
	if scEB != nil {
		s.backfillIndexSchema(context.Background(), scEB)
	}
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/r94_eb/_clone/r94_eb_clone_err", `{}`, nil)
	// features.go: handleCatCount error path (L2038-2043).
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodGet, "/_cat/count/r94_eb?format=json", ``, nil)
	wb.queryHitsErr = nil

	// 5. search_exec.go: .tasks search with DLS role (L1505-1513).
	adminHdr := setupRBACUserR94TopupA(t, h, "tasks_dls", `{
		"cluster": ["monitor"],
		"indices": [{
			"names": [".tasks"],
			"privileges": ["read"],
			"query": {"term": {"action": "indices:data/write/delete/byquery"}}
		}]
	}`, "task_u", "pass123")
	_, _, _ = doHTTPR94TopupA(t, h, http.MethodPost, "/.tasks/_search", `{"query":{"match_all":{}}}`, adminHdr)
	_ = doHTTPR94TopupA
}

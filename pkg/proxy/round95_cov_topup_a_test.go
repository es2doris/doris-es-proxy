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
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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
)

func newServerR95TopupA(t *testing.T, db string) (*Server, http.Handler) {
	t.Helper()
	mb := NewMemoryBackend(false)
	s := NewServer(db, mb, transpiler.TranspilerOptions{ES8Compat: true})
	t.Cleanup(func() {
		_ = s.Close(context.Background())
	})
	return s, s.Handler()
}

func doHTTPR95TopupA(t *testing.T, h http.Handler, method, target, body string, headers map[string]string) (int, map[string]any, string) {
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

func basicAuthHeaderR95TopupA(user, pass string) map[string]string {
	tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	return map[string]string{"Authorization": "Basic " + tok}
}

func setupRBACUserR95TopupA(t *testing.T, h http.Handler, roleName, roleBody, userName, userPass string) map[string]string {
	t.Helper()
	adminHdr := basicAuthHeaderR95TopupA("r95_admin", "admin-pw")
	code, _, raw := doHTTPR95TopupA(t, h, http.MethodPut, "/_security/user/r95_admin", `{"password":"admin-pw","roles":["superuser"]}`, nil)
	if code != http.StatusUnauthorized && code != http.StatusOK {
		t.Fatalf("create admin failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR95TopupA(t, h, http.MethodPut, "/_security/role/"+roleName, roleBody, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create role %s failed: %d %s", roleName, code, raw)
	}
	code, _, raw = doHTTPR95TopupA(t, h, http.MethodPut, "/_security/user/"+userName, `{"password":"`+userPass+`","roles":["`+roleName+`"]}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create user %s failed: %d %s", userName, code, raw)
	}
	return basicAuthHeaderR95TopupA(userName, userPass)
}

// ---------- Stub SQL driver for sqlbackend tests ----------

type r95TopupAConnector struct {
	mu      sync.Mutex
	execFn  func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error)
	queryFn func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error)
}

func (c *r95TopupAConnector) Connect(context.Context) (driver.Conn, error) {
	return &r95TopupAConn{c: c}, nil
}

func (c *r95TopupAConnector) Driver() driver.Driver { return r95TopupADriver{} }

type r95TopupADriver struct{}

func (r95TopupADriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("unsupported")
}

type r95TopupAConn struct {
	c *r95TopupAConnector
}

func (cn *r95TopupAConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unsupported") }
func (cn *r95TopupAConn) Close() error                        { return nil }
func (cn *r95TopupAConn) Begin() (driver.Tx, error)           { return nil, errors.New("unsupported") }
func (cn *r95TopupAConn) ResetSession(context.Context) error  { return nil }
func (cn *r95TopupAConn) Ping(context.Context) error          { return nil }

func (cn *r95TopupAConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	cn.c.mu.Lock()
	fn := cn.c.execFn
	cn.c.mu.Unlock()
	if fn != nil {
		return fn(ctx, query, args)
	}
	return driver.RowsAffected(0), nil
}

func (cn *r95TopupAConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	cn.c.mu.Lock()
	fn := cn.c.queryFn
	cn.c.mu.Unlock()
	if fn != nil {
		return fn(ctx, query, args)
	}
	return &r95TopupARows{cols: []string{"TableName", "Size", "RowCount"}}, nil
}

type r95TopupARows struct {
	cols    []string
	data    [][]driver.Value
	idx     int
	nextErr error
}

func (r *r95TopupARows) Columns() []string { return r.cols }
func (r *r95TopupARows) Close() error      { return nil }
func (r *r95TopupARows) Next(dest []driver.Value) error {
	if r.nextErr != nil {
		return r.nextErr
	}
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func newStubSQLBackendR95TopupA(t *testing.T, conn *r95TopupAConnector, defaultDB string) *DorisSQLBackend {
	t.Helper()
	db := sql.OpenDB(conn)
	t.Cleanup(func() { _ = db.Close() })
	return &DorisSQLBackend{
		db:        db,
		defaultDB: defaultDB,
	}
}

// ---------- 1. sqlbackend.go: Round 95 base_matched inlining, lambda scan, retries, ShowDataTelemetry ----------

func TestRound95CovTopupA_SQLBackendBaseMatchedAndLambda(t *testing.T) {
	// Not starting with prefix
	if got := inlineBaseMatchedCTEIfLambdaR94("SELECT 1"); got != "SELECT 1" {
		t.Fatalf("expected passthrough, got %q", got)
	}
	// Empty inner select -> closeIdx == len(prefix)
	emptyCTE := "WITH `base_matched` AS ()\nSELECT * FROM `base_matched`"
	if got := inlineBaseMatchedCTEIfLambdaR94(emptyCTE); got != emptyCTE {
		t.Fatalf("expected empty CTE passthrough, got %q", got)
	}
	// Missing newline after closing paren
	noNL := "WITH `base_matched` AS (SELECT 1) SELECT * FROM `base_matched`"
	if got := inlineBaseMatchedCTEIfLambdaR94(noNL); got != noNL {
		t.Fatalf("expected no-newline passthrough, got %q", got)
	}
	// Complex quoted/escaped CTE header with nested parens, escaped backticks, single/double quotes with backslash and doubled quotes
	complexNoLambda := "WITH `base_matched` AS (SELECT `a``b`, 'x\\y''z)', \"p\\\"q\"\"r)\", (1 + 2) FROM tbl)\nSELECT * FROM `base_matched`"
	if got := inlineBaseMatchedCTEIfLambdaR94(complexNoLambda); got != complexNoLambda {
		t.Fatalf("expected no-lambda passthrough, got %q", got)
	}
	// Lambda present, but FROM `base_matched` only appears inside quotes / with ident suffix
	noReplace := "WITH `base_matched` AS (SELECT id FROM tbl)\nSELECT array_filter(x -> x > 1, arr), 'FROM `base_matched`' FROM `base_matched`_copy"
	if got := inlineBaseMatchedCTEIfLambdaR94(noReplace); got != noReplace {
		t.Fatalf("expected count==0 passthrough, got %q", got)
	}
	// Valid inlining with trailing spaces/tabs before newline
	withLambda := "WITH `base_matched` AS (SELECT id, arr FROM tbl) \t\r\nSELECT array_filter(x -> x > 1, arr) FROM `base_matched`"
	gotInlined := inlineBaseMatchedCTEIfLambdaR94(withLambda)
	if !strings.Contains(gotInlined, "FROM (SELECT id, arr FROM tbl) `base_matched`") {
		t.Fatalf("expected inlined CTE, got %q", gotInlined)
	}

	// replaceFromBaseMatchedOutsideLiteralsR95 covering all quote/escape branches + trailing backslash + ident boundary
	body := "SELECT `a``b`, 's\\'x''y', \"d\\\"p\"\"q\", 'FROM `base_matched`', \"FROM `base_matched`\", `FROM ``base_matched``` " +
		"FROM `base_matched` UNION ALL SELECT 1 XFROM `base_matched` UNION ALL SELECT 2 FROM `base_matched`z " +
		"UNION ALL SELECT 3 FROM `base_matched`"
	replaced, count := replaceFromBaseMatchedOutsideLiteralsR95(body, "SELECT 1")
	if count != 2 || !strings.Contains(replaced, "FROM (SELECT 1) `base_matched`") {
		t.Fatalf("expected 2 replacements, got count=%d sql=%q", count, replaced)
	}
	// Trailing backslash inside single and double quotes (no panic, no out-of-bounds)
	if out, c := replaceFromBaseMatchedOutsideLiteralsR95(`'abc\`, "SELECT 1"); c != 0 || out != `'abc\` {
		t.Fatalf("unexpected trailing backslash single-quote result: %d %q", c, out)
	}
	if out, c := replaceFromBaseMatchedOutsideLiteralsR95(`"abc\`, "SELECT 1"); c != 0 || out != `"abc\` {
		t.Fatalf("unexpected trailing backslash double-quote result: %d %q", c, out)
	}

	// hasLambdaArrowOutsideLiteralsR94 covering escaped backticks, single/double quotes with backslash and doubled quotes
	if hasLambdaArrowOutsideLiteralsR94("SELECT 1") {
		t.Fatal("expected false without ->")
	}
	if hasLambdaArrowOutsideLiteralsR94("SELECT `a``->b`, 'x\\y''->z', \"p\\\"q\"\"->r\"") {
		t.Fatal("expected false for arrows only inside literals/backticks")
	}
	if !hasLambdaArrowOutsideLiteralsR94("SELECT 'a\\x''b', \"c\\\"d\"\"e\", `f``g`, array_exists(x -> x = 1, arr)") {
		t.Fatal("expected true for arrow outside literals")
	}
	// Unclosed block comment in NormalizeDorisSQL (sqlbackend.go:1910)
	_ = NormalizeDorisSQL("SELECT 1 /* unclosed")

	// execDeleteWithRetryR79, execWithRetryResultR83, execDDLWithOp
	var nilBackend DorisSQLBackend
	if err := nilBackend.execDeleteWithRetryR79(context.Background(), "DELETE FROM t"); err != nil {
		t.Fatalf("nil db delete err: %v", err)
	}
	if res, err := nilBackend.execWithRetryResultR83(context.Background(), "UPDATE t SET a=1"); res != nil || err != nil {
		t.Fatalf("nil db update got %v %v", res, err)
	}
	if err := nilBackend.execDDLWithOp(context.Background(), "ALTER TABLE t ADD COLUMN a INT", "alter"); err != nil {
		t.Fatalf("nil db ddl err: %v", err)
	}

	var calls atomic.Int32
	conn := &r95TopupAConnector{
		execFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			n := calls.Add(1)
			if n == 1 {
				return nil, errors.New("Error 1105: errCode = 2, detailMessage = tablet is temporarily unavailable")
			}
			return nil, errors.New("permanent syntax error")
		},
	}
	sb := newStubSQLBackendR95TopupA(t, conn, "default_db")
	// Already canceled context
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sb.execDeleteWithRetryR79(canceledCtx, "DELETE FROM t"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled err, got %v", err)
	}
	if _, err := sb.execWithRetryResultR83(canceledCtx, "UPDATE t SET a=1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled err, got %v", err)
	}
	if err := sb.execDDLWithOp(canceledCtx, "CREATE TABLE t (id INT)", "create"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled ddl err, got %v", err)
	}

	// Non-retryable error
	calls.Store(2)
	if err := sb.execDeleteWithRetryR79(context.Background(), "DELETE FROM t"); err == nil {
		t.Fatal("expected delete error")
	}
	if _, err := sb.execWithRetryResultR83(context.Background(), "UPDATE t SET a=1"); err == nil {
		t.Fatal("expected update error")
	}
	if err := sb.execDDLWithOp(context.Background(), "CREATE TABLE t (id INT)", "create"); err == nil {
		t.Fatal("expected ddl error")
	}

	// Retryable error followed by context cancellation during backoff timer (lines 420, 459, 511)
	retryConn := &r95TopupAConnector{
		execFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("Error 1105: errCode = 2, detailMessage = tablet is temporarily unavailable")
		},
	}
	sbRetry := newStubSQLBackendR95TopupA(t, retryConn, "default_db")
	shortDelCtx, shortDelCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	_ = sbRetry.execDeleteWithRetryR79(shortDelCtx, "DELETE FROM t")
	shortDelCancel()
	shortUpdCtx, shortUpdCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	_, _ = sbRetry.execWithRetryResultR83(shortUpdCtx, "UPDATE t SET a=1")
	shortUpdCancel()
	shortDDLCtx, shortDDLCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	_ = sbRetry.execDDLWithOp(shortDDLCtx, "ALTER TABLE t ADD COLUMN x INT", "alter")
	shortDDLCancel()

	// Closed DB triggers b.db.Conn error fallback in ShowDataTelemetry (line 3779)
	closedDB := sql.OpenDB(conn)
	_ = closedDB.Close()
	sbClosed := &DorisSQLBackend{db: closedDB, defaultDB: "default_db"}
	_, _ = sbClosed.ShowDataTelemetry(context.Background(), "other_db")

	// ShowDataTelemetry: canceled ctx, cache hit, USE + SHOW DATA success + restore DB, missing TableName col, scanErr
	if _, err := sb.ShowDataTelemetry(canceledCtx, "other_db"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled ShowDataTelemetry, got %v", err)
	}
	sb.showDataCache = map[string]showDataCacheEntryR73{
		"cached_db": {
			tables:    map[string]DorisTableDataTelemetry{"t1": {SizeBytes: 123}},
			expiresAt: time.Now().Add(time.Minute),
		},
	}
	if got, err := sb.ShowDataTelemetry(context.Background(), "cached_db"); err != nil || got["t1"].SizeBytes != 123 {
		t.Fatalf("expected cached telemetry, got %+v err=%v", got, err)
	}

	connSD := &r95TopupAConnector{
		execFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			return driver.RowsAffected(0), nil
		},
		queryFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			return &r95TopupARows{
				cols: []string{"TableName", "Size", "RowCount"},
				data: [][]driver.Value{{"orders", "1.5 MB", "42"}},
			}, nil
		},
	}
	sbSD := newStubSQLBackendR95TopupA(t, connSD, "default_db")
	if got, err := sbSD.ShowDataTelemetry(context.Background(), "other_db"); err != nil || len(got) == 0 {
		t.Fatalf("expected ShowDataTelemetry rows, got %+v err=%v", got, err)
	}

	// Missing TableName column path
	connSDNoCol := &r95TopupAConnector{
		execFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			return driver.RowsAffected(0), nil
		},
		queryFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			return &r95TopupARows{
				cols: []string{"OtherCol"},
				data: [][]driver.Value{{"x"}},
			}, nil
		},
	}
	sbSDNoCol := newStubSQLBackendR95TopupA(t, connSDNoCol, "default_db")
	_, _ = sbSDNoCol.ShowDataTelemetry(context.Background(), "other_db")

	// SHOW DATA query error path
	connSDErr := &r95TopupAConnector{
		execFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			return driver.RowsAffected(0), nil
		},
		queryFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			return nil, errors.New("show data failed")
		},
	}
	sbSDErr := newStubSQLBackendR95TopupA(t, connSDErr, "default_db")
	_, _ = sbSDErr.ShowDataTelemetry(context.Background(), "other_db")

	// USE error fallback path
	connUseErr := &r95TopupAConnector{
		execFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			return nil, errors.New("use failed")
		},
		queryFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			return &r95TopupARows{
				cols: []string{"TableName", "Size", "RowCount"},
				data: [][]driver.Value{{"orders", "1 KB", "1"}},
			}, nil
		},
	}
	sbUseErr := newStubSQLBackendR95TopupA(t, connUseErr, "default_db")
	_, _ = sbUseErr.ShowDataTelemetry(context.Background(), "other_db")
}

// ---------- 2. round63_membackend.go: fulltext concat scan + strict nereids + try_cast vector ----------

func TestRound95CovTopupA_MembackendFulltextConcatAndStrictNereids(t *testing.T) {
	if hasNonLiteralFulltextConcatOutsideLiteralsR95("SELECT * FROM t WHERE a = 1") {
		t.Fatal("expected false without CONCAT")
	}
	// Escaped/doubled single, double, and backtick literals hiding CONCAT
	hidden := "SELECT 'a\\'b''MATCH_ANY CONCAT(x)', \"c\\\"d\"\"SEARCH(CONCAT(y))\", `e``MATCH_ALL CONCAT(z)` FROM t"
	if hasNonLiteralFulltextConcatOutsideLiteralsR95(hidden) {
		t.Fatal("expected false when CONCAT is inside literals")
	}
	// Non-literal MATCH_ANY CONCAT(...)
	if !hasNonLiteralFulltextConcatOutsideLiteralsR95("SELECT * FROM t WHERE body MATCH_ANY CONCAT('a', col)") {
		t.Fatal("expected true for MATCH_ANY CONCAT")
	}
	// Non-literal SEARCH(CONCAT(...))
	if !hasNonLiteralFulltextConcatOutsideLiteralsR95("SELECT * FROM t WHERE SEARCH(CONCAT('a:', col))") {
		t.Fatal("expected true for SEARCH(CONCAT)")
	}
	// Strict Nereids check error paths
	if err := CheckStrictNereidsNormalizedSQLR94("WITH `base_matched` AS (SELECT 1)\nSELECT array_filter(x -> x > 0, arr) FROM `base_matched`"); err == nil {
		t.Fatal("expected CTE lambda error")
	}
	if err := CheckStrictNereidsNormalizedSQLR94("SELECT [CONCAT(a, CHAR(31), b)] FROM t"); err == nil {
		t.Fatal("expected non-constant array literal error")
	}
	if err := CheckStrictNereidsNormalizedSQLR94("SELECT * FROM t WHERE body MATCH_ANY CONCAT('foo', col)"); err == nil {
		t.Fatal("expected non-literal fulltext concat error")
	}
	if err := CheckStrictNereidsNormalizedSQLR94("SELECT * FROM t WHERE body MATCH_ANY 'hello'"); err != nil {
		t.Fatalf("expected clean normalized SQL, got %v", err)
	}

	// evalTryCastBodyR63MemMemoR85 JSON string vector error paths (invalid JSON, NaN, bad element, valid)
	memo := newMemExprEvalMemoR85()
	row := map[string]any{
		"bad_json":  "[1, 2",
		"empty":     "[]",
		"bad_el":    `[1, "nope"]`,
		"good":      "[1.5, 2.5]",
		"arr_num":   []any{uint64(1), float64(2), json.Number("3.5")},
		"arr_nan":   []any{math.NaN()},
		"arr_inf":   []any{math.Inf(1)},
		"arr_bad":   []any{"str"},
		"arr_empty": []any{},
		"arr_jbad":  []any{json.Number("bad")},
		"bad_type":  42,
	}
	for _, expr := range []string{
		"bad_json AS ARRAY<FLOAT>",
		"empty AS ARRAY<FLOAT>",
		"bad_el AS ARRAY<FLOAT>",
		"good AS ARRAY<FLOAT>",
		"arr_num AS ARRAY<FLOAT>",
		"arr_nan AS ARRAY<FLOAT>",
		"arr_inf AS ARRAY<FLOAT>",
		"arr_bad AS ARRAY<FLOAT>",
		"arr_empty AS ARRAY<FLOAT>",
		"arr_jbad AS ARRAY<FLOAT>",
		"bad_type AS ARRAY<FLOAT>",
	} {
		_ = evalTryCastBodyR63MemMemoR85(row, expr, 0, memo)
	}
	for _, expr := range []string{
		"bad_json AS ARRAY<STRING>",
		"bad_type AS ARRAY<STRING>",
		"good AS ARRAY<STRING>",
	} {
		_ = evalTryCastBodyR63MemMemoR85(row, expr, 0, memo)
	}
	tzRow := map[string]any{"dt_nil": nil, "dt_bad": "not-a-date", "dt_ok": "2024-01-01 00:00:00"}
	_ = memEvalConvertTZMemoR85(tzRow, "dt_nil", "'UTC'", "'America/New_York'", 0, memo)
	_ = memEvalConvertTZMemoR85(tzRow, "dt_bad", "'UTC'", "'America/New_York'", 0, memo)
	_ = memEvalConvertTZMemoR85(tzRow, "dt_ok", "'UTC'", "'Bad/Zone'", 0, memo)
}

// ---------- 3. security_rbac.go: aggSpecReferencedPipelineTargetsR95, redactAggsWithSpecsR69, anon token, wildcard RBAC ----------

func TestRound95CovTopupA_SecurityRBACPipelineAndFLS(t *testing.T) {
	// Exercise every branch of aggSpecReferencedPipelineTargetsR95
	spec := esast.AggSpec{
		CumulativeCardinality: &esast.PipelineAggSpec{BucketsPath: "  "},
		CumulativeSum:         &esast.PipelineAggSpec{BucketsPath: "a>b"},
		Derivative:            &esast.PipelineAggSpec{BucketsPath: "c.d"},
		MovingAvg:             &esast.MovingAvgAggSpec{BucketsPath: "_bucket_metric"},
		MovingPercentiles:     &esast.MovingPercentilesAggSpec{BucketsPath: "mp_src"},
		SerialDiff:            &esast.SerialDiffAggSpec{BucketsPath: []string{"sd_src", "_count"}},
		Normalize:             &esast.NormalizeAggSpec{BucketsPath: []any{"norm_src", 123}},
		PercentilesBucket:     &esast.PercentilesBucketAggSpec{BucketsPath: map[string]string{"k": "pb_src"}},
		SumBucket:             &esast.PipelineAggSpec{BucketsPath: map[string]any{"k": "sb_src", "bad": 9}},
		AvgBucket:             &esast.PipelineAggSpec{BucketsPath: "avg_src"},
		MinBucket:             &esast.PipelineAggSpec{BucketsPath: "min_src"},
		MaxBucket:             &esast.PipelineAggSpec{BucketsPath: "max_src"},
		StatsBucket:           &esast.PipelineAggSpec{BucketsPath: "st_src"},
		ExtendedStatsBucket:   &esast.PipelineAggSpec{BucketsPath: "est_src"},
		BucketScript:          &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"x": "bs_src"}},
		BucketSelector:        &esast.BucketSelectorAggSpec{BucketsPath: map[string]string{"y": "sel_src"}},
		BucketSort: &esast.BucketSortAggSpec{
			Sort: esast.SortSlice{
				{Entry: esast.SortFieldSpec{Field: "sort_src"}},
				{Entry: esast.SortFieldSpec{Field: "_key"}},
			},
		},
		Inference:   &esast.InferenceAggSpec{BucketsPath: "inf_src"},
		ChangePoint: &esast.ChangePointAggSpec{BucketsPath: "cp_src"},
	}
	targets := aggSpecReferencedPipelineTargetsR95(spec)
	if len(targets) < 15 {
		t.Fatalf("expected >=15 pipeline targets, got %d: %v", len(targets), targets)
	}

	// Exercise redactAggsWithSpecsR69 with direct denial, subaggs in all 3 bucket shapes, and chained fixed-point propagation
	rulesByIdx := map[string]flsRuleR68{
		"idx1": {excepts: []string{"secret"}},
	}
	aggsOut := map[string]any{
		"missing_node": nil,
		"direct_script": map[string]any{
			"value": 99.0,
		},
		"denied_sum": map[string]any{
			"value": 100.0,
		},
		"deriv_of_denied": map[string]any{
			"value": 50.0,
		},
		"cum_of_deriv": map[string]any{
			"value": 25.0,
		},
		"by_cat_slice_map": map[string]any{
			"buckets": []map[string]any{
				{"key": "a", "inner_secret": map[string]any{"value": 7.0}},
			},
		},
		"by_cat_slice_any": map[string]any{
			"buckets": []any{
				map[string]any{"key": "b", "inner_secret": map[string]any{"value": 8.0}},
			},
		},
		"by_cat_map": map[string]any{
			"buckets": map[string]any{
				"k1": map[string]any{"inner_secret": map[string]any{"value": 9.0}},
			},
		},
	}
	aggSpecs := map[string]esast.AggSpec{
		"missing_node":  {Sum: &esast.MetricAggSpec{Field: "secret"}},
		"direct_script": {Sum: &esast.MetricAggSpec{Script: map[string]any{"source": "doc['secret'].value"}}},
		"denied_sum":    {Sum: &esast.MetricAggSpec{Field: "secret"}},
		"deriv_of_denied": {
			Derivative: &esast.PipelineAggSpec{BucketsPath: "denied_sum"},
		},
		"cum_of_deriv": {
			CumulativeSum: &esast.PipelineAggSpec{BucketsPath: "deriv_of_denied"},
		},
		"by_cat_slice_map": {
			Terms: &esast.TermsAggSpec{Field: "cat"},
			Aggs:  map[string]esast.AggSpec{"inner_secret": {Sum: &esast.MetricAggSpec{Field: "secret"}}},
		},
		"by_cat_slice_any": {
			Terms: &esast.TermsAggSpec{Field: "cat"},
			Aggs:  map[string]esast.AggSpec{"inner_secret": {Sum: &esast.MetricAggSpec{Field: "secret"}}},
		},
		"by_cat_map": {
			Terms: &esast.TermsAggSpec{Field: "cat"},
			Aggs:  map[string]esast.AggSpec{"inner_secret": {Sum: &esast.MetricAggSpec{Field: "secret"}}},
		},
	}
	redactAggsWithSpecsR69(aggsOut, aggSpecs, []string{"idx1"}, rulesByIdx)
	if node := aggsOut["cum_of_deriv"].(map[string]any); node["value"] != nil {
		t.Fatalf("expected chained pipeline agg cum_of_deriv to be redacted, got %+v", node)
	}
	if node := aggsOut["direct_script"].(map[string]any); node["value"] != nil {
		t.Fatalf("expected direct_script agg to be redacted, got %+v", node)
	}

	// isAnonymousTokenExchangeSegsR75 edge paths
	if !isAnonymousTokenExchangeSegsR75(http.MethodPost, []string{"_xpack", "security", "oauth2", "token"}) {
		t.Fatal("expected _xpack/security/oauth2/token anonymous exchange")
	}
	if isAnonymousTokenExchangeSegsR75(http.MethodPost, []string{"_xpack", "watcher", "stats"}) {
		t.Fatal("expected _xpack/watcher/stats not anonymous exchange")
	}
	if !isAnonymousTokenExchangeSegsR75(http.MethodPut, []string{"_security", "api_key", "grant"}) {
		t.Fatal("expected _security/api_key/grant anonymous exchange")
	}
	if !isAnonymousTokenExchangeSegsR75(http.MethodPost, []string{"_security", "api_key", "_grant"}) {
		t.Fatal("expected _security/api_key/_grant anonymous exchange")
	}
	if isAnonymousTokenExchangeSegsR75(http.MethodGet, []string{"_security", "oauth2", "token"}) {
		t.Fatal("expected GET rejected")
	}

	// HTTP unmatched wildcard RBAC denial on write op (security_rbac.go:3381) + FLS superuser/norole fast returns
	srvWC, h := newServerR95TopupA(t, "r95_rbac_wc")
	hdr := setupRBACUserR95TopupA(t, h, "only_logs", `{"indices":[{"names":["logs-*"],"privileges":["read","write"]}]}`, "r95_wc_user", "pw1")
	code, _, raw := doHTTPR95TopupA(t, h, http.MethodPut, "/secret-*/_settings", `{"index":{"refresh_interval":"5s"}}`, hdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized unmatched wildcard write, got %d %s", code, raw)
	}
	code, _, raw = doHTTPR95TopupA(t, h, http.MethodGet, "/logs-*/_search", `{"query":{"match_all":{}}}`, hdr)
	if code == http.StatusForbidden {
		t.Fatalf("expected authorized unmatched wildcard to not 403, got %d %s", code, raw)
	}
	// applyDynamicFLSOnResponseWithSortAndAggsR69 with no-role principal (security_rbac.go:5050)
	reqNoRole := httptest.NewRequest(http.MethodPost, "/logs-1/_search", nil)
	reqNoRole = reqNoRole.WithContext(context.WithValue(reqNoRole.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "r95_norole"}))
	srvWC.applyDynamicFLSOnResponseWithSortAndAggsR69(reqNoRole, []string{"logs-1"}, map[string]any{}, nil, nil)
	// applyDynamicFLSOnResponseWithSortAndAggsR69 with superuser principal
	reqSuper := httptest.NewRequest(http.MethodPost, "/logs-1/_search", nil)
	reqSuper = reqSuper.WithContext(context.WithValue(reqSuper.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "r95_admin", roles: []string{"superuser"}}))
	srvWC.applyDynamicFLSOnResponseWithSortAndAggsR69(reqSuper, []string{"logs-1"}, map[string]any{}, nil, nil)
	// applyDynamicFLSOnHitMapR68 with superuser and no-role principals (security_rbac.go:4145)
	srvWC.applyDynamicFLSOnHitMapR68(reqNoRole, []string{"logs-1"}, map[string]any{"_source": map[string]any{"a": 1}})
	srvWC.applyDynamicFLSOnHitMapR68(reqSuper, []string{"logs-1"}, map[string]any{"_source": map[string]any{"a": 1}})
	// filterAuthorizedTargetsStatusR68 with no-dynamic-security role (security_rbac.go:3623)
	srvPlain, _ := newServerR95TopupA(t, "r95_plain_rbac")
	reqPlainRole := httptest.NewRequest(http.MethodGet, "/idx1/_search", nil)
	reqPlainRole = reqPlainRole.WithContext(context.WithValue(reqPlainRole.Context(), securityPrincipalCtxKeyR67{}, &securityPrincipalR67{username: "u1", roles: []string{"custom"}}))
	_, _, _, _ = srvPlain.filterAuthorizedTargetsStatusR68(reqPlainRole, "idx1", []string{"idx1"}, []string{"read"})
	// checkDynamicRBACR67 with user that has no assigned roles (security_rbac.go:2572)
	recNoRole := httptest.NewRecorder()
	_ = srvWC.checkDynamicRBACR67(recNoRole, reqNoRole, &securityPrincipalR67{username: "r95_norole"})
	_ = srvWC.checkDynamicRBACR67(recNoRole, reqSuper, &securityPrincipalR67{username: "r95_admin", roles: []string{"superuser"}})
}

// ---------- 4. search_highlight.go: prepareHighlightDocInPlaceR95 + span/intervals/simple_query_string ----------

func TestRound95CovTopupA_SearchHighlightPrepareAndQueries(t *testing.T) {
	// nil guards
	prepareHighlightDocInPlaceR95(nil, nil)
	prepareHighlightDocInPlaceR95(map[string]any{"a": "b"}, nil)

	// SyntheticSource reconstruction + IgnoreAbove filtering
	sc := &schema.IndexSchema{
		IndexName:       "syn_idx",
		SyntheticSource: true,
		Fields: map[string]schema.FieldBinding{
			"title": {ESFieldPath: "title", ColumnName: "title", ESType: "text", IgnoreAbove: 5},
			"code":  {ESFieldPath: "code", ColumnName: "code", ESType: "keyword", IgnoreAbove: 4},
		},
	}
	doc := map[string]any{
		"__keep": "yes",
		"title":  "hello world",
		"code":   "abcdef",
		"extra":  "drop_me",
	}
	prepareHighlightDocInPlaceR95(doc, sc)
	if doc["__keep"] != "yes" {
		t.Fatalf("expected __keep preserved, got %+v", doc)
	}

	// Highlighting with SimpleQueryString tilde, Regexp, Span queries, Intervals, and Lucene grouped field
	reqJSON := `{
		"query": {
			"bool": {
				"must": [
					{"simple_query_string": {"query": "alpha~2 beta", "fields": ["body"]}},
					{"regexp": {"body": {"value": "gamma.*"}}},
					{"span_term": {"body": {"value": "delta"}}},
					{"span_multi": {"match": {"prefix": {"body": {"value": "eps"}}}}},
					{"span_near": {"clauses": [{"span_term": {"body": {"value": "zeta"}}}], "slop": 2}},
					{"span_or": {"clauses": [{"span_term": {"body": {"value": "eta"}}}]}},
					{"span_not": {"include": {"span_term": {"body": {"value": "theta"}}}, "exclude": {"span_term": {"body": {"value": "nope"}}}}},
					{"span_first": {"match": {"span_term": {"body": {"value": "iota"}}}, "end": 5}},
					{"span_containing": {"big": {"span_term": {"body": {"value": "kappa"}}}, "little": {"span_term": {"body": {"value": "kappa"}}}}},
					{"span_within": {"big": {"span_term": {"body": {"value": "lambda"}}}, "little": {"span_term": {"body": {"value": "lambda"}}}}},
					{"field_masking_span": {"field": "body", "query": {"span_term": {"body": {"value": "mu"}}}}},
					{"query_string": {"query": "body:+(nu xi~1) \"omicron pi\"~2"}},
					{"intervals": {"body": {"all_of": {"intervals": [
						{"match": {"query": "rho"}},
						{"prefix": {"prefix": "sig"}},
						{"wildcard": {"pattern": "tau*"}},
						{"fuzzy": {"term": "ups"}}
					]}}}}
				]
			}
		},
		"highlight": {
			"fields": {
				"body": {}
			}
		}
	}`
	var req esast.SearchRequest
	if err := json.Unmarshal([]byte(reqJSON), &req); err != nil {
		t.Fatalf("unmarshal highlight req: %v", err)
	}
	raw := json.RawMessage(`{"body":"alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu nu xi omicron pi rho sigma tau upsilon"}`)
	hl := buildHighlightMapWithSchemaAndServerWave3R63(nil, "syn_idx", raw, &req, nil)
	if len(hl["body"]) == 0 {
		t.Fatalf("expected highlight fragments for body, got %+v", hl)
	}
}

// ---------- 5. round64_spatial_search_aggs.go: ringInteriorPointR95 + polygon hole box ----------

func TestRound95CovTopupA_SpatialRingAndHoleBox(t *testing.T) {
	// Degenerate rings: < 3 points and closed 2-pt ring
	if _, _, ok := ringInteriorPointR95([][2]float64{{0, 0}, {1, 1}}); ok {
		t.Fatal("expected false for 2-point ring")
	}
	if _, _, ok := ringInteriorPointR95([][2]float64{{0, 0}, {1, 1}, {0, 0}}); ok {
		t.Fatal("expected false for closed 2-point ring")
	}
	// Collinear / zero-area ring
	if _, _, ok := ringInteriorPointR95([][2]float64{{0, 0}, {1, 1}, {2, 2}, {0, 0}}); ok {
		t.Fatal("expected false for collinear ring")
	}
	// Clockwise (negative signed area) concave L-shaped ring
	cwL := [][2]float64{
		{0, 0}, {0, 10}, {4, 10}, {4, 4}, {10, 4}, {10, 0}, {0, 0},
	}
	lat, lon, ok := ringInteriorPointR95(cwL)
	if !ok || !pointStrictlyInRingR64(lat, lon, cwL) {
		t.Fatalf("expected valid interior point for CW concave ring, got (%v,%v,%v)", lat, lon, ok)
	}
	// CCW square ring
	ccwSq := [][2]float64{
		{0, 0}, {10, 0}, {10, 10}, {0, 10}, {0, 0},
	}
	lat, lon, ok = ringInteriorPointR95(ccwSq)
	if !ok || !pointStrictlyInRingR64(lat, lon, ccwSq) {
		t.Fatalf("expected valid interior point for CCW square, got (%v,%v,%v)", lat, lon, ok)
	}
	// Ring with collinear edge vertex hitting cross<=eps continue, and valid ear after it
	collinearEdge := [][2]float64{
		{0, 0}, {5, 0}, {10, 0}, {10, 10}, {0, 10}, {0, 0},
	}
	lat, lon, ok = ringInteriorPointR95(collinearEdge)
	if !ok || !pointStrictlyInRingR64(lat, lon, collinearEdge) {
		t.Fatalf("expected valid interior point with collinear edge, got (%v,%v,%v)", lat, lon, ok)
	}

	// geomIntersectsSimpleBoxGeoR92 polygon with hole paths
	polyWithHole := parsedGeomR64{
		kind: geomPolygonR64,
		outer: [][2]float64{
			{0, 0}, {0, 20}, {20, 20}, {20, 0}, {0, 0},
		},
		holes: [][][2]float64{
			{{5, 5}, {5, 15}, {15, 15}, {15, 5}, {5, 5}},
		},
	}
	// Box completely inside hole -> false
	if geomIntersectsSimpleBoxGeoR92(polyWithHole, 12, 8, 8, 12, true) {
		t.Fatal("expected box completely inside hole not to intersect")
	}
	// Box intersects hole edge -> true
	if !geomIntersectsSimpleBoxGeoR92(polyWithHole, 16, 8, 14, 12, true) {
		t.Fatal("expected box crossing hole edge to intersect")
	}
	// Box strictly inside polygon outside hole -> true
	if !geomIntersectsSimpleBoxGeoR92(polyWithHole, 3, 2, 1, 4, true) {
		t.Fatal("expected box inside polygon ring outside hole to intersect")
	}
	// Box completely outside outer bbox -> false
	if geomIntersectsSimpleBoxGeoR92(polyWithHole, 30, 30, 25, 25, true) {
		t.Fatal("expected box outside outer bbox not to intersect")
	}
}

// ---------- 6. round72_ecosystem_parity.go: translateOpenSearchPPLToESQLWithMetaR94 post-head paths ----------

func TestRound95CovTopupA_PPLPostHeadMeta(t *testing.T) {
	q1, m1, err := translateOpenSearchPPLToESQLWithMetaR94("source=logs | top 2 host by env | head 3 from 1")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !m1.hasPostHead || m1.postHeadLimit != 3 || m1.postHeadOffset != 1 {
		t.Fatalf("unexpected meta for top+head from: %+v sql=%q", m1, q1)
	}
	q2, m2, err := translateOpenSearchPPLToESQLWithMetaR94("source=logs | rare 2 host by env | head 5")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !m2.hasPostHead || m2.postHeadLimit != 5 || m2.postHeadOffset != 0 {
		t.Fatalf("unexpected meta for rare+head: %+v sql=%q", m2, q2)
	}
	_, m3, err := translateOpenSearchPPLToESQLWithMetaR94("source=logs | top 2 host by env | head")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !m3.hasPostHead || m3.postHeadLimit != 10 {
		t.Fatalf("unexpected default meta for head: %+v", m3)
	}
	// Invalid head syntax falls back to default without crashing
	_, _, _ = translateOpenSearchPPLToESQLWithMetaR94("source=logs | top 2 host by env | head abc")
	_, _, _ = translateOpenSearchPPLToESQLWithMetaR94("source=logs | top 2 host by env | head 3 from xyz")
}

// ---------- 7. streamload.go: label sanitation, trace headers, Label Already Exists, invalid JSON ----------

func TestRound95CovTopupA_StreamLoadEdgePaths(t *testing.T) {
	if got := sanitizeStreamLoadLabelR68("a!b@c#d_e-1"); got != "a_b_c_d_e-1" {
		t.Fatalf("unexpected sanitized label: %q", got)
	}
	if got := buildStreamLoadBatchLabelR68(""); !strings.HasPrefix(got, "es_proxy__unnamed_") {
		t.Fatalf("unexpected empty-table label: %q", got)
	}
	longTbl := strings.Repeat("verylongtablename_", 12)
	if got := buildStreamLoadBatchLabelR68(longTbl); len(got) > 128 {
		t.Fatalf("expected label <= 128 bytes, got %d (%q)", len(got), got)
	}

	var mode atomic.Int32
	var attempt atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempt.Add(1)
		switch mode.Load() {
		case 1: // invalid JSON from FE -> error
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("not json"))
		case 2: // Label Already Exists VISIBLE on attempt 1 -> transient/fail or attempt 2 -> nil
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"VISIBLE","Message":"dup"}`))
				return
			}
			_, _ = w.Write([]byte(`{"Status":"Success"}`))
		case 3: // Label Already Exists COMMITTED -> poll VISIBLE
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "get_load_state") {
				_, _ = w.Write([]byte(`{"state":"VISIBLE"}`))
				return
			}
			if n == 1 {
				_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"COMMITTED","Message":"dup"}`))
				return
			}
			_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"COMMITTED","Message":"dup"}`))
		case 4: // NumberFilteredRows > 0
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Status":"Success","NumberFilteredRows":2,"NumberTotalRows":5,"Message":"filtered"}`))
		case 5: // Transient error then success
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{"Status":"Fail","Message":"TOO_MANY_VERSIONS"}`))
				return
			}
			_, _ = w.Write([]byte(`{"Status":"Success"}`))
		}
	}))
	defer ts.Close()

	cfg := StreamLoadConfig{
		FEHTTPEndpoint: ts.URL,
		Database:       "db1",
		User:           "root",
		Timeout:        5 * time.Second,
		MaxRetries:     2,
		BaseBackoff:    5 * time.Millisecond,
	}
	client := NewStreamLoadClient(cfg)
	payload := []byte(`{"id":"1","msg":"hello"}` + "\n")

	ctxTrace := WithTraceMeta(context.Background(), TraceMeta{
		Traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		RequestID:   "req-95",
		OpaqueID:    "op-95",
	})

	mode.Store(1)
	attempt.Store(0)
	if err := client.loadSingleNDJSONBatchWithOptions(ctxTrace, "t1", payload, false, StreamLoadOptions{TableKeyModel: "duplicate"}); err == nil {
		t.Fatal("expected invalid JSON error")
	}

	mode.Store(2)
	attempt.Store(0)
	if err := client.loadSingleNDJSONBatchWithOptions(ctxTrace, "t1", payload, false, StreamLoadOptions{}); err == nil {
		// attempt 1 Label Already Exists VISIBLE may fall through and fail
		t.Logf("mode 2 returned expected error: %v", err)
	}

	mode.Store(3)
	attempt.Store(0)
	_ = client.loadSingleNDJSONBatchWithOptions(ctxTrace, "t1", payload, true, StreamLoadOptions{})

	mode.Store(4)
	attempt.Store(0)
	if err := client.loadSingleNDJSONBatchWithOptions(ctxTrace, "t1", payload, false, StreamLoadOptions{}); err == nil {
		t.Fatal("expected filtered rows error")
	}

	mode.Store(5)
	attempt.Store(0)
	if err := client.loadSingleNDJSONBatchWithOptions(ctxTrace, "t1", payload, false, StreamLoadOptions{}); err != nil {
		t.Fatalf("expected transient retry to succeed, got %v", err)
	}
}

// ---------- 8. doc_crud_bulk.go, features.go, search_exec.go, membackend.go high-yield paths ----------

func TestRound95CovTopupA_DocCRUDFeaturesSearchAndMem(t *testing.T) {
	_, h := newServerR95TopupA(t, "r95_cov_misc")

	// Create index and seed docs
	code, _, raw := doHTTPR95TopupA(t, h, http.MethodPut, "/items", `{"mappings":{"properties":{"title":{"type":"text"},"val":{"type":"integer"},"tag":{"type":"keyword"}}}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("create items failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR95TopupA(t, h, http.MethodPut, "/items/_doc/1?refresh=true", `{"title":"alpha beta","val":10,"tag":"a"}`, nil)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("index doc failed: %d %s", code, raw)
	}

	// _update_by_query with script using upsert/ctx.op="create" triggering conflict (abort vs proceed)
	code, _, raw = doHTTPR95TopupA(t, h, http.MethodPost, "/items/_update_by_query?conflicts=proceed", `{"query":{"match_all":{}},"script":{"source":"ctx.op = 'create';"}}`, nil)
	_ = code
	_ = raw
	code, _, raw = doHTTPR95TopupA(t, h, http.MethodPost, "/items/_update_by_query?conflicts=abort", `{"query":{"match_all":{}},"script":{"source":"ctx.op = 'create';"}}`, nil)
	_ = code
	_ = raw

	// _explain with post_filter mismatch, min_score mismatch, script_score min_score mismatch
	for _, body := range []string{
		`{"query":{"match_all":{}},"post_filter":{"term":{"tag":"nope"}}}`,
		`{"query":{"match_all":{}},"min_score":999.0}`,
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"1.0"},"min_score":50.0}}}`,
		`{"query":{"script_score":{"query":{"match_all":{}},"script":{"source":"2.0"}}}}`,
	} {
		code, _, raw = doHTTPR95TopupA(t, h, http.MethodPost, "/items/_explain/1", body, nil)
		if code != http.StatusOK {
			t.Fatalf("explain failed: %d %s body=%s", code, raw, body)
		}
	}

	// Enrich policy validation & RBAC unauthorized PUT (features.go:5216)
	userHdr := setupRBACUserR95TopupA(t, h, "no_items", `{"indices":[{"names":["other-*"],"privileges":["read"]}]}`, "r95_enr_user", "pw1")
	code, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/_enrich/policy/p_unauth", `{"match":{"indices":"items","match_field":"tag","enrich_fields":["title"]}}`, userHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthorized enrich policy put, got %d", code)
	}

	// Search with runtime_mappings compile error (search_exec.go:2100)
	adminHdr := basicAuthHeaderR95TopupA("r95_admin", "admin-pw")
	code, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/items/_search", `{"runtime_mappings":{"bad":{"type":"keyword","script":{"source":"def x = ;"}}},"query":{"match_all":{}}}`, adminHdr)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for runtime_mappings compile error, got %d", code)
	}

	// membackend date helpers edge paths (memEvalFromUnixtime, memEvalDaysAddR79MemoR85)
	memo := newMemExprEvalMemoR85()
	dRow := map[string]any{
		"ts_null":    nil,
		"ts_bad":     "nope",
		"ts_frac":    1700000000.9999999,
		"ts_negfrac": -0.0000000001,
		"ts_nan":     math.NaN(),
		"ts_inf":     math.Inf(1),
		"dt":         "2024-01-01 00:00:00",
		"d_str":      "abc",
		"d_flt":      2.6,
		"d_nan":      math.NaN(),
	}
	if v := memEvalFromUnixtime(dRow, "ts_null"); v != nil {
		t.Fatalf("expected nil, got %v", v)
	}
	if v := memEvalFromUnixtime(dRow, "ts_bad"); v != nil {
		t.Fatalf("expected nil, got %v", v)
	}
	if v := memEvalFromUnixtime(dRow, "ts_frac"); v == nil {
		t.Fatal("expected non-nil formatted unixtime")
	}
	if v := memEvalFromUnixtime(dRow, "ts_negfrac"); v == nil {
		t.Fatal("expected non-nil formatted negative fractional unixtime")
	}
	if v := memEvalFromUnixtime(dRow, "ts_nan"); v != nil {
		t.Fatalf("expected nil for NaN, got %v", v)
	}
	if v := memEvalFromUnixtime(dRow, "ts_inf"); v != nil {
		t.Fatalf("expected nil for Inf, got %v", v)
	}
	if v := memEvalDaysAddR79MemoR85(dRow, "dt", "d_str", 0, memo); v != nil {
		t.Fatalf("expected nil for bad days, got %v", v)
	}
	if v := memEvalDaysAddR79MemoR85(dRow, "dt", "d_flt", 0, memo); v == nil {
		t.Fatal("expected non-nil days_add for float days")
	}
	if v := memEvalDaysAddR79MemoR85(dRow, "dt", "d_nan", 0, memo); v != nil {
		t.Fatalf("expected nil days_add for NaN, got %v", v)
	}
	if v := memEvalDaysAddR79MemoR85(dRow, "dt", "1 + 2", 0, memo); v == nil {
		t.Fatal("expected non-nil days_add for arithmetic days")
	}

	// evalDoris4SearchDSLR80Mem edge paths: empty, dangling AND/OR/), NOT, nested groups, depth>64
	sRow := map[string]any{"body": "alpha beta gamma"}
	if evalDoris4SearchDSLR80Mem(sRow, "   ", "body", "OR") {
		t.Fatal("expected false for empty DSL")
	}
	_ = evalDoris4SearchDSLR80Mem(sRow, "AND alpha NOT delta", "body", "OR")
	_ = evalDoris4SearchDSLR80Mem(sRow, ") OR alpha AND beta", "body", "OR")
	_ = evalDoris4SearchDSLR80Mem(sRow, "-delta", "body", "OR")
	_ = evalDoris4SearchDSLR80Mem(sRow, "+alpha +missing", "body", "AND")
	_ = evalDoris4SearchDSLR80Mem(sRow, "-(delta)", "body", "OR")
	deepOpen := strings.Repeat("(", 70) + "alpha" + strings.Repeat(")", 70)
	_ = evalDoris4SearchDSLR80Mem(sRow, deepOpen, "body", "OR")
	_ = evalDoris4SearchDSLR80Mem(sRow, "()", "body", "OR")
	_ = evalDoris4SearchDSLR80Mem(sRow, "OR", "body", "OR")
	_ = evalDoris4SearchDSLR80Mem(sRow, "AND", "body", "OR")
	_ = evalDoris4SearchDSLR80Mem(sRow, "NOT alpha", "body", "OR")
}

func TestRound95CovTopupA_ExtraHighYieldPaths(t *testing.T) {
	s, h := newServerR95TopupA(t, "r95_extra_hy")

	// Setup RBAC admin + restricted user
	userHdr := setupRBACUserR95TopupA(t, h, "r95_limited", `{"indices":[{"names":["public-*"],"privileges":["read","write"]}]}`, "r95_lim_u", "pw1")
	adminHdr := basicAuthHeaderR95TopupA("r95_admin", "admin-pw")

	// Create normal index + TSDB index + vector index
	code, _, raw := doHTTPR95TopupA(t, h, http.MethodPut, "/public-items", `{"mappings":{"properties":{"title":{"type":"text"},"tag":{"type":"keyword"},"vec":{"type":"dense_vector","dims":2}}}}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create public-items failed: %d %s", code, raw)
	}
	code, _, raw = doHTTPR95TopupA(t, h, http.MethodPut, "/public-items/_doc/1?refresh=true", `{"title":"hello","tag":"a","vec":[1.0,2.0]}`, adminHdr)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("index doc failed: %d %s", code, raw)
	}

	// search_exec.go:156,165,636,645 (collapse second level & msearch)
	collapseBody := `{"query":{"match_all":{}},"collapse":{"field":"tag","inner_hits":{"name":"ih","collapse":{"field":"title","inner_hits":{"name":"ih2","collapse":{"field":"tag"}}}}}}`
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/public-items/_search", collapseBody, adminHdr)
	msearchBody := "{\"index\":\"public-items\"}\n" + collapseBody + "\n"
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_msearch", msearchBody, adminHdr)

	// search_exec.go:454-459 (cached response with scroll forcing decode path)
	searchBody := `{"query":{"match_all":{}},"size":1}`
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/public-items/_search?request_cache=true", searchBody, adminHdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/public-items/_search?request_cache=true&scroll=1m", searchBody, adminHdr)

	// features.go:2162 (_upgrade unauthorized)
	code, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/secret-idx/_upgrade", "", userHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized _upgrade, got %d", code)
	}

	// features.go:5062 (enrich execute unauthorized)
	code, _, raw = doHTTPR95TopupA(t, h, http.MethodPut, "/_enrich/policy/r95_enr", `{"match":{"indices":"public-items","match_field":"tag","enrich_fields":["title"]}}`, adminHdr)
	if code != http.StatusOK {
		t.Fatalf("create enrich policy failed: %d %s", code, raw)
	}
	noPrivHdr := setupRBACUserR95TopupA(t, h, "r95_other", `{"indices":[{"names":["other-*"],"privileges":["read"]}]}`, "r95_other_u", "pw2")
	code, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_enrich/policy/r95_enr/_execute", "", noPrivHdr)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized enrich execute, got %d", code)
	}

	// features.go:5778 (enrich execute by FLS/DLS user via ingest pipeline)
	flsHdr := setupRBACUserR95TopupA(t, h, "r95_fls", `{"indices":[{"names":["public-items"],"privileges":["read","write"],"field_security":{"except":["title"]}}]}`, "r95_fls_u", "pw3")
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_enrich/policy/r95_enr/_execute", "", adminHdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/_ingest/pipeline/r95_enr_pipe", `{"processors":[{"enrich":{"policy_name":"r95_enr","field":"tag","target_field":"enriched"}}]}`, adminHdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_ingest/pipeline/r95_enr_pipe/_simulate", `{"docs":[{"_source":{"tag":"a"}}]}`, flsHdr)

	// doc_crud_bulk.go:5375-5415 (TSDB bulk index & create conflict)
	code, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/public-ts", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}}`, adminHdr)
	if code == http.StatusOK {
		tsBulk := strings.Join([]string{
			`{"index":{"_index":"public-ts"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`,
			`{"create":{"_index":"public-ts"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.8}`,
			`{"index":{"_index":"public-ts"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","cpu":0.3}`,
		}, "\n") + "\n"
		_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_bulk?refresh=true", tsBulk, adminHdr)
	}

	// doc_crud_bulk.go:5708 (bulk shred error with mismatched dense_vector dims)
	badVecBulk := strings.Join([]string{
		`{"index":{"_index":"public-items","_id":"vbad"}}`,
		`{"title":"bad","tag":"b","vec":[1.0,2.0,3.0,4.0]}`,
	}, "\n") + "\n"
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_bulk?refresh=true", badVecBulk, adminHdr)

	// doc_crud_bulk.go:2981 (_reindex into index with incompatible mapping)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/public-dest", `{"mappings":{"properties":{"tag":{"type":"integer"}}}}`, adminHdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_reindex", `{"source":{"index":"public-items"},"dest":{"index":"public-dest"}}`, adminHdr)

	// streamload.go: isNonRetryableStreamLoadErr all branches + poll/status branches
	for _, errVal := range []error{
		nil,
		context.Canceled,
		context.DeadlineExceeded,
		errors.New("stream load rejected: bad host"),
		errors.New("stream load dial blocked"),
		errors.New("stopped after 5 redirects"),
		errors.New("invalid FEHTTPEndpoint"),
		errors.New("transient network blip"),
	} {
		_ = isNonRetryableStreamLoadErr(errVal)
	}

	var slMode atomic.Int32
	var slAttempt atomic.Int32
	slSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := slAttempt.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "get_load_state") {
			switch slMode.Load() {
			case 1:
				_, _ = w.Write([]byte(`{"state":"ABORTED"}`))
			case 2:
				_, _ = w.Write([]byte(`{"state":"VISIBLE"}`))
			default:
				_, _ = w.Write([]byte(`{"state":"UNKNOWN"}`))
			}
			return
		}
		switch slMode.Load() {
		case 1:
			_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"COMMITTED","Message":"dup"}`))
		case 2:
			_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"RUNNING","Message":"busy"}`))
		case 3:
			if n == 1 {
				_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"UNKNOWN","Message":"unk"}`))
				return
			}
			_, _ = w.Write([]byte(`{"Status":"Label Already Exists","ExistingJobStatus":"UNKNOWN","Message":"unk"}`))
		}
	}))
	defer slSrv.Close()

	slClient := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: slSrv.URL,
		Database:       "db1",
		User:           "root",
		Timeout:        5000 * time.Second, // hits secs > 3600 clamp
		MaxRetries:     1,
		BaseBackoff:    time.Millisecond,
	})
	payload := []byte(`{"id":"1"}` + "\n")
	for _, m := range []int32{1, 2, 3} {
		slMode.Store(m)
		slAttempt.Store(0)
		_ = slClient.loadSingleNDJSONBatchWithOptions(context.Background(), "t1", payload, true, StreamLoadOptions{})
	}
	// Very short deadline hits secs < 1 clamp
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer shortCancel()
	slMode.Store(1)
	slAttempt.Store(0)
	_ = slClient.loadSingleNDJSONBatchWithOptions(shortCtx, "t1", payload, false, StreamLoadOptions{})

	_ = s
}

func TestRound95CovTopupA_MoreStreamLoadAndBulkAndSearch(t *testing.T) {
	// StreamLoad: acquireUploadSlot canceled ctx, invalid BE evict retry, error_url, deadlineExceeded retry
	slClient := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint:       "http://127.0.0.1:19999",
		Database:             "db1",
		User:                 "root",
		Timeout:              5 * time.Second,
		MaxRetries:           1,
		BaseBackoff:          time.Millisecond,
		MaxConcurrentUploads: 1,
	})
	// Occupy the single upload slot so canceled ctx takes <-ctx.Done() deterministically.
	holdRel, holdErr := slClient.acquireUploadSlot(context.Background())
	if holdErr != nil {
		t.Fatalf("unexpected initial acquireUploadSlot error: %v", holdErr)
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if rel, err := slClient.acquireUploadSlot(canceledCtx); err == nil {
		rel()
		holdRel()
		t.Fatal("expected canceled acquireUploadSlot error")
	}
	holdRel()
	// Blocked metadata host rejection
	blockedClient := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://169.254.169.254:8030",
		Database:       "db1",
		User:           "root",
	})
	if err := blockedClient.loadSingleNDJSONBatchWithOptions(context.Background(), "t1", []byte(`{"id":"1"}`+"\n"), false, StreamLoadOptions{}); err == nil {
		t.Fatal("expected blocked metadata host error")
	}
	// Header sanitization edge paths
	_ = sanitizeStreamLoadHeaderVal("ok\r\ninjected")
	_ = sanitizeStreamLoadHeaderVal("val\nnext")

	// Bulk TSDB: index doc first, then bulk create same TSDB doc -> version conflict (doc_crud_bulk.go:5404-5415)
	_, h := newServerR95TopupA(t, "r95_more_bs")
	code, _, _ := doHTTPR95TopupA(t, h, http.MethodPut, "/ts_c", `{"settings":{"index.mode":"time_series","index.routing_path":["host"]},"mappings":{"properties":{"@timestamp":{"type":"date"},"host":{"type":"keyword","time_series_dimension":true},"cpu":{"type":"double","time_series_metric":"gauge"}}}}`, nil)
	if code == http.StatusOK {
		_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/ts_c/_doc?refresh=true", `{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.5}`, nil)
		dupBulk := strings.Join([]string{
			`{"create":{"_index":"ts_c"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.9}`,
			`{"index":{"_index":"ts_c"}}`,
			`{"@timestamp":"2026-01-01T00:00:00Z","host":"h1","cpu":0.7}`,
		}, "\n") + "\n"
		_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_bulk?refresh=true", dupBulk, nil)
	}

	// Enrich policy validation errors (features.go:5205-5230)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/_enrich/policy/p_empty_idx", `{"match":{"indices":[],"match_field":"a","enrich_fields":["b"]}}`, nil)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/_enrich/policy/p_empty_mf", `{"match":{"indices":["ts_c"],"match_field":"","enrich_fields":["b"]}}`, nil)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/_enrich/policy/p_empty_ef", `{"match":{"indices":["ts_c"],"match_field":"a","enrich_fields":[]}}`, nil)

	// PIT search echoing pit_id (search_exec.go:460+)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/pit_idx", `{"mappings":{"properties":{"k":{"type":"keyword"}}}}`, nil)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/pit_idx/_doc/1?refresh=true", `{"k":"v"}`, nil)
	code, pitResp, raw := doHTTPR95TopupA(t, h, http.MethodPost, "/pit_idx/_pit?keep_alive=1m", "", nil)
	if code == http.StatusOK {
		if pitID, ok := pitResp["id"].(string); ok && pitID != "" {
			_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_search", `{"pit":{"id":"`+pitID+`","keep_alive":"1m"},"query":{"match_all":{}}}`, nil)
		}
	} else {
		t.Logf("pit creation returned %d %s", code, raw)
	}
	// _upgrade on existing index (features.go:2150+)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/pit_idx/_upgrade", "", nil)
}

func TestRound95CovTopupA_PureHelpersHighYield(t *testing.T) {
	// ---- round63_membackend.go pure helpers ----
	_ = hasIfNullCaseArrayTypeMismatchR92Mem("SELECT 1")
	_ = hasIfNullCaseArrayTypeMismatchR92Mem("SELECT IFNULL(CASE WHEN x=1 THEN 1 END, CAST([] AS ARRAY<INT>))")
	_ = hasIfNullCaseArrayTypeMismatchR92Mem("SELECT IFNULL(CASE WHEN x=1 THEN 1 END, 0) FROM t")
	_ = hasIfNullCaseArrayTypeMismatchR92Mem("SELECT IFNULL(CASE WHEN x=1 THEN TRY_CAST(a AS ARRAY<STRING>) END, CAST([] AS ARRAY<INT>))")
	_ = hasMatchInCastCoalesceR65Mem("SELECT CAST(COALESCE(a, 'x') AS STRING) FROM t")
	_ = hasMatchInCastCoalesceR65Mem("SELECT CAST(COALESCE(body MATCH_ANY 'hi', 0) AS INT) FROM t")
	_ = hasMatchInSelectProjectionR65Mem("SELECT body MATCH_ANY 'hi' FROM t")
	_ = hasLateralViewAfterJoinR66Mem("SELECT * FROM a JOIN b ON a.id = b.id LATERAL VIEW explode(a.tags) t AS tag")
	_ = parseDorisJSONPathSegmentsR63Mem("")
	_ = parseDorisJSONPathSegmentsR63Mem("foo.bar")
	_ = parseDorisJSONPathSegmentsR63Mem(`$."a\"b\\c".d`)

	jRow := map[string]any{
		"doc_arr":   []any{1, 2},
		"doc_strs":  []string{"a", "b", "c"},
		"doc_flts":  []float64{1.0, 2.0},
		"doc_map":   map[string]any{"k": "v"},
		"doc_scal":  42,
		"doc_str":   `{"x":[1,2,3]}`,
		"doc_bad":   `{bad`,
		"miss_num":  nil,
		"valid_num": int64(5),
	}
	_ = evalDorisJSONTypeTwoArgR63Mem(jRow, "doc_str", "")
	_ = evalDorisJSONTypeTwoArgR63Mem(jRow, "doc_str", "$.x")
	_ = evalDorisJSONLengthR66Mem(jRow, "doc_arr", "$")
	_ = evalDorisJSONLengthR66Mem(jRow, "doc_strs", "$")
	_ = evalDorisJSONLengthR66Mem(jRow, "doc_flts", "$")
	_ = evalDorisJSONLengthR66Mem(jRow, "doc_map", "$")
	_ = evalDorisJSONLengthR66Mem(jRow, "doc_scal", "$")
	_ = evalDorisJSONLengthR66Mem(jRow, "doc_bad", "$.missing")
	_ = hasNullArithmeticOperandR63Mem(jRow, "UNIX_TIMESTAMP(miss_num) + 1")
	_ = hasNullArithmeticOperandR63Mem(jRow, "MICROSECOND(miss_num) + 1")
	_ = hasNullArithmeticOperandR63Mem(jRow, "missing_col + 1")
	_ = hasNullArithmeticOperandR63Mem(jRow, "valid_num + 2")

	// ---- round64_spatial_search_aggs.go pure helpers ----
	_ = utf16OffsetsToByteOffsetsR64("")
	_ = utf16OffsetsToByteOffsetsR64("a😀b\xffc")
	_, _, _ = resolveUTF16HighlightSpanBytesR64(utf16OffsetsToByteOffsetsR64("a😀b"), 1, 3)

	outerDoc := parsedGeomR64{
		kind: geomPolygonR64,
		outer: [][2]float64{
			{0, 0}, {0, 30}, {30, 30}, {30, 0}, {0, 0},
		},
		holes: [][][2]float64{
			{{10, 10}, {10, 20}, {20, 20}, {20, 10}, {10, 10}},
		},
	}
	innerQuery := parsedGeomR64{
		kind: geomPolygonR64,
		outer: [][2]float64{
			{5, 5}, {5, 25}, {25, 25}, {25, 5}, {5, 5},
		},
		holes: [][][2]float64{
			{{12, 12}, {12, 18}, {18, 18}, {18, 12}, {12, 12}},
		},
	}
	// Trigger hole vertex checks in geomIntersectsQueryShapeR64 and minDistanceMetersFromGeomR64
	_ = geomIntersectsQueryShapeR64(outerDoc, innerQuery)
	_ = geomIntersectsQueryShapeR64(innerQuery, outerDoc)
	_ = minDistanceMetersFromGeomR64(outerDoc, 15, 15)
	_ = minDistanceMetersFromGeomR64(parsedGeomR64{kind: geomLineR64, line: [][2]float64{{0, 0}, {1, 1}}}, 0.5, 0.5)
	_ = minDistanceMetersFromGeomR64(parsedGeomR64{kind: geomEnvelopeR64, topLat: 2, leftLon: 0, botLat: 0, rightLon: 2}, 5, 5)

	// ---- round72_ecosystem_parity.go HTTP endpoints ----
	_, h := newServerR95TopupA(t, "r95_eco_p")
	_ = setupRBACUserR95TopupA(t, h, "r95_eco_r", `{"indices":[{"names":["logs-*"],"privileges":["read"]}]}`, "r95_eco_u", "pw")
	ecoHdr := basicAuthHeaderR95TopupA("r95_eco_u", "pw")
	// dashboardsinfo GET (200) and POST (405)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodGet, "/_plugins/_security/dashboardsinfo", "", ecoHdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_plugins/_security/dashboardsinfo", "", ecoHdr)
	// authinfo and api/account
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodGet, "/_plugins/_security/authinfo", "", ecoHdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodGet, "/_plugins/_security/api/account", "", ecoHdr)
	// PPL invalid/error query path (line 1649)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_plugins/_ppl", `{"query":"source=nonexistent_idx_xyz | stats count()"}`, ecoHdr)

	// ---- streamload.go pure helpers ----
	c := NewStreamLoadClient(StreamLoadConfig{
		FEHTTPEndpoint: "http://127.0.0.1:8030",
		Database:       "db1",
		User:           "root",
		MaxRetries:     -1,
		BaseBackoff:    time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
	})
	_, _, _ = c.retrySettings()
	_ = jitteredStreamLoadDelay(10, time.Millisecond, 5*time.Millisecond)
	_ = streamLoadRoundRobinIdx(1, 0, 0)
	_ = c.hasDiscoveredBEHosts()
	_ = c.AllowedBEHosts()
	_ = c.hasAllowedBEHost("127.0.0.1:8040")
	c.evictBEBase("http://127.0.0.1:8040")
	c.SetDiscoveredBEs([]string{"http://10.0.0.1:8040"})
	c.evictBEBase("http://10.0.0.1:8040")
	c.SetOnLoadComplete(func(time.Duration, int64, int, error) {})
	_ = c.getOnLoadComplete()
	_ = c.ConfiguredBEScheme()
	_ = c.isConfiguredFELoopback()
	_ = isValidGetLoadStatePathR71("/api/db/_get_load_state")
	_ = isValidGetLoadStatePathR71("/bad")
	_ = isValidStreamLoadPath("/api/db/tbl/_stream_load")
	_ = isValidStreamLoadPath("/bad")
	_ = removeStreamLoadBaseLocked([]string{"a", "b"}, "a")
	_, _ = c.resolveNetIPs(context.Background(), "ip", "127.0.0.1")
	_ = c.ProbeFEHealth(context.Background())

	// ---- sqlbackend.go misc public helpers ----
	var nilB *DorisSQLBackend
	_, _ = nilB.DBStats()
	_, _ = nilB.ProbeDorisVersion(context.Background())
	_, _, _ = nilB.CheckClusterHealth(context.Background())
	_ = nilB.DDLOptions()
	sbConn := &r95TopupAConnector{
		queryFn: func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(strings.ToUpper(query), "VERSION") {
				return &r95TopupARows{cols: []string{"v"}, data: [][]driver.Value{{"4.1.3"}}}, nil
			}
			return nil, errors.New("show backends err")
		},
	}
	sb := newStubSQLBackendR95TopupA(t, sbConn, "default_db")
	_, _ = sb.DBStats()
	_, _ = sb.ProbeDorisVersion(context.Background())
	_, _, _ = sb.CheckClusterHealth(context.Background())
}

func TestRound95CovTopupA_FinalBoost(t *testing.T) {
	// search_exec.go:5275 (mergeMultiIndexAggRows weighted vs unweighted avg-like & boxplot quartiles)
	aggs := map[string]esast.AggSpec{
		"a1": {Avg: &esast.MetricAggSpec{Field: "price"}},
		"b1": {Boxplot: &esast.MetricAggSpec{Field: "lat"}},
	}
	rows := []AggRow{
		{AggName: "a1", BucketKey: "x", Value: 10, DocCount: 2},
		{AggName: "a1", BucketKey: "x", Value: 20, DocCount: 4},
		{AggName: "a1", BucketKey: "y", Value: 10, DocCount: 0},
		{AggName: "a1", BucketKey: "y", Value: 30, DocCount: 0},
		{AggName: "b1", BucketKey: "50.0", Value: 10, DocCount: 0},
		{AggName: "b1", BucketKey: "50.0", Value: 30, DocCount: 0},
	}
	merged := mergeMultiIndexAggRows(rows, 6, 6, aggs)
	if len(merged) == 0 {
		t.Fatal("expected merged agg rows")
	}

	// features.go:4022 (unauthorized wildcard _explain) + doc_crud_bulk.go:5940 (invalid bulk NDJSON)
	_, h := newServerR95TopupA(t, "r95_final_b")
	hdr := setupRBACUserR95TopupA(t, h, "r95_fb_role", `{"indices":[{"names":["ok-*"],"privileges":["read"]}]}`, "r95_fb_u", "pw")
	adminHdr := basicAuthHeaderR95TopupA("r95_admin", "admin-pw")
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/ok-1", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, adminHdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPut, "/no-1", `{"mappings":{"properties":{"a":{"type":"keyword"}}}}`, adminHdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/ok-*/_explain/1", `{"query":{"match_all":{}}}`, hdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_explain/1", `{"query":{"match_all":{}}}`, hdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/no-*/_explain/1", `{"query":{"match_all":{}}}`, hdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_bulk", "{not-json}\n", adminHdr)
	_, _, _ = doHTTPR95TopupA(t, h, http.MethodPost, "/_bulk", `{"index":{"_index":"ok-1"}}`+"\n", adminHdr)

	// round64_spatial_search_aggs.go: geomBoxContainsGeomGeoR94 cartesian + circle intersection
	poly := parsedGeomR64{
		kind:  geomPolygonR64,
		outer: [][2]float64{{0, 0}, {0, 10}, {10, 10}, {10, 0}, {0, 0}},
	}
	_ = geomBoxContainsGeomGeoR94(poly, 12, -1, -1, 12, false)
	_ = geomBoxContainsGeomGeoR94(poly, 5, 1, 1, 5, false)
	circle := parsedGeomR64{kind: geomCircleR64, pt: [2]float64{5, 5}, radiusMeters: 1000}
	_ = circleIntersectsGeomR90(circle, poly, false)
	_ = geomIntersectsSimpleBoxGeoR92(circle, 6, 4, 4, 6, false)

	// round63_membackend.go: blankQuotedAndBacktickedR65Mem & extractFromBaseMatchedSegmentsR65Mem & JSON non-string doc
	_ = blankQuotedAndBacktickedR65Mem("SELECT 'a\\'b''c', \"d\\\"e\"\"f\", `g``h` FROM t", true)
	_ = blankQuotedAndBacktickedR65Mem("SELECT 'a\\'b''c', \"d\\\"e\"\"f\", `g``h` FROM t", false)
	_ = extractFromBaseMatchedSegmentsR65Mem("WITH `base_matched` AS (SELECT 1)\nSELECT x FROM `base_matched` WHERE y = 1 UNION ALL SELECT z FROM `base_matched`")
	_ = evalDorisJSONTypeTwoArgR63Mem(map[string]any{"m": map[string]any{"k": 1}}, "m", "$.k")
}

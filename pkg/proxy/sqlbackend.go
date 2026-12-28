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
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/go-sql-driver/mysql"
)

func stripRawDSNMultiStatements(dsn string) string {
	qIdx := strings.IndexByte(dsn, '?')
	if qIdx < 0 {
		return dsn
	}
	base := dsn[:qIdx]
	rawQuery := dsn[qIdx+1:]
	var kept []string
	for _, part := range strings.Split(rawQuery, "&") {
		if part == "" {
			continue
		}
		k, _, _ := strings.Cut(part, "=")
		if strings.EqualFold(strings.TrimSpace(k), "multiStatements") {
			continue
		}
		kept = append(kept, part)
	}
	if len(kept) == 0 {
		return base
	}
	return base + "?" + strings.Join(kept, "&")
}

func sanitizeAndEscapeDorisIdent(ident string) string {
	return schema.EscapeDorisBacktickIdent(schema.SanitizeDorisIdentifier(ident))
}

func escapeDorisDBIdent(db string) string {
	return schema.EscapeDorisDatabaseIdent(db)
}

// ApplyDSNAuth injects `user` and `password` into a go-sql-driver/mysql DSN when the DSN does
// not already specify an explicit password (or contains an unexpanded `$(DORIS_PASSWORD)` placeholder),
// and unconditionally strips `multiStatements=true` to prevent stacked-query execution.
func ApplyDSNAuth(dsn, user, password string) string {
	if strings.TrimSpace(dsn) == "" {
		return dsn
	}
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return stripRawDSNMultiStatements(dsn)
	}
	cfg.MultiStatements = false
	cfg.InterpolateParams = true
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = 120 * time.Second
	}
	if cfg.WriteTimeout == 0 {
		cfg.WriteTimeout = 120 * time.Second
	}
	if user != "" && (cfg.User == "" || cfg.User == "root") {
		cfg.User = user
	}
	if password != "" && (cfg.Passwd == "" || cfg.Passwd == "$(DORIS_PASSWORD)") {
		cfg.Passwd = password
	}
	if cfg.Params == nil {
		cfg.Params = make(map[string]string, 1)
	}
	for k := range cfg.Params {
		if strings.EqualFold(k, "multiStatements") {
			delete(cfg.Params, k)
		}
	}
	if _, hasTZ := cfg.Params["time_zone"]; !hasTZ {
		cfg.Params["time_zone"] = "'+00:00'"
	}
	return cfg.FormatDSN()
}

// DorisSQLBackend implements `DorisBackend` over a pooled `*sql.DB` (MySQL wire protocol :9030)
// for DDL, point queries, and search/aggregation SQL, paired with `StreamLoadClient` (:8030/:8040)
// for high-throughput `/_bulk` and single-document writes.
const (
	tableColCapSkipRawDoc uint8 = 1 << iota
	tableColCapSkipRouting
	tableColCapSkipDeleteSign
)

type showDataCacheEntryR73 struct {
	tables    map[string]DorisTableDataTelemetry
	expiresAt time.Time
}

type DorisSQLBackend struct {
	db                  *sql.DB
	streamLoad          *StreamLoadClient
	logSQL              atomic.Bool
	ddlOptsMu           sync.RWMutex
	ddlOpts             schema.DorisDDLOptions
	defaultDB           string
	sqlMetricsMu        sync.RWMutex
	sqlMetricsRecorder  func(op string, dur time.Duration, err error)
	alwaysProjectRawDoc atomic.Bool
	conditionalRawDoc   atomic.Bool
	tableColCapsMu      sync.RWMutex
	tableColCaps        map[string]uint8
	showDataMu          sync.RWMutex
	showDataCache       map[string]showDataCacheEntryR73
	showDataSF          sfGroupR67
}

var (
	_ IncrementalCatalogBackend = (*DorisSQLBackend)(nil)
	_ CatalogTombstonePurger    = (*DorisSQLBackend)(nil)
	_ VersionProbeBackend       = (*DorisSQLBackend)(nil)
	_ ClusterHealthBackend      = (*DorisSQLBackend)(nil)
	_ DBStatsBackend            = (*DorisSQLBackend)(nil)
)

func NewDorisSQLBackend(db *sql.DB, streamLoad *StreamLoadClient) *DorisSQLBackend {
	if db != nil {
		db.SetMaxOpenConns(64)
		db.SetMaxIdleConns(16)
		db.SetConnMaxIdleTime(2 * time.Minute)
		db.SetConnMaxLifetime(5 * time.Minute)
	}
	return &DorisSQLBackend{
		db:         db,
		streamLoad: streamLoad,
	}
}

type pointLookupMultiRowDedupKeyR83 struct{}

// WithPointLookupMultiRowDedup instructs point lookups to order by `_version`
// so multi-row tables (AUTO PARTITION UNIQUE KEY or per-index DUPLICATE KEY) always return the latest version.
func WithPointLookupMultiRowDedup(ctx context.Context, enabled bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, pointLookupMultiRowDedupKeyR83{}, enabled)
}

func pointLookupMultiRowDedupFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(pointLookupMultiRowDedupKeyR83{}).(bool)
	return v
}

// SetDefaultDB records the default database for pooled connections so ShowDataTelemetry restores it after USE <db>.
func (b *DorisSQLBackend) SetDefaultDB(db string) {
	if b == nil {
		return
	}
	b.ddlOptsMu.Lock()
	b.defaultDB = strings.TrimSpace(db)
	b.ddlOptsMu.Unlock()
}

func (b *DorisSQLBackend) defaultDBName() string {
	if b == nil {
		return ""
	}
	b.ddlOptsMu.RLock()
	defer b.ddlOptsMu.RUnlock()
	return b.defaultDB
}

// SetDDLOptions configures cluster replication and table DDL properties used when
// provisioning internal tables (such as `_es_catalog`).
func (b *DorisSQLBackend) SetDDLOptions(opts schema.DorisDDLOptions) {
	if b == nil {
		return
	}
	b.ddlOptsMu.Lock()
	b.ddlOpts = opts
	b.ddlOptsMu.Unlock()
}

// SetSQLMetricsRecorder configures a callback invoked with operation name, duration,
// and error for Doris SQL executions.
func (b *DorisSQLBackend) SetSQLMetricsRecorder(fn func(op string, dur time.Duration, err error)) {
	if b == nil {
		return
	}
	b.sqlMetricsMu.Lock()
	b.sqlMetricsRecorder = fn
	b.sqlMetricsMu.Unlock()
}

func (b *DorisSQLBackend) recordSQLOp(op string, start time.Time, err error) {
	if b == nil {
		return
	}
	b.sqlMetricsMu.RLock()
	fn := b.sqlMetricsRecorder
	b.sqlMetricsMu.RUnlock()
	if fn != nil {
		fn(op, time.Since(start), err)
	}
}

// SetStreamLoadMetricsRecorder wires a completion callback onto the underlying StreamLoadClient.
func (b *DorisSQLBackend) SetStreamLoadMetricsRecorder(fn func(dur time.Duration, bytes int64, retries int, err error)) bool {
	if b == nil || b.streamLoad == nil {
		return false
	}
	b.streamLoad.SetOnLoadComplete(fn)
	return true
}

// SetAlwaysProjectRawDoc forces QueryHits to always project CAST(`_doc` AS STRING) AS `_raw_doc`
// when no per-request context override is set.
func (b *DorisSQLBackend) SetAlwaysProjectRawDoc(always bool) {
	if b == nil {
		return
	}
	b.alwaysProjectRawDoc.Store(always)
}

// SetConditionalRawDocProjection enables skipping CAST(`_doc` AS STRING) AS `_raw_doc`
// in QueryHits unless needed by the SQL query or requested via WithRawDocProjection(ctx, true).
func (b *DorisSQLBackend) SetConditionalRawDocProjection(enabled bool) {
	if b == nil {
		return
	}
	b.conditionalRawDoc.Store(enabled)
}

type rawDocProjectionCtxKeyR68 struct{}

// WithRawDocProjection attaches an explicit `_raw_doc` projection preference to ctx for QueryHits.
func WithRawDocProjection(ctx context.Context, include bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, rawDocProjectionCtxKeyR68{}, include)
}

// WithSkipRawDocProjection attaches a hint on ctx to skip projecting CAST(`_doc` AS STRING) AS `_raw_doc`
// in QueryHits (e.g. for standard stored-`_source` indices).
func WithSkipRawDocProjection(ctx context.Context, skip bool) context.Context {
	return WithRawDocProjection(ctx, !skip)
}

func rawDocProjectionFromContext(ctx context.Context) (include bool, set bool) {
	if ctx == nil {
		return false, false
	}
	v, ok := ctx.Value(rawDocProjectionCtxKeyR68{}).(bool)
	return v, ok
}

func queryHitsNeedsRawDocProjection(querySQL string) bool {
	return strings.Contains(querySQL, "`_raw_doc`") || strings.Contains(querySQL, "`_doc`")
}

// DDLOptions returns a snapshot of configured cluster DDL options.
func (b *DorisSQLBackend) DDLOptions() schema.DorisDDLOptions {
	if b == nil {
		return schema.DorisDDLOptions{}
	}
	b.ddlOptsMu.RLock()
	opts := b.ddlOpts
	b.ddlOptsMu.RUnlock()
	return opts
}

// DBStats exposes database/sql connection pool metrics for /_prometheus.
func (b *DorisSQLBackend) DBStats() (sql.DBStats, bool) {
	if b == nil || b.db == nil {
		return sql.DBStats{}, false
	}
	return b.db.Stats(), true
}

// ProbeDorisVersion queries the connected Apache Doris FE SQL version string via `SELECT VERSION()`.
func (b *DorisSQLBackend) ProbeDorisVersion(ctx context.Context) (string, error) {
	if b == nil || b.db == nil {
		return "", nil
	}
	var ver sql.NullString
	if err := b.db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&ver); err != nil {
		return "", err
	}
	return strings.TrimSpace(ver.String), nil
}

// CheckClusterHealth verifies both Doris BE liveness (via `SHOW BACKENDS`) and FE HTTP
// reachability (via StreamLoadClient /api/health when configured).
func (b *DorisSQLBackend) CheckClusterHealth(ctx context.Context) (int, bool, error) {
	if b == nil || b.db == nil {
		return 0, false, nil
	}
	nodes, err := b.ShowBackendsTelemetry(ctx)
	if err != nil {
		return 0, false, err
	}
	aliveBEs := 0
	for _, n := range nodes {
		if n.Alive {
			aliveBEs++
		}
	}
	feHTTPOK := true
	if b.streamLoad != nil && strings.TrimSpace(b.streamLoad.cfg.FEHTTPEndpoint) != "" {
		feHTTPOK = b.streamLoad.ProbeFEHealth(ctx)
	} else if err := b.Ping(ctx); err != nil {
		feHTTPOK = false
	}
	return aliveBEs, feHTTPOK, nil
}

func (b *DorisSQLBackend) Ping(ctx context.Context) error {
	if b.db == nil {
		return nil
	}
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return b.db.PingContext(pingCtx)
}

func (b *DorisSQLBackend) SetLogSQL(enabled bool) {
	b.logSQL.Store(enabled)
}

func isDorisSchemaChangeRetryableError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "schema_change") ||
		strings.Contains(msg, "schema change") ||
		strings.Contains(msg, "is not normal") ||
		strings.Contains(msg, "doing schema change") ||
		strings.Contains(msg, "cannot do schema change") ||
		strings.Contains(msg, "alter job") ||
		strings.Contains(msg, "being altered") ||
		strings.Contains(msg, "altering") ||
		strings.Contains(msg, "state is rollup") ||
		strings.Contains(msg, "tablet state is") ||
		strings.Contains(msg, "table state is") ||
		strings.Contains(msg, "metadata is busy") ||
		strings.Contains(msg, "not normal") ||
		strings.Contains(msg, "schema change is running") ||
		strings.Contains(msg, "unfinished alter") ||
		strings.Contains(msg, "waiting for")
}

func isDorisDeleteRetryableErrorR79(err error) bool {
	if isDorisSchemaChangeRetryableError(err) {
		return true
	}
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "-235") ||
		strings.Contains(msg, "too_many_versions") ||
		strings.Contains(msg, "too many versions") ||
		strings.Contains(msg, "txn_conflict") ||
		strings.Contains(msg, "transaction conflict") ||
		strings.Contains(msg, "tablet_not_found") ||
		strings.Contains(msg, "tablet not found") ||
		strings.Contains(msg, "mem_limit_exceeded") ||
		strings.Contains(msg, "memory limit exceeded") ||
		strings.Contains(msg, "publish timeout")
}

func (b *DorisSQLBackend) execDeleteWithRetryR79(ctx context.Context, q string, args ...any) error {
	if b.db == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error
	_, hasDeadline := ctx.Deadline()
	const fallbackMaxAttempts = 8
	for attempt := 0; hasDeadline || attempt < fallbackMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return lastErr
			}
			return err
		}
		execQ := prependSQLTraceComment(ctx, injectDorisQueryTimeoutHintR80(ctx, q))
		_, err := b.db.ExecContext(ctx, execQ, args...) // #nosec G701 -- callers sanitize identifiers and bind parameterized placeholders
		if err == nil {
			return nil
		}
		lastErr = err
		if !isDorisDeleteRetryableErrorR79(err) || (!hasDeadline && attempt == fallbackMaxAttempts-1) {
			return err
		}
		shift := min(attempt, 5)
		backoff := min((50*time.Millisecond)<<shift, time.Second)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return lastErr
		case <-timer.C:
		}
	}
	return lastErr
}

func (b *DorisSQLBackend) execWithRetryResultR83(ctx context.Context, q string, args ...any) (sql.Result, error) {
	if b.db == nil {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error
	_, hasDeadline := ctx.Deadline()
	const fallbackMaxAttempts = 4
	for attempt := 0; hasDeadline || attempt < fallbackMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, err
		}
		attemptQ := prependSQLTraceComment(ctx, injectDorisQueryTimeoutHintR80(ctx, q))
		res, err := b.db.ExecContext(ctx, attemptQ, args...) // #nosec G701 -- callers sanitize identifiers and bind parameterized placeholders
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !isDorisDeleteRetryableErrorR79(err) || (!hasDeadline && attempt == fallbackMaxAttempts-1) {
			return nil, err
		}
		shift := min(attempt, 5)
		backoff := min((50*time.Millisecond)<<shift, time.Second)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, lastErr
		case <-timer.C:
		}
	}
	return nil, lastErr
}

func (b *DorisSQLBackend) ExecDDL(ctx context.Context, ddl string) error {
	return b.execDDLWithOp(ctx, ddl, "exec_ddl")
}

func (b *DorisSQLBackend) execDDLWithOp(ctx context.Context, ddl, op string) error {
	if b.logSQL.Load() {
		log.Printf("[Doris DDL]\n%s", ddl)
	}
	if b.db == nil {
		return nil
	}
	start := time.Now()
	logDDLErr := func(err error) error {
		if err != nil && b.logSQL.Load() {
			// #nosec G706 -- sanitized DDL statement logged only when --log-sql is enabled
			log.Printf("[Doris DDL Error] %v\n%s", err, ddl)
		}
		b.recordSQLOp(op, start, err)
		return err
	}
	var lastErr error
	_, hasDeadline := ctx.Deadline()
	const fallbackMaxAttempts = 120
	for attempt := 0; hasDeadline || attempt < fallbackMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			if lastErr != nil {
				return logDDLErr(lastErr)
			}
			return logDDLErr(err)
		}
		_, err := b.db.ExecContext(ctx, ddl)
		if err == nil {
			b.clearTableColCapsForDDL(ddl)
			b.recordSQLOp(op, start, nil)
			return nil
		}
		lastErr = err
		if !isDorisSchemaChangeRetryableError(err) || (!hasDeadline && attempt == fallbackMaxAttempts-1) {
			return logDDLErr(err)
		}
		shift := min(attempt, 5)
		backoff := min((50*time.Millisecond)<<shift, time.Second)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return logDDLErr(lastErr)
		case <-timer.C:
		}
	}
	return logDDLErr(lastErr)
}

// NormalizeDorisSQL rewrites internal transpiler markers (`__DORIS_DELETE_SIGN__`, `'\x1f'`,
// `'\x1f_vals:'`, and two-argument `array_exists(lambda, col)`) into Apache Doris 2.1/3.x/4.x FE-executable SQL.
func NormalizeDorisSQL(q string) string {
	return normalizeDorisSQL(q)
}

func normalizeDorisSQL(q string) string {
	if strings.Contains(q, "__DORIS_DELETE_SIGN__") {
		q = stripDorisDeleteSignOutsideLiteralsR69(q)
	}
	q = rewriteDorisUnitSepLiterals(q)
	q = rewriteDorisArrayExists(q)
	return inlineBaseMatchedCTEIfLambdaR94(q)
}

// inlineBaseMatchedCTEIfLambdaR94 eliminates Doris 4.1.3 Nereids LogicalCTEConsumer producer-slot
// crashes (`Required producerslot for :_x#... doesn't exist`) when a WITH `base_matched`
// CTE contains a lambda expression (`->`) outside quotes/backticks in any consumer branch.
func inlineBaseMatchedCTEIfLambdaR94(q string) string {
	const prefix = "WITH `base_matched` AS ("
	if !strings.HasPrefix(q, prefix) {
		return q
	}
	// Quote/backtick-aware balanced parenthesis scan so embedded newlines or `)\n` inside SQL string
	// literals can never split the CTE header prematurely.
	depth := 1
	closeIdx := -1
	inSingle, inDouble, inBacktick := false, false, false
	for i := len(prefix); i < len(q); i++ {
		c := q[i]
		if inBacktick {
			if c == '`' {
				if i+1 < len(q) && q[i+1] == '`' {
					i++
				} else {
					inBacktick = false
				}
			}
			continue
		}
		if inSingle {
			switch c {
			case '\\':
				i++
			case '\'':
				if i+1 < len(q) && q[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				i++
			case '"':
				if i+1 < len(q) && q[i+1] == '"' {
					i++
				} else {
					inDouble = false
				}
			}
			continue
		}
		switch c {
		case '`':
			inBacktick = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				closeIdx = i
			}
		}
		if closeIdx >= 0 {
			break
		}
	}
	if closeIdx <= len(prefix) {
		return q
	}
	bodyStart := closeIdx + 1
	for bodyStart < len(q) && (q[bodyStart] == ' ' || q[bodyStart] == '\t' || q[bodyStart] == '\r') {
		bodyStart++
	}
	if bodyStart >= len(q) || q[bodyStart] != '\n' {
		return q
	}
	innerSelect := q[len(prefix):closeIdx]
	body := q[bodyStart+1:]
	if !hasLambdaArrowOutsideLiteralsR94(body) {
		return q
	}
	inlined, count := replaceFromBaseMatchedOutsideLiteralsR95(body, innerSelect)
	if count < 1 || len(inlined) > 4<<20 {
		return q
	}
	return inlined
}

func replaceFromBaseMatchedOutsideLiteralsR95(body, innerSelect string) (string, int) {
	const (
		fromTok            = "FROM `base_matched`"
		maxExpandedCTEByte = 4 << 20 // 4 MiB
	)
	inlinedFrom := "FROM (" + innerSelect + ") `base_matched`"
	var out strings.Builder
	out.Grow(len(body) + len(innerSelect))
	count := 0
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(body); i++ {
		if out.Len() > maxExpandedCTEByte {
			return body, 0
		}
		c := body[i]
		if inBacktick {
			out.WriteByte(c)
			if c == '`' {
				if i+1 < len(body) && body[i+1] == '`' {
					out.WriteByte(body[i+1])
					i++
				} else {
					inBacktick = false
				}
			}
			continue
		}
		if inSingle {
			out.WriteByte(c)
			switch c {
			case '\\':
				if i+1 < len(body) {
					out.WriteByte(body[i+1])
					i++
				}
			case '\'':
				if i+1 < len(body) && body[i+1] == '\'' {
					out.WriteByte(body[i+1])
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			out.WriteByte(c)
			switch c {
			case '\\':
				if i+1 < len(body) {
					out.WriteByte(body[i+1])
					i++
				}
			case '"':
				if i+1 < len(body) && body[i+1] == '"' {
					out.WriteByte(body[i+1])
					i++
				} else {
					inDouble = false
				}
			}
			continue
		}
		if strings.HasPrefix(body[i:], fromTok) {
			prevOK := i == 0 || !isSQLIdentCharR95(body[i-1])
			after := i + len(fromTok)
			nextOK := after == len(body) || !isSQLIdentCharR95(body[after])
			if prevOK && nextOK {
				out.WriteString(inlinedFrom)
				i = after - 1
				count++
				continue
			}
		}
		out.WriteByte(c)
		switch c {
		case '`':
			inBacktick = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		}
	}
	return out.String(), count
}

func isSQLIdentCharR95(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '`'
}

func hasLambdaArrowOutsideLiteralsR94(s string) bool {
	if !strings.Contains(s, "->") {
		return false
	}
	inSingle, inDouble, inBacktick := false, false, false
	for i := 0; i < len(s)-1; i++ {
		c := s[i]
		if inBacktick {
			if c == '`' {
				if i+1 < len(s) && s[i+1] == '`' {
					i++
				} else {
					inBacktick = false
				}
			}
			continue
		}
		if inSingle {
			switch c {
			case '\\':
				i++
			case '\'':
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			switch c {
			case '\\':
				i++
			case '"':
				if i+1 < len(s) && s[i+1] == '"' {
					i++
				} else {
					inDouble = false
				}
			}
			continue
		}
		switch c {
		case '`':
			inBacktick = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '-':
			if s[i+1] == '>' {
				return true
			}
		}
	}
	return false
}

func stripDorisDeleteSignOutsideLiteralsR69(q string) string {
	var out strings.Builder
	out.Grow(len(q))
	inSingle := false
	inDouble := false
	inBacktick := false
	const targetAnd = "`__DORIS_DELETE_SIGN__` = 0 AND "
	const targetEq = "`__DORIS_DELETE_SIGN__` = 0"
	for i := 0; i < len(q); {
		ch := q[i]
		if inSingle {
			out.WriteByte(ch)
			if ch == '\\' && i+1 < len(q) {
				out.WriteByte(q[i+1])
				i += 2
				continue
			}
			if ch == '\'' {
				if i+1 < len(q) && q[i+1] == '\'' {
					out.WriteByte(q[i+1])
					i += 2
					continue
				}
				inSingle = false
			}
			i++
			continue
		}
		if inDouble {
			out.WriteByte(ch)
			if ch == '\\' && i+1 < len(q) {
				out.WriteByte(q[i+1])
				i += 2
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			i++
			continue
		}
		if inBacktick {
			out.WriteByte(ch)
			if ch == '`' {
				if i+1 < len(q) && q[i+1] == '`' {
					out.WriteByte(q[i+1])
					i += 2
					continue
				}
				inBacktick = false
			}
			i++
			continue
		}
		if strings.HasPrefix(q[i:], targetAnd) {
			i += len(targetAnd)
			continue
		}
		if strings.HasPrefix(q[i:], targetEq) {
			out.WriteString("1=1")
			i += len(targetEq)
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		}
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func rewriteDorisUnitSepLiterals(q string) string {
	if !strings.Contains(q, `\x1f`) && !strings.Contains(q, "\x1f") && !strings.Contains(q, `\x1F`) {
		return q
	}
	var out strings.Builder
	out.Grow(len(q) + 32)
	inDoubleQuote := false
	inBacktick := false
	i := 0
	for i < len(q) {
		ch := q[i]
		if inDoubleQuote {
			if ch == '\\' && i+1 < len(q) {
				out.WriteString(q[i : i+2])
				i += 2
				continue
			}
			if ch == '"' {
				inDoubleQuote = false
			}
			out.WriteByte(ch)
			i++
			continue
		}
		if inBacktick {
			if ch == '`' {
				if i+1 < len(q) && q[i+1] == '`' {
					out.WriteString("``")
					i += 2
					continue
				}
				inBacktick = false
			}
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '"' {
			inDoubleQuote = true
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '`' {
			inBacktick = true
			out.WriteByte(ch)
			i++
			continue
		}
		if ch != '\'' {
			out.WriteByte(ch)
			i++
			continue
		}
		// Scan single-quoted SQL string literal `'...'`.
		j := i + 1
		closed := false
		for j < len(q) {
			c := q[j]
			if c == '\\' && j+1 < len(q) {
				j += 2
				continue
			}
			if c == '\'' {
				if j+1 < len(q) && q[j+1] == '\'' {
					j += 2
					continue
				}
				closed = true
				break
			}
			j++
		}
		if !closed {
			out.WriteString(q[i:])
			break
		}
		inner := q[i+1 : j]
		if !strings.Contains(inner, `\x1f`) && !strings.Contains(inner, "\x1f") && !strings.Contains(inner, `\x1F`) {
			out.WriteString(q[i : j+1])
			i = j + 1
			continue
		}
		var exprParts []string
		segStart := 0
		k := 0
		for k < len(inner) {
			if inner[k] == 0x1f {
				if k > segStart {
					exprParts = append(exprParts, "'"+inner[segStart:k]+"'")
				}
				exprParts = append(exprParts, "CHAR(31)")
				k++
				segStart = k
				continue
			}
			if k+4 <= len(inner) && inner[k] == '\\' && (inner[k+1] == 'x' || inner[k+1] == 'X') && inner[k+2] == '1' && (inner[k+3] == 'f' || inner[k+3] == 'F') {
				if k > segStart {
					exprParts = append(exprParts, "'"+inner[segStart:k]+"'")
				}
				exprParts = append(exprParts, "CHAR(31)")
				k += 4
				segStart = k
				continue
			}
			if inner[k] == '\\' && k+1 < len(inner) {
				k += 2
				continue
			}
			k++
		}
		if segStart < len(inner) {
			exprParts = append(exprParts, "'"+inner[segStart:]+"'")
		}
		if len(exprParts) == 1 {
			out.WriteString(exprParts[0])
		} else {
			out.WriteString("CONCAT(")
			out.WriteString(strings.Join(exprParts, ", "))
			out.WriteByte(')')
		}
		i = j + 1
	}
	return out.String()
}

func rewriteDorisArrayExists(q string) string {
	const prefix = "array_exists("
	if !strings.Contains(q, prefix) {
		return q
	}
	var out strings.Builder
	out.Grow(len(q) + 64)
	inOuterQuote := false
	inOuterDoubleQuote := false
	inOuterBacktick := false
	i := 0
	for i < len(q) {
		ch := q[i]
		if inOuterQuote {
			if ch == '\\' && i+1 < len(q) {
				out.WriteString(q[i : i+2])
				i += 2
				continue
			}
			if ch == '\'' {
				if i+1 < len(q) && q[i+1] == '\'' {
					out.WriteString("''")
					i += 2
					continue
				}
				inOuterQuote = false
			}
			out.WriteByte(ch)
			i++
			continue
		}
		if inOuterDoubleQuote {
			if ch == '\\' && i+1 < len(q) {
				out.WriteString(q[i : i+2])
				i += 2
				continue
			}
			if ch == '"' {
				inOuterDoubleQuote = false
			}
			out.WriteByte(ch)
			i++
			continue
		}
		if inOuterBacktick {
			if ch == '`' {
				if i+1 < len(q) && q[i+1] == '`' {
					out.WriteString("``")
					i += 2
					continue
				}
				inOuterBacktick = false
			}
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '\'' {
			inOuterQuote = true
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '"' {
			inOuterDoubleQuote = true
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '`' {
			inOuterBacktick = true
			out.WriteByte(ch)
			i++
			continue
		}
		if !strings.HasPrefix(q[i:], prefix) {
			out.WriteByte(ch)
			i++
			continue
		}
		start := i + len(prefix)
		depth := 1
		inQuote := false
		inDoubleQuote := false
		inBacktick := false
		j := start
		lastTopComma := -1
		for j < len(q) && depth > 0 {
			c := q[j]
			if inQuote {
				if c == '\\' && j+1 < len(q) {
					j += 2
					continue
				}
				if c == '\'' {
					if j+1 < len(q) && q[j+1] == '\'' {
						j += 2
						continue
					}
					inQuote = false
				}
			} else if inDoubleQuote {
				if c == '\\' && j+1 < len(q) {
					j += 2
					continue
				}
				if c == '"' {
					inDoubleQuote = false
				}
			} else if inBacktick {
				if c == '`' {
					if j+1 < len(q) && q[j+1] == '`' {
						j += 2
						continue
					}
					inBacktick = false
				}
			} else {
				switch c {
				case '\'':
					inQuote = true
				case '"':
					inDoubleQuote = true
				case '`':
					inBacktick = true
				case '(':
					depth++
				case ')':
					depth--
				case ',':
					if depth == 1 {
						lastTopComma = j
					}
				}
			}
			j++
		}
		if depth == 0 && lastTopComma > start {
			lambdaPart := rewriteDorisArrayExists(strings.TrimSpace(q[start:lastTopComma]))
			colPart := rewriteDorisArrayExists(strings.TrimSpace(q[lastTopComma+1 : j-1]))
			alreadyWrapped := strings.HasPrefix(colPart, "IFNULL(") && strings.Contains(colPart, "CAST([] AS ARRAY<")
			alreadyOuterContains := strings.HasSuffix(strings.TrimSpace(out.String()), "array_contains(")
			if !alreadyOuterContains {
				out.WriteString("array_contains(")
			}
			out.WriteString("array_exists(")
			out.WriteString(lambdaPart)
			out.WriteString(", ")
			if alreadyWrapped {
				out.WriteString(colPart)
			} else {
				emptyArrType := detectDorisArrayFallbackType(lambdaPart, colPart)
				out.WriteString("IFNULL(")
				out.WriteString(colPart)
				out.WriteString(", CAST([] AS ")
				out.WriteString(emptyArrType)
				out.WriteString("))")
			}
			out.WriteString(")")
			if !alreadyOuterContains {
				out.WriteString(", true)")
			}
			i = j
		} else {
			out.WriteString(prefix)
			i = start
		}
	}
	return out.String()
}

func extractDDLDBAndTableR71(ddl string) (string, string, bool) {
	fields := strings.Fields(ddl)
	if len(fields) < 3 {
		return "", "", false
	}
	verb := strings.ToUpper(fields[0])
	if (verb != "ALTER" && verb != "CREATE" && verb != "DROP" && verb != "TRUNCATE") || strings.ToUpper(fields[1]) != "TABLE" {
		return "", "", false
	}
	idx := 2
	if idx+1 < len(fields) && strings.EqualFold(fields[idx], "IF") {
		idx++
		if idx < len(fields) && strings.EqualFold(fields[idx], "NOT") {
			idx++
		}
		if idx < len(fields) && strings.EqualFold(fields[idx], "EXISTS") {
			idx++
		}
	}
	if idx >= len(fields) {
		return "", "", false
	}
	ident := strings.TrimRight(fields[idx], "(;")
	dotIdx := strings.IndexByte(ident, '.')
	if dotIdx <= 0 || dotIdx >= len(ident)-1 {
		return "", "", false
	}
	stripTick := func(s string) string {
		s = strings.TrimSpace(s)
		return strings.Trim(s, "`")
	}
	dbName := stripTick(ident[:dotIdx])
	table := stripTick(ident[dotIdx+1:])
	if dbName == "" || table == "" {
		return "", "", false
	}
	return dbName, table, true
}

func detectDorisArrayFallbackType(lambdaPart, colPart string) string {
	upper := strings.ToUpper(strings.Join(strings.Fields(colPart), " "))
	knownArrayTypes := []string{
		"ARRAY<FLOAT>",
		"ARRAY<BOOLEAN>",
		"ARRAY<DATETIMEV2(3)>",
		"ARRAY<DATETIMEV2(6)>",
		"ARRAY<DATETIMEV2>",
		"ARRAY<DOUBLE>",
		"ARRAY<BIGINT>",
		"ARRAY<LARGEINT>",
		"ARRAY<INT>",
		"ARRAY<STRING>",
	}
	// First prefer an exact trailing CAST(... AS ARRAY<T>) across all types before falling back to substring scans.
	scanTarget := upper
	if strings.HasPrefix(upper, "CASE ") {
		// Only inspect THEN / ELSE result expressions — never WHEN predicates.
		var resultParts []string
		rem := upper
		for {
			thenIdx := strings.Index(rem, " THEN ")
			if thenIdx < 0 {
				if elseIdx := strings.Index(rem, " ELSE "); elseIdx >= 0 {
					tail := rem[elseIdx+6:]
					if endIdx := strings.LastIndex(tail, " END"); endIdx >= 0 {
						tail = tail[:endIdx]
					}
					resultParts = append(resultParts, tail)
				}
				break
			}
			rem = rem[thenIdx+6:]
			nextWhen := strings.Index(rem, " WHEN ")
			nextElse := strings.Index(rem, " ELSE ")
			nextEnd := strings.Index(rem, " END")
			cut := len(rem)
			for _, idx := range []int{nextWhen, nextElse, nextEnd} {
				if idx >= 0 && idx < cut {
					cut = idx
				}
			}
			resultParts = append(resultParts, rem[:cut])
			rem = rem[cut:]
		}
		if len(resultParts) > 0 {
			scanTarget = strings.Join(resultParts, " ")
		}
	}
	for _, arrType := range knownArrayTypes {
		if strings.HasSuffix(scanTarget, " AS "+arrType+")") {
			return arrType
		}
	}
	if strings.HasSuffix(scanTarget, " AS ARRAY<VARCHAR>)") {
		return "ARRAY<STRING>"
	}
	for _, arrType := range knownArrayTypes {
		if strings.Contains(scanTarget, " AS "+arrType+")") {
			return arrType
		}
	}
	if strings.Contains(scanTarget, " AS ARRAY<VARCHAR>)") {
		return "ARRAY<STRING>"
	}
	if strings.HasPrefix(upper, "ARRAY_MAP(") && strings.HasSuffix(upper, ")") {
		inner := strings.TrimSpace(upper[len("ARRAY_MAP(") : len(upper)-1])
		if arrowIdx := findTopLevelLambdaArrowR64(inner); arrowIdx > 0 {
			afterArrow := inner[arrowIdx+2:]
			for _, pair := range []struct {
				pat string
				ret string
			}{
				{" AS FLOAT", "ARRAY<FLOAT>"},
				{" AS BOOLEAN", "ARRAY<BOOLEAN>"},
				{" AS BOOL", "ARRAY<BOOLEAN>"},
				{" AS DATETIMEV2(3)", "ARRAY<DATETIMEV2(3)>"},
				{" AS DATETIMEV2(6)", "ARRAY<DATETIMEV2(6)>"},
				{" AS DATETIMEV2", "ARRAY<DATETIMEV2>"},
				{" AS DOUBLE", "ARRAY<DOUBLE>"},
				{" AS BIGINT", "ARRAY<BIGINT>"},
				{" AS LARGEINT", "ARRAY<LARGEINT>"},
				{" AS INT", "ARRAY<INT>"},
				{" AS INTEGER", "ARRAY<INT>"},
				{" AS STRING", "ARRAY<STRING>"},
				{" AS VARCHAR", "ARRAY<STRING>"},
			} {
				if strings.Contains(afterArrow, pair.pat+")") || strings.Contains(afterArrow, pair.pat+" )") {
					return pair.ret
				}
			}
		}
	}
	if inferred, ok := detectDorisLambdaCastArrayType(lambdaPart); ok {
		return inferred
	}
	return "ARRAY<STRING>"
}

func isSQLIdentCharR64(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func stripOuterSQLParensR64(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' {
		depth := 0
		inSingle := false
		inDouble := false
		inBacktick := false
		balancedOuter := true
		for i := 0; i < len(s); i++ {
			c := s[i]
			if inSingle {
				if c == '\\' && i+1 < len(s) {
					i++
					continue
				}
				if c == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						i++
						continue
					}
					inSingle = false
				}
				continue
			}
			if inDouble {
				if c == '\\' && i+1 < len(s) {
					i++
					continue
				}
				if c == '"' {
					inDouble = false
				}
				continue
			}
			if inBacktick {
				if c == '`' {
					if i+1 < len(s) && s[i+1] == '`' {
						i++
						continue
					}
					inBacktick = false
				}
				continue
			}
			switch c {
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '`':
				inBacktick = true
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 && i < len(s)-1 {
					balancedOuter = false
				}
			}
			if !balancedOuter {
				break
			}
		}
		if !balancedOuter || depth != 0 {
			break
		}
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func findTopLevelLambdaArrowR64(lambdaPart string) int {
	depth := 0
	inSingle := false
	inDouble := false
	inBacktick := false
	for i := 0; i < len(lambdaPart); i++ {
		c := lambdaPart[i]
		if inSingle {
			if c == '\\' && i+1 < len(lambdaPart) {
				i++
				continue
			}
			if c == '\'' {
				if i+1 < len(lambdaPart) && lambdaPart[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(lambdaPart) {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if c == '`' {
				if i+1 < len(lambdaPart) && lambdaPart[i+1] == '`' {
					i++
					continue
				}
				inBacktick = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '-':
			if depth == 0 && i+1 < len(lambdaPart) && lambdaPart[i+1] == '>' {
				return i
			}
		}
	}
	return -1
}

func mapSQLScalarTypeToDorisArrayR64(rawType string) (string, bool) {
	norm := strings.ToUpper(strings.Join(strings.Fields(rawType), ""))
	switch norm {
	case "FLOAT":
		return "ARRAY<FLOAT>", true
	case "DOUBLE":
		return "ARRAY<DOUBLE>", true
	case "BOOLEAN", "BOOL":
		return "ARRAY<BOOLEAN>", true
	case "DATETIMEV2(3)":
		return "ARRAY<DATETIMEV2(3)>", true
	case "DATETIMEV2(6)":
		return "ARRAY<DATETIMEV2(6)>", true
	case "DATETIMEV2":
		return "ARRAY<DATETIMEV2>", true
	case "DATETIME":
		return "ARRAY<DATETIME>", true
	case "DATE":
		return "ARRAY<DATE>", true
	case "LARGEINT":
		return "ARRAY<LARGEINT>", true
	case "BIGINT":
		return "ARRAY<BIGINT>", true
	case "INT", "INTEGER":
		return "ARRAY<INT>", true
	case "SMALLINT":
		return "ARRAY<SMALLINT>", true
	case "TINYINT":
		return "ARRAY<TINYINT>", true
	case "STRING", "VARCHAR":
		return "ARRAY<STRING>", true
	default:
		return "", false
	}
}

func hasASCIIPrefixFoldR64(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		a := s[i]
		b := prefix[i]
		if a == b {
			continue
		}
		if a >= 'a' && a <= 'z' {
			a -= 'a' - 'A'
		}
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func detectDorisLambdaCastArrayType(lambdaPart string) (string, bool) {
	arrowIdx := findTopLevelLambdaArrowR64(lambdaPart)
	if arrowIdx <= 0 {
		return "", false
	}
	param := stripOuterSQLParensR64(lambdaPart[:arrowIdx])
	if param == "" {
		return "", false
	}
	for i := 0; i < len(param); i++ {
		if !isSQLIdentCharR64(param[i]) {
			return "", false
		}
	}

	body := lambdaPart[arrowIdx+2:]
	inSingle := false
	inDouble := false
	inBacktick := false
	sawStringCast := false

	for i := 0; i < len(body); {
		c := body[i]
		if inSingle {
			if c == '\\' && i+1 < len(body) {
				i += 2
				continue
			}
			if c == '\'' {
				if i+1 < len(body) && body[i+1] == '\'' {
					i += 2
					continue
				}
				inSingle = false
			}
			i++
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(body) {
				i += 2
				continue
			}
			if c == '"' {
				inDouble = false
			}
			i++
			continue
		}
		if inBacktick {
			if c == '`' {
				if i+1 < len(body) && body[i+1] == '`' {
					i += 2
					continue
				}
				inBacktick = false
			}
			i++
			continue
		}
		switch c {
		case '\'':
			inSingle = true
			i++
			continue
		case '"':
			inDouble = true
			i++
			continue
		case '`':
			inBacktick = true
			i++
			continue
		}

		openParen := -1
		if i == 0 || !isSQLIdentCharR64(body[i-1]) {
			if hasASCIIPrefixFoldR64(body[i:], "TRY_CAST(") {
				openParen = i + len("TRY_CAST")
			} else if hasASCIIPrefixFoldR64(body[i:], "CAST(") {
				openParen = i + len("CAST")
			}
		}
		if openParen < 0 {
			i++
			continue
		}

		depth := 1
		qS, qD, qB := false, false, false
		asIdx := -1
		j := openParen + 1
		for j < len(body) && depth > 0 {
			ch := body[j]
			if qS {
				if ch == '\\' && j+1 < len(body) {
					j += 2
					continue
				}
				if ch == '\'' {
					if j+1 < len(body) && body[j+1] == '\'' {
						j += 2
						continue
					}
					qS = false
				}
			} else if qD {
				if ch == '\\' && j+1 < len(body) {
					j += 2
					continue
				}
				if ch == '"' {
					qD = false
				}
			} else if qB {
				if ch == '`' {
					if j+1 < len(body) && body[j+1] == '`' {
						j += 2
						continue
					}
					qB = false
				}
			} else {
				switch ch {
				case '\'':
					qS = true
				case '"':
					qD = true
				case '`':
					qB = true
				case '(':
					depth++
				case ')':
					depth--
				default:
					if depth == 1 && asIdx < 0 && hasASCIIPrefixFoldR64(body[j:], "AS") &&
						j > openParen+1 && (body[j-1] == ' ' || body[j-1] == '\t' || body[j-1] == '\n' || body[j-1] == ')') &&
						j+2 < len(body) && (body[j+2] == ' ' || body[j+2] == '\t' || body[j+2] == '\n') {
						asIdx = j
					}
				}
			}
			j++
		}

		if depth == 0 && asIdx > openParen+1 {
			argExpr := stripOuterSQLParensR64(body[openParen+1 : asIdx])
			typeExpr := body[asIdx+2 : j-1]
			if strings.EqualFold(argExpr, param) {
				if arrType, ok := mapSQLScalarTypeToDorisArrayR64(typeExpr); ok {
					if arrType != "ARRAY<STRING>" {
						return arrType, true
					}
					sawStringCast = true
				}
			}
		}
		i = openParen + 1
	}
	if sawStringCast {
		return "ARRAY<STRING>", true
	}
	return "", false
}

type traceMetaContextKey struct{}

// TraceMeta holds W3C TraceContext (`traceparent`), Elasticsearch `X-Opaque-Id`, and `X-Request-ID`
// values propagated as leading SQL comments into Doris FE `fe.audit.log`.
type TraceMeta struct {
	Traceparent string
	OpaqueID    string
	RequestID   string
}

// WithTraceMeta attaches TraceMeta to ctx.
func WithTraceMeta(ctx context.Context, meta TraceMeta) context.Context {
	return context.WithValue(ctx, traceMetaContextKey{}, meta)
}

// TraceMetaFromContext extracts TraceMeta from ctx if present.
func TraceMetaFromContext(ctx context.Context) (TraceMeta, bool) {
	if ctx == nil {
		return TraceMeta{}, false
	}
	m, ok := ctx.Value(traceMetaContextKey{}).(TraceMeta)
	return m, ok
}

func sanitizeSQLCommentToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 128 {
		s = s[:128]
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch < 0x20 || ch > 0x7e || ch == '*' || ch == '/' || ch == '\'' || ch == '"' || ch == ';' {
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func hasLeadingSetVarOptimizerHintR96(sqlStr string) bool {
	i := 0
	n := len(sqlStr)
	for i < n && (sqlStr[i] == ' ' || sqlStr[i] == '\t' || sqlStr[i] == '\n' || sqlStr[i] == '\r') {
		i++
	}
	upper := asciiUpperSQLR89(sqlStr)
	for _, kw := range []string{"SELECT", "INSERT", "DELETE"} {
		if strings.HasPrefix(upper[i:], kw) {
			after := i + len(kw)
			if after < n && (sqlStr[after] == ' ' || sqlStr[after] == '\t' || sqlStr[after] == '\n' || sqlStr[after] == '\r' || sqlStr[after] == '/') {
				i = after
				break
			}
		}
	}
	for i < n {
		for i < n && (sqlStr[i] == ' ' || sqlStr[i] == '\t' || sqlStr[i] == '\n' || sqlStr[i] == '\r') {
			i++
		}
		if i+2 < n && sqlStr[i] == '/' && sqlStr[i+1] == '*' && sqlStr[i+2] == '+' {
			end := strings.Index(sqlStr[i+3:], "*/")
			if end < 0 {
				return false
			}
			hintBody := asciiUpperSQLR89(sqlStr[i+3 : i+3+end])
			if strings.Contains(hintBody, "SET_VAR(") {
				return true
			}
			i = i + 3 + end + 2
			continue
		}
		if i+1 < n && sqlStr[i] == '/' && sqlStr[i+1] == '*' {
			end := strings.Index(sqlStr[i+2:], "*/")
			if end < 0 {
				return false
			}
			i = i + 2 + end + 2
			continue
		}
		if i+1 < n && sqlStr[i] == '-' && sqlStr[i+1] == '-' {
			end := strings.IndexByte(sqlStr[i+2:], '\n')
			if end < 0 {
				return false
			}
			i = i + 2 + end + 1
			continue
		}
		break
	}
	return false
}

func injectDorisQueryTimeoutHintR80(ctx context.Context, sqlStr string) string {
	if ctx == nil {
		return sqlStr
	}
	dl, ok := ctx.Deadline()
	if !ok {
		return sqlStr
	}
	remSecs := int(math.Ceil(time.Until(dl).Seconds()))
	if remSecs < 1 {
		remSecs = 1
	} else if remSecs > 3600 {
		remSecs = 3600
	}
	if hasLeadingSetVarOptimizerHintR96(sqlStr) {
		return sqlStr
	}
	hint := fmt.Sprintf("/*+ SET_VAR(query_timeout=%d) */ ", remSecs)
	upper := asciiUpperSQLR89(sqlStr)
	if strings.HasPrefix(upper, "SELECT ") {
		return "SELECT " + hint + sqlStr[len("SELECT "):]
	}
	if strings.HasPrefix(upper, "INSERT ") {
		return "INSERT " + hint + sqlStr[len("INSERT "):]
	}
	if strings.HasPrefix(upper, "DELETE ") {
		return "DELETE " + hint + sqlStr[len("DELETE "):]
	}
	if strings.HasPrefix(upper, "WITH ") {
		// Place hint on the first outer SELECT after all CTE definitions close,
		// including when the outer query begins with a parenthesized UNION branch.
		depth := 0
		inSingle := false
		inDouble := false
		inBacktick := false
		inLineComment := false
		inBlockComment := false
		inMainQuery := false
		sawCTEParen := false
		for i := 0; i < len(sqlStr); i++ {
			ch := sqlStr[i]
			if inLineComment {
				if ch == '\n' {
					inLineComment = false
				}
				continue
			}
			if inBlockComment {
				if ch == '*' && i+1 < len(sqlStr) && sqlStr[i+1] == '/' {
					inBlockComment = false
					i++
				}
				continue
			}
			if inSingle {
				if ch == '\\' && i+1 < len(sqlStr) {
					i++
					continue
				}
				if ch == '\'' {
					if i+1 < len(sqlStr) && sqlStr[i+1] == '\'' {
						i++
						continue
					}
					inSingle = false
				}
				continue
			}
			if inDouble {
				if ch == '\\' && i+1 < len(sqlStr) {
					i++
					continue
				}
				if ch == '"' {
					if i+1 < len(sqlStr) && sqlStr[i+1] == '"' {
						i++
						continue
					}
					inDouble = false
				}
				continue
			}
			if inBacktick {
				if ch == '`' {
					if i+1 < len(sqlStr) && sqlStr[i+1] == '`' {
						i++
						continue
					}
					inBacktick = false
				}
				continue
			}
			if ch == '-' && i+1 < len(sqlStr) && sqlStr[i+1] == '-' {
				inLineComment = true
				i++
				continue
			}
			if ch == '/' && i+1 < len(sqlStr) && sqlStr[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
			if ch == '\'' {
				inSingle = true
				continue
			}
			if ch == '"' {
				inDouble = true
				continue
			}
			if ch == '`' {
				inBacktick = true
				continue
			}
			if ch == '(' {
				if depth == 0 && !inMainQuery {
					sawCTEParen = true
				}
				depth++
				continue
			}
			if ch == ')' && depth > 0 {
				depth--
				if depth == 0 && sawCTEParen && !inMainQuery {
					j := i + 1
					for j < len(sqlStr) && (sqlStr[j] == ' ' || sqlStr[j] == '\t' || sqlStr[j] == '\n' || sqlStr[j] == '\r') {
						j++
					}
					if j < len(sqlStr) && sqlStr[j] == ',' {
						sawCTEParen = false
					} else {
						inMainQuery = true
					}
				}
				continue
			}
			if inMainQuery && len(upper)-i >= 7 && upper[i:i+7] == "SELECT " {
				prevOK := i == 0 || sqlStr[i-1] == ' ' || sqlStr[i-1] == '\n' || sqlStr[i-1] == '\t' || sqlStr[i-1] == ')' || sqlStr[i-1] == '('
				if prevOK {
					return sqlStr[:i+7] + hint + sqlStr[i+7:]
				}
			}
		}
	}
	if strings.HasPrefix(upper, "(") {
		for i := 0; i < len(sqlStr); i++ {
			ch := sqlStr[i]
			if ch == '(' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
				continue
			}
			if len(upper)-i >= 7 && upper[i:i+7] == "SELECT " {
				return sqlStr[:i+7] + hint + sqlStr[i+7:]
			}
			break
		}
	}
	return sqlStr
}

func prependSQLTraceComment(ctx context.Context, q string) string {
	meta, ok := TraceMetaFromContext(ctx)
	if !ok {
		return q
	}
	var parts []string
	if tp := sanitizeSQLCommentToken(meta.Traceparent); tp != "" {
		parts = append(parts, "traceparent="+tp)
	}
	if opq := sanitizeSQLCommentToken(meta.OpaqueID); opq != "" {
		parts = append(parts, "opaque_id="+opq)
	}
	if reqID := sanitizeSQLCommentToken(meta.RequestID); reqID != "" {
		parts = append(parts, "request_id="+reqID)
	}
	if len(parts) == 0 {
		return q
	}
	return "/* " + strings.Join(parts, ", ") + " */ " + q
}

func injectRawDocSelectIntoHitsSQL(q string) (string, bool) {
	return injectHitsSelectColumns(q, true, false)
}

func injectHitsSelectColumns(q string, includeRawDoc, includeRouting bool) (string, bool) {
	if !includeRawDoc && !includeRouting {
		return q, false
	}
	const needleFull = "SELECT `_id`, `_version`, `_source`, "
	const needleEmpty = "SELECT `_id`, `_version`, '' AS `_source`, "
	if !strings.Contains(q, needleFull) && !strings.Contains(q, needleEmpty) {
		return q, false
	}

	var out strings.Builder
	out.Grow(len(q) + 64)
	inSingle := false
	inDouble := false
	inBacktick := false
	changed := false

	for i := 0; i < len(q); {
		ch := q[i]
		if inSingle {
			if ch == '\\' && i+1 < len(q) {
				out.WriteString(q[i : i+2])
				i += 2
				continue
			}
			if ch == '\'' {
				if i+1 < len(q) && q[i+1] == '\'' {
					out.WriteString("''")
					i += 2
					continue
				}
				inSingle = false
			}
			out.WriteByte(ch)
			i++
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(q) {
				out.WriteString(q[i : i+2])
				i += 2
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			out.WriteByte(ch)
			i++
			continue
		}
		if inBacktick {
			if ch == '`' {
				if i+1 < len(q) && q[i+1] == '`' {
					out.WriteString("``")
					i += 2
					continue
				}
				inBacktick = false
			}
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '/' && i+1 < len(q) && q[i+1] == '*' {
			end := strings.Index(q[i+2:], "*/")
			if end < 0 {
				out.WriteString(q[i:])
				break
			}
			out.WriteString(q[i : i+2+end+2])
			i += 2 + end + 2
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
			out.WriteByte(ch)
			i++
			continue
		case '"':
			inDouble = true
			out.WriteByte(ch)
			i++
			continue
		case '`':
			inBacktick = true
			out.WriteByte(ch)
			i++
			continue
		}
		matchedNeedle := ""
		if strings.HasPrefix(q[i:], needleFull) {
			matchedNeedle = needleFull
		} else if strings.HasPrefix(q[i:], needleEmpty) {
			matchedNeedle = needleEmpty
		}
		if matchedNeedle != "" && isValidHitsSelectBoundary(q[:i]) {
			rest := q[i+len(matchedNeedle):]
			hasRawDoc, hasRouting := hitsSelectListProjectedColsR81(rest)
			needRawDoc := includeRawDoc && !hasRawDoc
			needRouting := includeRouting && !hasRouting
			out.WriteString(matchedNeedle)
			wrapsWindowNoSrc := matchedNeedle == needleEmpty && selectBlockWrapsNestedHitsSelect(rest, "SELECT `_id`, `_version`, ")
			if wrapsWindowNoSrc {
				needRawDoc = false
				needRouting = false
			}
			if needRawDoc || needRouting {
				wrapsNested := selectBlockWrapsNestedHitsSelect(rest, needleFull) ||
					selectBlockWrapsNestedHitsSelect(rest, needleEmpty)
				if needRawDoc {
					if wrapsNested {
						out.WriteString("`_raw_doc`, ")
					} else {
						out.WriteString("CAST(`_doc` AS STRING) AS `_raw_doc`, ")
					}
				}
				if needRouting {
					out.WriteString("`_routing`, ")
				}
				changed = true
			}
			i += len(matchedNeedle)
			continue
		}
		out.WriteByte(ch)
		i++
	}
	if !changed {
		return q, false
	}
	return out.String(), true
}

func hitsSelectListProjectedColsR81(rest string) (hasRawDoc, hasRouting bool) {
	depth := 0
	inSingle := false
	inDouble := false
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if inSingle {
			if ch == '\\' && i+1 < len(rest) {
				i++
				continue
			}
			if ch == '\'' {
				if i+1 < len(rest) && rest[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(rest) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			end := i + 1
			for end < len(rest) {
				if rest[end] == '`' {
					if end+1 < len(rest) && rest[end+1] == '`' {
						end += 2
						continue
					}
					break
				}
				end++
			}
			if depth == 0 && end < len(rest) {
				ident := strings.ToLower(strings.ReplaceAll(rest[i+1:end], "``", "`"))
				switch ident {
				case "_routing":
					hasRouting = true
				case "_raw_doc":
					hasRawDoc = true
				}
			}
			i = end
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return hasRawDoc, hasRouting
			}
			depth--
		default:
			if depth == 0 && ((ch == 'F' || ch == 'f') && hasSQLKeywordAt(rest, i, "FROM") || (ch == 'U' || ch == 'u') && hasSQLKeywordAt(rest, i, "UNION")) {
				return hasRawDoc, hasRouting
			}
		}
	}
	return hasRawDoc, hasRouting
}

func isValidHitsSelectBoundary(prefix string) bool {
	trimmed := strings.TrimSpace(prefix)
	if trimmed == "" {
		return true
	}
	if strings.HasSuffix(trimmed, ")") || strings.HasSuffix(trimmed, "(") || strings.HasSuffix(trimmed, "*/") {
		return true
	}
	upper := strings.ToUpper(trimmed)
	return strings.HasSuffix(upper, "UNION ALL") ||
		strings.HasSuffix(upper, "UNION DISTINCT") ||
		strings.HasSuffix(upper, "UNION")
}

func selectBlockWrapsNestedHitsSelect(rest string, needle string) bool {
	depth := 0
	inSingle := false
	inDouble := false
	inBacktick := false
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if inSingle {
			if ch == '\\' && i+1 < len(rest) {
				i++
				continue
			}
			if ch == '\'' {
				if i+1 < len(rest) && rest[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(rest) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				if i+1 < len(rest) && rest[i+1] == '`' {
					i++
					continue
				}
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return false
			}
			depth--
		default:
			if depth == 0 && (ch == 'F' || ch == 'f') && hasSQLKeywordAt(rest, i, "FROM") {
				afterFrom := strings.TrimLeft(rest[i+4:], " \t\r\n")
				if !strings.HasPrefix(afterFrom, "(") {
					return false
				}
				subBody, ok := extractBalancedParenBody(afterFrom)
				if !ok {
					return false
				}
				return containsHitsSelectOutsideLiterals(subBody, needle)
			}
		}
	}
	return false
}

func hasSQLKeywordAt(s string, idx int, kw string) bool {
	if idx < 0 || idx+len(kw) > len(s) {
		return false
	}
	if !strings.EqualFold(s[idx:idx+len(kw)], kw) {
		return false
	}
	if idx > 0 {
		prev := s[idx-1]
		if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') || prev == '_' {
			return false
		}
	}
	if idx+len(kw) < len(s) {
		next := s[idx+len(kw)]
		if (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') || (next >= '0' && next <= '9') || next == '_' {
			return false
		}
	}
	return true
}

func extractBalancedParenBody(s string) (string, bool) {
	if len(s) == 0 || s[0] != '(' {
		return "", false
	}
	depth := 1
	inSingle := false
	inDouble := false
	inBacktick := false
	for i := 1; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				if i+1 < len(s) && s[i+1] == '`' {
					i++
					continue
				}
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[1:i], true
			}
		}
	}
	return "", false
}

func containsHitsSelectOutsideLiterals(s string, needle string) bool {
	inSingle := false
	inDouble := false
	inBacktick := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inBacktick {
			if ch == '`' {
				if i+1 < len(s) && s[i+1] == '`' {
					i++
					continue
				}
				inBacktick = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '`':
			inBacktick = true
		default:
			if strings.HasPrefix(s[i:], needle) && isValidHitsSelectBoundary(s[:i]) {
				return true
			}
		}
	}
	return false
}

type hitsRowScanLayout int

const (
	hitsRowScan5Base hitsRowScanLayout = iota
	hitsRowScan6RawDoc
	hitsRowScan6Routing
	hitsRowScan7RawDocAndRouting
	hitsRowScan7RoutingAndRawDoc
)

func classifyHitsRowScanLayout(cols []string) hitsRowScanLayout {
	switch {
	case len(cols) >= 7:
		if strings.EqualFold(strings.TrimSpace(cols[3]), "_routing") {
			return hitsRowScan7RoutingAndRawDoc
		}
		return hitsRowScan7RawDocAndRouting
	case len(cols) == 6:
		if strings.EqualFold(strings.TrimSpace(cols[3]), "_routing") {
			return hitsRowScan6Routing
		}
		return hitsRowScan6RawDoc
	default:
		return hitsRowScan5Base
	}
}

func isMissingColumnSQLError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var myErr *mysql.MySQLError
	if errors.As(err, &myErr) && myErr.Number == 1054 {
		return true
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unknown column") ||
		strings.Contains(msg, "error 1054") ||
		strings.Contains(msg, "(1054)") ||
		strings.Contains(msg, "can not found column") ||
		strings.Contains(msg, "cannot find column") {
		return true
	}
	return strings.Contains(msg, "column") &&
		(strings.Contains(msg, "does not exist") ||
			strings.Contains(msg, "not found") ||
			strings.Contains(msg, "no such column"))
}

func isDorisMissingTableErrorR72(err error) bool {
	if err == nil {
		return false
	}
	var myErr *mysql.MySQLError
	if errors.As(err, &myErr) && (myErr.Number == 1146 || myErr.Number == 1049) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "error 1146") ||
		strings.Contains(msg, "(1146)") ||
		(strings.Contains(msg, "table") && (strings.Contains(msg, "doesn't exist") || strings.Contains(msg, "does not exist") || strings.Contains(msg, "not found"))) ||
		(strings.Contains(msg, "database") && (strings.Contains(msg, "doesn't exist") || strings.Contains(msg, "does not exist"))) ||
		strings.Contains(msg, "unknown table") ||
		strings.Contains(msg, "unknown database")
}

func isDorisVariantRawDocProjectionError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "nullable mismatch") ||
		strings.Contains(msg, "e-7412") ||
		(strings.Contains(msg, "columnnullable") && strings.Contains(msg, "columnstr"))
}

func resolveHitRawSourceR67(src json.RawMessage, nullRawDoc sql.NullString) json.RawMessage {
	if !nullRawDoc.Valid {
		return nil
	}
	rawTrim := strings.TrimSpace(nullRawDoc.String)
	if rawTrim == "" {
		return nil
	}
	if rawTrim == "{}" || rawTrim == "null" {
		if len(bytes.TrimSpace(src)) > 0 {
			return src
		}
		if rawTrim == "{}" {
			return json.RawMessage("{}")
		}
		return nil
	}
	if bytes.Equal(bytes.TrimSpace(src), []byte(rawTrim)) {
		return src
	}
	return mergeSourceWithDocVariantJSON(src, json.RawMessage(nullRawDoc.String))
}

func isMissingDeleteSignSQLErrorR68(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "__doris_delete_sign__")
}

func (b *DorisSQLBackend) queryWithMissingColumnFallbackWithMetaR80(ctx context.Context, candidates []string, args ...any) (*sql.Rows, bool, error) {
	rows, sawVariantErr, _, err := b.queryWithMissingColumnFallbackWithFullMetaR81(ctx, candidates, args...)
	return rows, sawVariantErr, err
}

func (b *DorisSQLBackend) queryWithMissingColumnFallbackWithFullMetaR81(ctx context.Context, candidates []string, args ...any) (*sql.Rows, bool, bool, error) {
	var firstErr error
	skipRawDocCast := false
	skipDeleteSign := false
	sawVariantRawDocErr := false
	sawDeleteSignMissingErr := false
	for _, q := range candidates {
		if strings.TrimSpace(q) == "" {
			continue
		}
		hasRawDocCast := strings.Contains(q, "CAST(`_doc` AS STRING)")
		if skipRawDocCast && hasRawDocCast {
			continue
		}
		hasDeleteSign := strings.Contains(q, "`__DORIS_DELETE_SIGN__`")
		if skipDeleteSign && hasDeleteSign {
			continue
		}
		execQ := prependSQLTraceComment(ctx, injectDorisQueryTimeoutHintR80(ctx, q))
		// #nosec G701 -- parameterized SQL query on strictly sanitized identifiers
		rows, err := b.db.QueryContext(ctx, execQ, args...)
		if err == nil {
			return rows, sawVariantRawDocErr, sawDeleteSignMissingErr, nil
		}
		if firstErr == nil {
			firstErr = err
		}
		if hasRawDocCast && isDorisVariantRawDocProjectionError(err) {
			sawVariantRawDocErr = true
			skipRawDocCast = true
			continue
		}
		if !isMissingColumnSQLError(err) {
			return nil, sawVariantRawDocErr, sawDeleteSignMissingErr, err
		}
		if hasDeleteSign && isMissingDeleteSignSQLErrorR68(err) {
			skipDeleteSign = true
			sawDeleteSignMissingErr = true
		}
	}
	return nil, sawVariantRawDocErr, sawDeleteSignMissingErr, firstErr
}

func (b *DorisSQLBackend) shouldProjectRawDocInQueryHits(ctx context.Context, normSQL string) bool {
	if inc, set := rawDocProjectionFromContext(ctx); set {
		return inc
	}
	if b != nil && b.conditionalRawDoc.Load() && !b.alwaysProjectRawDoc.Load() {
		return queryHitsNeedsRawDocProjection(normSQL)
	}
	return true
}

// asciiUpperSQLR89 uppercases ASCII letters only so byte offsets stay 1:1 with the input string.
func asciiUpperSQLR89(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

// asciiLowerSQLR90 lowercases ASCII letters only so byte offsets stay 1:1 with the input string.
func asciiLowerSQLR90(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func extractDorisFromDBAndTableR73(sqlStr string) (string, string, bool) {
	upper := asciiUpperSQLR89(sqlStr)
	idx := strings.Index(upper, "FROM `")
	if idx < 0 {
		return "", "", false
	}
	rest := sqlStr[idx+len("FROM `"):]
	endDB := strings.IndexByte(rest, '`')
	if endDB <= 0 || endDB+2 >= len(rest) || rest[endDB+1] != '.' || rest[endDB+2] != '`' {
		return "", "", false
	}
	dbName := rest[:endDB]
	tblPart := rest[endDB+3:]
	endTbl := strings.IndexByte(tblPart, '`')
	if endTbl <= 0 {
		return "", "", false
	}
	tblName := tblPart[:endTbl]
	afterTblUpper := asciiUpperSQLR89(tblPart[endTbl+1:])
	if strings.Contains(afterTblUpper, "FROM `") || strings.Contains(afterTblUpper, "JOIN `") {
		return "", "", false
	}
	cleanDB := strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(dbName, "``", "`")), "\x00", "")
	if cleanDB == "" {
		return "", "", false
	}
	return cleanDB, schema.SanitizeDorisIdentifier(tblName), true
}

func (b *DorisSQLBackend) QueryHits(ctx context.Context, querySQL string) (outHits []HitRow, retErr error) {
	normSQL := normalizeDorisSQL(querySQL)
	includeRawDoc := b.shouldProjectRawDocInQueryHits(ctx, normSQL)
	projRawDoc := includeRawDoc
	projRouting := true
	capDB, capTbl, hasCapTbl := extractDorisFromDBAndTableR73(normSQL)
	if hasCapTbl {
		capDB = escapeDorisDBIdent(capDB)
	}
	if hasCapTbl && b != nil {
		b.tableColCapsMu.RLock()
		mask := b.tableColCaps[capDB+"\x00"+capTbl]
		b.tableColCapsMu.RUnlock()
		if mask&tableColCapSkipRawDoc != 0 {
			projRawDoc = false
		}
		if mask&tableColCapSkipRouting != 0 {
			projRouting = false
		}
	}
	projectedSQL, hasExtraCols := injectHitsSelectColumns(normSQL, projRawDoc, projRouting)
	if b.logSQL.Load() {
		log.Printf("[Doris HitsSQL]\n%s", prependSQLTraceComment(ctx, injectDorisQueryTimeoutHintR80(ctx, projectedSQL)))
	}
	if b.db == nil {
		return nil, nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("query_hits", start, retErr)
	}()
	candidates := make([]string, 0, 4)
	candidates = append(candidates, projectedSQL)
	if hasExtraCols {
		if projRawDoc {
			if withRawDocSQL, hasRawDoc := injectRawDocSelectIntoHitsSQL(normSQL); hasRawDoc {
				candidates = append(candidates, withRawDocSQL)
			}
			if projRouting {
				if withRoutingSQL, hasRoutingOnly := injectHitsSelectColumns(normSQL, false, true); hasRoutingOnly {
					candidates = append(candidates, withRoutingSQL)
				}
			}
		}
		candidates = append(candidates, normSQL)
	}
	rows, sawVariantErr, err := b.queryWithMissingColumnFallbackWithMetaR80(ctx, candidates)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	cols, _ := rows.Columns()
	if hasExtraCols && hasCapTbl && b != nil && (projRawDoc || projRouting) {
		recordCtx := ctx
		if !projRawDoc {
			recordCtx = WithSkipRawDocProjection(ctx, true)
		}
		// Only record routing/raw_doc caps (never poison tableColCapSkipRawDoc on transient VARIANT E-7412 errors).
		var hasRawDoc, hasRouting bool
		for _, c := range cols {
			switch strings.ToLower(strings.TrimSpace(c)) {
			case "_raw_doc", "_doc":
				hasRawDoc = true
			case "_routing":
				hasRouting = true
			}
		}
		var capMask uint8
		if !hasRawDoc && projRawDoc && !sawVariantErr {
			capMask |= tableColCapSkipRawDoc
		}
		if !hasRouting && projRouting {
			capMask |= tableColCapSkipRouting
		}
		if capMask != 0 {
			capKey := capDB + "\x00" + capTbl
			b.tableColCapsMu.Lock()
			if b.tableColCaps == nil {
				b.tableColCaps = make(map[string]uint8, 16)
			}
			b.tableColCaps[capKey] |= capMask
			b.tableColCapsMu.Unlock()
		}
		_ = recordCtx
	}
	scanLayout := classifyHitsRowScanLayout(cols)

	var hits []HitRow
	for rows.Next() {
		var h HitRow
		var nullID sql.NullString
		var nullVer sql.NullInt64
		var nullSrc sql.NullString
		var nullRawDoc sql.NullString
		var nullRouting sql.NullString
		var nullScore sql.NullFloat64
		var nullTotal sql.NullInt64
		switch scanLayout {
		case hitsRowScan7RawDocAndRouting:
			if err := rows.Scan(&nullID, &nullVer, &nullSrc, &nullRawDoc, &nullRouting, &nullScore, &nullTotal); err != nil {
				return nil, err
			}
		case hitsRowScan7RoutingAndRawDoc:
			if err := rows.Scan(&nullID, &nullVer, &nullSrc, &nullRouting, &nullRawDoc, &nullScore, &nullTotal); err != nil {
				return nil, err
			}
		case hitsRowScan6RawDoc:
			if err := rows.Scan(&nullID, &nullVer, &nullSrc, &nullRawDoc, &nullScore, &nullTotal); err != nil {
				return nil, err
			}
		case hitsRowScan6Routing:
			if err := rows.Scan(&nullID, &nullVer, &nullSrc, &nullRouting, &nullScore, &nullTotal); err != nil {
				return nil, err
			}
		default:
			if err := rows.Scan(&nullID, &nullVer, &nullSrc, &nullScore, &nullTotal); err != nil {
				return nil, err
			}
		}
		if !nullID.Valid {
			continue
		}
		h.ID = nullID.String
		h.Version = nullVer.Int64
		if nullRouting.Valid {
			h.Routing = nullRouting.String
		}
		h.TotalHits = nullTotal.Int64
		if nullScore.Valid {
			h.Score = nullScore.Float64
		} else {
			h.Score = math.NaN()
		}
		h.Source = json.RawMessage(nullSrc.String)
		h.RawSource = resolveHitRawSourceR67(h.Source, nullRawDoc)
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

func (b *DorisSQLBackend) QueryAggs(ctx context.Context, aggsSQL string) (outRows []AggRow, retErr error) {
	aggsSQL = prependSQLTraceComment(ctx, injectDorisQueryTimeoutHintR80(ctx, normalizeDorisSQL(aggsSQL)))
	if b.logSQL.Load() {
		log.Printf("[Doris AggsSQL (Nereids Multi-Cast CTE)]\n%s", aggsSQL)
	}
	if b.db == nil {
		return nil, nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("query_aggs", start, retErr)
	}()
	rows, err := b.db.QueryContext(ctx, aggsSQL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []AggRow
	for rows.Next() {
		var r AggRow
		var nullAggName sql.NullString
		var nullBucket sql.NullString
		var nullVal sql.NullFloat64
		if err := rows.Scan(&nullAggName, &nullBucket, &nullVal); err != nil {
			return nil, err
		}
		if !nullAggName.Valid || !nullBucket.Valid {
			continue
		}
		r.AggName = nullAggName.String
		r.BucketKey = nullBucket.String
		if nullVal.Valid && !math.IsNaN(nullVal.Float64) && !math.IsInf(nullVal.Float64, 0) {
			r.Value = nullVal.Float64
			r.DocCount = int64(nullVal.Float64)
		} else {
			r.Weight = -1
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// QueryRows executes a read-only SQL query and returns rows keyed by column name.
func (b *DorisSQLBackend) QueryRows(ctx context.Context, querySQL string) (outRows []map[string]any, retErr error) {
	normSQL := prependSQLTraceComment(ctx, injectDorisQueryTimeoutHintR80(ctx, normalizeDorisSQL(querySQL)))
	if b.logSQL.Load() {
		log.Printf("[Doris RowsSQL]\n%s", normSQL)
	}
	if b.db == nil {
		return nil, nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("query_rows", start, retErr)
	}()
	rows, err := b.db.QueryContext(ctx, normSQL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		for i := range vals {
			vals[i] = nil
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make(map[string]any, len(cols))
		for i, col := range cols {
			if rawB, ok := vals[i].([]byte); ok {
				row[col] = string(rawB)
			} else {
				row[col] = vals[i]
			}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

type docPointRowScanLayout int

const (
	docPointScan3Base docPointRowScanLayout = iota
	docPointScan4DelSign
	docPointScan4Routing
	docPointScan5RawDocDelSign
	docPointScan5RoutingDelSign
	docPointScan5RawDocRouting
	docPointScan6RawDocRoutingDelSign
)

func classifyDocPointRowScanLayout(cols []string) docPointRowScanLayout {
	switch {
	case len(cols) >= 6:
		return docPointScan6RawDocRoutingDelSign
	case len(cols) == 5:
		c3 := strings.ToLower(strings.TrimSpace(cols[3]))
		c4 := strings.ToLower(strings.TrimSpace(cols[4]))
		if c3 == "_routing" {
			return docPointScan5RoutingDelSign
		}
		if c4 == "_routing" {
			return docPointScan5RawDocRouting
		}
		return docPointScan5RawDocDelSign
	case len(cols) == 4:
		if strings.EqualFold(strings.TrimSpace(cols[3]), "_routing") {
			return docPointScan4Routing
		}
		return docPointScan4DelSign
	default:
		return docPointScan3Base
	}
}

func scanDocPointRow(
	rows *sql.Rows,
	layout docPointRowScanLayout,
	h *HitRow,
	nullSrc *sql.NullString,
	nullRawDoc *sql.NullString,
	nullRouting *sql.NullString,
	delSign *sql.NullInt64,
) (hasDelSignCol bool, err error) {
	switch layout {
	case docPointScan6RawDocRoutingDelSign:
		return true, rows.Scan(&h.ID, &h.Version, nullSrc, nullRawDoc, nullRouting, delSign)
	case docPointScan5RawDocDelSign:
		return true, rows.Scan(&h.ID, &h.Version, nullSrc, nullRawDoc, delSign)
	case docPointScan5RoutingDelSign:
		return true, rows.Scan(&h.ID, &h.Version, nullSrc, nullRouting, delSign)
	case docPointScan5RawDocRouting:
		return false, rows.Scan(&h.ID, &h.Version, nullSrc, nullRawDoc, nullRouting)
	case docPointScan4Routing:
		return false, rows.Scan(&h.ID, &h.Version, nullSrc, nullRouting)
	case docPointScan4DelSign:
		return true, rows.Scan(&h.ID, &h.Version, nullSrc, delSign)
	default:
		return false, rows.Scan(&h.ID, &h.Version, nullSrc)
	}
}

func (b *DorisSQLBackend) clearTableColCaps() {
	if b == nil {
		return
	}
	b.tableColCapsMu.Lock()
	b.tableColCaps = nil
	b.tableColCapsMu.Unlock()
}

func (b *DorisSQLBackend) ClearTableColCaps(dbName, table string) {
	if b == nil {
		return
	}
	cleanDB := strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(dbName, "``", "`")), "\x00", "")
	safeDB := escapeDorisDBIdent(dbName)
	sanitizedTable := schema.SanitizeDorisIdentifier(table)
	b.tableColCapsMu.Lock()
	if cleanDB != "" {
		delete(b.tableColCaps, cleanDB+"\x00"+table)
		delete(b.tableColCaps, cleanDB+"\x00"+sanitizedTable)
	}
	if safeDB != "" {
		delete(b.tableColCaps, safeDB+"\x00"+table)
		delete(b.tableColCaps, safeDB+"\x00"+sanitizedTable)
	}
	b.tableColCapsMu.Unlock()
}

func (b *DorisSQLBackend) clearTableColCapsForDDL(ddl string) {
	if b == nil {
		return
	}
	if dbName, table, ok := extractDDLDBAndTableR71(ddl); ok {
		sanitizedTable := schema.SanitizeDorisIdentifier(table)
		b.tableColCapsMu.Lock()
		delete(b.tableColCaps, dbName+"\x00"+table)
		delete(b.tableColCaps, dbName+"\x00"+sanitizedTable)
		b.tableColCapsMu.Unlock()
		return
	}
	b.clearTableColCaps()
}

func (b *DorisSQLBackend) buildPointLookupCandidates(ctx context.Context, safeDB, safeTable, whereAndOrderSQL string) []string {
	skipRawDoc := false
	if inc, set := rawDocProjectionFromContext(ctx); set && !inc {
		skipRawDoc = true
	}
	// Try non-hidden-column queries ahead of __DORIS_DELETE_SIGN__ (Doris MOW filters tombstones
	// automatically and rejects __DORIS_DELETE_SIGN__ when show_hidden_columns=false).
	candidates := make([]string, 0, 8)
	if !skipRawDoc {
		candidates = append(candidates,
			// #nosec G201 -- identifiers are strictly sanitized via schema.SanitizeDorisIdentifier
			fmt.Sprintf("SELECT `_id`, `_version`, `_source`, CAST(`_doc` AS STRING) AS `_raw_doc`, `_routing` FROM `%s`.`%s` %s", safeDB, safeTable, whereAndOrderSQL),
			// #nosec G201 -- identifiers are strictly sanitized via schema.SanitizeDorisIdentifier
			fmt.Sprintf("SELECT `_id`, `_version`, `_source`, CAST(`_doc` AS STRING) AS `_raw_doc` FROM `%s`.`%s` %s", safeDB, safeTable, whereAndOrderSQL),
		)
	}
	candidates = append(candidates,
		// #nosec G201 -- identifiers are strictly sanitized via schema.SanitizeDorisIdentifier
		fmt.Sprintf("SELECT `_id`, `_version`, `_source`, `_routing` FROM `%s`.`%s` %s", safeDB, safeTable, whereAndOrderSQL),
		// #nosec G201 -- identifiers are strictly sanitized via schema.SanitizeDorisIdentifier
		fmt.Sprintf("SELECT `_id`, `_version`, `_source` FROM `%s`.`%s` %s", safeDB, safeTable, whereAndOrderSQL),
	)
	if !skipRawDoc {
		candidates = append(candidates,
			// #nosec G201 -- identifiers are strictly sanitized via schema.SanitizeDorisIdentifier
			fmt.Sprintf("SELECT `_id`, `_version`, `_source`, CAST(`_doc` AS STRING) AS `_raw_doc`, `_routing`, `__DORIS_DELETE_SIGN__` FROM `%s`.`%s` %s", safeDB, safeTable, whereAndOrderSQL),
			// #nosec G201 -- identifiers are strictly sanitized via schema.SanitizeDorisIdentifier
			fmt.Sprintf("SELECT `_id`, `_version`, `_source`, CAST(`_doc` AS STRING) AS `_raw_doc`, `__DORIS_DELETE_SIGN__` FROM `%s`.`%s` %s", safeDB, safeTable, whereAndOrderSQL),
		)
	}
	candidates = append(candidates,
		// #nosec G201 -- identifiers are strictly sanitized via schema.SanitizeDorisIdentifier
		fmt.Sprintf("SELECT `_id`, `_version`, `_source`, `_routing`, `__DORIS_DELETE_SIGN__` FROM `%s`.`%s` %s", safeDB, safeTable, whereAndOrderSQL),
		// #nosec G201 -- identifiers are strictly sanitized via schema.SanitizeDorisIdentifier
		fmt.Sprintf("SELECT `_id`, `_version`, `_source`, `__DORIS_DELETE_SIGN__` FROM `%s`.`%s` %s", safeDB, safeTable, whereAndOrderSQL),
	)
	return b.filterPointCandidatesByCaps(safeDB, safeTable, candidates)
}

func (b *DorisSQLBackend) filterPointCandidatesByCaps(dbName, table string, candidates []string) []string {
	if b == nil || len(candidates) <= 1 {
		return candidates
	}
	key := dbName + "\x00" + table
	b.tableColCapsMu.RLock()
	mask := b.tableColCaps[key]
	b.tableColCapsMu.RUnlock()
	if mask == 0 {
		return candidates
	}
	filtered := make([]string, 0, len(candidates))
	for _, q := range candidates {
		if mask&tableColCapSkipRawDoc != 0 && strings.Contains(q, "CAST(`_doc` AS STRING)") {
			continue
		}
		if mask&tableColCapSkipRouting != 0 && strings.Contains(q, "`_routing`") {
			continue
		}
		if mask&tableColCapSkipDeleteSign != 0 && strings.Contains(q, "`__DORIS_DELETE_SIGN__`") {
			continue
		}
		filtered = append(filtered, q)
	}
	if len(filtered) == 0 {
		return candidates[len(candidates)-1:]
	}
	return filtered
}

func (b *DorisSQLBackend) recordPointTableColCapsWithMetaR81(ctx context.Context, dbName, table string, cols []string, sawVariantErr, sawDeleteSignErr bool) {
	if b == nil || len(cols) == 0 {
		return
	}
	skipRawDoc := false
	if inc, set := rawDocProjectionFromContext(ctx); set && !inc {
		skipRawDoc = true
	}
	var hasRawDoc, hasRouting, hasDeleteSign bool
	for _, c := range cols {
		switch strings.ToLower(strings.TrimSpace(c)) {
		case "_raw_doc", "_doc":
			hasRawDoc = true
		case "_routing":
			hasRouting = true
		case "__doris_delete_sign__":
			hasDeleteSign = true
		}
	}
	var mask uint8
	if !hasRawDoc && !skipRawDoc && !sawVariantErr {
		mask |= tableColCapSkipRawDoc
	}
	if !hasRouting {
		mask |= tableColCapSkipRouting
	}
	if !hasDeleteSign && sawDeleteSignErr {
		mask |= tableColCapSkipDeleteSign
	}
	if mask == 0 {
		return
	}
	key := dbName + "\x00" + table
	b.tableColCapsMu.RLock()
	existing := b.tableColCaps[key]
	b.tableColCapsMu.RUnlock()
	if existing&mask == mask {
		return
	}
	b.tableColCapsMu.Lock()
	if b.tableColCaps == nil {
		b.tableColCaps = make(map[string]uint8, 16)
	}
	b.tableColCaps[key] |= mask
	b.tableColCapsMu.Unlock()
}

func (b *DorisSQLBackend) GetDocByID(ctx context.Context, dbName, table, id string) (resHit *HitRow, found bool, retErr error) {
	if b.db == nil {
		return nil, false, nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("get_doc_by_id", start, retErr)
	}()
	safeDB := escapeDorisDBIdent(dbName)
	safeTable := sanitizeAndEscapeDorisIdent(table)
	whereClause := "WHERE `_id` = ? LIMIT 1"
	if pointLookupMultiRowDedupFromContext(ctx) || strings.EqualFold(strings.TrimSpace(b.DDLOptions().TableKeyModel), "duplicate") {
		whereClause = "WHERE `_id` = ? ORDER BY `_version` DESC, `_indexed_at` DESC LIMIT 1"
	}
	candidates := b.buildPointLookupCandidates(ctx, safeDB, safeTable, whereClause)
	rows, sawVariantErr, sawDeleteSignErr, err := b.queryWithMissingColumnFallbackWithFullMetaR81(ctx, candidates, id)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()
	cols, _ := rows.Columns()
	skipRawDoc := false
	if inc, set := rawDocProjectionFromContext(ctx); set && !inc {
		skipRawDoc = true
	}
	b.recordPointTableColCapsWithMetaR81(ctx, safeDB, safeTable, cols, sawVariantErr, sawDeleteSignErr)
	layout := classifyDocPointRowScanLayout(cols)
	hasRawDocCol := layout == docPointScan5RawDocDelSign || layout == docPointScan5RawDocRouting || layout == docPointScan6RawDocRoutingDelSign
	var best HitRow
	var bestDeleted bool
	hasRow := false
	for rows.Next() {
		var h HitRow
		var nullSrc sql.NullString
		var nullRawDoc sql.NullString
		var nullRouting sql.NullString
		var delSign sql.NullInt64
		hasDelSignCol, scanErr := scanDocPointRow(rows, layout, &h, &nullSrc, &nullRawDoc, &nullRouting, &delSign)
		if scanErr != nil {
			return nil, false, scanErr
		}
		if hasRow && h.Version < best.Version {
			continue
		}
		if nullRouting.Valid {
			h.Routing = nullRouting.String
		}
		srcStr := nullSrc.String
		hasRow = true
		best = h
		best.Source = json.RawMessage(srcStr)
		best.RawSource = resolveHitRawSourceR67(best.Source, nullRawDoc)
		best.Score = 1.0
		if hasDelSignCol && delSign.Valid {
			bestDeleted = delSign.Int64 != 0
		} else if skipRawDoc || !hasRawDocCol {
			bestDeleted = !nullSrc.Valid
		} else {
			bestDeleted = !nullRawDoc.Valid && (!nullSrc.Valid || strings.TrimSpace(srcStr) == "")
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if !hasRow {
		return nil, false, nil
	}
	if bestDeleted {
		return &best, false, nil
	}
	return &best, true, nil
}

const getDocsBatchChunkSize = 4096

func (b *DorisSQLBackend) GetDocsByIDs(ctx context.Context, dbName, table string, ids []string) (resMap map[string]HitRow, retErr error) {
	out := make(map[string]HitRow, len(ids))
	if b.db == nil || len(ids) == 0 {
		return out, nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("get_docs_by_ids", start, retErr)
	}()
	safeDB := escapeDorisDBIdent(dbName)
	safeTable := sanitizeAndEscapeDorisIdent(table)
	maxVer := make(map[string]int64, len(ids))
	for startIdx := 0; startIdx < len(ids); startIdx += getDocsBatchChunkSize {
		end := startIdx + getDocsBatchChunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[startIdx:end]
		if err := b.queryDocsBatchChunk(ctx, safeDB, safeTable, chunk, out, maxVer); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (b *DorisSQLBackend) queryDocsBatchChunk(
	ctx context.Context,
	safeDB, safeTable string,
	chunk []string,
	out map[string]HitRow,
	maxVer map[string]int64,
) error {
	placeholders := make([]string, len(chunk))
	args := make([]any, len(chunk))
	for i, id := range chunk {
		placeholders[i] = "?"
		args[i] = id
	}
	inClause := strings.Join(placeholders, ",")
	whereClause := fmt.Sprintf("WHERE `_id` IN (%s)", inClause)
	if pointLookupMultiRowDedupFromContext(ctx) || strings.EqualFold(strings.TrimSpace(b.DDLOptions().TableKeyModel), "duplicate") {
		whereClause = fmt.Sprintf("WHERE `_id` IN (%s) ORDER BY `_version` ASC, `_indexed_at` ASC", inClause)
	}
	candidates := b.buildPointLookupCandidates(ctx, safeDB, safeTable, whereClause)
	rows, sawVariantErr, sawDeleteSignErr, err := b.queryWithMissingColumnFallbackWithFullMetaR81(ctx, candidates, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	cols, _ := rows.Columns()
	b.recordPointTableColCapsWithMetaR81(ctx, safeDB, safeTable, cols, sawVariantErr, sawDeleteSignErr)
	layout := classifyDocPointRowScanLayout(cols)
	for rows.Next() {
		var h HitRow
		var nullSrc sql.NullString
		var nullRawDoc sql.NullString
		var nullRouting sql.NullString
		var delSign sql.NullInt64
		hasDelSignCol, scanErr := scanDocPointRow(rows, layout, &h, &nullSrc, &nullRawDoc, &nullRouting, &delSign)
		if scanErr != nil {
			return scanErr
		}
		if prevVer, seen := maxVer[h.ID]; seen && h.Version < prevVer {
			continue
		}
		maxVer[h.ID] = h.Version
		if nullRouting.Valid {
			h.Routing = nullRouting.String
		}
		srcStr := nullSrc.String
		var isDeleted bool
		if hasDelSignCol && delSign.Valid {
			isDeleted = delSign.Int64 != 0
		} else {
			isDeleted = !nullSrc.Valid
		}
		if isDeleted {
			delete(out, h.ID)
			continue
		}
		h.Source = json.RawMessage(srcStr)
		h.RawSource = resolveHitRawSourceR67(h.Source, nullRawDoc)
		h.Score = 1.0
		out[h.ID] = h
	}
	return rows.Err()
}

func (b *DorisSQLBackend) StreamLoad(ctx context.Context, table string, ndjson []byte, syncRefresh bool) error {
	return b.StreamLoadWithOptions(ctx, table, ndjson, syncRefresh, StreamLoadOptions{})
}

// StreamLoadWithOptions streams NDJSON payload rows into Doris with explicit StreamLoadOptions.
func (b *DorisSQLBackend) StreamLoadWithOptions(ctx context.Context, table string, ndjson []byte, syncRefresh bool, opts StreamLoadOptions) error {
	if b == nil || b.streamLoad == nil {
		return nil
	}
	if strings.TrimSpace(opts.TableKeyModel) == "" {
		opts.TableKeyModel = b.DDLOptions().TableKeyModel
	}
	return b.streamLoad.LoadNDJSONWithOptions(ctx, table, ndjson, syncRefresh, opts)
}

func (b *DorisSQLBackend) InitCatalog(ctx context.Context, dbName string) error {
	if b.db == nil {
		return nil
	}
	safeDB := escapeDorisDBIdent(dbName)
	props := make([]string, 0, 6)
	for _, repProp := range schema.FormatReplicationPropertyLines(b.DDLOptions()) {
		props = append(props, "  "+repProp)
	}
	props = append(props,
		`  "enable_unique_key_merge_on_write" = "true"`,
		`  "store_row_column" = "true"`,
		`  "compression" = "zstd"`,
		`  "function_column.sequence_col" = "updated_epoch_ms"`,
	)
	ddl := fmt.Sprintf(
		"CREATE TABLE IF NOT EXISTS `%s`.`_es_catalog` (\n"+
			"  `entity_type` VARCHAR(32) NOT NULL COMMENT 'index | alias | template',\n"+
			"  `entity_key` VARCHAR(512) NOT NULL COMMENT 'Index, alias, or template name',\n"+
			"  `payload_json` STRING NOT NULL COMMENT 'Serialized metadata JSON',\n"+
			"  `updated_epoch_ms` BIGINT NOT NULL COMMENT 'Monotonic sequence timestamp'\n"+
			")\n"+
			"ENGINE = OLAP\n"+
			"UNIQUE KEY(`entity_type`, `entity_key`)\n"+
			"DISTRIBUTED BY HASH(`entity_key`) BUCKETS 4\n"+
			"PROPERTIES (\n"+
			"%s\n"+
			");",
		safeDB,
		strings.Join(props, ",\n"),
	)
	return b.execDDLWithOp(ctx, ddl, "init_catalog")
}

func (b *DorisSQLBackend) UpsertCatalogEntry(ctx context.Context, dbName string, entry CatalogEntry) (retErr error) {
	if b.db == nil {
		return nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("upsert_catalog_entry", start, retErr)
	}()
	safeDB := escapeDorisDBIdent(dbName)
	// #nosec G201 -- safeDB is strictly sanitized via sanitizeAndEscapeDorisIdent
	q := fmt.Sprintf(
		"INSERT INTO `%s`.`_es_catalog` (`entity_type`, `entity_key`, `payload_json`, `updated_epoch_ms`) VALUES (?, ?, ?, ?)",
		safeDB,
	)
	return b.execDeleteWithRetryR79(ctx, q, entry.EntityType, entry.EntityKey, entry.PayloadJSON, entry.UpdatedEpochMs)
}

func (b *DorisSQLBackend) DeleteCatalogEntry(ctx context.Context, dbName, entityType, entityKey string) (retErr error) {
	if b.db == nil {
		return nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("delete_catalog_entry", start, retErr)
	}()
	safeDB := escapeDorisDBIdent(dbName)
	// #nosec G201 -- safeDB is strictly sanitized via sanitizeAndEscapeDorisIdent
	q := fmt.Sprintf(
		"DELETE FROM `%s`.`_es_catalog` WHERE `entity_type` = ? AND `entity_key` = ?",
		safeDB,
	)
	return b.execDeleteWithRetryR79(ctx, q, entityType, entityKey)
}

// PurgeCatalogTombstones physically removes catalog tombstones (`payload_json = '__DELETED__'`)
// whose `updated_epoch_ms` is strictly older than `olderThanEpoch`.
func (b *DorisSQLBackend) PurgeCatalogTombstones(ctx context.Context, dbName string, olderThanEpoch int64) (affected int64, retErr error) {
	if b == nil || b.db == nil {
		return 0, nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("purge_catalog_tombstones", start, retErr)
	}()
	safeDB := escapeDorisDBIdent(dbName)
	// #nosec G201 -- safeDB is strictly sanitized via escapeDorisDBIdent
	q := fmt.Sprintf(
		"DELETE FROM `%s`.`_es_catalog` WHERE `payload_json` = '__DELETED__' AND `updated_epoch_ms` < ?",
		safeDB,
	)
	res, err := b.execWithRetryResultR83(ctx, q, olderThanEpoch)
	if err != nil {
		return 0, err
	}
	if res == nil {
		return 0, nil
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, nil
	}
	return n, nil
}

func scanCatalogEntryRows(rows *sql.Rows) ([]CatalogEntry, error) {
	defer func() { _ = rows.Close() }()
	var out []CatalogEntry
	for rows.Next() {
		var e CatalogEntry
		if err := rows.Scan(&e.EntityType, &e.EntityKey, &e.PayloadJSON, &e.UpdatedEpochMs); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (b *DorisSQLBackend) LoadCatalogEntries(ctx context.Context, dbName string) (outEntries []CatalogEntry, retErr error) {
	if b.db == nil {
		return nil, nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("load_catalog_entries", start, retErr)
	}()
	safeDB := escapeDorisDBIdent(dbName)
	// #nosec G201 -- safeDB is strictly sanitized via sanitizeAndEscapeDorisIdent
	q := prependSQLTraceComment(ctx, injectDorisQueryTimeoutHintR80(ctx, fmt.Sprintf(
		"SELECT `entity_type`, `entity_key`, `payload_json`, `updated_epoch_ms` FROM `%s`.`_es_catalog` ORDER BY `updated_epoch_ms` ASC",
		safeDB,
	)))
	rows, err := b.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	return scanCatalogEntryRows(rows)
}

// LoadCatalogEntriesSince fetches `_es_catalog` rows with `updated_epoch_ms >= sinceEpochMs`
// ordered ascending for incremental catalog sync and lightweight readiness verification.
func (b *DorisSQLBackend) LoadCatalogEntriesSince(ctx context.Context, dbName string, sinceEpochMs int64) (outEntries []CatalogEntry, retErr error) {
	if b == nil || b.db == nil {
		return nil, nil
	}
	if sinceEpochMs <= 0 {
		return b.LoadCatalogEntries(ctx, dbName)
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("load_catalog_entries_since", start, retErr)
	}()
	safeDB := escapeDorisDBIdent(dbName)
	// #nosec G201 -- safeDB is strictly sanitized via sanitizeAndEscapeDorisIdent
	q := prependSQLTraceComment(ctx, injectDorisQueryTimeoutHintR80(ctx, fmt.Sprintf(
		"SELECT `entity_type`, `entity_key`, `payload_json`, `updated_epoch_ms` FROM `%s`.`_es_catalog` WHERE `updated_epoch_ms` >= ? ORDER BY `updated_epoch_ms` ASC",
		safeDB,
	)))
	rows, err := b.db.QueryContext(ctx, q, sinceEpochMs)
	if err != nil {
		return nil, err
	}
	return scanCatalogEntryRows(rows)
}

// DeleteDocsByIDs physically deletes rows by _id from a Doris UNIQUE KEY MoW table
// so sequence_col (_version) floor is reset when a deleted document is later re-created with _version = 1.
func (b *DorisSQLBackend) DeleteDocsByIDs(ctx context.Context, dbName, table string, ids []string) (retErr error) {
	if b.db == nil || len(ids) == 0 {
		return nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("delete_docs_by_ids", start, retErr)
	}()
	safeDB := escapeDorisDBIdent(dbName)
	safeTable := sanitizeAndEscapeDorisIdent(table)
	if len(ids) == 1 {
		// #nosec G201 -- safeDB and safeTable are strictly sanitized via schema.SanitizeDorisIdentifier
		q := fmt.Sprintf("DELETE FROM `%s`.`%s` WHERE `_id` = ?", safeDB, safeTable)
		if b.logSQL.Load() {
			// #nosec G706 -- sanitized identifier logged only when --log-sql is enabled
			log.Printf("[Doris SQL Delete] %s (id=%q)", q, ids[0])
		}
		return b.execDeleteWithRetryR79(ctx, q, ids[0])
	}
	const chunkSize = 256
	for startIdx := 0; startIdx < len(ids); startIdx += chunkSize {
		end := startIdx + chunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[startIdx:end]
		placeholders := strings.Repeat("?,", len(chunk))
		placeholders = placeholders[:len(placeholders)-1]
		// #nosec G201 -- safeDB and safeTable are strictly sanitized via schema.SanitizeDorisIdentifier
		q := fmt.Sprintf("DELETE FROM `%s`.`%s` WHERE `_id` IN (%s)", safeDB, safeTable, placeholders)
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		if b.logSQL.Load() {
			// #nosec G706 -- sanitized identifier logged only when --log-sql is enabled
			log.Printf("[Doris SQL Delete] %s (count=%d)", q, len(chunk))
		}
		if err := b.execDeleteWithRetryR79(ctx, q, args...); err != nil {
			return err
		}
	}
	return nil
}

// DeleteDocsByIDsBeforeR79 deletes prior duplicate rows for `ids` whose `_indexed_at` is strictly
// before `cutoff` (used after safe backfill Stream Load on DUPLICATE KEY / `_indexed_at`-partitioned tables).
func (b *DorisSQLBackend) DeleteDocsByIDsBeforeR79(ctx context.Context, dbName, table string, ids []string, cutoff time.Time) (retErr error) {
	if b.db == nil || len(ids) == 0 || cutoff.IsZero() {
		return nil
	}
	start := time.Now()
	defer func() {
		b.recordSQLOp("delete_docs_by_ids_before", start, retErr)
	}()
	safeDB := escapeDorisDBIdent(dbName)
	safeTable := sanitizeAndEscapeDorisIdent(table)
	cutoffStr := cutoff.UTC().Format("2006-01-02 15:04:05.000")
	const chunkSize = 500
	for startIdx := 0; startIdx < len(ids); startIdx += chunkSize {
		end := min(startIdx+chunkSize, len(ids))
		chunk := ids[startIdx:end]
		placeholders := strings.Repeat("?,", len(chunk))
		placeholders = placeholders[:len(placeholders)-1]
		// #nosec G201 -- safeDB and safeTable are strictly sanitized via schema.SanitizeDorisIdentifier
		q := fmt.Sprintf("DELETE FROM `%s`.`%s` WHERE `_id` IN (%s) AND `_indexed_at` < ?", safeDB, safeTable, placeholders)
		args := make([]any, len(chunk)+1)
		for i, id := range chunk {
			args[i] = id
		}
		args[len(chunk)] = cutoffStr
		if b.logSQL.Load() {
			// #nosec G706 -- sanitized identifier logged only when --log-sql is enabled
			log.Printf("[Doris SQL Delete] %s (count=%d cutoff=%s)", q, len(chunk), cutoffStr)
		}
		if err := b.execDeleteWithRetryR79(ctx, q, args...); err != nil {
			return err
		}
	}
	return nil
}

// DorisBackendNodeTelemetry captures live per-BE storage, CPU, memory, and tablet telemetry
// returned by Apache Doris 4.1.3 `SHOW BACKENDS`.
type DorisBackendNodeTelemetry struct {
	BackendID             string
	Host                  string
	HttpPort              int
	Alive                 bool
	TabletNum             int64
	DataUsedCapacityBytes int64
	TrashUsedBytes        int64
	AvailCapacityBytes    int64
	TotalCapacityBytes    int64
	UsedPct               float64
	CpuCores              int
	MemLimitBytes         int64
	Version               string
}

// DorisTableDataTelemetry captures live per-table storage footprint, replica count, and row count
// returned by Apache Doris 4.1.3 `SHOW DATA FROM <db>`.
type DorisTableDataTelemetry struct {
	TableName       string
	SizeBytes       int64
	RemoteSizeBytes int64
	ReplicaCount    int64
	RowCount        int64
}

// DorisClusterTelemetry aggregates live Doris 4.1.3 `SHOW BACKENDS` and `SHOW DATA` telemetry
// for Elasticsearch `/_nodes/stats`, `/_cluster/stats`, `/_cat/nodes`, `/_cat/indices`, and `/_stats`.
type DorisClusterTelemetry struct {
	Backends           []DorisBackendNodeTelemetry
	Tables             map[string]DorisTableDataTelemetry
	AliveNodes         int
	TotalNodes         int
	TotalCapacityBytes int64
	DataUsedBytes      int64
	AvailCapacityBytes int64
	TotalTablets       int64
}

// TelemetryBackend is an optional extension implemented by *DorisSQLBackend to expose live
// Apache Doris 4.1.3 `SHOW BACKENDS` and `SHOW DATA` telemetry with graceful fallback.
type TelemetryBackend interface {
	ShowBackendsTelemetry(ctx context.Context) ([]DorisBackendNodeTelemetry, error)
	ShowDataTelemetry(ctx context.Context, dbName string) (map[string]DorisTableDataTelemetry, error)
	CollectClusterTelemetry(ctx context.Context, dbName string) *DorisClusterTelemetry
}

// ParseDorisCapacityBytes parses a Doris human-readable byte capacity string (such as
// "1.250 GB", "512.00 MB", "4.000 KiB", "0.000 ", or raw integer bytes "1048576") into bytes.
func ParseDorisCapacityBytes(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" || strings.EqualFold(s, "null") || strings.EqualFold(s, "n/a") {
		return 0
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		if iv < 0 {
			return 0
		}
		return iv
	}

	fields := strings.Fields(s)
	var numStr, unitStr string
	if len(fields) >= 2 {
		numStr = strings.ReplaceAll(fields[0], ",", "")
		unitStr = strings.ToUpper(strings.TrimSpace(fields[1]))
	} else {
		clean := strings.ReplaceAll(s, ",", "")
		splitIdx := len(clean)
		for i := 0; i < len(clean); i++ {
			c := clean[i]
			if (c < '0' || c > '9') && c != '.' && c != '-' && c != '+' {
				splitIdx = i
				break
			}
		}
		numStr = strings.TrimSpace(clean[:splitIdx])
		unitStr = strings.ToUpper(strings.TrimSpace(clean[splitIdx:]))
	}

	val, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
		return 0
	}

	var mult float64
	switch unitStr {
	case "", "B", "BYTE", "BYTES":
		mult = 1
	case "K", "KB", "KIB":
		mult = 1024
	case "M", "MB", "MIB":
		mult = 1024 * 1024
	case "G", "GB", "GIB":
		mult = 1024 * 1024 * 1024
	case "T", "TB", "TIB":
		mult = 1024 * 1024 * 1024 * 1024
	case "P", "PB", "PIB":
		mult = 1024 * 1024 * 1024 * 1024 * 1024
	default:
		return 0
	}

	res := val * mult
	if res >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	return int64(math.Round(res))
}

// ParseDorisPercent parses a Doris percentage column such as "12.34 %" or "12.34%" into a float64 (12.34).
func ParseDorisPercent(raw string) float64 {
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%"))
	if s == "" {
		return 0
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func scanDynamicStringRows(rows *sql.Rows) ([]map[string]string, error) {
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	lowerCols := make([]string, len(cols))
	for i, c := range cols {
		lowerCols[i] = strings.ToLower(strings.TrimSpace(c))
	}

	var result []map[string]string
	cells := make([]sql.NullString, len(cols))
	dest := make([]any, len(cols))
	for i := range cells {
		dest[i] = &cells[i]
	}
	for rows.Next() {
		for i := range cells {
			cells[i] = sql.NullString{}
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		rowMap := make(map[string]string, len(cols))
		for i, key := range lowerCols {
			if cells[i].Valid {
				rowMap[key] = cells[i].String
			}
		}
		result = append(result, rowMap)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func firstNonEmptyCol(row map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(row[k]); v != "" {
			return v
		}
	}
	return ""
}

func parseDorisInt64Col(raw string) int64 {
	s := strings.ReplaceAll(strings.TrimSpace(raw), ",", "")
	if s == "" {
		return 0
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil && iv >= 0 {
		return iv
	}
	if fv, err := strconv.ParseFloat(s, 64); err == nil && fv >= 0 && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
		return int64(fv)
	}
	return 0
}

// ShowBackendsTelemetry queries `SHOW BACKENDS` on Apache Doris (compatible with Doris 2.1, 3.x, and 4.1.3)
// using dynamic column-name scanning so version-specific column additions or reorderings never break scanning.
func (b *DorisSQLBackend) ShowBackendsTelemetry(ctx context.Context) ([]DorisBackendNodeTelemetry, error) {
	if b == nil || b.db == nil {
		return nil, nil
	}
	q := prependSQLTraceComment(ctx, "SHOW BACKENDS")
	if b.logSQL.Load() {
		log.Printf("[Doris SQL Telemetry] %s", q)
	}
	rows, err := b.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	rowMaps, err := scanDynamicStringRows(rows)
	if err != nil {
		return nil, err
	}

	nodes := make([]DorisBackendNodeTelemetry, 0, len(rowMaps))
	for _, m := range rowMaps {
		aliveStr := firstNonEmptyCol(m, "alive")
		alive := strings.EqualFold(aliveStr, "true") || aliveStr == "1"
		httpPort := int(parseDorisInt64Col(firstNonEmptyCol(m, "httpport", "http_port")))
		cpuCores := int(parseDorisInt64Col(firstNonEmptyCol(m, "cpucores", "cpu_cores")))
		if cpuCores == 0 {
			if statusRaw := firstNonEmptyCol(m, "status"); strings.HasPrefix(statusRaw, "{") {
				var statusObj map[string]any
				if json.Unmarshal([]byte(statusRaw), &statusObj) == nil {
					if cVal, ok := statusObj["cpu_cores"]; ok {
						cpuCores = int(parseDorisInt64Col(fmt.Sprintf("%v", cVal)))
					}
				}
			}
		}

		dataUsed := ParseDorisCapacityBytes(firstNonEmptyCol(m, "datausedcapacity", "data_used_capacity"))
		trashUsed := ParseDorisCapacityBytes(firstNonEmptyCol(m, "trashusedcapacity", "trash_used_capacity"))
		availCap := ParseDorisCapacityBytes(firstNonEmptyCol(m, "availcapacity", "avail_capacity"))
		totalCap := ParseDorisCapacityBytes(firstNonEmptyCol(m, "totalcapacity", "total_capacity"))
		if totalCap == 0 && (dataUsed > 0 || availCap > 0) {
			totalCap = dataUsed + trashUsed + availCap
		} else if availCap == 0 && totalCap > dataUsed+trashUsed {
			availCap = totalCap - dataUsed - trashUsed
		}

		usedPct := ParseDorisPercent(firstNonEmptyCol(m, "usedpct", "used_pct", "maxdiskusedpct"))
		if usedPct == 0 && totalCap > 0 && dataUsed > 0 {
			usedPct = (float64(dataUsed) * 100.0) / float64(totalCap)
		}

		node := DorisBackendNodeTelemetry{
			BackendID:             firstNonEmptyCol(m, "backendid", "backend_id", "id"),
			Host:                  firstNonEmptyCol(m, "host", "ip"),
			HttpPort:              httpPort,
			Alive:                 alive,
			TabletNum:             parseDorisInt64Col(firstNonEmptyCol(m, "tabletnum", "tablet_num")),
			DataUsedCapacityBytes: dataUsed,
			TrashUsedBytes:        trashUsed,
			AvailCapacityBytes:    availCap,
			TotalCapacityBytes:    totalCap,
			UsedPct:               usedPct,
			CpuCores:              cpuCores,
			MemLimitBytes:         ParseDorisCapacityBytes(firstNonEmptyCol(m, "memlimit", "mem_limit")),
			Version:               firstNonEmptyCol(m, "version"),
		}
		nodes = append(nodes, node)
	}
	if b.streamLoad != nil && len(nodes) > 0 {
		beHosts := make([]string, 0, len(nodes))
		var discoveredBEs []string
		feScheme := "http"
		if beScheme := b.streamLoad.ConfiguredBEScheme(); beScheme == "http" || beScheme == "https" {
			feScheme = beScheme
		} else if feURL, feErr := b.streamLoad.parseConfiguredFEURL(); feErr == nil && feURL.Scheme != "" {
			feScheme = strings.ToLower(feURL.Scheme)
		}
		sawHTTPPort := false
		for _, node := range nodes {
			if node.Host != "" {
				beHosts = append(beHosts, node.Host)
				if node.HttpPort > 0 {
					sawHTTPPort = true
					if node.Alive {
						discoveredBEs = append(discoveredBEs, fmt.Sprintf("%s://%s", feScheme, net.JoinHostPort(node.Host, strconv.Itoa(node.HttpPort))))
					}
				}
			}
		}
		if len(beHosts) > 0 {
			b.streamLoad.AllowBEHosts(beHosts)
		}
		if sawHTTPPort {
			b.streamLoad.SetDiscoveredBEs(discoveredBEs)
		}
	}
	return nodes, nil
}

func isDorisShowDataSummaryRow(tableName string) bool {
	switch strings.ToLower(strings.TrimSpace(tableName)) {
	case "", "total", "quota", "left", "transaction quota":
		return true
	default:
		return false
	}
}

func parseDorisShowDataRowMapsR73(rowMaps []map[string]string) map[string]DorisTableDataTelemetry {
	out := make(map[string]DorisTableDataTelemetry)
	for _, m := range rowMaps {
		tbl := firstNonEmptyCol(m, "tablename", "table_name", "table")
		if tbl == "" || isDorisShowDataSummaryRow(tbl) {
			continue
		}
		out[tbl] = DorisTableDataTelemetry{
			TableName:       tbl,
			SizeBytes:       ParseDorisCapacityBytes(firstNonEmptyCol(m, "size", "datasize", "data_size")),
			RemoteSizeBytes: ParseDorisCapacityBytes(firstNonEmptyCol(m, "remotesize", "remote_size")),
			ReplicaCount:    parseDorisInt64Col(firstNonEmptyCol(m, "replicacount", "replica_count")),
			RowCount:        parseDorisInt64Col(firstNonEmptyCol(m, "rowcount", "row_count")),
		}
	}
	return out
}

// ShowDataTelemetry returns per-table byte sizes, replica counts, and row counts for `dbName`,
// caching results for 2s under singleflight and safely scoping sessions (`USE <db>` / `information_schema.tables`)
// when Doris MySQL connections have no default database selected.
func (b *DorisSQLBackend) ShowDataTelemetry(ctx context.Context, dbName string) (map[string]DorisTableDataTelemetry, error) {
	out := make(map[string]DorisTableDataTelemetry)
	if b == nil || b.db == nil {
		return out, nil
	}

	trimmedDB := strings.TrimSpace(dbName)
	cacheKey := trimmedDB
	now := time.Now()
	b.showDataMu.RLock()
	if b.showDataCache != nil {
		if ent, ok := b.showDataCache[cacheKey]; ok && now.Before(ent.expiresAt) {
			cp := maps.Clone(ent.tables)
			b.showDataMu.RUnlock()
			return cp, nil
		}
	}
	b.showDataMu.RUnlock()

	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	val, err, _ := b.showDataSF.DoCtx(ctx, "show_data:"+cacheKey, func() (any, error) {
		sfCtx, sfCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer sfCancel()
		b.showDataMu.RLock()
		if b.showDataCache != nil {
			if ent, ok := b.showDataCache[cacheKey]; ok && time.Now().Before(ent.expiresAt) {
				cp := maps.Clone(ent.tables)
				b.showDataMu.RUnlock()
				return cp, nil
			}
		}
		b.showDataMu.RUnlock()

		var rowMaps []map[string]string
		var lastErr error
		safeDB := ""
		if trimmedDB != "" {
			safeDB = escapeDorisDBIdent(trimmedDB)
			// Prefer USE `<db>` + SHOW DATA on Doris 4.x (which rejects SHOW DATA FROM `<db>` with error 1064).
			if conn, cErr := b.db.Conn(sfCtx); cErr == nil {
				func() {
					switchedDB := false
					defer func() {
						if switchedDB {
							restored := false
							if defDB := b.defaultDBName(); defDB != "" {
								safeDefDB := escapeDorisDBIdent(defDB)
								if safeDefDB != "" && !strings.EqualFold(safeDB, safeDefDB) {
									restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 2*time.Second)
									restoreSQL := prependSQLTraceComment(restoreCtx, fmt.Sprintf("USE `%s`", safeDefDB)) // #nosec G201 -- safeDefDB sanitized
									if _, rErr := conn.ExecContext(restoreCtx, restoreSQL); rErr == nil {
										restored = true
									}
									restoreCancel()
								} else if safeDefDB != "" {
									restored = true
								}
							}
							if !restored {
								_ = conn.Raw(func(any) error { return driver.ErrBadConn })
							}
						}
						_ = conn.Close()
					}()
					useSQL := prependSQLTraceComment(sfCtx, fmt.Sprintf("USE `%s`", safeDB)) // #nosec G201 -- safeDB sanitized
					if _, uErr := conn.ExecContext(sfCtx, useSQL); uErr == nil {
						switchedDB = true
						sdSQL := prependSQLTraceComment(sfCtx, "SHOW DATA")
						if sdRows, sdErr := conn.QueryContext(sfCtx, sdSQL); sdErr == nil {
							scanned, scanErr := scanDynamicStringRows(sdRows)
							_ = sdRows.Close()
							if scanErr == nil && hasShowDataTableColumnR74(scanned) {
								rowMaps = scanned
								lastErr = nil
							} else if scanErr != nil {
								lastErr = scanErr
							} else {
								lastErr = errors.New("unexpected SHOW DATA result without TableName column")
							}
						} else {
							lastErr = sdErr
						}
					} else {
						lastErr = uErr
					}
				}()
			} else {
				lastErr = cErr
			}
		}

		if rowMaps == nil {
			var queries []string
			if trimmedDB != "" {
				queries = append(queries, fmt.Sprintf("SHOW DATA FROM `%s`", safeDB))
			}
			queries = append(queries, "SHOW DATA")
			for _, rawSQL := range queries {
				q := prependSQLTraceComment(sfCtx, rawSQL)
				if b.logSQL.Load() {
					// #nosec G706 -- safeDB is sanitized via schema.SanitizeDorisIdentifier
					log.Printf("[Doris SQL Telemetry] %s", q)
				}
				rows, qErr := b.db.QueryContext(sfCtx, q) // #nosec G701 -- safeDB is strictly sanitized via schema.SanitizeDorisIdentifier
				if qErr != nil {
					lastErr = qErr
					continue
				}
				scanned, scanErr := scanDynamicStringRows(rows)
				_ = rows.Close()
				if scanErr != nil {
					lastErr = scanErr
					continue
				}
				rowMaps = scanned
				lastErr = nil
				break
			}
		}

		if lastErr != nil && trimmedDB != "" {
			infoSQL := prependSQLTraceComment(sfCtx,
				"SELECT TABLE_NAME AS tablename, COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS size, COALESCE(TABLE_ROWS, 0) AS rowcount FROM information_schema.tables WHERE TABLE_SCHEMA = ?")
			if iRows, iErr := b.db.QueryContext(sfCtx, infoSQL, trimmedDB); iErr == nil {
				scanned, scanErr := scanDynamicStringRows(iRows)
				_ = iRows.Close()
				if scanErr == nil {
					rowMaps = scanned
					lastErr = nil
				}
			}
		}
		if lastErr != nil {
			return map[string]DorisTableDataTelemetry{}, lastErr
		}
		parsed := parseDorisShowDataRowMapsR73(rowMaps)
		if len(parsed) > 0 {
			b.showDataMu.Lock()
			if b.showDataCache == nil {
				b.showDataCache = make(map[string]showDataCacheEntryR73, 4)
			}
			b.showDataCache[cacheKey] = showDataCacheEntryR73{
				tables:    parsed,
				expiresAt: time.Now().Add(2 * time.Second),
			}
			b.showDataMu.Unlock()
		}
		return maps.Clone(parsed), nil
	})
	if err != nil {
		return out, err
	}
	resMap, _ := val.(map[string]DorisTableDataTelemetry)
	return maps.Clone(resMap), nil
}

// CollectClusterTelemetry gathers both `SHOW BACKENDS` and `SHOW DATA` telemetry from Apache Doris 4.1.3,
// degrading gracefully if either query fails due to privilege restrictions or mock SQL environments.
func (b *DorisSQLBackend) CollectClusterTelemetry(ctx context.Context, dbName string) *DorisClusterTelemetry {
	summary := &DorisClusterTelemetry{
		Tables: make(map[string]DorisTableDataTelemetry),
	}
	if b == nil || b.db == nil {
		return summary
	}

	if backends, err := b.ShowBackendsTelemetry(ctx); err == nil {
		summary.Backends = backends
		summary.TotalNodes = len(backends)
		for _, node := range backends {
			if node.Alive {
				summary.AliveNodes++
			}
			summary.TotalCapacityBytes += node.TotalCapacityBytes
			summary.DataUsedBytes += node.DataUsedCapacityBytes
			summary.AvailCapacityBytes += node.AvailCapacityBytes
			summary.TotalTablets += node.TabletNum
		}
	} else if b.logSQL.Load() {
		log.Printf("[Doris SQL Telemetry] SHOW BACKENDS fallback: %v", err)
	}

	if tables, err := b.ShowDataTelemetry(ctx, dbName); err == nil && tables != nil {
		summary.Tables = tables
	} else if err != nil && b.logSQL.Load() {
		log.Printf("[Doris SQL Telemetry] SHOW DATA fallback: %v", err)
	}

	return summary
}

func hasShowDataTableColumnR74(rowMaps []map[string]string) bool {
	if len(rowMaps) == 0 {
		return true
	}
	for _, rm := range rowMaps {
		if _, ok := rm["tablename"]; ok {
			return true
		}
		if _, ok := rm["table_name"]; ok {
			return true
		}
	}
	return false
}

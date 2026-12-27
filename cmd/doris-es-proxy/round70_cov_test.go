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

package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
)

type r70CovDriver struct{}

type r70CovRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *r70CovRows) Columns() []string { return r.cols }
func (r *r70CovRows) Close() error      { return nil }
func (r *r70CovRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

type r70CovConn struct {
	handler func(query string) (*r70CovRows, error)
}

var (
	r70CovOnce sync.Once
	r70CovMu   sync.Mutex
	r70CovFns  = map[string]func(query string) (*r70CovRows, error){}
)

func registerR70CovDriver(t *testing.T, key string, fn func(query string) (*r70CovRows, error)) {
	t.Helper()
	r70CovOnce.Do(func() {
		sql.Register("round70_cov_mock", r70CovDriver{})
	})
	r70CovMu.Lock()
	r70CovFns[key] = fn
	r70CovMu.Unlock()
	t.Cleanup(func() {
		r70CovMu.Lock()
		delete(r70CovFns, key)
		r70CovMu.Unlock()
	})
}

func (r70CovDriver) Open(name string) (driver.Conn, error) {
	key := name
	if idx := strings.Index(name, "/"); idx >= 0 {
		key = name[idx+1:]
	}
	if qIdx := strings.Index(key, "?"); qIdx >= 0 {
		key = key[:qIdx]
	}
	r70CovMu.Lock()
	fn := r70CovFns[key]
	r70CovMu.Unlock()
	return &r70CovConn{handler: fn}, nil
}

func (c *r70CovConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *r70CovConn) Close() error                        { return nil }
func (c *r70CovConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }
func (c *r70CovConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if c.handler != nil {
		return c.handler(query)
	}
	return &r70CovRows{cols: []string{"v"}, rows: [][]driver.Value{{"8.0.29-Doris-4.1.4"}}}, nil
}

func TestRound70Cov_CheckDoctorBEHTTP(t *testing.T) {
	t.Parallel()
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer okSrv.Close()

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()

	closedSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedAddr := closedSrv.Listener.Addr().(*net.TCPAddr)
	closedSrv.Close()

	okAddr := okSrv.Listener.Addr().(*net.TCPAddr)
	badAddr := badSrv.Listener.Addr().(*net.TCPAddr)

	// No valid alive nodes -> empty string.
	if got := checkDoctorBEHTTP(context.Background(), "http://127.0.0.1:8030", "", []proxy.DorisBackendNodeTelemetry{
		{Host: "127.0.0.1", HttpPort: okAddr.Port, Alive: false},
		{Host: "   ", HttpPort: okAddr.Port, Alive: true},
		{Host: "127.0.0.1", HttpPort: 0, Alive: true},
	}); got != "" {
		t.Fatalf("expected empty string when no valid alive nodes, got %q", got)
	}

	// Mix of healthy, 503, and unreachable nodes.
	nodes := []proxy.DorisBackendNodeTelemetry{
		{Host: okAddr.IP.String(), HttpPort: okAddr.Port, Alive: true},
		{Host: badAddr.IP.String(), HttpPort: badAddr.Port, Alive: true},
		{Host: closedAddr.IP.String(), HttpPort: closedAddr.Port, Alive: true},
	}
	got := checkDoctorBEHTTP(context.Background(), "http://127.0.0.1:8030", "", nodes)
	if got != "1/3 alive BE /api/health reachable" {
		t.Fatalf("unexpected BE HTTP summary: %q", got)
	}

	// Also exercise https scheme branch and checkDoctorBEHTTP redirect policy.
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer redirectSrv.Close()
	redAddr := redirectSrv.Listener.Addr().(*net.TCPAddr)

	// HTTPS against plain HTTP server fails TLS handshake cleanly, hitting scheme="https" and err != nil branch.
	gotHTTPS := checkDoctorBEHTTP(context.Background(), "https://127.0.0.1:8443", "", []proxy.DorisBackendNodeTelemetry{
		{Host: okAddr.IP.String(), HttpPort: okAddr.Port, Alive: true},
	})
	if gotHTTPS != "0/1 alive BE /api/health reachable" {
		t.Fatalf("unexpected HTTPS BE HTTP summary: %q", gotHTTPS)
	}

	// Redirect (<400) counts as reachable without following redirects.
	gotRedir := checkDoctorBEHTTP(context.Background(), "http://127.0.0.1:8030", "", []proxy.DorisBackendNodeTelemetry{
		{Host: redAddr.IP.String(), HttpPort: redAddr.Port, Alive: true},
	})
	if gotRedir != "1/1 alive BE /api/health reachable" {
		t.Fatalf("unexpected redirect BE HTTP summary: %q", gotRedir)
	}
}

func TestRound70Cov_CheckDoctorFEHTTP_And_DoctorDriverBranches(t *testing.T) {
	t.Parallel()
	// Empty endpoint
	if _, err := checkDoctorFEHTTP(context.Background(), "  ", "root", ""); err == nil {
		t.Fatalf("expected error for empty FE HTTP endpoint")
	}

	// Invalid URL
	if _, err := checkDoctorFEHTTP(context.Background(), "ftp://127.0.0.1:8030", "root", ""); err == nil {
		t.Fatalf("expected error for non-http FE URL")
	}

	// Fallback from 404 /api/bootstrap to 200 /api/health, plus BasicAuth from URL userinfo
	var seenAuth string
	feFallbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/api/bootstrap" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer feFallbackSrv.Close()
	feFallbackHost := strings.TrimPrefix(feFallbackSrv.URL, "http://")
	status, err := checkDoctorFEHTTP(context.Background(), "http://alice:secret@"+feFallbackHost, "root", "")
	if err != nil || status != http.StatusOK || !strings.HasPrefix(seenAuth, "Basic ") {
		t.Fatalf("expected 200 fallback with BasicAuth, got status=%d err=%v auth=%q", status, err, seenAuth)
	}

	// Redirect does not follow and returns 302 with nil error
	feRedirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer feRedirSrv.Close()
	status, err = checkDoctorFEHTTP(context.Background(), feRedirSrv.URL, "root", "")
	if err != nil || status != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got status=%d err=%v", status, err)
	}

	// FE 500 error
	fe500Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer fe500Srv.Close()

	// sql.Open failure path in runDoctorSubcommandWithDriver (both HTTP OK and HTTP 500 and unreachable)
	var out bytes.Buffer
	err = runDoctorSubcommandWithDriver("no_such_sql_driver_r70", []string{"--doris-http", feFallbackSrv.URL}, &out, &out)
	if err == nil || !strings.Contains(out.String(), "OK (HTTP 200)") {
		t.Fatalf("expected driver failure with HTTP 200 fallback, err=%v out=%s", err, out.String())
	}

	out.Reset()
	err = runDoctorSubcommandWithDriver("no_such_sql_driver_r70", []string{"--doris-http", fe500Srv.URL}, &out, &out)
	if err == nil || !strings.Contains(out.String(), "FAIL (HTTP 500)") {
		t.Fatalf("expected driver failure with HTTP 500 fallback, err=%v out=%s", err, out.String())
	}

	out.Reset()
	err = runDoctorSubcommandWithDriver("no_such_sql_driver_r70", []string{"--doris-http", "http://127.0.0.1:1"}, nil, &out)
	if err == nil {
		t.Fatalf("expected error with nil stdout and unreachable FE HTTP")
	}

	// Mock SQL driver: both VERSION() and @@version_comment failing
	registerR70CovDriver(t, "ver_fail", func(query string) (*r70CovRows, error) {
		return nil, errors.New("version query failed")
	})
	out.Reset()
	err = runDoctorSubcommandWithDriver("round70_cov_mock", []string{"--doris-dsn", "root:@tcp(127.0.0.1:9030)/ver_fail", "--doris-http", feFallbackSrv.URL}, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "FE MySQL version query failed") {
		t.Fatalf("expected version query failure, err=%v out=%s", err, out.String())
	}

	// Mock SQL driver: empty VERSION(), non-empty @@version_comment, healthy BE HTTP server, empty --doris-db
	beHealthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer beHealthSrv.Close()
	beAddr := beHealthSrv.Listener.Addr().(*net.TCPAddr)

	registerR70CovDriver(t, "full_be_ok", func(query string) (*r70CovRows, error) {
		u := strings.ToUpper(query)
		switch {
		case strings.Contains(u, "SELECT VERSION()"):
			return &r70CovRows{cols: []string{"v"}, rows: [][]driver.Value{{""}}}, nil
		case strings.Contains(u, "VERSION_COMMENT"):
			return &r70CovRows{cols: []string{"c"}, rows: [][]driver.Value{{"Doris version 3.1.0"}}}, nil
		case strings.Contains(u, "SHOW BACKENDS"):
			return &r70CovRows{
				cols: []string{"BackendId", "Host", "HttpPort", "Alive"},
				rows: [][]driver.Value{{"10001", beAddr.IP.String(), strconv.Itoa(beAddr.Port), "true"}},
			}, nil
		default:
			return &r70CovRows{cols: []string{"c"}, rows: [][]driver.Value{{int64(0)}}}, nil
		}
	})
	out.Reset()
	err = runDoctorSubcommandWithDriver("round70_cov_mock", []string{
		"--doris-dsn", "root:@tcp(127.0.0.1:9030)/full_be_ok",
		"--doris-http", feFallbackSrv.URL,
		"--doris-db", "",
	}, &out, &out)
	if err != nil {
		t.Fatalf("expected success with empty doris-db and healthy BE HTTP, got %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "BE HTTP check: 1/1 alive BE /api/health reachable") || !strings.Contains(out.String(), "SKIPPED (--doris-db empty)") {
		t.Fatalf("expected BE HTTP check and skipped catalog in output:\n%s", out.String())
	}

	// Mock SQL driver: FE HTTP returns 500 while MySQL OK
	out.Reset()
	err = runDoctorSubcommandWithDriver("round70_cov_mock", []string{
		"--doris-dsn", "root:@tcp(127.0.0.1:9030)/full_be_ok",
		"--doris-http", fe500Srv.URL,
		"--doris-db", "es_compat",
	}, &out, &out)
	if err == nil || !strings.Contains(out.String(), "FAIL (HTTP 500)") {
		t.Fatalf("expected FE HTTP 500 failure, err=%v out=%s", err, out.String())
	}
}

func TestRound70Cov_Helpers_And_Subcommands(t *testing.T) {
	t.Parallel()
	// probeDorisStartupVersion: nil backend and version_comment enrichment
	if ver, err := probeDorisStartupVersion(context.Background(), nil, nil); err != nil || ver != "" {
		t.Fatalf("expected empty version for nil backend, got %q %v", ver, err)
	}
	registerR70CovDriver(t, "probe_comment", func(query string) (*r70CovRows, error) {
		if strings.Contains(strings.ToUpper(query), "VERSION_COMMENT") {
			return &r70CovRows{cols: []string{"c"}, rows: [][]driver.Value{{"Apache Doris 4.1.4"}}}, nil
		}
		return &r70CovRows{cols: []string{"v"}, rows: [][]driver.Value{{"5.7.99"}}}, nil
	})
	db, err := sql.Open("round70_cov_mock", "root:@tcp(127.0.0.1:9030)/probe_comment")
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	defer func() { _ = db.Close() }()
	ver, err := probeDorisStartupVersion(context.Background(), db, proxy.NewDorisSQLBackend(db, nil))
	if err != nil || ver != "5.7.99 (Apache Doris 4.1.4)" {
		t.Fatalf("unexpected probeDorisStartupVersion result: %q err=%v", ver, err)
	}

	// parseDorisSemver & dorisSupportsUniqueKeyANN edge branches
	if _, _, _, ok := parseDorisSemver("Doris-4"); ok {
		t.Fatalf("expected single-part version to fail")
	}
	if _, _, _, ok := parseDorisSemver("Doris-99999999999999999999999.1.0"); ok {
		t.Fatalf("expected integer overflow version part to fail")
	}
	if !dorisSupportsUniqueKeyANN("Doris-5.0.0") {
		t.Fatalf("expected Doris 5.0.0 to support Unique Key ANN")
	}
	if dorisSupportsUniqueKeyANN("Doris-3.0.1") {
		t.Fatalf("expected Doris 3.0.1 not to support Unique Key ANN")
	}
	if dorisSupportsUniqueKeyANN("Doris-4.0.9") {
		t.Fatalf("expected Doris 4.0.9 not to support Unique Key ANN")
	}

	// redactURLCredentials mixed comma list (not all URLs)
	if got := redactURLCredentials("http://u:p@host,not_a_url"); !strings.Contains(got, "host") {
		t.Fatalf("unexpected redactURLCredentials output: %q", got)
	}

	// buildSlogLogger nil writer + warn/error levels
	if l, err := buildSlogLogger("text", "warn", nil); err != nil || l == nil {
		t.Fatalf("expected warn text logger with nil out, err=%v", err)
	}
	if l, err := buildSlogLogger("json", "error", io.Discard); err != nil || l == nil {
		t.Fatalf("expected error json logger, err=%v", err)
	}

	// normalizeBM25ModeCLI + normalizeBESchemeCLI
	if got, err := normalizeBM25ModeCLI("exact-corpus-scan"); err != nil || got != proxy.BM25ModeExactCorpusScan {
		t.Fatalf("unexpected normalizeBM25ModeCLI: %q %v", got, err)
	}
	if _, err := normalizeBESchemeCLI("ftp"); err == nil {
		t.Fatalf("expected error for invalid --doris-be-scheme")
	}

	// isDoctorMissingCatalogError(nil)
	if isDoctorMissingCatalogError(nil) {
		t.Fatalf("expected false for nil error")
	}

	// runTranspileSubcommandErr branches: invalid DDL flags, auto-partition flags, transpile error
	if err := runTranspileSubcommandErr([]string{"--doris-vector-ann-ivf-nlist", "0"}, strings.NewReader("{}"), io.Discard, io.Discard); err == nil {
		t.Fatalf("expected error for --doris-vector-ann-ivf-nlist 0")
	}
	var transpileOut bytes.Buffer
	if err := runTranspileSubcommandErr([]string{
		"--doris-auto-partition-interval", "day",
		"--doris-auto-partition-column", "ts",
	}, strings.NewReader(`{"query":{"match_all":{}}}`), &transpileOut, io.Discard); err != nil {
		t.Fatalf("unexpected transpile error: %v", err)
	}
	if err := runTranspileSubcommandErr([]string{}, strings.NewReader(`{"query":{"query_string":{"query":"[1 TO"}}}`), io.Discard, io.Discard); err == nil {
		t.Fatalf("expected transpile error for invalid query_string")
	}

	// runServerErr validation branches
	if err := runServerErr(context.Background(), []string{"--doris-be-scheme", "bad"}, io.Discard, nil); err == nil {
		t.Fatalf("expected error for invalid --doris-be-scheme")
	}
	if err := runServerErr(context.Background(), []string{"--seq-flush-interval", "-1s"}, io.Discard, nil); err == nil {
		t.Fatalf("expected error for negative --seq-flush-interval")
	}

	// runMigrateSchemaSubcommandErr with httptest redirect and out-dir failure
	migRedirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer migRedirSrv.Close()
	if err := runMigrateSchemaSubcommandErr([]string{"--es-url", migRedirSrv.URL, "--es-insecure-skip-verify"}, io.Discard, io.Discard); err == nil {
		t.Fatalf("expected error on redirect HTTP 302")
	}

	migOKSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"logs":{"mappings":{"properties":{"msg":{"type":"text"}}}}}`)
	}))
	defer migOKSrv.Close()
	blockingFile := filepath.Join(t.TempDir(), "not_a_dir")
	if err := os.WriteFile(blockingFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if err := runMigrateSchemaSubcommandErr([]string{"--es-url", migOKSrv.URL, "--out-dir", blockingFile}, io.Discard, io.Discard); err == nil {
		t.Fatalf("expected MkdirAll failure when --out-dir is an existing file")
	}

	// runSleepSubcommandErr canceled context branch
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if err := runSleepSubcommandErr(cctx, []string{"10s"}); err != nil {
		t.Fatalf("expected nil on canceled sleep context, got %v", err)
	}
}

func TestRound70Cov_Wave10_DoctorHTTP_UnreachableAndInvalidURL(t *testing.T) {
	t.Parallel()
	_ = checkDoctorBEHTTP(context.Background(), "http://127.0.0.1:8030", "", []proxy.DorisBackendNodeTelemetry{
		{Host: "bad host\x7f", HttpPort: 8040, Alive: true},
	})
	_, _ = checkDoctorFEHTTP(context.Background(), "http://bad host\x7f:8030", "", "")
}

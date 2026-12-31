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
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRound97_ServerFlagsUsageAndEmptyEnvs(t *testing.T) {
	noopListen := func(*http.Server, string, string) error { return http.ErrServerClosed }

	t.Run("usage lists serve subcommand", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		err := runCLI(context.Background(), []string{"--help"}, strings.NewReader(""), &out, &errBuf, noopListen)
		if !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("expected flag.ErrHelp, got %v", err)
		}
		if !strings.Contains(errBuf.String(), "  serve ") {
			t.Fatalf("expected usage output to list serve subcommand, got:\n%s", errBuf.String())
		}
	})

	t.Run("rejects negative bulk coalesce and query cache flags", func(t *testing.T) {
		cases := []struct {
			args    []string
			wantSub string
		}{
			{[]string{"serve", "--in-memory", "--bulk-coalesce-ms=-1"}, "--bulk-coalesce-ms must be >= 0"},
			{[]string{"serve", "--in-memory", "--bulk-coalesce-bytes=-1"}, "--bulk-coalesce-bytes must be >= 0"},
			{[]string{"serve", "--in-memory", "--bulk-coalesce-ms=10", "--bulk-coalesce-bytes=0"}, "--bulk-coalesce-bytes must be > 0 when --bulk-coalesce-ms > 0"},
			{[]string{"serve", "--in-memory", "--query-cache-ttl=-1s"}, "--query-cache-ttl must be >= 0"},
		}
		for _, tc := range cases {
			var out, errBuf bytes.Buffer
			err := runCLI(context.Background(), tc.args, strings.NewReader(""), &out, &errBuf, noopListen)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("args=%v: expected error containing %q, got %v", tc.args, tc.wantSub, err)
			}
		}
	})

	t.Run("whitespace-only env vars treated as unset", func(t *testing.T) {
		t.Setenv("DORIS_STORE_ROW_COLUMN", "   ")
		t.Setenv("SEQ_FLUSH_INTERVAL", "   ")
		var out, errBuf bytes.Buffer
		if err := runCLI(context.Background(), []string{"serve", "--in-memory", "--listen=127.0.0.1:0"}, strings.NewReader(""), &out, &errBuf, noopListen); err != nil {
			t.Fatalf("expected whitespace-only env vars to be tolerated, got %v", err)
		}
	})
}

func TestRound97_ShutdownTimeoutLogsWarning(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var logBuf bytes.Buffer
	addrCh := make(chan string, 1)
	doneCh := make(chan error, 1)

	listenFn := func(s *http.Server, _, _ string) error {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		addrCh <- ln.Addr().String()
		return s.Serve(ln)
	}

	go func() {
		doneCh <- runServerErr(ctx, []string{
			"--in-memory",
			"--listen=127.0.0.1:0",
			"--shutdown-drain-grace=0s",
			"--shutdown-timeout=30ms",
		}, &logBuf, listenFn)
	}()

	addr := <-addrCh
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		cancel()
		t.Fatalf("failed to dial server: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Hold an incomplete HTTP request open so httpServer.Shutdown hits its deadline.
	if _, err := fmt.Fprint(conn, "POST /_bulk HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1024\r\n\r\n"); err != nil {
		cancel()
		t.Fatalf("failed to send partial request: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	cancel()

	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("expected nil error on graceful shutdown timeout, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for server shutdown")
	}

	if !strings.Contains(logBuf.String(), "HTTP server shutdown returned error") {
		t.Fatalf("expected shutdown warning log, got:\n%s", logBuf.String())
	}
}

func TestRound97_RejectsExtraPositionalArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"transpile", []string{"transpile", "extra"}},
		{"ddl", []string{"ddl", "extra"}},
		{"doctor", []string{"doctor", "extra"}},
		{"migrate-schema", []string{"migrate-schema", "extra"}},
		{"probe", []string{"probe", "http://127.0.0.1:9200/healthz", "extra"}},
		{"sleep", []string{"sleep", "0", "extra"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			err := runCLI(context.Background(), tc.args, strings.NewReader("{}"), &out, &errBuf, nil)
			if err == nil || !strings.Contains(err.Error(), "unexpected positional argument") {
				t.Fatalf("args=%v: expected unexpected positional argument error, got %v", tc.args, err)
			}
		})
	}
}

func TestRound97_ProbeDoesNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/target":
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	err := runProbeSubcommandErr(context.Background(), []string{srv.URL + "/redir"}, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected HTTP 302 error without following redirect, got %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("expected redirect target not to be requested, got %d hits", targetHits.Load())
	}
}

func TestRound97_DoctorPropagatesContext(t *testing.T) {
	var hits atomic.Int32
	feSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer feSrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var out, errBuf bytes.Buffer
	err := runCLI(ctx, []string{"doctor", "--doris-dsn=root:@tcp(127.0.0.1:1)/?timeout=5s", "--doris-http=" + feSrv.URL}, strings.NewReader(""), &out, &errBuf, nil)
	if err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("expected context canceled error in doctor, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected canceled context to skip FE HTTP request, got %d hits", hits.Load())
	}
}

func TestRound97_MigrateSchemaHardening(t *testing.T) {
	t.Run("rejects invalid es-url", func(t *testing.T) {
		for _, badURL := range []string{"", "ftp://127.0.0.1:9200", "http://", "://bad-url"} {
			var out, errBuf bytes.Buffer
			err := runMigrateSchemaSubcommandCtxErr(context.Background(), []string{"--es-url=" + badURL}, &out, &errBuf)
			if err == nil || !strings.Contains(err.Error(), "invalid --es-url") {
				t.Fatalf("es-url=%q: expected invalid --es-url error, got %v", badURL, err)
			}
		}
	})

	t.Run("propagates context cancellation", func(t *testing.T) {
		var hits atomic.Int32
		esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer esSrv.Close()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		var out, errBuf bytes.Buffer
		err := runCLI(ctx, []string{"migrate-schema", "--es-url=" + esSrv.URL}, strings.NewReader(""), &out, &errBuf, nil)
		if err == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled error, got %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("expected canceled request not to hit server, got %d hits", hits.Load())
		}
	})

	t.Run("truncates non-2xx HTTP body snippet to 512 bytes", func(t *testing.T) {
		esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(strings.Repeat("E", 600) + "TAIL_MARKER"))
		}))
		defer esSrv.Close()

		var out, errBuf bytes.Buffer
		err := runMigrateSchemaSubcommandCtxErr(context.Background(), []string{"--es-url=" + esSrv.URL}, &out, &errBuf)
		if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
			t.Fatalf("expected HTTP 500 error, got %v", err)
		}
		if !strings.Contains(err.Error(), "...(truncated)") {
			t.Fatalf("expected truncated marker in error, got %v", err)
		}
		if strings.Contains(err.Error(), "TAIL_MARKER") {
			t.Fatalf("expected body snippet past 512 bytes to be truncated, got %v", err)
		}
	})

	t.Run("rejects duplicate sanitized output filenames", func(t *testing.T) {
		esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"logs-v1":{"mappings":{"properties":{}}},"logs.v1":{"mappings":{"properties":{}}}}`))
		}))
		defer esSrv.Close()

		outDir := t.TempDir()
		var out, errBuf bytes.Buffer
		err := runMigrateSchemaSubcommandCtxErr(context.Background(), []string{"--es-url=" + esSrv.URL, "--out-dir=" + outDir}, &out, &errBuf)
		if err == nil || !strings.Contains(err.Error(), "duplicate sanitized output filename") || !strings.Contains(err.Error(), "logs__v1.sql") {
			t.Fatalf("expected duplicate sanitized output filename error for logs__v1.sql, got %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(outDir, "00_create_database.sql")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected no output files written on filename collision, statErr=%v", statErr)
		}
	})
}

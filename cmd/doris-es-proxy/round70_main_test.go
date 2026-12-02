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
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

type r70MockDriver struct{}

type r70MockConn struct {
	handler func(isExec bool, query string) (string, error)
}

var (
	r70DriverOnce sync.Once
	r70HooksMu    sync.Mutex
	r70Hooks      = map[string]func(isExec bool, query string) (string, error){}
)

func registerR70MockDriver(t *testing.T, dsnName string, fn func(isExec bool, query string) (string, error)) {
	t.Helper()
	r70DriverOnce.Do(func() {
		sql.Register("round70_boot_mock", r70MockDriver{})
	})
	r70HooksMu.Lock()
	r70Hooks[dsnName] = fn
	r70HooksMu.Unlock()
	t.Cleanup(func() {
		r70HooksMu.Lock()
		delete(r70Hooks, dsnName)
		r70HooksMu.Unlock()
	})
}

func (r70MockDriver) Open(name string) (driver.Conn, error) {
	idx := strings.Index(name, "/")
	key := name
	if idx >= 0 {
		key = name[idx+1:]
	}
	r70HooksMu.Lock()
	fn := r70Hooks[key]
	r70HooksMu.Unlock()
	return &r70MockConn{handler: fn}, nil
}

func (c *r70MockConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *r70MockConn) Close() error                        { return nil }
func (c *r70MockConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }

func (c *r70MockConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if c.handler != nil {
		if _, err := c.handler(true, query); err != nil {
			return nil, err
		}
	}
	return driver.RowsAffected(0), nil
}

func (c *r70MockConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	val := "8.0.29-Doris-4.1.4.1"
	if c.handler != nil {
		var err error
		val, err = c.handler(false, query)
		if err != nil {
			return nil, err
		}
	}
	return &r70SingleRows{val: val}, nil
}

type r70SingleRows struct {
	val  string
	done bool
}

func (r *r70SingleRows) Columns() []string { return []string{"v"} }
func (r *r70SingleRows) Close() error      { return nil }
func (r *r70SingleRows) Next(dest []driver.Value) error {
	if r.done || r.val == "" {
		return io.EOF
	}
	r.done = true
	dest[0] = r.val
	return nil
}

func TestRound70_Semver4Part_StreamLoadTimeout_And_LazyBootstrap(t *testing.T) {
	// 1. 4-part Doris semver parsing.
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"5.7.99-Doris-4.1.4.1", true},
		{"8.0.29-Doris-4.1.3.2", false},
	} {
		if got := dorisSupportsUniqueKeyANN(tc.raw); got != tc.want {
			t.Fatalf("dorisSupportsUniqueKeyANN(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
	maj, minV, pat, ok := parseDorisSemver("Doris-4.1.4.2")
	if !ok || maj != 4 || minV != 1 || pat != 4 {
		t.Fatalf("unexpected 4-part parseDorisSemver result: %d.%d.%d ok=%v", maj, minV, pat, ok)
	}

	// 2. --doris-stream-load-timeout validation.
	if err := runServerErr(context.Background(), []string{"--doris-stream-load-timeout", "0s"}, &bytes.Buffer{}, func(_ *http.Server, _, _ string) error { return nil }); err == nil {
		t.Fatalf("expected error for --doris-stream-load-timeout=0s")
	}
	t.Setenv("DORIS_STREAM_LOAD_TIMEOUT", "90s")
	envCtx, envCancel := context.WithCancel(context.Background())
	if err := runServerErr(envCtx, []string{"--listen", "127.0.0.1:0", "--in-memory"}, &bytes.Buffer{}, func(_ *http.Server, _, _ string) error {
		envCancel()
		return http.ErrServerClosed
	}); err != nil {
		t.Fatalf("expected valid DORIS_STREAM_LOAD_TIMEOUT=90s startup, got %v", err)
	}

	// 3. Deferred CREATE DATABASE + BootstrapCatalog + version probe recovery.
	var dbCreated atomic.Bool
	var catalogReady atomic.Bool
	var verAttempts atomic.Int32
	registerR70MockDriver(t, "boot_recover", func(isExec bool, query string) (string, error) {
		u := strings.ToUpper(query)
		if isExec {
			if strings.Contains(u, "CREATE DATABASE") {
				if verAttempts.Load() == 0 {
					return "", errors.New("FE starting up")
				}
				dbCreated.Store(true)
				return "", nil
			}
			if !dbCreated.Load() {
				return "", errors.New("db missing")
			}
			catalogReady.Store(true)
			return "", nil
		}
		if strings.Contains(u, "VERSION()") {
			if verAttempts.Add(1) < 2 {
				return "", errors.New("FE starting up")
			}
			return "8.0.29-Doris-4.1.4.1", nil
		}
		return "", nil
	})

	sqlDB, err := sql.Open("round70_boot_mock", "root:@tcp(127.0.0.1:9030)/boot_recover")
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	defer func() { _ = sqlDB.Close() }()

	sqlBackend := proxy.NewDorisSQLBackend(sqlDB, nil)
	srv := proxy.NewServer("es_compat", sqlBackend, transpiler.TranspilerOptions{})
	baseOpts := schema.DorisDDLOptions{ReplicationNum: 1, VectorANNMode: "off"}
	srv.SetDorisDDLOptions(baseOpts)

	cancel, done := startLazyDorisBootstrapAndProbe(
		context.Background(),
		2*time.Millisecond,
		sqlDB,
		sqlBackend,
		srv,
		"es_compat",
		true,
		true,
		true,
		"auto",
		baseOpts,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	defer cancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for lazy Doris bootstrap and probe")
	}
	if !dbCreated.Load() || !catalogReady.Load() || !srv.DorisDDLOptions().AllowUniqueKeyANN {
		t.Fatalf("expected dbCreated=%v catalogReady=%v AllowUniqueKeyANN=%v", dbCreated.Load(), catalogReady.Load(), srv.DorisDDLOptions().AllowUniqueKeyANN)
	}
}

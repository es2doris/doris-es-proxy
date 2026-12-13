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
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
	"github.com/es2doris/doris-es-proxy/pkg/schema"
	"github.com/es2doris/doris-es-proxy/pkg/transpiler"
)

func TestRound78_LazyProbeStopsBeforeClosingServerOnShutdown(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	registerMockDoctorSQLDriver(t, "lazy_probe_shutdown_cancel", mockDoctorSQLSpec{
		versionFn: func() (string, error) {
			attempts.Add(1)
			return "", errors.New("cluster unreachable")
		},
	})

	sqlDB, err := sql.Open("round67_doctor_mock", "root:@tcp(127.0.0.1:9030)/lazy_probe_shutdown_cancel")
	if err != nil {
		t.Fatalf("sql.Open failed: %v", err)
	}
	defer func() { _ = sqlDB.Close() }()

	sqlBackend := proxy.NewDorisSQLBackend(sqlDB, nil)
	srv := proxy.NewServer("es_compat", sqlBackend, transpiler.TranspilerOptions{})
	baseOpts := schema.DorisDDLOptions{ReplicationNum: 1, VectorANNMode: "off"}
	srv.SetDorisDDLOptions(baseOpts)

	sigCtx, stop := context.WithCancel(context.Background())
	probeCancel, probeDone := startLazyDorisBootstrapAndProbe(
		sigCtx,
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
	defer probeCancel()

	// Wait until the probe has made at least one attempt, then simulate shutdown signal cancellation.
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for attempts.Load() == 0 {
		select {
		case <-deadline.C:
			t.Fatal("timed out waiting for lazy probe attempt")
		case <-ticker.C:
		}
	}

	stop()
	probeCancel()
	select {
	case <-probeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("lazy probe did not exit promptly after shutdown cancel")
	}
	if err := srv.Close(context.Background()); err != nil {
		t.Fatalf("srv.Close after probe exit failed: %v", err)
	}

	// Verify runServerErr also exits cleanly when Doris DSN is unreachable and triggers lazy bootstrap.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	servingCh := make(chan struct{})
	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- runServerErr(runCtx, []string{
			"--listen", "127.0.0.1:0",
			"--doris-dsn", "root:@tcp(" + closedAddr + ")/?timeout=20ms&readTimeout=20ms&writeTimeout=20ms",
			"--doris-db", "r78_shutdown_probe",
			"--shutdown-drain-grace", "0s",
			"--shutdown-timeout", "1s",
		}, &bytes.Buffer{}, func(s *http.Server, _, _ string) error {
			l, lErr := net.Listen("tcp", s.Addr)
			if lErr != nil {
				return lErr
			}
			close(servingCh)
			return s.Serve(l)
		})
	}()

	select {
	case <-servingCh:
	case rErr := <-runErrCh:
		t.Fatalf("server exited unexpectedly before listening: %v", rErr)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for server with unreachable Doris DSN to start listening")
	}

	runCancel()
	select {
	case rErr := <-runErrCh:
		if rErr != nil {
			t.Fatalf("expected clean shutdown with deferred Doris probe active, got %v", rErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for graceful shutdown with lazy Doris probe active")
	}
}

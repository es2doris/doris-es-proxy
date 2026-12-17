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
	"database/sql/driver"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/schema"
)

func TestRound80TopF_CLIProbeDoctorAndMigrateSchemaErrors(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer

	// runProbeSubcommandErr with invalid flag (L437-439) and unreachable endpoint (L465-467)
	if err := runProbeSubcommandErr(context.Background(), []string{"--no-such-flag"}, &stdout, &stderr); err == nil {
		t.Fatalf("expected flag parse error in runProbeSubcommandErr")
	}
	if err := runProbeSubcommandErr(context.Background(), []string{"--timeout=200ms", "http://127.0.0.1:1/health"}, &stdout, &stderr); err == nil {
		t.Fatalf("expected probe failure for closed port")
	}

	// startLazyDorisBootstrapAndProbe with interval <= 0 (L541-543) and all false flags so it exits immediately
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	stopFn, doneCh := startLazyDorisBootstrapAndProbe(context.Background(), 0, nil, nil, nil, "db", false, false, false, "", schema.DorisDDLOptions{}, logger)
	stopFn()
	<-doneCh

	// checkDoctorFEHTTP with bad URL (L1368-1370)
	if _, err := checkDoctorFEHTTP(context.Background(), "http://[::1", "", ""); err == nil {
		t.Fatalf("expected request creation error for malformed URL")
	}

	// runMigrateSchemaSubcommandErr with read-only output directory so WriteFile fails (L1537-1539 / L1546-1548)
	esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"idx1":{"mappings":{"properties":{"k":{"type":"keyword"}}}}}`))
	}))
	defer esSrv.Close()

	roDir := filepath.Join(t.TempDir(), "ro")
	if err := os.MkdirAll(roDir, 0o500); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	defer func() { _ = os.Chmod(roDir, 0o700) }()
	_ = runMigrateSchemaSubcommandErr([]string{"--es-url=" + esSrv.URL, "--out-dir=" + roDir}, &stdout, &stderr)

	// L1546: 00_create_database.sql succeeds, per-index WriteFile fails because target path is a directory
	idxBlockDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(idxBlockDir, "idx1.sql"), 0o750); err != nil {
		t.Fatalf("mkdir idx1.sql failed: %v", err)
	}
	_ = runMigrateSchemaSubcommandErr([]string{"--es-url=" + esSrv.URL, "--out-dir=" + idxBlockDir}, &stdout, &stderr)

	// L875: coalescerTimeout < 60s clamp in runServerErr
	sCtx, sCancel := context.WithCancel(context.Background())
	_ = runServerErr(sCtx, []string{"--listen", "127.0.0.1:0", "--in-memory", "--doris-stream-load-timeout", "5s"}, &bytes.Buffer{}, func(_ *http.Server, _, _ string) error {
		sCancel()
		return http.ErrServerClosed
	})

	// L1214: doctor SQL OK + FE HTTP UNREACHABLE (port 0)
	registerR70CovDriver(t, "r80_doctor_ok", func(query string) (*r70CovRows, error) {
		return &r70CovRows{
			cols: []string{"val"},
			rows: [][]driver.Value{{"8.0.29-Doris-4.1.4"}},
		}, nil
	})
	_ = runDoctorSubcommandWithDriver("round70_cov_mock", []string{
		"--doris-dsn", "root:@tcp(127.0.0.1:9030)/r80_doctor_ok",
		"--doris-http", "http://127.0.0.1:0",
	}, &stdout, &stderr)
}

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
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/es2doris/doris-es-proxy/pkg/proxy"
)

func TestRound95CovTopup_CheckDoctorBESchemeOverride(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi: %v", err)
	}
	nodes := []proxy.DorisBackendNodeTelemetry{
		{Host: host, HttpPort: port, Alive: true},
	}

	// Explicit "http" override reaches the plain HTTP health endpoint even when FE URL is https.
	gotHTTP := checkDoctorBEHTTP(context.Background(), "https://127.0.0.1:8030", "http", nodes)
	if gotHTTP != "1/1 alive BE /api/health reachable" {
		t.Fatalf("expected http override to reach BE health, got %q", gotHTTP)
	}

	// Explicit "https" override attempts TLS against plain HTTP server and reports 0/1 reachable.
	gotHTTPS := checkDoctorBEHTTP(context.Background(), "http://127.0.0.1:8030", "https", nodes)
	if gotHTTPS != "0/1 alive BE /api/health reachable" {
		t.Fatalf("expected https override to fail TLS handshake on plain HTTP BE, got %q", gotHTTPS)
	}

	// Also exercise CLI flag parsing for --doris-be-scheme=http and --doris-be-scheme=https.
	var out, errBuf bytes.Buffer
	_ = runCLI(context.Background(), []string{"doctor", "--doris-http=" + srv.URL, "--doris-be-scheme=https"}, strings.NewReader(""), &out, &errBuf, nil)
	_ = runCLI(context.Background(), []string{"doctor", "--doris-http=" + srv.URL, "--doris-be-scheme=http"}, strings.NewReader(""), &out, &errBuf, nil)
}

func TestRound95CovTopup_MigrateSchemaBodyReadError(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	err := runMigrateSchemaSubcommandErr([]string{
		"--es-url", srv.URL,
		"--out-dir", t.TempDir(),
	}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "failed to read mapping response") {
		t.Fatalf("expected body read error, got %v", err)
	}
}
